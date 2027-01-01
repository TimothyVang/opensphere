/**
 * Structured in-guest execution without SSH: run a program inside a VM through its guest agent and get back
 * `{exit_code, stdout, stderr}` (gap audit row 11, roadmap item 5).
 *
 * Agents:
 * - `qemu-ga` (hostd): hostd's /host/v1/vms/{id}/guest/exec routes speak guest-exec / guest-exec-status to QEMU's
 *   guest agent over the org.qemu.guest_agent.0 virtio-serial channel (apps/hostd/src/guest-agent.ts). argv goes
 *   over as path + arg; nothing is parsed by a shell.
 * - `vmware-tools` (esxi-bridge): vSphere GuestOperationsManager. The service content is re-read for the
 *   guestOperationsManager ref, then RetrievePropertiesEx gives its processManager and fileManager.
 *   CreateTemporaryFileInGuest makes stdout/stderr (and stdin) files, StartProgramInGuest runs the program with its
 *   output redirected into them, ListProcessesInGuest is polled until an exitCode appears,
 *   InitiateFileTransferFromGuest fetches the output, and DeleteFileInGuest always cleans up. The vSphere API takes
 *   one command line string, not argv: Linux guests get `/bin/sh -c '<argv, each POSIX single-quoted> > out 2> err'`;
 *   Windows guests get `cmd.exe /d /s /c "..."`, and argv entries with cmd.exe metacharacters are refused instead
 *   of escaped. Guest credentials are per call only: they are sent to vCenter inside the auth element of each
 *   guest-operation call and are never stored, logged, or put in task, audit or result rows (errors are scrubbed).
 * - `simulator`: a few canned programs (echo, hostname, cat, true, false), no guest.
 *
 * Results are kept in `guest_exec_results` (argv as a JSON array, never credentials). Live work runs as an engine
 * background task that MCP waits for. Static-IP helpers are built on exec: nmcli (or a netplan file when nmcli is
 * missing) on Linux, netsh on Windows, all as argv.
 *
 * Coverage: exercised against an in-process hostd with a fake guest agent socket and a fake vSphere SOAP endpoint
 * only (tests/guest-exec*.test.ts). Not run against real qemu-ga, VMware Tools, vCenter or ESXi.
 *
 * `guestExecMcpModule` and `guestExecRestHandler` are registered once in `parity-registry.ts`.
 */
import crypto from "node:crypto";
import { isLiveDriversEnabled, type FetchLike, type HypervisorHost, type HypervisorVmSpec } from "../drivers/index.js";
import { assertVcenterSafeId, xmlAllBlocks, xmlEscape, xmlTag, xmlUnescape } from "../drivers/vcenter/transport.js";
import type { VcenterSoapSession } from "../drivers/vcenter/types.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import type { AuthPrincipal } from "../sso/oidc.js";
import { vmAccess } from "../sso/rbac.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  sanitizeParityError,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

export const GUEST_EXEC_RESULTS_TABLE = "guest_exec_results";

export type GuestAgentKind = "qemu-ga" | "vmware-tools" | "simulator";
export type GuestExecStatus = "running" | "exited" | "timeout" | "failed";
export type GuestOsFamily = "linux" | "windows";

/** A row of `guest_exec_results`. `command` is stored as a JSON array. */
export interface GuestExecResultRow {
  id: string;
  vm_id: string;
  agent_kind: GuestAgentKind;
  command: string;
  status: GuestExecStatus;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  truncated: number;
  actor: string;
  task_id: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface GuestExecRequest {
  vm_id: string;
  /** argv[0] is the program inside the guest. */
  argv: string[];
  /** Optional stdin (qemu-ga: input-data; vmware-tools: uploaded to a guest temp file and redirected). */
  stdin?: string;
  timeout_sec?: number;
  max_output_bytes?: number;
  /** vmware-tools only: guest credentials, used for this call and never stored. */
  guest_username?: string;
  guest_password?: string;
}

/** What the API returns for one exec: the row with argv decoded. */
export interface GuestExecResult {
  id: string;
  vm_id: string;
  agent_kind: GuestAgentKind;
  argv: string[];
  status: GuestExecStatus;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  actor: string;
  task_id: string | null;
  started_at: string;
  finished_at: string | null;
}

/**
 * Transport seams. `hostdFetch: null` means "the real fetch, only when OPENSPHERE_ENABLE_LIVE_DRIVERS=1". Tests set
 * it (with `setGuestExecHostdFetch`) to reach an in-process hostd; vmware-tools uses the esxi-bridge transport,
 * which has its own live gate.
 */
export const guestExecServerDeps: { hostdFetch: FetchLike | null; pollMs: number } = { hostdFetch: null, pollMs: 500 };

export function setGuestExecHostdFetch(fn: FetchLike | null): void {
  guestExecServerDeps.hostdFetch = fn;
}

const MAX_ARGV = 64;
const MAX_ARG_LEN = 4096;
const MAX_STDIN = 65_536;
const DEFAULT_TIMEOUT_SEC = 60;
const MAX_TIMEOUT_SEC = 3600;
const DEFAULT_MAX_OUTPUT = 65_536;
const MAX_OUTPUT = 1_048_576;
const SAFE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const AGENT_BY_DRIVER: Record<string, GuestAgentKind> = { hostd: "qemu-ga", "esxi-bridge": "vmware-tools", simulator: "simulator" };

/** The guest agent could not start the program (not found, not executable). */
export class GuestSpawnError extends Error {}

// ---------------------------------------------------------------------------------------------------------------
// request parsing
// ---------------------------------------------------------------------------------------------------------------

interface ExecOptions {
  stdin: string | null;
  timeout_sec: number;
  max_output_bytes: number;
}

interface GuestCreds {
  username: string;
  password: string;
}

interface ParsedExec extends ExecOptions {
  vm_id: string;
  argv: string[];
  creds: GuestCreds | null;
}

function badRequest(msg: string): Error {
  return Object.assign(new Error(msg), { status: 400 });
}

function checkKeys(args: Record<string, unknown>, allowed: string[]): void {
  for (const k of Object.keys(args)) if (!allowed.includes(k)) throw badRequest(`${k} is not a recognized argument`);
}

function intArg(v: unknown, label: string, min: number, max: number, fallback: number): number {
  if (v === undefined || v === null) return fallback;
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw badRequest(`${label} must be an integer between ${min} and ${max}`);
  return v;
}

function optString(v: unknown, label: string, max: number): string | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string" || v.length > max) throw badRequest(`${label} must be a string of at most ${max} characters`);
  return v;
}

function vmIdArg(v: unknown): string {
  if (typeof v !== "string" || !SAFE_RE.test(v)) throw badRequest("vm_id is required");
  return v;
}

export function parseArgv(v: unknown): string[] {
  if (!Array.isArray(v) || v.length === 0) throw badRequest("argv must be a non-empty array of strings (a command string is not accepted)");
  if (v.length > MAX_ARGV) throw badRequest(`argv has more than ${MAX_ARGV} entries`);
  for (const a of v) {
    if (typeof a !== "string") throw badRequest("every argv entry must be a string");
    if (a.length > MAX_ARG_LEN) throw badRequest(`argv entries must be at most ${MAX_ARG_LEN} characters`);
    if (a.includes("\0")) throw badRequest("argv entries must not contain NUL");
  }
  if (!String(v[0]).trim()) throw badRequest("argv[0] (the program) must not be empty");
  return v as string[];
}

function parseCreds(args: Record<string, unknown>): GuestCreds | null {
  const username = optString(args.guest_username, "guest_username", 128);
  const password = optString(args.guest_password, "guest_password", 256);
  if (username === undefined && password === undefined) return null;
  if (!username || password === undefined) throw badRequest("give both guest_username and guest_password");
  return { username, password };
}

const EXEC_KEYS = ["vm_id", "argv", "stdin", "timeout_sec", "max_output_bytes", "guest_username", "guest_password", "dry_run"];

export function parseExecArgs(args: Record<string, unknown>): ParsedExec {
  checkKeys(args, EXEC_KEYS);
  return {
    vm_id: vmIdArg(args.vm_id),
    argv: parseArgv(args.argv),
    stdin: optString(args.stdin, "stdin", MAX_STDIN) ?? null,
    timeout_sec: intArg(args.timeout_sec, "timeout_sec", 1, MAX_TIMEOUT_SEC, DEFAULT_TIMEOUT_SEC),
    max_output_bytes: intArg(args.max_output_bytes, "max_output_bytes", 1, MAX_OUTPUT, DEFAULT_MAX_OUTPUT),
    creds: parseCreds(args),
  };
}

/** Replace every occurrence of a secret (raw and XML-escaped) with ***. */
function scrub(msg: string, creds: GuestCreds | null): string {
  if (!creds || !creds.password) return msg;
  let out = msg;
  for (const s of new Set([creds.password, xmlEscape(creds.password)])) out = out.split(s).join("***");
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// targets
// ---------------------------------------------------------------------------------------------------------------

interface ExecTarget {
  vm: Record<string, unknown>;
  host: HypervisorHost;
  spec: HypervisorVmSpec;
  agent: GuestAgentKind;
  os: GuestOsFamily;
  creds: GuestCreds | null;
}

function osFamily(guestOs: unknown): GuestOsFamily {
  return /win/i.test(String(guestOs ?? "")) ? "windows" : "linux";
}

function resolveTarget(ctx: ParityServerContext, vmId: string, creds: GuestCreds | null): ExecTarget {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  const agent = AGENT_BY_DRIVER[host.driver];
  if (!agent) throw new Error(`Guest exec is not supported on ${host.driver} hosts (supported: hostd via qemu-ga, esxi-bridge via VMware Tools, simulator)`);
  return { vm, host, spec, agent, os: osFamily(vm.guest_os), creds };
}

function isLive(ctx: ParityServerContext, t: ExecTarget): boolean {
  if (t.agent === "simulator") return true;
  if (t.agent === "qemu-ga") return guestExecServerDeps.hostdFetch !== null || isLiveDriversEnabled();
  return ctx.vcenterFor(t.host).canExecuteLiveHttp();
}

/** Reasons the target cannot run a command now (empty = it can). */
function targetProblems(ctx: ParityServerContext, t: ExecTarget): string[] {
  const out: string[] = [];
  if (String(t.vm.power_state) !== "poweredOn") out.push(`VM ${String(t.vm.name)} is not powered on (${String(t.vm.power_state)})`);
  if (!isLive(ctx, t)) out.push(`Live driver execution is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to run commands in VMs on ${t.host.driver} hosts`);
  if (t.agent === "vmware-tools" && !t.creds) out.push("vmware-tools guest operations need guest_username and guest_password (used for this call only, never stored)");
  return out;
}

function credsNote(t: ExecTarget): string {
  if (t.agent !== "vmware-tools") return t.creds ? "supplied but not needed (ignored)" : "not needed";
  return t.creds ? "supplied (used for this call only, never stored)" : "missing";
}

// ---------------------------------------------------------------------------------------------------------------
// result rows
// ---------------------------------------------------------------------------------------------------------------

const AGENT_KINDS: readonly GuestAgentKind[] = ["qemu-ga", "vmware-tools", "simulator"];
const STATUSES: readonly GuestExecStatus[] = ["running", "exited", "timeout", "failed"];

/** A sqlite row of guest_exec_results, read field by field (no type cast). */
function rowFrom(raw: unknown): GuestExecResultRow | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const r = raw as Record<string, unknown>;
  const str = (k: string) => (typeof r[k] === "string" ? (r[k] as string) : "");
  const nullableStr = (k: string) => (typeof r[k] === "string" ? (r[k] as string) : null);
  const agent = AGENT_KINDS.find((a) => a === r.agent_kind) ?? "simulator";
  const status = STATUSES.find((x) => x === r.status) ?? "failed";
  return {
    id: str("id"),
    vm_id: str("vm_id"),
    agent_kind: agent,
    command: str("command"),
    status,
    exit_code: r.exit_code === null || r.exit_code === undefined ? null : Number(r.exit_code),
    stdout: str("stdout"),
    stderr: str("stderr"),
    truncated: Number(r.truncated) === 1 ? 1 : 0,
    actor: str("actor"),
    task_id: nullableStr("task_id"),
    started_at: str("started_at"),
    finished_at: nullableStr("finished_at"),
  };
}

function parseArgvJson(text: string): string[] {
  try {
    const v: unknown = JSON.parse(text);
    return Array.isArray(v) ? v.map((x) => String(x)) : [];
  } catch {
    return [];
  }
}

function getRow(ctx: ParityServerContext, id: string): GuestExecResultRow | undefined {
  return rowFrom(ctx.db.prepare(`SELECT * FROM ${GUEST_EXEC_RESULTS_TABLE} WHERE id = ?`).get(id));
}

type GuestExecMetadata = Omit<GuestExecResult, "argv" | "stdout" | "stderr">;

function guestMetadata(r: GuestExecResultRow): GuestExecMetadata {
  return {
    id: r.id,
    vm_id: r.vm_id,
    agent_kind: r.agent_kind,
    status: r.status,
    exit_code: r.exit_code,
    truncated: Number(r.truncated) === 1,
    actor: r.actor,
    task_id: r.task_id,
    started_at: r.started_at,
    finished_at: r.finished_at,
  };
}

export function viewRow(r: GuestExecResultRow): GuestExecResult {
  return { ...guestMetadata(r), argv: parseArgvJson(r.command), stdout: r.stdout, stderr: r.stderr };
}

export function getGuestExec(ctx: ParityServerContext, id: string): GuestExecResult | null {
  const r = getRow(ctx, id);
  return r ? viewRow(r) : null;
}

function isGuestTask(task: Record<string, unknown>): boolean {
  return task.action === "guest.exec" || task.action === "guest.set_static_ip";
}

export function visibleTaskRow(task: Record<string, unknown>, principal: AuthPrincipal, canReadVm: (vmId: string) => boolean): Record<string, unknown> | null {
  if (principal.role === "Administrator") return task;
  // A deleted VM has no permissions left to check, so the delete stays visible to whoever ran it.
  const ownDelete = task.action === "vm.delete" && (task.actor === principal.username || task.actor === `agent:${principal.username}`);
  if (task.target_type === "vm" && !ownDelete && !canReadVm(String(task.target_id))) return null;
  if (!isGuestTask(task)) return task;
  const { detail: _detail, checkpoint_json: _checkpoint, result_json: _result, ...metadata } = task;
  return metadata;
}

export function visibleTaskStatus(ctx: ParityServerContext, taskId: string, principal: AuthPrincipal): Record<string, unknown> {
  const status = ctx.fleet.getTaskStatus(taskId);
  const task = status.task as Record<string, unknown>;
  const visible = visibleTaskRow(task, principal, vmAccess(ctx, principal));
  if (!visible) throw new Error(`Task ${taskId} not found`);
  return visible === task ? status : { task: visible };
}

function insertRow(ctx: ParityServerContext, t: ExecTarget, argv: string[], actor: string, taskId: string | null): string {
  const id = `gex-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  ctx.db
    .prepare(`INSERT INTO ${GUEST_EXEC_RESULTS_TABLE} (id, vm_id, agent_kind, command, status, exit_code, stdout, stderr, truncated, actor, task_id, started_at, finished_at) VALUES (?, ?, ?, ?, 'running', NULL, '', '', 0, ?, ?, ?, NULL)`)
    .run(id, String(t.vm.id), t.agent, JSON.stringify(argv), actor, taskId, new Date().toISOString());
  return id;
}

interface AgentOutcome {
  status: "exited" | "timeout";
  exit_code: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

/** Run argv on the target and record it in its row (created here unless `rowId` is given). Throws on agent failure. */
async function execRecorded(ctx: ParityServerContext, t: ExecTarget, argv: string[], opts: ExecOptions, actor: string, rowId?: string): Promise<GuestExecResult> {
  const id = rowId ?? insertRow(ctx, t, argv, actor, null);
  try {
    const o = await runAgent(ctx, t, argv, opts);
    ctx.db
      .prepare(`UPDATE ${GUEST_EXEC_RESULTS_TABLE} SET status = ?, exit_code = ?, stdout = ?, stderr = ?, truncated = ?, finished_at = ? WHERE id = ?`)
      .run(o.status, o.exit_code, o.stdout, o.stderr, o.truncated ? 1 : 0, new Date().toISOString(), id);
    ctx.sso.recordAudit(actor, "guest.exec", String(t.vm.id), o.status === "exited" ? "success" : "error", {
      exec_id: id,
      agent: t.agent,
      argc: argv.length,
      status: o.status,
      exit_code: o.exit_code,
    });
    return viewRow(getRow(ctx, id)!);
  } catch (err) {
    const msg = scrub(err instanceof Error ? err.message : String(err), t.creds);
    ctx.db.prepare(`UPDATE ${GUEST_EXEC_RESULTS_TABLE} SET status = 'failed', stderr = ?, finished_at = ? WHERE id = ?`).run(`[opensphere] ${msg}`.slice(0, 4000), new Date().toISOString(), id);
    ctx.sso.recordAudit(actor, "guest.exec", String(t.vm.id), "error", { exec_id: id, agent: t.agent, argc: argv.length, status: "failed" });
    const e = err instanceof GuestSpawnError ? new GuestSpawnError(msg) : new Error(msg);
    throw e;
  }
}

async function runAgent(ctx: ParityServerContext, t: ExecTarget, argv: string[], opts: ExecOptions): Promise<AgentOutcome> {
  if (t.agent === "simulator") return simulateExec(t, argv, opts);
  if (t.agent === "qemu-ga") return hostdExec(t, argv, opts);
  return vmwareExec(ctx, t, argv, opts);
}

// ---------------------------------------------------------------------------------------------------------------
// simulator
// ---------------------------------------------------------------------------------------------------------------

function simulateExec(t: ExecTarget, argv: string[], opts: ExecOptions): AgentOutcome {
  const prog = argv[0]!.split(/[\\/]/).pop()!.toLowerCase();
  const done = (exit_code: number, stdout = "", stderr = ""): AgentOutcome => {
    const cap = (s: string) => (Buffer.byteLength(s) > opts.max_output_bytes ? Buffer.from(s).subarray(0, opts.max_output_bytes).toString("utf8") : s);
    return { status: "exited", exit_code, stdout: cap(stdout), stderr: cap(stderr), truncated: Buffer.byteLength(stdout) > opts.max_output_bytes || Buffer.byteLength(stderr) > opts.max_output_bytes };
  };
  if (prog === "echo") return done(0, `${argv.slice(1).join(" ")}\n`);
  if (prog === "hostname") return done(0, `${String(t.vm.name)}\n`);
  if (prog === "cat") return done(0, opts.stdin ?? "");
  if (prog === "true") return done(0);
  if (prog === "false") return done(1);
  if (prog === "nmcli" && argv[1] === "-g") return done(0, argv[2]?.startsWith("ipv4.") ? "auto\n\n\n\n" : "Wired connection 1\n");
  return done(0, "", `simulator: no guest OS; ${argv[0]} was not run\n`);
}

// ---------------------------------------------------------------------------------------------------------------
// hostd (qemu-ga)
// ---------------------------------------------------------------------------------------------------------------

function hostdBase(host: HypervisorHost): string {
  const addr = host.address.trim().replace(/\/+$/, "");
  if (!/^(https?:\/\/)?[A-Za-z0-9.\-[\]:]+$/.test(addr)) throw new Error("invalid hostd address");
  if (addr.startsWith("http://") || addr.startsWith("https://")) return addr;
  return addr.includes(":") ? `http://${addr}` : `http://${addr}:8445`;
}

async function hostdCall(host: HypervisorHost, method: string, route: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const fetchFn = guestExecServerDeps.hostdFetch ?? ((i: string | URL, init?: RequestInit) => fetch(i, init));
  const tok = process.env.OPENSPHERE_HOSTD_TOKEN || "";
  const res = await fetchFn(`${hostdBase(host)}${route}`, {
    method,
    headers: { "Content-Type": "application/json", ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  try {
    return { status: res.status, json: text ? (JSON.parse(text) as Record<string, unknown>) : {} };
  } catch {
    return { status: res.status, json: { error: `hostd HTTP ${res.status}` } };
  }
}

function hostdVmId(spec: HypervisorVmSpec): string {
  const id = spec.external_id ?? spec.id;
  if (!SAFE_RE.test(id)) throw new Error("invalid hostd VM id");
  return id;
}

async function hostdExec(t: ExecTarget, argv: string[], opts: ExecOptions): Promise<AgentOutcome> {
  const route = `/host/v1/vms/${encodeURIComponent(hostdVmId(t.spec))}/guest/exec`;
  const started = await hostdCall(t.host, "POST", route, {
    argv,
    ...(opts.stdin !== null ? { stdin_b64: Buffer.from(opts.stdin, "utf8").toString("base64") } : {}),
    timeout_sec: opts.timeout_sec,
    max_output_bytes: opts.max_output_bytes,
  });
  if (started.status === 422) throw new GuestSpawnError(String(started.json.error || "the guest agent could not start the program"));
  if (started.status >= 400) throw new Error(String(started.json.error || `hostd HTTP ${started.status}`));
  const pid = Number(started.json.pid);
  if (!Number.isInteger(pid) || pid <= 0) throw new Error("hostd returned no guest pid");
  // hostd reports "timeout" itself after timeout_sec; this deadline only guards against a hostd that never answers
  const deadline = Date.now() + (opts.timeout_sec + 30) * 1000;
  for (;;) {
    const st = await hostdCall(t.host, "GET", `${route}/${pid}`).catch((err: unknown) => ({ status: 599, json: { error: err instanceof Error ? err.message : String(err) } as Record<string, unknown> }));
    if (st.status >= 400) throw new Error(`${String(st.json.error || `hostd HTTP ${st.status}`)}; the command may be still running in the guest (pid ${pid})`);
    if (st.json.status === "exited" || st.json.status === "timeout") {
      return {
        status: st.json.status,
        exit_code: typeof st.json.exit_code === "number" ? st.json.exit_code : null,
        stdout: String(st.json.stdout ?? ""),
        stderr: String(st.json.stderr ?? ""),
        truncated: st.json.truncated === true,
      };
    }
    if (Date.now() > deadline) return { status: "timeout", exit_code: null, stdout: "", stderr: "", truncated: false };
    await new Promise((r) => setTimeout(r, guestExecServerDeps.pollMs));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// vCenter / ESXi (VMware Tools GuestOperationsManager)
// ---------------------------------------------------------------------------------------------------------------

/** POSIX single-quote one word. */
export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

const CMD_UNSAFE = /["&|<>^%!\r\n\x00-\x1f]/;

/**
 * The command line StartProgramInGuest runs. Linux: `/bin/sh -c '<quoted argv> > out 2> err [< in]'`, so argv
 * entries are POSIX-quoted words and only the redirections are shell syntax. Windows: `cmd.exe /d /s /c "..."`;
 * cmd.exe quoting cannot be made safe for every string, so entries with cmd.exe metacharacters are refused.
 */
export function vmwareCommandLine(os: GuestOsFamily, argv: string[], files: { stdout: string; stderr: string; stdin: string | null }): { programPath: string; arguments: string } {
  if (os === "linux") {
    const inner = `${argv.map(shQuote).join(" ")} > ${shQuote(files.stdout)} 2> ${shQuote(files.stderr)}${files.stdin ? ` < ${shQuote(files.stdin)}` : ""}`;
    return { programPath: "/bin/sh", arguments: `-c ${shQuote(inner)}` };
  }
  for (const a of [...argv, files.stdout, files.stderr, ...(files.stdin ? [files.stdin] : [])]) {
    if (CMD_UNSAFE.test(a)) throw badRequest(`argv entry ${JSON.stringify(a.slice(0, 60))} cannot be passed safely through cmd.exe on a Windows guest (quotes, & | < > ^ % ! and control characters are refused)`);
  }
  const word = (a: string) => (a === "" || /\s/.test(a) ? `"${a}"` : a);
  const inner = `${argv.map(word).join(" ")} > "${files.stdout}" 2> "${files.stderr}"${files.stdin ? ` < "${files.stdin}"` : ""}`;
  return { programPath: "C:\\Windows\\System32\\cmd.exe", arguments: `/d /s /c "${inner}"` };
}

function soapRef(raw: string | null, label: string): string {
  if (raw === null) throw new Error(`vCenter returned no ${label}`);
  return assertVcenterSafeId(xmlUnescape(raw).trim(), label);
}

async function readCapped(res: Response, max: number): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: "", truncated: false };
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let truncated = false;
  // ordered reads of one HTTP body; stop as soon as the cap is passed
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(Buffer.from(value));
    total += value.byteLength;
    if (total > max) {
      truncated = true;
      await reader.cancel().catch(() => undefined);
      break;
    }
  }
  const buf = Buffer.concat(chunks);
  return { text: buf.subarray(0, Math.min(buf.length, max)).toString("utf8"), truncated };
}

class GuestOps {
  private pm = "";
  private fm = "";
  constructor(
    private readonly soap: VcenterSoapSession,
    private readonly vmRef: string,
    private readonly creds: GuestCreds,
  ) {}

  private get head(): string {
    const auth = `<vim25:auth xsi:type="vim25:NamePasswordAuthentication"><vim25:interactiveSession>false</vim25:interactiveSession><vim25:username>${xmlEscape(this.creds.username)}</vim25:username><vim25:password>${xmlEscape(this.creds.password)}</vim25:password></vim25:auth>`;
    return `<vim25:vm type="VirtualMachine">${xmlEscape(this.vmRef)}</vim25:vm>${auth}`;
  }

  private fileCall(op: string, body: string): Promise<string> {
    return this.soap.call(`<vim25:${op}><vim25:_this type="GuestFileManager">${xmlEscape(this.fm)}</vim25:_this>${this.head}${body}</vim25:${op}>`);
  }

  private processCall(op: string, body: string): Promise<string> {
    return this.soap.call(`<vim25:${op}><vim25:_this type="GuestProcessManager">${xmlEscape(this.pm)}</vim25:_this>${this.head}${body}</vim25:${op}>`);
  }

  /** The session's cached service content has no guestOperationsManager: read it again, then its two managers. */
  async init(): Promise<void> {
    const sc = await this.soap.call('<vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this></vim25:RetrieveServiceContent>');
    const gom = soapRef(xmlTag(xmlTag(sc, "returnval") ?? sc, "guestOperationsManager"), "guestOperationsManager (guest operations need vSphere 5.0 or later)");
    const [obj] = await this.soap.retrieveProps("GuestOperationsManager", [gom], ["processManager", "fileManager"]);
    this.pm = soapRef(obj?.text("processManager") ?? null, "GuestProcessManager");
    this.fm = soapRef(obj?.text("fileManager") ?? null, "GuestFileManager");
  }

  async tempFile(suffix: string): Promise<string> {
    const xml = await this.fileCall("CreateTemporaryFileInGuest", `<vim25:prefix>opensphere-ge-</vim25:prefix><vim25:suffix>${xmlEscape(suffix)}</vim25:suffix>`);
    const p = xmlTag(xml, "returnval");
    if (!p) throw new Error("CreateTemporaryFileInGuest returned no path");
    return xmlUnescape(p).trim();
  }

  async upload(guestPath: string, content: string): Promise<void> {
    const data = Buffer.from(content, "utf8");
    const xml = await this.fileCall(
      "InitiateFileTransferToGuest",
      `<vim25:guestFilePath>${xmlEscape(guestPath)}</vim25:guestFilePath><vim25:fileAttributes xsi:type="vim25:GuestFileAttributes"/><vim25:fileSize>${data.length}</vim25:fileSize><vim25:overwrite>true</vim25:overwrite>`,
    );
    const url = this.soap.resolveNfcUrl(xmlUnescape(xmlTag(xml, "returnval") ?? "").trim());
    const res = await this.soap.fetchWithCookie(url, { method: "PUT", body: data, headers: { "Content-Type": "application/octet-stream" } });
    if (!res.ok) throw new Error(`guest file upload failed: HTTP ${res.status}`);
  }

  async download(guestPath: string, max: number): Promise<{ text: string; truncated: boolean }> {
    const xml = await this.fileCall("InitiateFileTransferFromGuest", `<vim25:guestFilePath>${xmlEscape(guestPath)}</vim25:guestFilePath>`);
    const info = xmlTag(xml, "returnval") ?? "";
    const url = this.soap.resolveNfcUrl(xmlUnescape(xmlTag(info, "url") ?? "").trim());
    const res = await this.soap.fetchWithCookie(url, { method: "GET" });
    if (!res.ok) throw new Error(`guest file download failed: HTTP ${res.status}`);
    return readCapped(res, max);
  }

  async remove(guestPath: string): Promise<void> {
    await this.fileCall("DeleteFileInGuest", `<vim25:filePath>${xmlEscape(guestPath)}</vim25:filePath>`);
  }

  async start(programPath: string, args: string): Promise<number> {
    const xml = await this.processCall(
      "StartProgramInGuest",
      `<vim25:spec xsi:type="vim25:GuestProgramSpec"><vim25:programPath>${xmlEscape(programPath)}</vim25:programPath><vim25:arguments>${xmlEscape(args)}</vim25:arguments></vim25:spec>`,
    );
    const pid = Number(xmlTag(xml, "returnval")?.trim());
    if (!Number.isInteger(pid) || pid <= 0) throw new Error("StartProgramInGuest returned no pid");
    return pid;
  }

  /** null while the process runs; its exit code once it ended. */
  async exitCode(pid: number): Promise<{ ended: boolean; code: number | null }> {
    const xml = await this.processCall("ListProcessesInGuest", `<vim25:pids>${pid}</vim25:pids>`);
    const info = xmlAllBlocks(xml, "returnval").find((b) => Number(xmlTag(b, "pid")) === pid);
    if (!info) return { ended: true, code: null };
    if (xmlTag(info, "endTime") === null) return { ended: false, code: null };
    const code = Number(xmlTag(info, "exitCode"));
    return { ended: true, code: Number.isFinite(code) ? code : null };
  }

  async terminate(pid: number): Promise<void> {
    await this.processCall("TerminateProcessInGuest", `<vim25:pid>${pid}</vim25:pid>`);
  }
}

async function vmwareExec(ctx: ParityServerContext, t: ExecTarget, argv: string[], opts: ExecOptions): Promise<AgentOutcome> {
  if (!t.creds) throw new Error("vmware-tools guest operations need guest_username and guest_password");
  const creds = t.creds;
  const transport = ctx.vcenterFor(t.host);
  const vmRef = transport.vmRef(t.spec);
  return transport.withSoap(t.host, async (soap) => {
    const g = new GuestOps(soap, vmRef, creds);
    await g.init();
    const temps: string[] = [];
    try {
      // ordered SOAP calls: each temp file must exist before the program that redirects into it starts
      const out = await g.tempFile(".out");
      temps.push(out);
      const err = await g.tempFile(".err");
      temps.push(err);
      let inp: string | null = null;
      if (opts.stdin !== null) {
        inp = await g.tempFile(".in");
        temps.push(inp);
        await g.upload(inp, opts.stdin);
      }
      const cl = vmwareCommandLine(t.os, argv, { stdout: out, stderr: err, stdin: inp });
      const pid = await g.start(cl.programPath, cl.arguments);
      const deadline = Date.now() + opts.timeout_sec * 1000;
      let ended: { ended: boolean; code: number | null } = { ended: false, code: null };
      // ordered polling of one guest process until it exits or the timeout passes
      for (;;) {
        ended = await g.exitCode(pid);
        if (ended.ended || Date.now() >= deadline) break;
        await new Promise((r) => setTimeout(r, guestExecServerDeps.pollMs));
      }
      if (!ended.ended) await g.terminate(pid).catch(() => undefined);
      const so = await g.download(out, opts.max_output_bytes);
      const se = await g.download(err, opts.max_output_bytes);
      return { status: ended.ended ? "exited" : "timeout", exit_code: ended.ended ? ended.code : null, stdout: so.text, stderr: se.text, truncated: so.truncated || se.truncated };
    } finally {
      // ordered cleanup on the same session; one failing delete must not skip the others
      for (const f of temps) await g.remove(f).catch(() => undefined);
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------
// static IP helpers (built on exec, argv only)
// ---------------------------------------------------------------------------------------------------------------

export interface StaticIpRequest {
  interface: string;
  /** IPv4 CIDR, e.g. 10.0.0.5/24. */
  address: string;
  gateway?: string;
  dns?: string[];
}

export interface StaticIpSteps {
  os: GuestOsFamily;
  /** Linux: asks NetworkManager which connection owns the interface. */
  probe: string[] | null;
  nmcli(connection: string): string[][];
  /** Reads the connection's current IPv4 settings (method, addresses, gateway, dns; one per line) before the change. */
  nmcliSave(connection: string): string[];
  /** Puts the settings read by nmcliSave back and re-activates the connection (run when a step fails). */
  nmcliRestore(connection: string, saved: NmcliIpv4Settings): string[][];
  /** Reads the interface's MAC (no root needed), so the netplan file can match the NIC by MAC. */
  macProbe: string[];
  /**
   * Linux without NetworkManager: write a netplan file through tee's stdin, then apply. With the MAC, the file matches
   * the NIC by MAC and keeps its name (set-name): after an ESXi->KVM conversion (same MAC, virtio NIC with a new
   * kernel name) the static address still applies. Without it, the file is keyed by interface name only.
   */
  netplan(mac: string | null): Array<{ argv: string[]; stdin?: string }>;
  /** Reads an earlier copy of the netplan file (exit 0 only when it exists). */
  netplanSave: string[];
  /** Restores the earlier file (or removes ours when there was none) and applies again. */
  netplanRestore(previous: string | null): Array<{ argv: string[]; stdin?: string }>;
  windows: string[][];
}

export interface NmcliIpv4Settings {
  method: string;
  addresses: string;
  gateway: string;
  dns: string;
}

/** Parses `nmcli -g ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns connection show <c>` output. */
export function parseNmcliIpv4(stdout: string): NmcliIpv4Settings | null {
  const lines = stdout.replace(/\r/g, "").split("\n");
  // terse (-g) output backslash-escapes ':' and '\' inside values
  const [method, addresses = "", gateway = "", dns = ""] = lines.map((l) => l.trim().replace(/\\(.)/g, "$1"));
  if (!method || !/^[a-z-]{2,16}$/.test(method)) return null;
  return { method, addresses, gateway: gateway === "--" ? "" : gateway, dns: dns === "--" ? "" : dns };
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function prefixMask(prefix: number): string {
  const m = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return [24, 16, 8, 0].map((s) => (m >>> s) & 0xff).join(".");
}

export function buildStaticIpSteps(os: GuestOsFamily, req: StaticIpRequest): StaticIpSteps {
  const ifRe = os === "windows" ? /^[A-Za-z0-9][A-Za-z0-9 ._()#-]{0,63}$/ : /^[A-Za-z0-9][A-Za-z0-9._@-]{0,14}$/;
  if (typeof req.interface !== "string" || !ifRe.test(req.interface)) throw badRequest(`interface must be a ${os === "windows" ? "Windows adapter name" : "Linux interface name"} (letters, digits${os === "windows" ? ", spaces" : ""} and . _ -)`);
  const m = /^([0-9.]+)\/(\d{1,2})$/.exec(String(req.address ?? ""));
  if (!m || !IPV4.test(m[1]!) || Number(m[2]) > 32) throw badRequest("address must be an IPv4 CIDR like 10.0.0.5/24");
  const ip = m[1]!;
  const prefix = Number(m[2]);
  if (req.gateway !== undefined && !IPV4.test(req.gateway)) throw badRequest("gateway must be an IPv4 address");
  const dns = req.dns ?? [];
  if (!Array.isArray(dns) || dns.length > 4 || !dns.every((d) => typeof d === "string" && IPV4.test(d))) throw badRequest("dns must be up to 4 IPv4 addresses");
  const iface = req.interface;
  if (os === "windows") {
    const name = `name=${iface}`;
    const steps: string[][] = [["netsh", "interface", "ipv4", "set", "address", name, "static", ip, prefixMask(prefix), ...(req.gateway ? [req.gateway] : [])]];
    dns.forEach((d, i) => {
      steps.push(i === 0 ? ["netsh", "interface", "ipv4", "set", "dnsservers", name, "static", d, "primary", "validate=no"] : ["netsh", "interface", "ipv4", "add", "dnsservers", name, d, `index=${i + 1}`, "validate=no"]);
    });
    return { os, probe: null, nmcli: () => [], nmcliSave: () => [], nmcliRestore: () => [], macProbe: [], netplan: () => [], netplanSave: [], netplanRestore: () => [], windows: steps };
  }
  const file = `/etc/netplan/90-opensphere-${iface}.yaml`;
  const yaml = (mac: string | null) =>
    `network:\n  version: 2\n  ethernets:\n    ${iface}:\n` +
    (mac ? `      match:\n        macaddress: "${mac}"\n      set-name: ${iface}\n` : "") +
    `      dhcp4: false\n      addresses: [${ip}/${prefix}]\n` +
    (req.gateway ? `      routes:\n        - to: default\n          via: ${req.gateway}\n` : "") +
    (dns.length ? `      nameservers:\n        addresses: [${dns.join(", ")}]\n` : "");
  return {
    os,
    probe: ["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface],
    nmcli: (conn) => [
      // gateway / DNS are only touched when given, so an omitted dns does not wipe the guest's resolvers
      ["nmcli", "connection", "modify", conn, "ipv4.method", "manual", "ipv4.addresses", `${ip}/${prefix}`, ...(req.gateway ? ["ipv4.gateway", req.gateway] : []), ...(dns.length ? ["ipv4.dns", dns.join(",")] : [])],
      ["nmcli", "connection", "up", conn],
    ],
    nmcliSave: (conn) => ["nmcli", "-g", "ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns", "connection", "show", conn],
    nmcliRestore: (conn, saved) => [
      ["nmcli", "connection", "modify", conn, "ipv4.method", saved.method, "ipv4.addresses", saved.addresses, "ipv4.gateway", saved.gateway, "ipv4.dns", saved.dns],
      ["nmcli", "connection", "up", conn],
    ],
    macProbe: ["cat", `/sys/class/net/${iface}/address`],
    netplan: (mac) => [{ argv: ["tee", file], stdin: yaml(mac) }, { argv: ["chmod", "600", file] }, { argv: ["netplan", "apply"] }],
    netplanSave: ["cat", file],
    netplanRestore: (previous) => [
      ...(previous === null ? [{ argv: ["rm", "-f", "--", file] }] : [{ argv: ["tee", file], stdin: previous }, { argv: ["chmod", "600", file] }]),
      { argv: ["netplan", "apply"] },
    ],
    windows: [],
  };
}

const STATIC_IP_KEYS = ["vm_id", "interface", "address", "gateway", "dns", "timeout_sec", "guest_username", "guest_password", "dry_run"];

function parseStaticIpArgs(args: Record<string, unknown>): { vm_id: string; req: StaticIpRequest; timeout_sec: number; creds: GuestCreds | null } {
  checkKeys(args, STATIC_IP_KEYS);
  return {
    vm_id: vmIdArg(args.vm_id),
    req: {
      interface: String(args.interface ?? ""),
      address: String(args.address ?? ""),
      ...(typeof args.gateway === "string" && args.gateway ? { gateway: args.gateway } : {}),
      ...(args.dns !== undefined ? { dns: args.dns as string[] } : {}),
    },
    timeout_sec: intArg(args.timeout_sec, "timeout_sec", 1, MAX_TIMEOUT_SEC, DEFAULT_TIMEOUT_SEC),
    creds: parseCreds(args),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------------------------------------------

function execDetail(t: ExecTarget, r: GuestExecResult): string {
  const what = `${r.argv[0]} in ${String(t.vm.name)} via ${t.agent}`;
  if (r.status === "timeout") return `${what} timed out (still running in the guest after the timeout)`;
  return `${what}: exit ${r.exit_code ?? "?"} (${Buffer.byteLength(r.stdout)} B stdout, ${Buffer.byteLength(r.stderr)} B stderr${r.truncated ? ", truncated" : ""})`;
}

export function startGuestExec(ctx: ParityServerContext, args: Record<string, unknown>, actor: string): { exec: GuestExecResult; task_id: string | null } {
  const req = parseExecArgs(args);
  const t = resolveTarget(ctx, req.vm_id, req.creds);
  const problems = targetProblems(ctx, t);
  if (problems.length) throw new Error(problems.join("; "));
  if (t.agent === "vmware-tools") vmwareCommandLine(t.os, req.argv, { stdout: "x", stderr: "y", stdin: null }); // refuse unsafe Windows argv before anything runs
  const opts: ExecOptions = { stdin: req.stdin, timeout_sec: req.timeout_sec, max_output_bytes: req.max_output_bytes };
  if (t.agent === "simulator") {
    const id = insertRow(ctx, t, req.argv, actor, null);
    const o = simulateExec(t, req.argv, opts);
    ctx.db.prepare(`UPDATE ${GUEST_EXEC_RESULTS_TABLE} SET status = 'exited', exit_code = ?, stdout = ?, stderr = ?, truncated = ?, finished_at = ? WHERE id = ?`).run(o.exit_code, o.stdout, o.stderr, o.truncated ? 1 : 0, new Date().toISOString(), id);
    ctx.sso.recordAudit(actor, "guest.exec", String(t.vm.id), "success", { exec_id: id, agent: t.agent, argc: req.argv.length, exit_code: o.exit_code, simulator: true });
    return { exec: getGuestExec(ctx, id)!, task_id: null };
  }
  const id = insertRow(ctx, t, req.argv, actor, null);
  // Synchronous on purpose: the engine task must be recorded inside this call so MCP waits for it (driver_tasks).
  const taskId = ctx.fleet.startBackgroundTask("guest.exec", "vm", String(t.vm.id), String(t.vm.name), actor, async () => {
    const r = await execRecorded(ctx, t, req.argv, opts, actor, id);
    return { ok: r.status === "exited", detail: execDetail(t, r), data: { exec: r } };
  });
  ctx.db.prepare(`UPDATE ${GUEST_EXEC_RESULTS_TABLE} SET task_id = ? WHERE id = ?`).run(taskId, id);
  return { exec: getGuestExec(ctx, id)!, task_id: taskId };
}

async function runStaticIp(ctx: ParityServerContext, t: ExecTarget, steps: StaticIpSteps, timeoutSec: number, actor: string): Promise<{ method: "nmcli" | "netplan" | "netsh"; steps: GuestExecResult[] }> {
  const opts = (stdin: string | null = null): ExecOptions => ({ stdin, timeout_sec: timeoutSec, max_output_bytes: DEFAULT_MAX_OUTPUT });
  const done: GuestExecResult[] = [];
  const must = (r: GuestExecResult) => {
    done.push(r);
    if (r.status !== "exited" || r.exit_code !== 0) throw new Error(`${r.argv.join(" ")} ${r.status === "timeout" ? "timed out" : `exited ${r.exit_code}`}: ${r.stderr.trim().slice(0, 300)}`);
  };
  // ordered steps: each configuration command depends on the previous one having succeeded
  if (steps.os === "windows") {
    for (const argv of steps.windows) must(await execRecorded(ctx, t, argv, opts(), actor));
    return { method: "netsh", steps: done };
  }
  // Network changes need root. VMware Tools logs in as the given guest user, often not root: then every privileged
  // step (and the backup read of the root-only netplan file) goes through `sudo -n`, and without passwordless sudo
  // nothing is changed. Reading a 0600 file as non-root would otherwise look like "no previous file" and the
  // rollback would delete the guest's real configuration.
  const who = await execRecorded(ctx, t, ["id", "-u"], opts(), actor);
  done.push(who);
  const isRoot = who.status === "exited" && who.exit_code === 0 && who.stdout.trim() === "0";
  if (!isRoot) {
    const sudo = await execRecorded(ctx, t, ["sudo", "-n", "true"], opts(), actor).catch(() => null);
    if (sudo) done.push(sudo);
    if (!sudo || sudo.status !== "exited" || sudo.exit_code !== 0) {
      throw new Error("the guest user is not root and has no passwordless sudo (sudo -n); log in as root or allow sudo -n; nothing was changed");
    }
  }
  const priv = (argv: string[]): string[] => (isRoot ? argv : ["sudo", "-n", "--", ...argv]);
  const privSteps = (cmds: Array<{ argv: string[]; stdin?: string }>) => cmds.map((c) => ({ ...c, argv: priv(c.argv) }));
  let connection = "";
  try {
    const probe = await execRecorded(ctx, t, steps.probe!, opts(), actor);
    done.push(probe);
    const first = probe.stdout.split(/\r?\n/)[0]!.trim();
    if (probe.status === "exited" && probe.exit_code === 0 && first && first !== "--") connection = first;
  } catch (err) {
    if (!(err instanceof GuestSpawnError)) throw err; // nmcli is not installed: use netplan
  }
  // Best-effort rollback when a configuration step fails part-way: a modified-but-not-activated NetworkManager
  // profile or a written-but-not-applied netplan file would otherwise take effect at the next reconnect or boot
  // and cut the guest off. Each rollback command is recorded; its own failure does not hide the original error.
  const rollback = async (cmds: Array<{ argv: string[]; stdin?: string }>, cause: unknown): Promise<never> => {
    const outcomes: string[] = [];
    for (const c of cmds) {
      try {
        const r = await execRecorded(ctx, t, c.argv, opts(c.stdin ?? null), actor);
        done.push(r);
        outcomes.push(r.status === "exited" && r.exit_code === 0 ? "ok" : `${c.argv[0]} exited ${r.exit_code ?? r.status}`);
      } catch (err) {
        outcomes.push(`${c.argv[0]} failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    const failed = outcomes.filter((o) => o !== "ok");
    const msg = cause instanceof Error ? cause.message : String(cause);
    throw new Error(`${msg}; previous network settings ${failed.length ? `NOT fully restored (${failed.join("; ")})` : "restored"}`);
  };
  if (connection) {
    const saveRes = await execRecorded(ctx, t, steps.nmcliSave(connection), opts(), actor);
    done.push(saveRes);
    const saved = saveRes.status === "exited" && saveRes.exit_code === 0 ? parseNmcliIpv4(saveRes.stdout) : null;
    if (!saved) throw new Error(`could not read the current IPv4 settings of "${connection}"; nothing was changed`);
    try {
      for (const argv of steps.nmcli(connection)) must(await execRecorded(ctx, t, priv(argv), opts(), actor));
    } catch (err) {
      return rollback(steps.nmcliRestore(connection, saved).map((argv) => ({ argv: priv(argv) })), err);
    }
    return { method: "nmcli", steps: done };
  }
  const macRes = await execRecorded(ctx, t, steps.macProbe, opts(), actor).catch(() => null);
  if (macRes) done.push(macRes);
  const macRaw = macRes?.status === "exited" && macRes.exit_code === 0 ? macRes.stdout.trim().toLowerCase() : "";
  const mac = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(macRaw) ? macRaw : null;
  const prev = await execRecorded(ctx, t, priv(steps.netplanSave), opts(), actor);
  done.push(prev);
  const previous = prev.status === "exited" && prev.exit_code === 0 && !prev.truncated ? prev.stdout : null;
  if (prev.status === "exited" && prev.exit_code === 0 && prev.truncated) throw new Error("the existing netplan file is too large to back up; nothing was changed");
  try {
    for (const s of privSteps(steps.netplan(mac))) must(await execRecorded(ctx, t, s.argv, opts(s.stdin ?? null), actor));
  } catch (err) {
    return rollback(privSteps(steps.netplanRestore(previous)), err);
  }
  return { method: "netplan", steps: done };
}

export function startStaticIp(ctx: ParityServerContext, args: Record<string, unknown>, actor: string): { task_id: string } {
  const p = parseStaticIpArgs(args);
  const t = resolveTarget(ctx, p.vm_id, p.creds);
  const steps = buildStaticIpSteps(t.os, p.req);
  const problems = targetProblems(ctx, t);
  if (problems.length) throw new Error(problems.join("; "));
  const holder: { taskId: string | null } = { taskId: null };
  const run = async () => {
    const r = await runStaticIp(ctx, t, steps, p.timeout_sec, actor);
    if (holder.taskId) {
      for (const s of r.steps) ctx.db.prepare(`UPDATE ${GUEST_EXEC_RESULTS_TABLE} SET task_id = ? WHERE id = ? AND task_id IS NULL`).run(holder.taskId, s.id);
    }
    return r;
  };
  holder.taskId = ctx.fleet.startBackgroundTask("guest.set_static_ip", "vm", String(t.vm.id), String(t.vm.name), actor, async () => {
    const r = await run();
    return {
      ok: true,
      detail: `Set ${p.req.address}${p.req.gateway ? ` via ${p.req.gateway}` : ""} on ${p.req.interface} in ${String(t.vm.name)} with ${r.method} (${r.steps.length} guest command(s))`,
      data: { method: r.method, interface: p.req.interface, address: p.req.address, steps: r.steps },
    };
  });
  return { task_id: holder.taskId };
}

// ---------------------------------------------------------------------------------------------------------------
// dry runs
// ---------------------------------------------------------------------------------------------------------------

function mechanism(t: ExecTarget, argv: string[]): Record<string, unknown> {
  if (t.agent === "qemu-ga") return { via: `hostd ${t.host.name} -> QEMU guest agent (org.qemu.guest_agent.0)`, qga: [`guest-exec path=${argv[0]} arg=[${argv.length - 1}] capture-output=true`, "guest-exec-status (polled)"] };
  if (t.agent === "vmware-tools") {
    return {
      via: "vSphere GuestOperationsManager (VMware Tools)",
      soap: ["RetrieveServiceContent", "RetrievePropertiesEx GuestOperationsManager", "CreateTemporaryFileInGuest x2", "StartProgramInGuest", "ListProcessesInGuest (polled)", "InitiateFileTransferFromGuest x2", "DeleteFileInGuest x2"],
      command_line: vmwareCommandLine(t.os, argv, { stdout: "<tmp>.out", stderr: "<tmp>.err", stdin: null }),
    };
  }
  return { via: "simulator (canned programs, no guest)" };
}

export function planGuestExec(ctx: ParityServerContext, args: Record<string, unknown>): DryRunEnvelope {
  const errors: string[] = [];
  const warnings: string[] = [];
  let plan: Record<string, unknown> = { vm_id: args.vm_id };
  let creds: GuestCreds | null = null;
  try {
    const req = parseExecArgs(args);
    creds = req.creds;
    const t = resolveTarget(ctx, req.vm_id, req.creds);
    errors.push(...targetProblems(ctx, t));
    if (t.agent !== "vmware-tools" && t.creds) warnings.push("guest_username/guest_password are ignored: the QEMU guest agent runs commands as its own user (root / SYSTEM)");
    plan = {
      vm: { id: t.vm.id, name: t.vm.name, host: t.host.name, driver: t.host.driver, guest_os: t.vm.guest_os },
      agent: t.agent,
      os_family: t.os,
      argv: req.argv,
      stdin_bytes: req.stdin === null ? 0 : Buffer.byteLength(req.stdin),
      timeout_sec: req.timeout_sec,
      max_output_bytes: req.max_output_bytes,
      credentials: credsNote(t),
      mechanism: mechanism(t, req.argv),
    };
  } catch (err) {
    errors.push(scrub(sanitizeParityError(err), creds));
  }
  return { valid: errors.length === 0, errors, warnings, plan };
}

export function planStaticIp(ctx: ParityServerContext, args: Record<string, unknown>): DryRunEnvelope {
  const errors: string[] = [];
  const warnings: string[] = ["Changing the guest's address can cut its network connectivity (and this control plane's view of it); keep console access ready"];
  let plan: Record<string, unknown> = { vm_id: args.vm_id };
  try {
    const p = parseStaticIpArgs(args);
    const t = resolveTarget(ctx, p.vm_id, p.creds);
    errors.push(...targetProblems(ctx, t));
    const s = buildStaticIpSteps(t.os, p.req);
    plan = {
      vm: { id: t.vm.id, name: t.vm.name, host: t.host.name, driver: t.host.driver, guest_os: t.vm.guest_os },
      agent: t.agent,
      os_family: t.os,
      interface: p.req.interface,
      address: p.req.address,
      gateway: p.req.gateway ?? null,
      dns: p.req.dns ?? [],
      credentials: credsNote(t),
      ...(t.os === "windows"
        ? { method: "netsh", steps: s.windows }
        : {
            method: "nmcli, else netplan",
            probe: s.probe,
            nmcli: s.nmcli("<connection of the interface>"),
            nmcli_backup: s.nmcliSave("<connection of the interface>"),
            netplan_mac_probe: s.macProbe,
            netplan: s.netplan("<MAC of the interface>"),
            netplan_backup: s.netplanSave,
            rollback: "if a step fails, the saved IPv4 settings (nmcli) or the earlier netplan file are put back and re-applied",
          }),
    };
  } catch (err) {
    errors.push(sanitizeParityError(err));
  }
  return { valid: errors.length === 0, errors, warnings, plan };
}

// ---------------------------------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------------------------------

const ARGV_PROP = {
  type: "array",
  minItems: 1,
  maxItems: MAX_ARGV,
  items: { type: "string", maxLength: MAX_ARG_LEN },
  description: "Program and arguments, e.g. [\"/usr/bin/ip\", \"-j\", \"addr\"]. argv[0] is the program inside the guest. Not a shell string.",
};
const CRED_PROPS = {
  guest_username: { type: "string", maxLength: 128, description: "vmware-tools only: guest OS user. Used for this call only; never stored or logged." },
  guest_password: { type: "string", maxLength: 256, description: "vmware-tools only: guest OS password. Used for this call only; never stored or logged." },
};
const TIMEOUT_PROP = { type: "integer", minimum: 1, maximum: MAX_TIMEOUT_SEC, description: `Seconds to wait for the program (default ${DEFAULT_TIMEOUT_SEC}).` };

const GUEST_EXEC_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_guest_exec",
    title: "Run command in guest",
    description:
      "Run a program inside a VM through its guest agent (no SSH) and return exit_code, stdout and stderr. hostd VMs use the QEMU guest agent (guest-exec); vCenter/ESXi VMs use VMware Tools guest operations and need guest_username/guest_password for this call (never stored). Output is capped per stream (truncated=true). Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    // Arbitrary programs as root/SYSTEM (qemu-ga) or the given user can delete data or stop the guest: destructive,
    // like opensphere_browser_evaluate, so A2A asks for confirmation and MCP clients see destructiveHint.
    destructive: true,
    openWorld: true,
    tags: ["guest", "exec", "qemu-ga", "vmware-tools", "automation"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "argv"],
      properties: {
        vm_id: SAFE_ID_PROP,
        argv: ARGV_PROP,
        stdin: { type: "string", maxLength: MAX_STDIN, description: "Text passed to the program's stdin." },
        timeout_sec: TIMEOUT_PROP,
        max_output_bytes: { type: "integer", minimum: 1, maximum: MAX_OUTPUT, description: `Cap per stream in bytes (default ${DEFAULT_MAX_OUTPUT}).` },
        ...CRED_PROPS,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_guest_exec_status",
    title: "Guest command results",
    description: "Check whether a command started inside a guest has finished, by exec_id or for all recent commands of a VM. Only Administrators see the arguments and output. Read-only.",
    minRole: "Operator",
    mutating: false,
    tags: ["guest", "exec", "read"],
    inputSchema: {
      type: "object",
      properties: {
        exec_id: SAFE_ID_PROP,
        vm_id: SAFE_ID_PROP,
        limit: { type: "integer", minimum: 1, maximum: 100 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_guest_set_static_ip",
    title: "Set guest static IPv4",
    description:
      "Give a guest network interface a static IPv4 address through guest exec: nmcli on Linux (a netplan file when NetworkManager is missing), netsh on Windows. Can cut the guest's connectivity. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["guest", "network", "ip", "nmcli", "netplan", "netsh"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "interface", "address"],
      properties: {
        vm_id: SAFE_ID_PROP,
        interface: { type: "string", minLength: 1, maxLength: 64, description: "Linux interface (eth0, ens3) or Windows adapter name (Ethernet 2)." },
        address: { type: "string", maxLength: 18, pattern: "^[0-9.]{7,15}/[0-9]{1,2}$", description: "IPv4 CIDR, e.g. 10.0.0.5/24." },
        gateway: { type: "string", maxLength: 15, description: "IPv4 default gateway." },
        dns: { type: "array", maxItems: 4, items: { type: "string", maxLength: 15 }, description: "Up to 4 IPv4 DNS servers." },
        timeout_sec: TIMEOUT_PROP,
        ...CRED_PROPS,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function statusResult(ctx: ParityServerContext, args: Record<string, unknown>, principal: AuthPrincipal) {
  const canRead = vmAccess(ctx, principal);
  const full = principal.role === "Administrator";
  const view = full ? viewRow : guestMetadata;
  const columns = full ? "*" : "id, vm_id, agent_kind, status, exit_code, truncated, actor, task_id, started_at, finished_at";
  const select = `SELECT ${columns} FROM ${GUEST_EXEC_RESULTS_TABLE}`;
  if (typeof args.exec_id === "string") {
    const row = rowFrom(ctx.db.prepare(`${select} WHERE id = ?`).get(args.exec_id));
    if (!row || !canRead(row.vm_id)) throw Object.assign(new Error("Guest execution not found"), { status: 404 });
    return { exec: view(row) };
  }
  const limit = Number.isInteger(args.limit) ? Number(args.limit) : 20;
  const vmId = typeof args.vm_id === "string" ? args.vm_id : undefined;
  if (vmId && !canRead(vmId)) throw Object.assign(new Error("VM access denied"), { status: 403 });
  const order = "ORDER BY started_at DESC, rowid DESC";
  const rows = vmId
    ? ctx.db.prepare(`${select} WHERE vm_id = ? ${order} LIMIT ?`).iterate(vmId, limit)
    : ctx.db.prepare(`${select} ${order}${full ? " LIMIT ?" : ""}`).iterate(...(full ? [limit] : []));
  const items: GuestExecMetadata[] = [];
  for (const raw of rows) {
    const row = rowFrom(raw);
    if (!row || (!vmId && !canRead(row.vm_id))) continue;
    items.push(view(row));
    if (items.length >= limit) break;
  }
  return { items, count: items.length };
}

function scrubbedCall<T>(args: Record<string, unknown>, fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    const creds = typeof args.guest_password === "string" ? { username: "", password: args.guest_password } : null;
    throw Object.assign(new Error(scrub(err instanceof Error ? err.message : String(err), creds)), { status: (err as { status?: number }).status });
  }
}

export const guestExecMcpModule: ParityMcpModule = {
  tools: GUEST_EXEC_TOOLS,
  planDryRun(toolName, args, ctx) {
    if (toolName === "opensphere_guest_exec") return planGuestExec(ctx, args);
    if (toolName === "opensphere_guest_set_static_ip") return planStaticIp(ctx, args);
    return undefined;
  },
  execute(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, principal: AuthPrincipal) {
    const actor = `agent:${principal.username}`;
    // Synchronous on purpose: the engine task is recorded inside this call so callToolAndWait waits for it.
    if (toolName === "opensphere_guest_exec") return scrubbedCall(args, () => startGuestExec(ctx, args, actor));
    if (toolName === "opensphere_guest_set_static_ip") return scrubbedCall(args, () => startStaticIp(ctx, args, actor));
    if (toolName === "opensphere_guest_exec_status") return statusResult(ctx, args, principal);
    return undefined;
  },
};

// ---------------------------------------------------------------------------------------------------------------
// REST: /api/v1/vms/{id}/guest/*, /api/v1/guest-exec/{exec_id}
// ---------------------------------------------------------------------------------------------------------------

/** REST routes under /api/v1/vms/{id}/guest/* and /api/v1/guest-exec/{id}. Returns true when it handled the request. */
export const guestExecRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;
  const execPath = /^\/api\/v1\/vms\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/guest\/exec$/.exec(pathname);
  const ipPath = /^\/api\/v1\/vms\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/guest\/static-ip$/.exec(pathname);
  const onePath = /^\/api\/v1\/guest-exec\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/.exec(pathname);
  if (!execPath && !ipPath && !onePath) return false;
  let body: Record<string, unknown> = {};
  try {
    if (execPath && method === "GET") {
      const p = http.requireAuth("Operator");
      if (!p) return true;
      const limit = Math.min(100, Math.max(1, Math.trunc(Number(http.url.searchParams.get("limit"))) || 20));
      http.sendJson(200, { items: statusResult(ctx, { vm_id: execPath[1], limit }, p).items });
      return true;
    }
    if (onePath && method === "GET") {
      const p = http.requireAuth("Operator");
      if (!p) return true;
      http.sendJson(200, statusResult(ctx, { exec_id: onePath[1] }, p).exec);
      return true;
    }
    if ((execPath || ipPath) && method === "POST") {
      const p = http.requireAuth("Administrator");
      if (!p) return true;
      body = await http.readJsonBody();
      const args = { ...body, vm_id: (execPath ?? ipPath)![1] };
      if (execPath) {
        if (body.dry_run === true) {
          http.sendJson(200, planGuestExec(ctx, args));
          return true;
        }
        const r = scrubbedCall(args, () => startGuestExec(ctx, args, p.username));
        http.sendJson(r.task_id ? 202 : 200, r);
        return true;
      }
      if (body.dry_run === true) {
        http.sendJson(200, planStaticIp(ctx, args));
        return true;
      }
      const r = scrubbedCall(args, () => startStaticIp(ctx, args, p.username));
      http.sendJson(r.task_id ? 202 : 200, r);
      return true;
    }
    http.sendProblem(405, "Method Not Allowed", `${method} is not allowed on ${pathname}`);
    return true;
  } catch (err) {
    const creds = typeof body.guest_password === "string" ? { username: "", password: body.guest_password } : null;
    const status = err instanceof Error && "status" in err ? err.status : undefined;
    http.sendProblem(status === 403 || status === 404 ? status : 400,
      status === 403 ? "Forbidden" : status === 404 ? "Not Found" : "Bad Request", scrub(sanitizeParityError(err), creds));
    return true;
  }
};
