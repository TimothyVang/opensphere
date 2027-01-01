/**
 * hostd QEMU guest agent bridge: the `org.qemu.guest_agent.0` virtio-serial channel, guest-exec and
 * guest-exec-status, so the control plane gets real {exit_code, stdout, stderr} from inside a VM without SSH.
 *
 * - Device model: `guestAgentQemuArgs(vm)` adds a virtio-serial controller and a virtserialport named
 *   org.qemu.guest_agent.0 backed by a UNIX socket `<run>/<vm>.qga` (next to the QMP socket). `buildQemuArgs` in
 *   index.ts uses it for power-on and for incoming migration, so both ends of a migration have the same devices.
 * - Routes (owned by the guest-exec feature), under /host/v1/vms/{id}/:
 *     POST guest/exec        {argv, stdin_b64?, timeout_sec?, max_output_bytes?, wait?}
 *                            -> 202 {pid, status:"running"}  (wait=true: 200 with the finished status)
 *     GET  guest/exec/{pid}  -> {pid, status, exited, exit_code, signal, stdout, stderr, truncated, timed_out}
 *   argv goes to QGA as `path` + `arg` (no shell). Output arrives base64 in guest-exec-status; it is decoded here,
 *   cut at max_output_bytes per stream (truncated=true) and returned as UTF-8 text. A process still running after
 *   timeout_sec is reported as status "timeout"; QGA has no command to kill it.
 * - Each QGA call opens the socket, synchronises with guest-sync (so stale replies are dropped) and closes again.
 *
 * Tests drive this with a fake guest-agent socket (tests/guest-exec-hostd.test.ts); it has not run against a real
 * qemu-ga here.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import type { HostVmRecord } from "./index.js";
import { qmpOnce } from "./qmp.js";
import type { HostdVmRouteHandler } from "./route-context.js";

export interface GuestAgentExecRequest {
  argv: string[];
  stdin_b64?: string;
  timeout_sec?: number;
  max_output_bytes?: number;
  wait?: boolean;
}

export type GuestAgentExecState = "running" | "exited" | "timeout";

export interface GuestAgentExecStatus {
  pid: number;
  status: GuestAgentExecState;
  exited: boolean;
  exit_code: number | null;
  signal: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  timed_out: boolean;
}

/** Path of a VM's guest-agent unix socket under <stateDir>/run. */
export type GuestAgentSocketPath = (vmId: string) => string;

export const GUEST_AGENT_PORT_NAME = "org.qemu.guest_agent.0";
export const DEFAULT_TIMEOUT_SEC = 60;
export const MAX_TIMEOUT_SEC = 3600;
export const DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024;
export const MAX_OUTPUT_BYTES = 1024 * 1024;
const MAX_ARGV = 64;
const MAX_ARG_LEN = 4096;
const MAX_STDIN_B64 = 1024 * 1024 * 4;
/**
 * Most a single QGA connection may send before hostd gives up on it. qemu-ga caps captured output at 16 MiB per
 * stream, so a guest-exec-status reply is at most ~45 MiB of base64 JSON; anything beyond that is a misbehaving
 * (or hostile) guest trying to exhaust hostd's memory.
 */
export const MAX_QGA_REPLY_BYTES = 64 * 1024 * 1024;

/** The guest agent socket lives next to the QMP socket: <run>/<vm>.qga. */
export function qgaSocketPath(vm: Pick<HostVmRecord, "id" | "qmp_socket">): string {
  return path.join(path.dirname(vm.qmp_socket), `${vm.id}.qga`);
}

/** QEMU args for the guest agent channel (virtio-serial + org.qemu.guest_agent.0 on a UNIX socket server). */
export function guestAgentQemuArgs(vm: Pick<HostVmRecord, "id" | "qmp_socket">): string[] {
  const sock = qgaSocketPath(vm);
  if (sock.includes(",")) throw new Error(`guest agent socket path must not contain a comma: ${sock}`);
  return [
    "-chardev",
    `socket,path=${sock},server=on,wait=off,id=qga0`,
    "-device",
    "virtio-serial-pci,id=qga-serial0",
    "-device",
    `virtserialport,bus=qga-serial0.0,chardev=qga0,name=${GUEST_AGENT_PORT_NAME}`,
  ];
}

function pidAlive(pid: number | null | undefined): boolean {
  if (!pid || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export interface GuestAgentDeps {
  /** Guest-agent socket of a VM, or null when QEMU has none. Tests point it at a fake. */
  socketFor(vm: HostVmRecord): string | null;
  isRunning(vm: HostVmRecord): boolean;
  /** Poll interval of wait=true. */
  pollMs: number;
}

export const guestAgentDeps: GuestAgentDeps = {
  socketFor(vm) {
    const p = qgaSocketPath(vm);
    return fs.existsSync(p) ? p : null;
  },
  isRunning: (vm) => vm.power_state === "poweredOn" && pidAlive(vm.pid),
  pollMs: 200,
};

function httpError(status: number, message: string): Error {
  return Object.assign(new Error(message), { status });
}

/** A QGA error reply (the agent answered and refused), as opposed to a transport failure. */
export class GuestAgentCommandError extends Error {
  constructor(
    readonly command: string,
    readonly errorClass: string,
    desc: string,
  ) {
    super(`guest agent ${command}: ${desc}`);
  }
}

/** The command was delivered to a synchronized agent, but no reply came back. */
export class GuestAgentNoReplyError extends Error {}

/** One QGA command on its own connection: guest-sync first (stale replies are skipped), then the command. */
export async function qgaCall<T = unknown>(socketPath: string, execute: string, args?: Record<string, unknown>, timeoutMs = 10_000, maxReplyBytes = MAX_QGA_REPLY_BYTES): Promise<T> {
  const sock = net.createConnection(socketPath);
  sock.setEncoding("utf8");
  try {
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("guest agent connect timeout")), Math.min(timeoutMs, 3000));
      sock.once("connect", () => {
        clearTimeout(t);
        resolve();
      });
      sock.once("error", (e) => {
        clearTimeout(t);
        reject(e);
      });
    });
    let buf = "";
    const lines: Array<Record<string, unknown>> = [];
    let wake: (() => void) | null = null;
    let failed: Error | null = null;
    let received = 0;
    sock.on("data", (chunk: string) => {
      received += chunk.length;
      if (received > maxReplyBytes) {
        // stop reading: the guest controls this channel and must not be able to grow hostd's buffers without bound
        failed ??= new Error(`guest agent sent more than ${maxReplyBytes} bytes; connection dropped`);
        buf = "";
        lines.length = 0;
        sock.destroy();
        wake?.();
        return;
      }
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf("\n")) >= 0) {
        // 0xff is the delimiter QGA emits for guest-sync-delimited; strip it if present
        const line = buf.slice(0, idx).replace(/^\xff/, "").trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          lines.push(JSON.parse(line) as Record<string, unknown>);
        } catch {
          continue;
        }
        wake?.();
      }
    });
    sock.on("error", (e) => {
      failed = e;
      wake?.();
    });
    sock.on("close", () => {
      failed ??= new Error("guest agent closed the connection");
      wake?.();
    });
    const next = (what: string) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        const take = () => {
          if (lines.length) {
            clearTimeout(t);
            wake = null;
            resolve(lines.shift()!);
            return true;
          }
          if (failed) {
            clearTimeout(t);
            wake = null;
            reject(failed);
            return true;
          }
          return false;
        };
        const t = setTimeout(() => {
          wake = null;
          reject(new Error(`guest agent ${what} timed out`));
        }, timeoutMs);
        if (!take()) wake = () => void take();
      });
    const syncId = crypto.randomInt(1, 2 ** 31 - 1);
    sock.write(`${JSON.stringify({ execute: "guest-sync", arguments: { id: syncId } })}\n`);
    // ordered reads on one socket: replies to a previous client may still be queued before our sync reply
    for (let skipped = 0; ; skipped++) {
      const msg = await next("guest-sync");
      if (msg.return === syncId) break;
      if (skipped > 16) throw new Error("guest agent sync mismatch");
    }
    sock.write(`${JSON.stringify(args ? { execute, arguments: args } : { execute })}\n`);
    const reply = await next(execute).catch((err: unknown) => {
      throw new GuestAgentNoReplyError(err instanceof Error ? err.message : String(err));
    });
    if (reply.error) {
      const e = reply.error as { class?: string; desc?: string };
      throw new GuestAgentCommandError(execute, String(e.class ?? "GenericError"), String(e.desc ?? "error"));
    }
    return reply.return as T;
  } finally {
    sock.destroy();
  }
}

// ---------------------------------------------------------------------------------------------------------------
// exec bookkeeping
// ---------------------------------------------------------------------------------------------------------------

interface ExecRecord {
  vmId: string;
  pid: number;
  startedAt: number;
  timeoutMs: number;
  maxBytes: number;
  final: GuestAgentExecStatus | null;
}

const execs = new Map<string, ExecRecord>();
const MAX_RECORDS = 1000;

function remember(rec: ExecRecord): void {
  execs.set(`${rec.vmId}/${rec.pid}`, rec);
  while (execs.size > MAX_RECORDS) execs.delete(execs.keys().next().value as string);
}

function intIn(v: unknown, label: string, min: number, max: number, fallback: number): number {
  if (v === undefined || v === null) return fallback;
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw httpError(400, `${label} must be an integer between ${min} and ${max}`);
  return v;
}

export function parseExecRequest(body: Record<string, unknown>): Required<Omit<GuestAgentExecRequest, "stdin_b64">> & { stdin_b64: string | null } {
  const argv = body.argv;
  if (!Array.isArray(argv) || argv.length === 0) throw httpError(400, "argv must be a non-empty array of strings (no shell command strings)");
  if (argv.length > MAX_ARGV) throw httpError(400, `argv has more than ${MAX_ARGV} entries`);
  for (const a of argv) {
    if (typeof a !== "string") throw httpError(400, "every argv entry must be a string");
    if (a.length > MAX_ARG_LEN) throw httpError(400, `argv entries must be at most ${MAX_ARG_LEN} characters`);
    if (a.includes("\0")) throw httpError(400, "argv entries must not contain NUL");
  }
  if (!String(argv[0]).trim()) throw httpError(400, "argv[0] (the program) must not be empty");
  let stdin: string | null = null;
  if (body.stdin_b64 !== undefined && body.stdin_b64 !== null) {
    if (typeof body.stdin_b64 !== "string" || body.stdin_b64.length > MAX_STDIN_B64 || !/^[A-Za-z0-9+/]*={0,2}$/.test(body.stdin_b64)) throw httpError(400, "stdin_b64 must be base64");
    stdin = body.stdin_b64;
  }
  return {
    argv: argv as string[],
    stdin_b64: stdin,
    timeout_sec: intIn(body.timeout_sec, "timeout_sec", 1, MAX_TIMEOUT_SEC, DEFAULT_TIMEOUT_SEC),
    max_output_bytes: intIn(body.max_output_bytes, "max_output_bytes", 1, MAX_OUTPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES),
    wait: body.wait === true,
  };
}

/** base64 -> UTF-8 text, cut at `max` bytes. */
export function decodeCapped(b64: unknown, max: number): { text: string; truncated: boolean } {
  if (typeof b64 !== "string" || !b64) return { text: "", truncated: false };
  const buf = Buffer.from(b64, "base64");
  if (buf.length <= max) return { text: buf.toString("utf8"), truncated: false };
  return { text: buf.subarray(0, max).toString("utf8"), truncated: true };
}

function agentSocket(vm: HostVmRecord): string {
  if (!guestAgentDeps.isRunning(vm)) throw httpError(409, `VM ${vm.id} is not running (${vm.power_state})`);
  const sock = guestAgentDeps.socketFor(vm);
  if (!sock) throw httpError(409, `VM ${vm.id} has no guest agent channel (${GUEST_AGENT_PORT_NAME}); power it off and on again so QEMU adds it`);
  return sock;
}

/** Transport failures (no qemu-ga in the guest, socket gone) become 409; agent refusals become 422. */
async function agent<T>(sock: string, execute: string, args: Record<string, unknown>): Promise<T> {
  try {
    return await qgaCall<T>(sock, execute, args, 15_000);
  } catch (err) {
    if (err instanceof GuestAgentCommandError) throw httpError(422, err.message);
    throw httpError(409, `guest agent did not answer (is qemu-ga running in the guest?): ${err instanceof Error ? err.message : String(err)}`);
  }
}

/**
 * Ask the guest OS to shut down or restart. The guest agent is used when it answers; a shutdown falls back to the
 * ACPI power button. qemu-ga sends no success reply to guest-shutdown, so silence after delivery means accepted.
 */
export async function guestPower(vm: HostVmRecord, action: "shutdown" | "reboot"): Promise<"guest-agent" | "acpi"> {
  if (!guestAgentDeps.isRunning(vm)) throw httpError(409, `VM ${vm.id} is not running (${vm.power_state})`);
  const sock = guestAgentDeps.socketFor(vm);
  let unavailable = `no guest agent channel (${GUEST_AGENT_PORT_NAME})`;
  if (sock) {
    try {
      await qgaCall(sock, "guest-shutdown", { mode: action === "shutdown" ? "powerdown" : "reboot" }, 5000);
      return "guest-agent";
    } catch (err) {
      if (err instanceof GuestAgentNoReplyError) return "guest-agent";
      if (err instanceof GuestAgentCommandError) throw httpError(422, err.message);
      unavailable = `guest agent did not answer: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  if (action === "reboot") throw httpError(409, `Guest reboot needs qemu-ga running in the guest (${unavailable})`);
  try {
    await qmpOnce(vm.qmp_socket, "system_powerdown");
  } catch (err) {
    throw httpError(409, `Guest shutdown could not be requested (${unavailable}; ACPI: ${err instanceof Error ? err.message : String(err)})`);
  }
  return "acpi";
}

export async function guestExecStart(vm: HostVmRecord, req: ReturnType<typeof parseExecRequest>): Promise<number> {
  const sock = agentSocket(vm);
  const [prog, ...rest] = req.argv;
  const r = await agent<{ pid?: unknown }>(sock, "guest-exec", {
    path: prog,
    arg: rest,
    "capture-output": true,
    ...(req.stdin_b64 !== null ? { "input-data": req.stdin_b64 } : {}),
  });
  const pid = Number(r?.pid);
  if (!Number.isInteger(pid) || pid <= 0) throw httpError(422, "guest agent guest-exec returned no pid");
  remember({ vmId: vm.id, pid, startedAt: Date.now(), timeoutMs: req.timeout_sec * 1000, maxBytes: req.max_output_bytes, final: null });
  return pid;
}

export async function guestExecStatus(vm: HostVmRecord, pid: number): Promise<GuestAgentExecStatus> {
  const key = `${vm.id}/${pid}`;
  const rec = execs.get(key) ?? { vmId: vm.id, pid, startedAt: Date.now(), timeoutMs: DEFAULT_TIMEOUT_SEC * 1000, maxBytes: DEFAULT_MAX_OUTPUT_BYTES, final: null };
  if (rec.final) return rec.final;
  const sock = agentSocket(vm);
  const st = await agent<Record<string, unknown>>(sock, "guest-exec-status", { pid });
  if (st?.exited === true) {
    const out = decodeCapped(st["out-data"], rec.maxBytes);
    const err = decodeCapped(st["err-data"], rec.maxBytes);
    const final: GuestAgentExecStatus = {
      pid,
      status: "exited",
      exited: true,
      exit_code: typeof st.exitcode === "number" ? st.exitcode : null,
      signal: typeof st.signal === "number" ? st.signal : null,
      stdout: out.text,
      stderr: err.text,
      truncated: out.truncated || err.truncated || st["out-truncated"] === true || st["err-truncated"] === true,
      timed_out: false,
    };
    rec.final = final;
    remember(rec);
    return final;
  }
  const running: GuestAgentExecStatus = { pid, status: "running", exited: false, exit_code: null, signal: null, stdout: "", stderr: "", truncated: false, timed_out: false };
  if (execs.has(key) && Date.now() - rec.startedAt > rec.timeoutMs) {
    rec.final = { ...running, status: "timeout", timed_out: true };
    remember(rec);
    return rec.final;
  }
  return running;
}

export const handleGuestAgentRoute: HostdVmRouteHandler = async (ctx) => {
  if (ctx.sub === "guest/exec" && ctx.method === "POST") {
    const req = parseExecRequest(await ctx.readJsonBody());
    const pid = await guestExecStart(ctx.vm, req);
    if (!req.wait) {
      ctx.sendJson(202, { pid, vm_id: ctx.vm.id, status: "running" });
      return true;
    }
    // ordered polling of one guest process until it exits or times out
    for (;;) {
      const st = await guestExecStatus(ctx.vm, pid);
      if (st.status !== "running") {
        ctx.sendJson(200, st);
        return true;
      }
      await new Promise((r) => setTimeout(r, guestAgentDeps.pollMs));
    }
  }
  const m = /^guest\/exec\/([0-9]{1,10})$/.exec(ctx.sub);
  if (m && ctx.method === "GET") {
    ctx.sendJson(200, await guestExecStatus(ctx.vm, Number(m[1])));
    return true;
  }
  return false;
};
