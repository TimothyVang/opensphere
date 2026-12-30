/**
 * Streaming incremental backups: disk backups written to disk as a stream (no whole-disk Buffer), with incremental
 * points from QEMU dirty bitmaps (hostd, kvm-ssh via libvirt checkpoints) or vSphere CBT changeIds (esxi-bridge)
 * (gap audit row 10, roadmap item 1).
 *
 * Each backup point is a row of `backup_chains`: a `full` starts a chain (base_id = its own id); every `incremental`
 * names its parent and the change_id it was taken at. hostd side lives in `apps/hostd/src/backup-stream.ts`.
 *
 * Per driver:
 * - hostd:       POST /host/v1/vms/{id}/backup/export (QMP dirty bitmap + blockdev-backup into a qcow2 backing chain on
 *                the host), polled until done; restore = hostd flattens the chain into the VM disk.
 * - esxi-bridge: vSphere CBT (drivers/vcenter/cbt.ts): snapshot + QueryChangedDiskAreas + datastore range reads into
 *                an extents file under <dataDir>/backups-cbt; restore = the chain applied onto a raw disk image file
 *                under <dataDir>/restores (uploading it back into vSphere is not done here).
 * - kvm-ssh:     `virsh backup-begin` with libvirt checkpoints (push mode, qcow2 target on the KVM host). Restore of
 *                kvm-ssh chains is not implemented (libvirt push targets carry no backing link; it needs qemu-img on
 *                the host).
 * - simulator:   bookkeeping only (no data).
 *
 * Live work runs as an engine background task (MCP waits for it via driver_tasks). `backupStreamMcpModule` and
 * `backupStreamRestHandler` are registered once in `parity-registry.ts`.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { defaultCommandRunner, isLiveDriversEnabled, type CommandRunner, type FetchLike, type HypervisorHost, type HypervisorVmSpec } from "../drivers/index.js";
import { REMOTE_ARG_RE, sshDestination } from "../drivers/esxi-to-kvm.js";
import { applyExtentsChain, cbtBackupDisk } from "../drivers/vcenter/cbt.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import type { AuthPrincipal } from "../sso/oidc.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  sanitizeParityError,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

export const BACKUP_CHAINS_TABLE = "backup_chains";

export type BackupPointKind = "full" | "incremental";
export type BackupChangeSource = "qemu-dirty-bitmap" | "vsphere-cbt" | "none";
export type BackupPointStatus = "running" | "complete" | "failed";

/** A row of `backup_chains`. */
export interface BackupChainRow {
  id: string;
  vm_id: string;
  disk_key: string;
  kind: BackupPointKind;
  base_id: string;
  parent_id: string | null;
  change_source: BackupChangeSource;
  /** QEMU dirty-bitmap name or vSphere CBT changeId. */
  change_id: string | null;
  bytes: number;
  archive_path: string | null;
  status: BackupPointStatus;
  created_at: string;
  completed_at: string | null;
}

export interface BackupStreamRequest {
  vm_id: string;
  /** "auto" takes an incremental when a complete chain with a change_id exists, else a full. */
  mode: "full" | "incremental" | "auto";
  disk_key?: string;
  quiesce?: boolean;
  bandwidth_mbps?: number;
}

export interface BackupChainView {
  vm_id: string;
  disk_key: string;
  base_id: string;
  points: BackupChainRow[];
  total_bytes: number;
}

/**
 * Transport seams. `null` means "the real thing, only when OPENSPHERE_ENABLE_LIVE_DRIVERS=1". Tests point them at
 * in-process fakes (an in-process hostd, an argv recorder); they never reach a real host.
 */
export const backupStreamServerDeps: { hostdFetch: FetchLike | null; run: CommandRunner | null; pollMs: number } = {
  hostdFetch: null,
  run: null,
  pollMs: 1000,
};

const SUPPORTED_DRIVERS = new Set(["hostd", "kvm-ssh", "esxi-bridge", "simulator"]);
const DISK_KEY_RE = /^disk[0-9]{1,2}$/;

// ---------------------------------------------------------------------------------------------------------------
// chain bookkeeping
// ---------------------------------------------------------------------------------------------------------------

function pointRow(ctx: ParityServerContext, id: string): BackupChainRow | undefined {
  return ctx.db.prepare(`SELECT * FROM ${BACKUP_CHAINS_TABLE} WHERE id = ?`).get(id) as BackupChainRow | undefined;
}

export function listBackupChains(ctx: ParityServerContext, vmId?: string, diskKey?: string, limit = 50): BackupChainView[] {
  const where: string[] = [];
  const params: string[] = [];
  if (vmId) {
    where.push("vm_id = ?");
    params.push(vmId);
  }
  if (diskKey) {
    where.push("disk_key = ?");
    params.push(diskKey);
  }
  const rows = ctx.db
    .prepare(`SELECT * FROM ${BACKUP_CHAINS_TABLE} ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY created_at ASC, rowid ASC`)
    .all(...params) as unknown as BackupChainRow[];
  const byBase = new Map<string, BackupChainView>();
  for (const r of rows) {
    let view = byBase.get(r.base_id);
    if (!view) {
      view = { vm_id: r.vm_id, disk_key: r.disk_key, base_id: r.base_id, points: [], total_bytes: 0 };
      byBase.set(r.base_id, view);
    }
    view.points.push(r);
    view.total_bytes += Number(r.bytes) || 0;
  }
  return [...byBase.values()].reverse().slice(0, limit);
}

/** Points from the full up to and including `pointId`. */
export function chainUpTo(ctx: ParityServerContext, pointId: string): BackupChainRow[] {
  const out: BackupChainRow[] = [];
  let cur = pointRow(ctx, pointId);
  const seen = new Set<string>();
  while (cur) {
    if (seen.has(cur.id)) throw new Error(`backup chain loop at ${cur.id}`);
    seen.add(cur.id);
    out.unshift(cur);
    if (cur.kind === "full") break;
    cur = cur.parent_id ? pointRow(ctx, cur.parent_id) : undefined;
  }
  if (!out.length || out[0]!.kind !== "full") throw new Error(`backup point ${pointId} has no full backup at the start of its chain`);
  const broken = out.find((p) => p.status !== "complete");
  if (broken) throw new Error(`backup point ${broken.id} in the chain is ${broken.status}`);
  return out;
}

function latestCompletePoint(ctx: ParityServerContext, vmId: string, diskKey: string): BackupChainRow | undefined {
  return ctx.db
    .prepare(`SELECT * FROM ${BACKUP_CHAINS_TABLE} WHERE vm_id = ? AND disk_key = ? AND status = 'complete' ORDER BY created_at DESC, rowid DESC LIMIT 1`)
    .get(vmId, diskKey) as BackupChainRow | undefined;
}

function changeSourceFor(driver: string): BackupChangeSource {
  return driver === "esxi-bridge" ? "vsphere-cbt" : driver === "hostd" || driver === "kvm-ssh" ? "qemu-dirty-bitmap" : "none";
}

interface ResolvedPlan {
  vm: Record<string, unknown>;
  host: HypervisorHost;
  spec: HypervisorVmSpec;
  disk_key: string;
  kind: BackupPointKind;
  parent: BackupChainRow | null;
  reason: string;
  live: boolean;
  quiesce?: boolean;
  bandwidth_mbps?: number;
}

function liveFor(driver: string): boolean {
  if (driver === "simulator") return true;
  if (driver === "hostd") return backupStreamServerDeps.hostdFetch !== null || isLiveDriversEnabled();
  if (driver === "kvm-ssh") return backupStreamServerDeps.run !== null || isLiveDriversEnabled();
  return true; // esxi-bridge: the vCenter transport enforces its own live gate
}

function resolveBackup(ctx: ParityServerContext, req: BackupStreamRequest): ResolvedPlan {
  const { vm, host, spec } = ctx.getVmAndHost(req.vm_id);
  if (!SUPPORTED_DRIVERS.has(host.driver)) throw new Error(`Incremental backups are not supported on ${host.driver} hosts`);
  const diskKey = req.disk_key ?? "disk0";
  if (!DISK_KEY_RE.test(diskKey)) throw new Error("disk_key must look like disk0");
  const source = changeSourceFor(host.driver);
  const last = latestCompletePoint(ctx, String(vm.id), diskKey);
  const chainable = last && last.change_id && last.change_source === source ? last : null;
  let kind: BackupPointKind;
  let reason: string;
  if (req.mode === "full") {
    kind = "full";
    reason = "full requested";
  } else if (req.mode === "incremental") {
    if (!chainable) throw new Error(`No complete ${source} backup point to chain from for ${String(vm.name)} ${diskKey}; take a full first`);
    kind = "incremental";
    reason = `incremental since ${chainable.id} (${chainable.change_id})`;
  } else if (chainable) {
    kind = "incremental";
    reason = `auto: chain ${chainable.base_id} has a complete point ${chainable.id} with change id ${chainable.change_id}`;
  } else {
    kind = "full";
    reason = last ? `auto: latest point ${last.id} has no usable change id; starting a new chain` : "auto: no previous backup; starting a new chain";
  }
  return {
    vm,
    host,
    spec,
    disk_key: diskKey,
    kind,
    parent: kind === "incremental" ? chainable : null,
    reason,
    live: liveFor(host.driver),
    ...(req.quiesce !== undefined ? { quiesce: req.quiesce } : {}),
    ...(req.bandwidth_mbps !== undefined ? { bandwidth_mbps: req.bandwidth_mbps } : {}),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// drivers
// ---------------------------------------------------------------------------------------------------------------

function hostdBase(host: HypervisorHost): string {
  const addr = host.address.trim().replace(/\/+$/, "");
  if (!/^(https?:\/\/)?[A-Za-z0-9.\-[\]:]+$/.test(addr)) throw new Error("invalid hostd address");
  if (addr.startsWith("http://") || addr.startsWith("https://")) return addr;
  return addr.includes(":") ? `http://${addr}` : `http://${addr}:8445`;
}

async function hostdCall(host: HypervisorHost, method: string, route: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const fetchFn = backupStreamServerDeps.hostdFetch ?? ((i: string | URL, init?: RequestInit) => fetch(i, init));
  const tok = process.env.OPENSPHERE_HOSTD_TOKEN || "";
  const res = await fetchFn(`${hostdBase(host)}${route}`, {
    method,
    headers: { "Content-Type": "application/json", ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { error: `hostd HTTP ${res.status}` };
  }
  return { status: res.status, json };
}

async function pollHostdJob(host: HypervisorHost, route: string): Promise<Record<string, unknown>> {
  for (;;) {
    const { status, json } = await hostdCall(host, "GET", route);
    if (status >= 400) throw new Error(String(json.error || `hostd HTTP ${status}`));
    if (json.status !== "running") return json;
    await new Promise((r) => setTimeout(r, backupStreamServerDeps.pollMs));
  }
}

function hostdVmId(spec: HypervisorVmSpec): string {
  const id = spec.external_id ?? spec.id;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)) throw new Error("invalid hostd VM id");
  return id;
}

interface PointOutcome {
  bytes: number;
  change_id: string | null;
  archive_path: string | null;
  detail: string;
  data: Record<string, unknown>;
}

async function hostdBackup(plan: ResolvedPlan, pointId: string): Promise<PointOutcome & { fell_back_to_full?: boolean }> {
  const hid = hostdVmId(plan.spec);
  const base = `/host/v1/vms/${encodeURIComponent(hid)}/backup/export`;
  const common = {
    disk_key: plan.disk_key,
    ...(plan.quiesce !== undefined ? { quiesce: plan.quiesce } : {}),
    ...(plan.bandwidth_mbps !== undefined ? { bandwidth_mbps: plan.bandwidth_mbps } : {}),
  };
  const body = plan.parent
    ? { point_id: pointId, mode: "incremental", parent_point_id: plan.parent.id, bitmap: plan.parent.change_id, ...common }
    : { point_id: pointId, mode: "full", ...common };
  const started = await hostdCall(plan.host, "POST", base, body);
  if (started.status >= 400) throw Object.assign(new Error(String(started.json.error || `hostd HTTP ${started.status}`)), { status: started.status });
  const job = await pollHostdJob(plan.host, `${base}/${encodeURIComponent(String(started.json.job_id))}`);
  if (job.status !== "complete") throw new Error(`hostd backup job failed: ${String(job.error || job.status)}`);
  return {
    bytes: Number(job.bytes_written) || 0,
    change_id: typeof job.bitmap === "string" ? job.bitmap : null,
    archive_path: String(job.target_path),
    detail: `${plan.kind} backup of ${String(plan.vm.name)} on hostd ${plan.host.name}: ${Number(job.bytes_written) || 0} bytes into ${String(job.target_path)}${job.live ? " (live, QMP blockdev-backup)" : " (offline qemu-img convert)"}`,
    data: { hostd_job: job },
  };
}

function cbtDir(ctx: ParityServerContext, vmId: string, diskKey: string): string {
  return path.resolve(ctx.dataDir, "backups-cbt", vmId, diskKey);
}

function assertInside(root: string, p: string): string {
  const resolved = path.resolve(p);
  const rel = path.relative(path.resolve(root), resolved);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("Backup file path falls outside the managed backup directory");
  return resolved;
}

async function esxiBackup(ctx: ParityServerContext, plan: ResolvedPlan, pointId: string): Promise<PointOutcome> {
  const dir = cbtDir(ctx, String(plan.vm.id), plan.disk_key);
  await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
  const outPath = path.join(dir, `${pointId}.osinc`);
  const r = await cbtBackupDisk(ctx.vcenterFor(plan.host), plan.host, plan.spec, {
    disk_key: plan.disk_key,
    kind: plan.kind,
    parent_change_id: plan.parent?.change_id ?? null,
    point_id: pointId,
    outPath,
  });
  return {
    bytes: r.changed_bytes,
    change_id: r.header.change_id,
    archive_path: outPath,
    detail: `${plan.kind} CBT backup of ${String(plan.vm.name)} ${plan.disk_key}: ${r.areas} changed area(s), ${r.changed_bytes} bytes, changeId ${r.header.change_id}${r.cbt_enabled_now ? " (CBT enabled now)" : ""}`,
    data: { areas: r.areas, changed_bytes: r.changed_bytes, file_bytes: r.file_bytes, sha256: r.sha256, soap_ops: r.soap_ops, cbt_enabled_now: r.cbt_enabled_now },
  };
}

function libvirtUri(host: HypervisorHost): string {
  const addr = host.address.trim();
  if (!/^[A-Za-z0-9@.:/+\-_[\]]+$/.test(addr)) throw new Error("invalid KVM host address");
  if (addr.startsWith("qemu+") || addr.startsWith("qemu://")) return addr;
  if (addr === "localhost" || addr === "127.0.0.1") return "qemu:///system";
  return `qemu+ssh://${addr}/system`;
}

function xmlText(v: string): string {
  return v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function kvmBackupPlan(plan: Pick<ResolvedPlan, "host" | "spec" | "disk_key" | "parent" | "vm">, pointId: string, xmlDir: string) {
  const uri = libvirtUri(plan.host);
  const dom = plan.spec.external_id ?? plan.spec.name;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(dom)) throw new Error("invalid libvirt domain name");
  const diskIndex = Number(plan.disk_key.slice(4));
  const target = `vd${String.fromCharCode(97 + diskIndex)}`;
  const dir = (process.env.OPENSPHERE_KVM_BACKUP_DIR || "/var/lib/libvirt/images").replace(/\/+$/, "");
  const remoteFile = `${dir}/os-bk-${String(plan.vm.id)}-${pointId}.qcow2`;
  const checkpoint = `os-cbt-${pointId}`;
  const backupXml =
    `<domainbackup mode="push">${plan.parent ? `<incremental>${xmlText(String(plan.parent.change_id))}</incremental>` : ""}` +
    `<disks><disk name="${target}" backup="yes" type="file"><target file="${xmlText(remoteFile)}"/><driver type="qcow2"/></disk></disks></domainbackup>`;
  const checkpointXml = `<domaincheckpoint><name>${checkpoint}</name><disks><disk name="${target}" checkpoint="bitmap"/></disks></domaincheckpoint>`;
  const backupFile = path.join(xmlDir, `${pointId}-backup.xml`);
  const checkpointFile = path.join(xmlDir, `${pointId}-checkpoint.xml`);
  return {
    uri,
    dom,
    remoteFile,
    checkpoint,
    backupXml,
    checkpointXml,
    backupFile,
    checkpointFile,
    begin: { cmd: "virsh", args: ["-c", uri, "backup-begin", dom, backupFile, checkpointFile] },
    poll: { cmd: "virsh", args: ["-c", uri, "domjobinfo", dom] },
    completed: { cmd: "virsh", args: ["-c", uri, "domjobinfo", dom, "--completed"] },
  };
}

async function kvmBackup(ctx: ParityServerContext, plan: ResolvedPlan, pointId: string): Promise<PointOutcome> {
  const run = backupStreamServerDeps.run ?? defaultCommandRunner;
  const xmlDir = path.resolve(ctx.dataDir, "tmp", "backup-xml");
  await fs.promises.mkdir(xmlDir, { recursive: true, mode: 0o700 });
  const p = kvmBackupPlan(plan, pointId, xmlDir);
  await fs.promises.writeFile(p.backupFile, p.backupXml, { mode: 0o600 });
  await fs.promises.writeFile(p.checkpointFile, p.checkpointXml, { mode: 0o600 });
  try {
    const begin = await run(p.begin.cmd, p.begin.args, { timeoutMs: 60_000 });
    if (begin.code !== 0) throw new Error(`virsh backup-begin exited ${begin.code}: ${(begin.stderr || begin.stdout).trim()}`);
    for (let i = 0; ; i++) {
      const st = await run(p.poll.cmd, p.poll.args, { timeoutMs: 30_000 });
      if (st.code !== 0) throw new Error(`virsh domjobinfo exited ${st.code}: ${(st.stderr || st.stdout).trim()}`);
      if (/Job type:\s*None/i.test(st.stdout)) break;
      if (i > 86_400) throw new Error("libvirt backup job did not finish");
      await new Promise((r) => setTimeout(r, backupStreamServerDeps.pollMs));
    }
    const done = await run(p.completed.cmd, p.completed.args, { timeoutMs: 30_000 });
    if (!/Job type:\s*Completed/i.test(done.stdout)) throw new Error(`libvirt backup job did not complete: ${done.stdout.trim() || done.stderr.trim()}`);
    const m = /Data processed:\s*([\d.]+)\s*(B|KiB|MiB|GiB|TiB)/i.exec(done.stdout);
    const mult: Record<string, number> = { b: 1, kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3, tib: 1024 ** 4 };
    const bytes = m ? Math.round(Number(m[1]) * (mult[m[2]!.toLowerCase()] ?? 1)) : 0;
    return {
      bytes,
      change_id: p.checkpoint,
      archive_path: p.remoteFile,
      detail: `${plan.kind} libvirt push backup of ${p.dom} into ${p.remoteFile} (checkpoint ${p.checkpoint})`,
      data: { commands: [p.begin, p.poll, p.completed], checkpoint: p.checkpoint },
    };
  } finally {
    await fs.promises.rm(p.backupFile, { force: true });
    await fs.promises.rm(p.checkpointFile, { force: true });
  }
}

// ---------------------------------------------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------------------------------------------

export function startBackupPoint(ctx: ParityServerContext, req: BackupStreamRequest, actor: string): { point: BackupChainRow; task_id: string | null; reason: string } {
  const plan = resolveBackup(ctx, req);
  if (!plan.live) throw new Error(`Live driver execution is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to back up VMs on ${plan.host.driver} hosts`);
  const vmId = String(plan.vm.id);
  const busy = ctx.db.prepare(`SELECT id FROM ${BACKUP_CHAINS_TABLE} WHERE vm_id = ? AND disk_key = ? AND status = 'running' LIMIT 1`).get(vmId, plan.disk_key) as { id: string } | undefined;
  if (busy) throw new Error(`Backup point ${busy.id} of ${String(plan.vm.name)} ${plan.disk_key} is still running`);
  const id = `bkc-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const source = changeSourceFor(plan.host.driver);
  const insert = (kind: BackupPointKind, parent: BackupChainRow | null) =>
    ctx.db
      .prepare(`INSERT INTO ${BACKUP_CHAINS_TABLE} (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, archive_path, status, created_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, NULL, 'running', ?, NULL)`)
      .run(id, vmId, plan.disk_key, kind, parent ? parent.base_id : id, parent ? parent.id : null, source, now);

  if (plan.host.driver === "simulator") {
    const diskBytes = Math.max(1, Number(plan.vm.disk_gb) || 1) * 1_073_741_824;
    const bytes = plan.kind === "full" ? Math.round(diskBytes * 0.35) : Math.round(diskBytes * 0.02);
    insert(plan.kind, plan.parent);
    ctx.db.prepare(`UPDATE ${BACKUP_CHAINS_TABLE} SET status = 'complete', change_id = ?, bytes = ?, completed_at = ? WHERE id = ?`).run(`sim-${id}`, bytes, new Date().toISOString(), id);
    ctx.sso.recordAudit(actor, "backup.chain.point", id, "success", { vm_id: vmId, kind: plan.kind, simulator: true });
    return { point: pointRow(ctx, id)!, task_id: null, reason: plan.reason };
  }

  insert(plan.kind, plan.parent);
  const finish = (o: PointOutcome, kind: BackupPointKind) => {
    ctx.db
      .prepare(`UPDATE ${BACKUP_CHAINS_TABLE} SET status = 'complete', kind = ?, base_id = CASE WHEN ? = 'full' THEN id ELSE base_id END, parent_id = CASE WHEN ? = 'full' THEN NULL ELSE parent_id END, change_id = ?, bytes = ?, archive_path = ?, completed_at = ? WHERE id = ?`)
      .run(kind, kind, kind, o.change_id, o.bytes, o.archive_path, new Date().toISOString(), id);
  };
  const taskId = ctx.fleet.startBackgroundTask(`backup.${plan.kind}`, "vm", vmId, String(plan.vm.name), actor, async () => {
    try {
      let outcome: PointOutcome;
      let kind = plan.kind;
      let note = "";
      if (plan.host.driver === "hostd") {
        try {
          outcome = await hostdBackup(plan, id);
        } catch (err) {
          // auto mode: QEMU lost the bitmap (restart / restore) -> start a new chain instead of failing
          if (req.mode === "auto" && plan.kind === "incremental" && (err as { status?: number }).status === 409) {
            kind = "full";
            note = ` (fell back to a full: ${err instanceof Error ? err.message : String(err)})`;
            outcome = await hostdBackup({ ...plan, kind: "full", parent: null }, id);
          } else throw err;
        }
      } else if (plan.host.driver === "esxi-bridge") outcome = await esxiBackup(ctx, plan, id);
      else outcome = await kvmBackup(ctx, plan, id);
      finish(outcome, kind);
      return { ok: true, detail: `${outcome.detail}${note}`, data: { point: pointRow(ctx, id), ...outcome.data } };
    } catch (err) {
      ctx.db.prepare(`UPDATE ${BACKUP_CHAINS_TABLE} SET status = 'failed', completed_at = ? WHERE id = ?`).run(new Date().toISOString(), id);
      throw err;
    }
  });
  return { point: pointRow(ctx, id)!, task_id: taskId, reason: plan.reason };
}

function validateKvmRestoreParams(host: HypervisorHost, vm: Record<string, unknown>, last: BackupChainRow): { dest: string; archive: string; targetDisk: string } {
  const archive = last.archive_path;
  if (!archive) throw new Error(`kvm-ssh backup point ${last.id} has no archive path`);
  const vmName = String(vm.name ?? "");
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(vmName)) throw new Error("invalid KVM VM name for restore");
  const targetDisk = `/var/lib/libvirt/images/${vmName}-${last.disk_key}.qcow2`;
  const dest = sshDestination(host);
  for (const [label, p] of [
    ["archive path", archive],
    ["target disk", targetDisk],
  ] as const) {
    if (!p.startsWith("/") || p.includes("..") || !REMOTE_ARG_RE.test(p)) {
      throw new Error(`Refusing unsafe kvm-ssh restore ${label}: ${p.slice(0, 80)}`);
    }
  }
  return { dest, archive, targetDisk };
}

export function startChainRestore(ctx: ParityServerContext, pointId: string, actor: string): { point_id: string; chain: string[]; task_id: string | null; target: string } {
  const chain = chainUpTo(ctx, pointId);
  const last = chain[chain.length - 1]!;
  const ids = chain.map((p) => p.id);
  const { vm, host, spec } = ctx.getVmAndHost(last.vm_id);
  if (host.driver === "kvm-ssh") {
    if (last.kind === "incremental" || chain.length > 1) {
      throw new Error("Restore of kvm-ssh incremental push chains is not supported; select a full backup point");
    }
    const { dest, archive, targetDisk } = validateKvmRestoreParams(host, vm, last);
    const run = backupStreamServerDeps.run ?? defaultCommandRunner;
    const taskId = ctx.fleet.startBackgroundTask("backup.chain.restore", "vm", String(vm.id), String(vm.name), actor, async () => {
      if (!liveFor("kvm-ssh")) throw new Error("Live driver execution is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to restore kvm-ssh backups");
      const res = await run("ssh", ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "--", dest, "qemu-img", "convert", "-O", "qcow2", archive, targetDisk]);
      if (res.code !== 0) throw new Error(`kvm-ssh restore failed: ${res.stderr.trim() || res.stdout.trim()}`);
      return { ok: true, detail: `Restored ${String(vm.name)} ${last.disk_key} on kvm-ssh ${host.name} from ${archive}`, data: { chain: ids, target_disk: targetDisk } };
    });
    return { point_id: pointId, chain: ids, task_id: taskId, target: `${host.name}:${targetDisk}` };
  }
  if (host.driver === "simulator") {
    ctx.sso.recordAudit(actor, "backup.chain.restore", pointId, "success", { vm_id: last.vm_id, chain: ids, simulator: true });
    return { point_id: pointId, chain: ids, task_id: null, target: `simulator:${String(vm.name)}` };
  }
  if (host.driver === "hostd") {
    if (String(vm.power_state) === "poweredOn") throw new Error(`Power off ${String(vm.name)} before restoring its disk from a backup chain`);
    const hid = hostdVmId(spec);
    const taskId = ctx.fleet.startBackgroundTask("backup.chain.restore", "vm", String(vm.id), String(vm.name), actor, async () => {
      const route = `/host/v1/vms/${encodeURIComponent(hid)}/backup/restore`;
      const started = await hostdCall(host, "POST", route, { point_id: last.id, disk_key: last.disk_key });
      if (started.status >= 400) throw new Error(String(started.json.error || `hostd HTTP ${started.status}`));
      const job = await pollHostdJob(host, `${route}/${encodeURIComponent(String(started.json.job_id))}`);
      if (job.status !== "complete") throw new Error(`hostd restore failed: ${String(job.error || job.status)}`);
      return { ok: true, detail: `Restored ${String(vm.name)} ${last.disk_key} from chain ${ids.join(" -> ")} on hostd ${host.name}`, data: { chain: ids, hostd_job: job } };
    });
    return { point_id: pointId, chain: ids, task_id: taskId, target: `${host.name}:${String(vm.name)}/${last.disk_key}` };
  }
  // esxi-bridge: rebuild the disk image from the CBT extents chain
  const root = path.resolve(ctx.dataDir, "backups-cbt");
  const files = chain.map((p) => {
    if (!p.archive_path) throw new Error(`backup point ${p.id} has no extents file`);
    const f = assertInside(root, p.archive_path);
    if (!fs.existsSync(f)) throw new Error(`extents file of backup point ${p.id} is missing on disk`);
    return f;
  });
  const restoresDir = path.resolve(ctx.dataDir, "restores");
  const out = path.join(restoresDir, `${String(vm.id)}-${last.disk_key}-${last.id}.img`);
  const taskId = ctx.fleet.startBackgroundTask("backup.chain.restore", "vm", String(vm.id), String(vm.name), actor, async () => {
    await fs.promises.mkdir(restoresDir, { recursive: true, mode: 0o700 });
    const r = await applyExtentsChain(files, out);
    return { ok: true, detail: `Rebuilt ${String(vm.name)} ${last.disk_key} (${r.capacity_bytes} bytes) from CBT chain ${ids.join(" -> ")} into ${out}`, data: { chain: ids, image_path: out, ...r } };
  });
  return { point_id: pointId, chain: ids, task_id: taskId, target: out };
}

// ---------------------------------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------------------------------

const DISK_KEY_PROP = { type: "string", pattern: "^disk[0-9]{1,2}$", maxLength: 6, description: "Disk of the VM (disk0 = first disk). Default disk0." };

const BACKUP_STREAM_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_backup_incremental",
    title: "Take incremental backup point",
    description:
      "Take one backup point of a VM disk into its backup chain, streamed to disk: hostd uses a QEMU dirty bitmap + blockdev-backup into a qcow2 chain, kvm-ssh uses libvirt checkpoints (virsh backup-begin), esxi-bridge uses vSphere CBT (QueryChangedDiskAreas). mode=auto takes an incremental when the chain allows it, else a full. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: false,
    openWorld: true,
    tags: ["backup", "incremental", "cbt", "qemu", "kvm", "vcenter"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        mode: { type: "string", enum: ["full", "incremental", "auto"], description: "Default auto." },
        disk_key: DISK_KEY_PROP,
        quiesce: { type: "boolean", description: "Freeze/thaw guest filesystems via QGA during backup (default true)." },
        bandwidth_mbps: { type: "number", minimum: 1, maximum: 400000, description: "Optional transfer throttle in Mbit/s." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_backup_chain_status",
    title: "Backup chain status",
    description: "List incremental backup chains (full + incrementals, bytes, change ids, status), newest chain first, optionally for one VM and disk.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["backup", "incremental", "read"],
    inputSchema: {
      type: "object",
      properties: {
        vm_id: SAFE_ID_PROP,
        disk_key: DISK_KEY_PROP,
        limit: { type: "integer", minimum: 1, maximum: 200 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_restore_backup_chain",
    title: "Restore backup chain point",
    description:
      "Restore a VM disk to a backup point by applying its chain (full, then each incremental up to the point). hostd overwrites the powered-off VM's disk; esxi-bridge rebuilds a raw disk image file from CBT extents. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["backup", "restore", "incremental"],
    inputSchema: {
      type: "object",
      required: ["point_id"],
      properties: {
        point_id: SAFE_ID_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function requestFromArgs(args: Record<string, unknown>): BackupStreamRequest {
  const mode = args.mode === "full" || args.mode === "incremental" ? args.mode : "auto";
  let bandwidthMbps: number | undefined;
  if (args.bandwidth_mbps !== undefined && args.bandwidth_mbps !== null) {
    const bw = Number(args.bandwidth_mbps);
    if (!Number.isFinite(bw) || bw <= 0 || bw > 400_000) throw new Error("bandwidth_mbps must be a number between 1 and 400000");
    bandwidthMbps = bw;
  }
  return {
    vm_id: String(args.vm_id ?? ""),
    mode,
    ...(typeof args.disk_key === "string" ? { disk_key: args.disk_key } : {}),
    ...(typeof args.quiesce === "boolean" ? { quiesce: args.quiesce } : {}),
    ...(bandwidthMbps !== undefined ? { bandwidth_mbps: bandwidthMbps } : {}),
  };
}

export function planBackupPoint(ctx: ParityServerContext, req: BackupStreamRequest): DryRunEnvelope {
  const errors: string[] = [];
  const warnings: string[] = [];
  let plan: Record<string, unknown> = { vm_id: req.vm_id, mode: req.mode };
  try {
    const r = resolveBackup(ctx, req);
    if (!r.live) errors.push(`Live driver execution is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to back up VMs on ${r.host.driver} hosts`);
    const running = ctx.db.prepare(`SELECT id FROM ${BACKUP_CHAINS_TABLE} WHERE vm_id = ? AND disk_key = ? AND status = 'running' LIMIT 1`).get(String(r.vm.id), r.disk_key) as { id: string } | undefined;
    if (running) errors.push(`Backup point ${running.id} is still running`);
    let mechanism: Record<string, unknown>;
    if (r.host.driver === "hostd") {
      mechanism = r.parent
        ? { via: "hostd QMP", qemu_img: ["create", "-f", "qcow2", "-b", `<${r.parent.id}.qcow2>`, "-F", "qcow2", "<point>.qcow2"], qmp: ["blockdev-add (backing: null)", `blockdev-backup sync=incremental bitmap=${r.parent.change_id}`] }
        : { via: "hostd QMP (or qemu-img convert when powered off)", qmp: ["blockdev-add", "transaction [block-dirty-bitmap-add os-cbt-<point>, blockdev-backup sync=full]"] };
      if (r.parent) warnings.push("If QEMU lost the dirty bitmap (restart, restore) hostd refuses the incremental; mode=auto then takes a full");
    } else if (r.host.driver === "esxi-bridge") {
      mechanism = { via: "vSphere CBT", soap: ["ReconfigVM_Task changeTrackingEnabled (if off)", "CreateSnapshot_Task (quiesce)", `QueryChangedDiskAreas changeId=${r.parent ? r.parent.change_id : "*"}`, "datastore Range GETs of the base flat VMDK", "RemoveSnapshot_Task"], target_dir: cbtDir(ctx, String(r.vm.id), r.disk_key) };
      warnings.push("Contacts vCenter; the VM gets a short-lived quiesced snapshot");
    } else if (r.host.driver === "kvm-ssh") {
      const p = kvmBackupPlan(r, "<point>", "<tmp>");
      mechanism = { via: "libvirt checkpoints", argv: [p.begin, p.poll, p.completed], backup_xml: p.backupXml, checkpoint_xml: p.checkpointXml };
    } else {
      mechanism = { via: "simulator bookkeeping (no data)" };
    }
    plan = {
      vm: { id: r.vm.id, name: r.vm.name, driver: r.host.driver, host: r.host.name },
      disk_key: r.disk_key,
      kind: r.kind,
      parent_point: r.parent ? { id: r.parent.id, change_id: r.parent.change_id, base_id: r.parent.base_id } : null,
      change_source: changeSourceFor(r.host.driver),
      reason: r.reason,
      mechanism,
    };
  } catch (err) {
    errors.push(sanitizeParityError(err));
  }
  return { valid: errors.length === 0, errors, warnings, plan };
}

export function planChainRestore(ctx: ParityServerContext, pointId: string): DryRunEnvelope {
  const errors: string[] = [];
  const warnings: string[] = [];
  let plan: Record<string, unknown> = { point_id: pointId };
  try {
    const chain = chainUpTo(ctx, pointId);
    const last = chain[chain.length - 1]!;
    const { vm, host } = ctx.getVmAndHost(last.vm_id);
    let kvmMethod = "not supported";
    if (host.driver === "kvm-ssh") {
      if (last.kind === "incremental" || chain.length > 1) {
        errors.push("Restore of kvm-ssh incremental push chains is not supported; select a full backup point");
      } else {
        const { dest, archive, targetDisk } = validateKvmRestoreParams(host, vm, last);
        warnings.push(`Overwrites ${targetDisk} on ${dest} from ${archive} via SSH qemu-img convert`);
        kvmMethod = "ssh qemu-img convert of full qcow2 backup into the KVM disk";
      }
    }
    if (!liveFor(host.driver)) errors.push(`Live driver execution is disabled for ${host.driver} hosts`);
    if (host.driver === "hostd") {
      if (String(vm.power_state) === "poweredOn") errors.push(`Power off ${String(vm.name)} first`);
      warnings.push(`Overwrites the disk of ${String(vm.name)} on ${host.name} with the flattened chain`);
    }
    if (host.driver === "esxi-bridge") warnings.push("Rebuilds a raw disk image file on the control plane; it is not uploaded into vSphere");
    plan = {
      vm: { id: vm.id, name: vm.name, driver: host.driver, host: host.name },
      disk_key: last.disk_key,
      chain: chain.map((p) => ({ id: p.id, kind: p.kind, change_id: p.change_id, bytes: p.bytes })),
      method: host.driver === "hostd" ? "qemu-img convert of the qcow2 chain into the VM disk" : host.driver === "esxi-bridge" ? "apply CBT extents onto a sparse raw image" : host.driver === "simulator" ? "simulator (no data)" : kvmMethod,
    };
  } catch (err) {
    errors.push(sanitizeParityError(err));
  }
  return { valid: errors.length === 0, errors, warnings, plan };
}

export const backupStreamMcpModule: ParityMcpModule = {
  tools: BACKUP_STREAM_TOOLS,
  planDryRun(toolName, args, ctx) {
    if (toolName === "opensphere_backup_incremental") return planBackupPoint(ctx, requestFromArgs(args));
    if (toolName === "opensphere_restore_backup_chain") return planChainRestore(ctx, String(args.point_id ?? ""));
    return undefined;
  },
  execute(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, principal: AuthPrincipal) {
    const actor = `agent:${principal.username}`;
    // Synchronous on purpose: the engine task must be recorded inside this call so MCP waits for it (driver_tasks).
    if (toolName === "opensphere_backup_incremental") return startBackupPoint(ctx, requestFromArgs(args), actor);
    if (toolName === "opensphere_restore_backup_chain") return startChainRestore(ctx, String(args.point_id), actor);
    if (toolName === "opensphere_backup_chain_status") {
      const limit = Number.isInteger(args.limit) ? Number(args.limit) : 50;
      const chains = listBackupChains(ctx, typeof args.vm_id === "string" ? args.vm_id : undefined, typeof args.disk_key === "string" ? args.disk_key : undefined, limit);
      return { chains, count: chains.length };
    }
    return undefined;
  },
};

// ---------------------------------------------------------------------------------------------------------------
// REST: /api/v1/backup-chains
// ---------------------------------------------------------------------------------------------------------------

/** REST routes under /api/v1/backup-chains/*. Returns true when it handled (and answered) the request. */
export const backupStreamRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;
  if (pathname !== "/api/v1/backup-chains" && !pathname.startsWith("/api/v1/backup-chains/")) return false;
  try {
    if (pathname === "/api/v1/backup-chains" && method === "GET") {
      if (!http.requireAuth("ReadOnly")) return true;
      const vmId = http.url.searchParams.get("vm_id") || undefined;
      const diskKey = http.url.searchParams.get("disk_key") || undefined;
      if (vmId && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(vmId)) {
        http.sendProblem(400, "Bad Request", "invalid vm_id");
        return true;
      }
      if (diskKey && !DISK_KEY_RE.test(diskKey)) {
        http.sendProblem(400, "Bad Request", "invalid disk_key");
        return true;
      }
      http.sendJson(200, { chains: listBackupChains(ctx, vmId, diskKey) });
      return true;
    }
    if (pathname === "/api/v1/backup-chains" && method === "POST") {
      const p = http.requireAuth("Operator");
      if (!p) return true;
      const body = await http.readJsonBody();
      const req = requestFromArgs(body);
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(req.vm_id)) {
        http.sendProblem(400, "Bad Request", "vm_id is required");
        return true;
      }
      if (body.dry_run === true) {
        http.sendJson(200, planBackupPoint(ctx, req));
        return true;
      }
      http.sendJson(202, startBackupPoint(ctx, req, p.username));
      return true;
    }
    const restore = /^\/api\/v1\/backup-chains\/points\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/restore$/.exec(pathname);
    if (restore && method === "POST") {
      const p = http.requireAuth("Operator");
      if (!p) return true;
      const body = await http.readJsonBody();
      if (body.dry_run === true) {
        http.sendJson(200, planChainRestore(ctx, restore[1]!));
        return true;
      }
      http.sendJson(202, startChainRestore(ctx, restore[1]!, p.username));
      return true;
    }
    const one = /^\/api\/v1\/backup-chains\/points\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/.exec(pathname);
    if (one && method === "GET") {
      if (!http.requireAuth("ReadOnly")) return true;
      const row = pointRow(ctx, one[1]!);
      if (!row) http.sendProblem(404, "Not Found", `backup point ${one[1]} not found`);
      else http.sendJson(200, row);
      return true;
    }
    if (one && method === "DELETE") return false;
    http.sendProblem(404, "Not Found", `No route for ${method} ${pathname}`);
    return true;
  } catch (err) {
    http.sendProblem(400, "Bad Request", sanitizeParityError(err));
    return true;
  }
};
