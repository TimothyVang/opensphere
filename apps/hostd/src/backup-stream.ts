/**
 * hostd streaming incremental backups: QEMU dirty bitmaps + blockdev-backup into a qcow2 backing chain on disk.
 *
 * Every backup point is a qcow2 file `<stateDir>/backups/<vm>/<disk>/<point>.qcow2`:
 *
 * - full (running VM):  qemu-img create the target, blockdev-add it, then one QMP `transaction` that atomically adds
 *   the dirty bitmap `os-cbt-<point>` and starts `blockdev-backup sync=full`. From that instant the bitmap records
 *   every guest write.
 * - incremental (running VM): the target is created with the parent point as its qcow2 backing file and opened with
 *   `backing: null`; `blockdev-backup sync=incremental bitmap=<bitmap>` copies only dirty clusters and (bitmap-mode
 *   on-success) clears the bitmap, so it keeps tracking from this point. Unwritten clusters read through to the parent.
 * - full (stopped VM): `qemu-img convert` of the disk; for qcow2 disks a persistent bitmap is added offline with
 *   `qemu-img bitmap --add` so the next point (once the VM runs) can be incremental. Raw RBD / zvol disks cannot
 *   hold persistent bitmaps: their chains restart with a full after each QEMU restart.
 * - restore (stopped VM): `qemu-img convert` of the chain's last point flattens the whole chain into the disk
 *   (`-n` into an existing RBD image / zvol; qcow2 files go through a temp file and a rename).
 *
 * QEMU writes the data itself (no disk bytes pass through Node). Jobs run in the background: POST returns 202 and
 * GET .../{job} reports progress. Routes: GET|POST backup/bitmaps, POST backup/export, GET backup/export/{job},
 * POST backup/restore, GET backup/restore/{job}. All commands use argument arrays (execFile, no shell).
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import type { HostVmRecord } from "./index.js";
import { guestAgentDeps, qgaCall } from "./guest-agent.js";
import { QmpClient } from "./qmp.js";
import type { HostdVmRouteContext, HostdVmRouteHandler } from "./route-context.js";
import { diskBackend, type CommandOutput } from "./native-snapshot.js";
const execFileAsync = promisify(execFile);
const SAFE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export interface DirtyBitmapInfo {
  node: string;
  name: string;
  granularity: number;
  /** Bytes marked dirty since the bitmap was created or last cleared. */
  dirty_bytes: number;
  persistent: boolean;
}

export interface BackupExportJob {
  job_id: string;
  vm_id: string;
  disk_key: string;
  mode: "full" | "incremental";
  bitmap: string | null;
  bytes_written: number;
  status: "running" | "complete" | "failed" | "cancelled";
  target_path: string;
  manifest_path?: string;
  quiesced?: boolean;
  bandwidth_mbps?: number;
  error?: string;
  /** Dirty bytes the bitmap reported before an incremental started (null for a full). */
  dirty_bytes?: number | null;
  live?: boolean;
  parent_point_id?: string | null;
  started_at?: string;
  finished_at?: string | null;
}
export interface BackupRestoreJob {
  job_id: string;
  vm_id: string;
  disk_key: string;
  point_id: string;
  status: "running" | "complete" | "failed";
  target: string;
  error?: string;
  started_at: string;
  finished_at: string | null;
}

export interface BackupStreamDeps {
  run(cmd: string, args: string[], timeoutMs?: number): Promise<CommandOutput>;
  qemuImgBin(): string;
  connectQmp(socketPath: string): Promise<QmpClient>;
  isRunning(vm: HostVmRecord): boolean;
  quiesceGuest?(vm: HostVmRecord, action: "freeze" | "thaw"): Promise<boolean>;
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

export const backupStreamDeps: BackupStreamDeps = {
  async run(cmd, args, timeoutMs = 6 * 3600_000) {
    const r = await execFileAsync(cmd, args, { timeout: timeoutMs, maxBuffer: 8 << 20 });
    return { stdout: String(r.stdout), stderr: String(r.stderr) };
  },
  qemuImgBin: () => process.env.OPENSPHERE_QEMU_IMG_BIN || "qemu-img",
  connectQmp: (socketPath) => QmpClient.connect(socketPath, 5000),
  isRunning: (vm) => vm.power_state === "poweredOn" && pidAlive(vm.pid),
  async quiesceGuest(vm, action) {
    const sock = guestAgentDeps.socketFor(vm);
    if (!sock) return false;
    const cmd = action === "freeze" ? "guest-fsfreeze-freeze" : "guest-fsfreeze-thaw";
    const count = await qgaCall<number>(sock, cmd, undefined, 15_000);
    return typeof count === "number" ? count >= 0 : true;
  },
};

const exportJobs = new Map<string, BackupExportJob>();
const restoreJobs = new Map<string, BackupRestoreJob>();
/** One backup or restore at a time per VM disk. */
const busy = new Set<string>();

function httpError(status: number, message: string): Error {
  return Object.assign(new Error(message), { status });
}

function safe(val: unknown, label: string, fallback?: string): string {
  const s = typeof val === "string" && val.trim() ? val.trim() : fallback;
  if (!s || !SAFE_RE.test(s)) throw httpError(400, `invalid ${label}`);
  return s;
}

function pointDir(stateDir: string, vmId: string, diskKey: string): string {
  return path.join(stateDir, "backups", vmId, diskKey);
}

async function virtualSize(vm: HostVmRecord): Promise<number> {
  const { stdout } = await backupStreamDeps.run(backupStreamDeps.qemuImgBin(), ["info", "-U", "--output=json", vm.disk_path], 60_000);
  const size = Number((JSON.parse(stdout) as { "virtual-size"?: number })["virtual-size"]);
  if (!Number.isFinite(size) || size <= 0) throw new Error(`qemu-img info reported no virtual size for ${vm.id}`);
  return size;
}

function parseBitmaps(blocks: unknown): DirtyBitmapInfo[] {
  const out: DirtyBitmapInfo[] = [];
  for (const b of Array.isArray(blocks) ? (blocks as Array<Record<string, unknown>>) : []) {
    const inserted = (b.inserted ?? {}) as Record<string, unknown>;
    const node = String(inserted["node-name"] ?? b.device ?? "");
    const list = (inserted["dirty-bitmaps"] ?? b["dirty-bitmaps"] ?? []) as Array<Record<string, unknown>>;
    for (const bm of list) {
      out.push({ node, name: String(bm.name ?? ""), granularity: Number(bm.granularity ?? 0), dirty_bytes: Number(bm.count ?? 0), persistent: Boolean(bm.persistent) });
    }
  }
  return out;
}

async function listBitmaps(vm: HostVmRecord, diskKey?: string): Promise<DirtyBitmapInfo[]> {
  if (backupStreamDeps.isRunning(vm)) {
    const qmp = await backupStreamDeps.connectQmp(vm.qmp_socket);
    try {
      const all = parseBitmaps(await qmp.execute("query-block"));
      return diskKey ? all.filter((b) => b.node === diskKey) : all;
    } finally {
      qmp.close();
    }
  }
  const targets = diskKey
    ? [{ key: diskKey, diskPath: resolveDiskForKey(vm, diskKey) }]
    : vm.disks && vm.disks.length > 0
      ? vm.disks.map((d, idx) => ({ key: d.id || `disk${idx}`, diskPath: d.path }))
      : [{ key: "disk0", diskPath: vm.disk_path }];
  const out: DirtyBitmapInfo[] = [];
  for (const t of targets) {
    if (diskBackend(t.diskPath).kind !== "file") continue;
    const { stdout } = await backupStreamDeps.run(backupStreamDeps.qemuImgBin(), ["info", "-U", "--output=json", t.diskPath], 60_000);
    const info = JSON.parse(stdout) as { "format-specific"?: { data?: { bitmaps?: Array<{ name: string; granularity: number; flags?: string[] }> } } };
    for (const b of info["format-specific"]?.data?.bitmaps ?? []) {
      out.push({ node: t.key, name: b.name, granularity: b.granularity, dirty_bytes: 0, persistent: true });
    }
  }
  return out;
}

async function waitBlockJob(qmp: QmpClient, jobId: string, timeoutMs: number): Promise<{ bytes: number }> {
  const ev = await qmp.waitEvent(["BLOCK_JOB_COMPLETED", "BLOCK_JOB_CANCELLED"], (e) => e.data?.device === jobId, timeoutMs);
  if (ev.event === "BLOCK_JOB_CANCELLED") throw new Error(`backup job ${jobId} was cancelled`);
  if (ev.data?.error) throw new Error(`backup job ${jobId} failed: ${String(ev.data.error)}`);
  return { bytes: Number(ev.data?.offset ?? 0) };
}

function resolveDiskForKey(vm: HostVmRecord, diskKey: string): string {
  if (diskKey === "disk0") return vm.disk_path;
  const match = (vm.disks || []).find((d, idx) => d.id === diskKey || `disk${idx}` === diskKey);
  if (!match) throw httpError(404, `disk ${diskKey} not found on VM ${vm.id}`);
  return match.path;
}

function persistJobState(stateDir: string) {
  try {
    const file = path.join(stateDir, "backups", "jobs.json");
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, JSON.stringify({ exports: Array.from(exportJobs.values()), restores: Array.from(restoreJobs.values()) }, null, 2), { mode: 0o600 });
  } catch {
    // ignore non-critical persistence error
  }
}

/** Application-consistent guest filesystem quiescing (QGA/VSS freeze -> fn -> guaranteed thaw). */
export async function withGuestFreeze<T>(vm: HostVmRecord, enabled: boolean, fn: () => Promise<T>): Promise<{ result: T; quiesced: boolean }> {
  let frozen = false;
  if (enabled && backupStreamDeps.quiesceGuest && backupStreamDeps.isRunning(vm)) {
    frozen = await backupStreamDeps.quiesceGuest(vm, "freeze").catch(() => false);
  }
  try {
    const result = await fn();
    return { result, quiesced: frozen };
  } finally {
    if (frozen && backupStreamDeps.quiesceGuest) {
      await backupStreamDeps.quiesceGuest(vm, "thaw").catch(() => undefined);
    }
  }
}

async function runExport(vm: HostVmRecord, job: BackupExportJob, parentPath: string | null, quiesce: boolean): Promise<void> {
  const qemuImg = backupStreamDeps.qemuImgBin();
  const target = job.target_path;
  const diskPath = resolveDiskForKey(vm, job.disk_key);
  const backend = diskBackend(diskPath);
  const speedBytes = job.bandwidth_mbps ? Math.floor((job.bandwidth_mbps * 1_000_000) / 8) : undefined;
  if (job.live) {
    const size = await virtualSize({ ...vm, disk_path: diskPath });
    const createArgs = parentPath
      ? ["create", "-q", "-f", "qcow2", "-b", parentPath, "-F", "qcow2", target, String(size)]
      : ["create", "-q", "-f", "qcow2", target, String(size)];
    await backupStreamDeps.run(qemuImg, createArgs, 120_000);
    const node = `os-bk-${job.job_id.slice(3)}`;
    const qmp = await backupStreamDeps.connectQmp(vm.qmp_socket);
    try {
      await qmp.execute("blockdev-add", { driver: "qcow2", "node-name": node, file: { driver: "file", filename: target }, ...(parentPath ? { backing: null } : {}) });
      try {
        const { quiesced } = await withGuestFreeze(vm, quiesce, async () => {
          if (job.mode === "full") {
            await qmp.execute("transaction", {
              actions: [
                { type: "block-dirty-bitmap-add", data: { node: job.disk_key, name: job.bitmap, persistent: backend.kind === "file" } },
                { type: "blockdev-backup", data: { "job-id": job.job_id, device: job.disk_key, target: node, sync: "full", ...(speedBytes ? { speed: speedBytes } : {}) } },
              ],
            });
          } else {
            await qmp.execute("blockdev-backup", { "job-id": job.job_id, device: job.disk_key, target: node, sync: "incremental", bitmap: job.bitmap, ...(speedBytes ? { speed: speedBytes } : {}) });
          }
        });
        job.quiesced = quiesced;
        await waitBlockJob(qmp, job.job_id, 12 * 3600_000);
      } finally {
        await qmp.execute("blockdev-del", { "node-name": node }).catch(() => undefined);
      }
    } finally {
      qmp.close();
    }
  } else {
    if (backend.kind === "file" && job.bitmap) {
      await backupStreamDeps.run(qemuImg, ["bitmap", "--add", diskPath, job.bitmap], 120_000);
    }
    await backupStreamDeps.run(qemuImg, ["convert", "-O", "qcow2", diskPath, target]);
  }
  job.bytes_written = fs.statSync(target).size;
  // Capture VM config + firmware/NVRAM/vTPM metadata alongside the point for bare-metal DR restore
  const manifestPath = target.replace(/\.qcow2$/, ".manifest.json");
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({ vm_id: vm.id, name: vm.name, vcpus: vm.vcpus, memory_mb: vm.memory_mb, firmware: vm.firmware, secure_boot: vm.secure_boot, vtpm: vm.vtpm, disks: vm.disks, networks: vm.networks, disk_key: job.disk_key, created_at: new Date().toISOString() }, null, 2),
    { mode: 0o600 },
  );
  job.manifest_path = manifestPath;
}

async function startExport(ctx: HostdVmRouteContext): Promise<BackupExportJob> {
  const body = await ctx.readJsonBody();
  const vm = ctx.vm;
  const pointId = safe(body.point_id, "point_id");
  const diskKey = safe(body.disk_key, "disk_key", "disk0");
  const diskPath = resolveDiskForKey(vm, diskKey);
  const mode = body.mode === "incremental" ? "incremental" : body.mode === "full" ? "full" : null;
  if (!mode) throw httpError(400, "mode must be full or incremental");
  const backend = diskBackend(diskPath);
  const live = backupStreamDeps.isRunning(vm);
  const dir = pointDir(ctx.stateDir, vm.id, diskKey);
  const target = path.join(dir, `${pointId}.qcow2`);
  if (fs.existsSync(target)) throw httpError(409, `backup point ${pointId} already exists`);
  const jobId = `bk-${pointId}`;
  const lock = `${vm.id}/${diskKey}`;
  if (busy.has(lock)) throw httpError(409, `a backup or restore of ${vm.id} ${diskKey} is already running`);

  let parentPath: string | null = null;
  let bitmap: string | null;
  let dirtyBytes: number | null = null;
  if (mode === "incremental") {
    const parentId = safe(body.parent_point_id, "parent_point_id");
    bitmap = safe(body.bitmap, "bitmap");
    parentPath = path.join(dir, `${parentId}.qcow2`);
    if (!fs.existsSync(parentPath)) throw httpError(404, `parent backup point ${parentId} not found on this host`);
    if (!live) throw httpError(409, `incremental backups need ${vm.id} running (QEMU tracks the dirty bitmap); take a full backup instead`);
    const hit = (await listBitmaps(vm, diskKey)).find((b) => b.name === bitmap);
    if (!hit) throw httpError(409, `dirty bitmap ${bitmap} is not present on ${vm.id} (QEMU restarted?); the chain needs a new full backup`);
    dirtyBytes = hit.dirty_bytes;
  } else {
    // a raw RBD / zvol disk only holds a (non-persistent) bitmap while QEMU runs
    bitmap = live || backend.kind === "file" ? `os-cbt-${pointId}` : null;
  }

  let bandwidthMbps: number | undefined;
  if (body.bandwidth_mbps !== undefined && body.bandwidth_mbps !== null) {
    const bw = Number(body.bandwidth_mbps);
    if (!Number.isFinite(bw) || bw <= 0 || bw > 400_000) throw httpError(400, "invalid bandwidth_mbps");
    bandwidthMbps = bw;
  }

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const job: BackupExportJob = {
    job_id: jobId,
    vm_id: vm.id,
    disk_key: diskKey,
    mode,
    bitmap,
    bytes_written: 0,
    status: "running",
    target_path: target,
    ...(bandwidthMbps !== undefined ? { bandwidth_mbps: bandwidthMbps } : {}),
    dirty_bytes: dirtyBytes,
    live,
    parent_point_id: mode === "incremental" ? String(body.parent_point_id) : null,
    started_at: new Date().toISOString(),
    finished_at: null,
  };
  exportJobs.set(jobId, job);
  busy.add(lock);
  persistJobState(ctx.stateDir);
  const quiesce = body.quiesce !== false;
  void runExport(vm, job, parentPath, quiesce)
    .then(() => {
      job.status = "complete";
    })
    .catch((err: unknown) => {
      job.status = "failed";
      job.error = err instanceof Error ? err.message : String(err);
      fs.rmSync(target, { force: true });
    })
    .finally(() => {
      job.finished_at = new Date().toISOString();
      busy.delete(lock);
      persistJobState(ctx.stateDir);
    });
  return job;
}

async function runRestore(vm: HostVmRecord, job: BackupRestoreJob, source: string, targetPath: string): Promise<void> {
  const qemuImg = backupStreamDeps.qemuImgBin();
  const backend = diskBackend(targetPath);
  if (backend.kind === "file") {
    const tmp = `${targetPath}.restore-tmp`;
    await backupStreamDeps.run(qemuImg, ["convert", "-O", "qcow2", source, tmp]);
    fs.renameSync(tmp, targetPath);
    return;
  }
  await backupStreamDeps.run(qemuImg, ["convert", "-n", "-O", "raw", source, targetPath]);
}

async function startRestore(ctx: HostdVmRouteContext): Promise<BackupRestoreJob> {
  const body = await ctx.readJsonBody();
  const vm = ctx.vm;
  const pointId = safe(body.point_id, "point_id");
  const diskKey = safe(body.disk_key, "disk_key", "disk0");
  const source = path.join(pointDir(ctx.stateDir, vm.id, diskKey), `${pointId}.qcow2`);
  if (!fs.existsSync(source)) throw httpError(404, `backup point ${pointId} not found on this host`);
  // Support restoring to an alternate disk path (restore-as-new-VM / cross-host DR) without powering off the source VM
  const targetPath = typeof body.target_disk_path === "string" && path.isAbsolute(body.target_disk_path)
    ? body.target_disk_path
    : resolveDiskForKey(vm, diskKey);
  if (targetPath === resolveDiskForKey(vm, diskKey) && backupStreamDeps.isRunning(vm)) {
    throw httpError(409, `Power off ${vm.id} before restoring its disk from a backup chain`);
  }
  const lock = `${vm.id}/${diskKey}`;
  if (busy.has(lock)) throw httpError(409, `a backup or restore of ${vm.id} ${diskKey} is already running`);
  const job: BackupRestoreJob = {
    job_id: `rs-${pointId}`,
    vm_id: vm.id,
    disk_key: diskKey,
    point_id: pointId,
    status: "running",
    target: targetPath,
    started_at: new Date().toISOString(),
    finished_at: null,
  };
  restoreJobs.set(job.job_id, job);
  busy.add(lock);
  persistJobState(ctx.stateDir);
  void runRestore(vm, job, source, targetPath)
    .then(() => {
      job.status = "complete";
    })
    .catch((err: unknown) => {
      job.status = "failed";
      job.error = err instanceof Error ? err.message : String(err);
    })
    .finally(() => {
      job.finished_at = new Date().toISOString();
      busy.delete(lock);
      persistJobState(ctx.stateDir);
    });
  return job;
}

async function addBitmap(ctx: HostdVmRouteContext): Promise<DirtyBitmapInfo> {
  const body = await ctx.readJsonBody();
  const name = safe(body.name, "bitmap name");
  const diskKey = safe(body.disk_key, "disk_key", "disk0");
  const vm = ctx.vm;
  const diskPath = resolveDiskForKey(vm, diskKey);
  const fileDisk = diskBackend(diskPath).kind === "file";
  if (backupStreamDeps.isRunning(vm)) {
    const qmp = await backupStreamDeps.connectQmp(vm.qmp_socket);
    try {
      await qmp.execute("block-dirty-bitmap-add", { node: diskKey, name, persistent: fileDisk });
    } finally {
      qmp.close();
    }
  } else if (fileDisk) {
    await backupStreamDeps.run(backupStreamDeps.qemuImgBin(), ["bitmap", "--add", diskPath, name], 120_000);
  } else {
    throw httpError(409, "raw RBD / zvol disks only hold dirty bitmaps while the VM runs");
  }
  return { node: diskKey, name, granularity: 65536, dirty_bytes: 0, persistent: fileDisk };
}

export const handleBackupStreamRoute: HostdVmRouteHandler = async (ctx) => {
  const { sub, method, vm } = ctx;
  if (!sub.startsWith("backup/")) return false;
  if (sub === "backup/bitmaps" && method === "GET") {
    const rawDiskKey = ctx.url.searchParams.get("disk_key");
    const diskKey = rawDiskKey ? safe(rawDiskKey, "disk_key") : undefined;
    ctx.sendJson(200, { vm_id: vm.id, items: await listBitmaps(vm, diskKey) });
    return true;
  }
  if (sub === "backup/bitmaps" && method === "POST") {
    ctx.sendJson(201, await addBitmap(ctx));
    return true;
  }
  if (sub === "backup/export" && method === "POST") {
    ctx.sendJson(202, await startExport(ctx));
    return true;
  }
  if (sub === "backup/restore" && method === "POST") {
    ctx.sendJson(202, await startRestore(ctx));
    return true;
  }
  const jobMatch = /^backup\/(export|restore)\/([A-Za-z0-9._-]{1,80})$/.exec(sub);
  if (jobMatch && method === "GET") {
    const job = jobMatch[1] === "export" ? exportJobs.get(jobMatch[2]!) : restoreJobs.get(jobMatch[2]!);
    if (!job || job.vm_id !== vm.id) ctx.sendJson(404, { error: `backup job ${jobMatch[2]} not found` });
    else ctx.sendJson(200, job);
    return true;
  }
  return false;
};
