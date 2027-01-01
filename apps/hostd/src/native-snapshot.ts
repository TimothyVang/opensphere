/**
 * Storage-native VM snapshots for hostd (gap audit row 9).
 *
 * `qemu-img snapshot` / HMP `savevm` only work on qcow2. VM disks on Ceph RBD (`rbd:<pool>/<image>`, opened by QEMU
 * as raw through librbd) and on ZFS zvols (`/dev/zvol/<pool>/<ds>/<vm>`, raw block devices) are snapshotted by the
 * storage itself instead:
 *
 * - RBD:  `rbd snap create|rollback|rm <pool>/<image>@<snap>`; `rbd snap protect` (clone sources) and
 *         `rbd snap unprotect` before removal of a protected snapshot.
 * - ZFS:  `zfs snapshot|rollback|destroy <dataset>@<snap>`. Rollback is plain (no `-r`): ZFS refuses it when newer
 *         snapshots exist instead of silently destroying them.
 *
 * For a running VM the guest file systems are frozen through the QEMU guest agent (`guest-fsfreeze-freeze` /
 * `guest-fsfreeze-thaw`) around the snapshot when the agent socket answers; otherwise the snapshot is crash-consistent
 * and the result says so. Rollback of a running VM is refused (409): the storage would change under the guest.
 *
 * Commands run through execFile with argument arrays (no shell). Names are validated before use.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { promisify } from "node:util";
import type { HostVmRecord } from "./index.js";
import { isLvmSharedDiskPath, parseLvmDiskPath } from "./lvm-shared.js";

const execFileAsync = promisify(execFile);

const RBD_RE = /^rbd:([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/;
const DATASET_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(\/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,7}$/;
const SNAP_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export type DiskBackend =
  | { kind: "rbd"; pool: string; image: string; spec: string }
  | { kind: "zvol"; dataset: string }
  | { kind: "lvm"; vg: string; lv: string }
  | { kind: "file" };

export function diskBackend(diskPath: string): DiskBackend {
  if (diskPath.startsWith("rbd:")) {
    const m = RBD_RE.exec(diskPath);
    if (!m) throw new Error(`invalid RBD disk path ${diskPath}`);
    return { kind: "rbd", pool: m[1]!, image: m[2]!, spec: `${m[1]}/${m[2]}` };
  }
  if (diskPath.startsWith("/dev/zvol/")) {
    const ds = diskPath.slice("/dev/zvol/".length);
    if (!DATASET_RE.test(ds)) throw new Error(`invalid zvol path ${diskPath}`);
    return { kind: "zvol", dataset: ds };
  }
  if (isLvmSharedDiskPath(diskPath)) {
    const { vg, lv } = parseLvmDiskPath(diskPath);
    return { kind: "lvm", vg, lv };
  }
  return { kind: "file" };
}

export interface CommandOutput {
  stdout: string;
  stderr: string;
}

export interface NativeSnapshotDeps {
  /** argv runner (execFile, never a shell). Replaced by tests with a recorder. */
  run(cmd: string, args: string[], timeoutMs?: number): Promise<CommandOutput>;
  /** Guest-agent socket of a VM, or null when none is configured. */
  qgaSocketFor(vm: HostVmRecord): string | null;
}

export const nativeSnapshotDeps: NativeSnapshotDeps = {
  async run(cmd, args, timeoutMs = 60_000) {
    const r = await execFileAsync(cmd, args, { timeout: timeoutMs, maxBuffer: 8 << 20 });
    return { stdout: String(r.stdout), stderr: String(r.stderr) };
  },
  qgaSocketFor(vm) {
    // QEMU's org.qemu.guest_agent.0 channel lives next to the QMP socket as <run>/<vm>.qga.
    const p = path.join(path.dirname(vm.qmp_socket), `${vm.id}.qga`);
    return fs.existsSync(p) ? p : null;
  },
};

const rbdBin = () => process.env.OPENSPHERE_RBD_BIN || "rbd";
const zfsBin = () => process.env.OPENSPHERE_ZFS_BIN || "zfs";
const lvcreateBin = () => process.env.OPENSPHERE_LVCREATE_BIN || "lvcreate";
const lvconvertBin = () => process.env.OPENSPHERE_LVCONVERT_BIN || "lvconvert";
const lvremoveBin = () => process.env.OPENSPHERE_LVREMOVE_BIN || "lvremove";

function httpError(status: number, message: string): Error {
  return Object.assign(new Error(message), { status });
}

/** Run QEMU guest-agent commands on one connection (guest-sync first so stale replies are discarded). */
export async function qgaExecute(socketPath: string, commands: string[], timeoutMs = 10_000): Promise<unknown[]> {
  const sock = net.createConnection(socketPath);
  sock.setEncoding("utf8");
  const results: unknown[] = [];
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
    const queue: Array<(msg: Record<string, unknown>) => void> = [];
    sock.on("data", (chunk: string) => {
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).replace(/^\xff/, "").trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          queue.shift()?.(JSON.parse(line) as Record<string, unknown>);
        } catch {
          /* ignore garbage */
        }
      }
    });
    const call = (execute: string, args?: Record<string, unknown>) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`guest agent ${execute} timed out`)), timeoutMs);
        queue.push((msg) => {
          clearTimeout(t);
          resolve(msg);
        });
        sock.write(`${JSON.stringify(args ? { execute, arguments: args } : { execute })}\n`);
      });
    const syncId = Math.floor(Math.random() * 1e9);
    const sync = await call("guest-sync", { id: syncId });
    if (sync.return !== syncId) throw new Error("guest agent sync mismatch");
    for (const c of commands) {
      const msg = await call(c);
      if (msg.error) {
        const e = msg.error as { desc?: string };
        throw new Error(`guest agent ${c}: ${e.desc ?? "error"}`);
      }
      results.push(msg.return);
    }
    return results;
  } finally {
    sock.destroy();
  }
}

/**
 * Run `fn` with the guest file systems frozen when the VM runs and its guest agent answers. Thaw always runs, also
 * when `fn` throws. Returns whether the snapshot was quiesced and why not.
 */
export async function withGuestFreeze<T>(
  vm: HostVmRecord,
  running: boolean,
  fn: () => Promise<T>,
): Promise<{ value: T; quiesced: boolean; quiesce_note?: string }> {
  const sockPath = running ? nativeSnapshotDeps.qgaSocketFor(vm) : null;
  if (!running) return { value: await fn(), quiesced: false, quiesce_note: "VM powered off (disk is already consistent)" };
  if (!sockPath) return { value: await fn(), quiesced: false, quiesce_note: "no guest agent channel; crash-consistent" };
  try {
    await qgaExecute(sockPath, ["guest-fsfreeze-freeze"], 60_000);
  } catch (err) {
    const note = err instanceof Error ? err.message : String(err);
    return { value: await fn(), quiesced: false, quiesce_note: `fs-freeze failed (${note}); crash-consistent` };
  }
  try {
    return { value: await fn(), quiesced: true };
  } finally {
    await qgaExecute(sockPath, ["guest-fsfreeze-thaw"], 30_000).catch(() => undefined);
  }
}

export interface NativeSnapshotResult {
  ok: true;
  vm_id: string;
  snapshot: string;
  op: "create" | "revert" | "delete";
  backend: "rbd" | "zfs" | "lvm";
  live: boolean;
  quiesced: boolean;
  quiesce_note?: string;
  protected?: boolean;
  external_id?: string;
  restore_power_state?: "poweredOff";
  commands: string[][];
}

export async function nativeSnapshotIdentity(
  vm: HostVmRecord,
  name: string,
  run = nativeSnapshotDeps.run,
): Promise<string | undefined> {
  if (!SNAP_RE.test(name)) throw httpError(400, `invalid snapshot name ${name}`);
  const backend = diskBackend(vm.disk_path);
  if (backend.kind === "file") return undefined;
  if (backend.kind === "rbd") {
    const listing = await run(rbdBin(), ["snap", "ls", "--format", "json", backend.spec]);
    const matches = (JSON.parse(listing.stdout) as Array<{ name?: string; id?: number; timestamp?: string }>).filter((snap) => snap.name === name);
    const snap = matches[0];
    return matches.length === 1 && Number.isSafeInteger(snap?.id) ? JSON.stringify(["rbd", snap!.id, snap!.timestamp ?? null]) : undefined;
  }
  const result = backend.kind === "zvol"
    ? await run(zfsBin(), ["get", "-Hp", "-o", "value", "guid", `${backend.dataset}@${name}`])
    : await run(process.env.OPENSPHERE_LVS_BIN || "lvs", ["--noheadings", "-o", "lv_uuid", `${backend.vg}/${backend.lv}-${name}`]);
  const id = result.stdout.trim();
  return /^[A-Za-z0-9-]+$/.test(id) ? `${backend.kind}:${id}` : undefined;
}

/**
 * Storage-native snapshot operation, or null when the disk is a file (the caller keeps the qcow2 path).
 */
export async function nativeSnapshotOp(
  vm: HostVmRecord,
  op: "create" | "revert" | "delete",
  snapName: string,
  opts: { running: boolean; protect?: boolean; expectedIdentity?: string },
): Promise<NativeSnapshotResult | null> {
  if (op !== "delete" && vm.disks?.slice(1).some((disk) => !disk.readonly)) {
    throw httpError(409, "Snapshots of VMs with other writable disks are not supported.");
  }
  const backend = diskBackend(vm.disk_path);
  if (backend.kind === "file") return null;
  if (!SNAP_RE.test(snapName)) throw httpError(400, `invalid snapshot name ${snapName}`);
  if (op === "revert" && opts.running) {
    const label = backend.kind === "rbd" ? "Ceph RBD" : backend.kind === "zvol" ? "ZFS" : "LVM";
    throw httpError(409, `Power off ${vm.id} before reverting a ${label} snapshot`);
  }
  const commands: string[][] = [];
  const run = async (bin: string, args: string[]) => {
    commands.push([bin, ...args]);
    return nativeSnapshotDeps.run(bin, args);
  };

  let approvedIdentity: string | undefined;
  if (op === "revert" && opts.expectedIdentity !== undefined) {
    approvedIdentity = await nativeSnapshotIdentity(vm, snapName, run).catch(() => undefined);
    if (approvedIdentity !== opts.expectedIdentity) throw httpError(409, "The approved snapshot identity is missing or differs from the live snapshot.");
  }
  const createdSnapshot = async (frozen: { quiesced: boolean; quiesce_note?: string }) => {
    const external_id = await nativeSnapshotIdentity(vm, snapName, run);
    if (!external_id) throw new Error("Created storage snapshot identity could not be read.");
    return { external_id, restore_power_state: "poweredOff" as const, quiesced: frozen.quiesced, ...(frozen.quiesce_note ? { quiesce_note: frozen.quiesce_note } : {}) };
  };

  if (backend.kind === "rbd") {
    const target = `${backend.spec}@${snapName}`;
    if (op === "create") {
      const frozen = await withGuestFreeze(vm, opts.running, () => run(rbdBin(), ["snap", "create", target]));
      if (opts.protect) await run(rbdBin(), ["snap", "protect", target]);
      return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "rbd", live: opts.running, ...(await createdSnapshot(frozen)), protected: Boolean(opts.protect), commands };
    }
    if (op === "revert") {
      await run(rbdBin(), ["snap", "rollback", "--no-progress", target]);
      return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "rbd", live: false, quiesced: false, external_id: approvedIdentity, commands };
    }
    const listing = await run(rbdBin(), ["snap", "ls", "--format", "json", backend.spec]);
    let isProtected = false;
    try {
      const snaps = JSON.parse(listing.stdout || "[]") as Array<{ name?: string; protected?: string | boolean }>;
      const hit = snaps.find((s) => s.name === snapName);
      isProtected = hit?.protected === true || hit?.protected === "true";
    } catch {
      isProtected = false;
    }
    // unprotect fails (and stops us) while clones still depend on the snapshot: that is the desired guard.
    if (isProtected) await run(rbdBin(), ["snap", "unprotect", target]);
    await run(rbdBin(), ["snap", "rm", "--no-progress", target]);
    return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "rbd", live: opts.running, quiesced: false, commands };
  }

  if (backend.kind === "lvm") {
    const snapLv = `${backend.lv}-${snapName}`;
    const origin = `${backend.vg}/${backend.lv}`;
    const snapPath = `${backend.vg}/${snapLv}`;
    if (op === "create") {
      const frozen = await withGuestFreeze(vm, opts.running, () => run(lvcreateBin(), ["-s", "-L", "4G", "-n", snapLv, origin]));
      return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "lvm", live: opts.running, ...(await createdSnapshot(frozen)), commands };
    }
    if (op === "revert") {
      await run(lvconvertBin(), ["--merge", snapPath]);
      return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "lvm", live: false, quiesced: false, external_id: approvedIdentity, commands };
    }
    await run(lvremoveBin(), ["-f", snapPath]);
    return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "lvm", live: opts.running, quiesced: false, commands };
  }

  const target = `${backend.dataset}@${snapName}`;
  if (op === "create") {
    const frozen = await withGuestFreeze(vm, opts.running, () => run(zfsBin(), ["snapshot", target]));
    return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "zfs", live: opts.running, ...(await createdSnapshot(frozen)), commands };
  }
  if (op === "revert") {
    await run(zfsBin(), ["rollback", target]);
    return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "zfs", live: false, quiesced: false, external_id: approvedIdentity, commands };
  }
  await run(zfsBin(), ["destroy", target]);
  return { ok: true, vm_id: vm.id, snapshot: snapName, op, backend: "zfs", live: opts.running, quiesced: false, commands };
}
