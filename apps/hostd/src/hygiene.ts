/**
 * hostd day-2 hygiene: disk files on this host's datastores that no VM record references, and the age and size of
 * the VMs' internal qcow2 snapshots. The control plane turns these into `orphan_disk` and `snapshot_sprawl` findings.
 *
 * Routes (owned by the hygiene feature), wired once in `createHostdApp`:
 *   GET  /host/v1/hygiene/orphan-disks?min_age_minutes=N
 *   GET  /host/v1/hygiene/snapshots
 *   GET  /host/v1/hygiene/referenced          (files this host's VMs use, for cross-host checks on shared datastores)
 *   POST /host/v1/hygiene/orphan-disks/reap   {datastore, path, size_bytes, modified, dry_run?}
 *
 * Nothing here runs an external program. qcow2 headers and VMDK descriptors are read directly (bounded reads), so
 * backing chains are known without qemu-img. Reap recomputes the orphan list and refuses (409) unless the file is
 * still an unreferenced orphan with the size and mtime the caller saw.
 */
import fs from "node:fs";
import path from "node:path";
import type { HostdRouteContext, HostdRouteHandler } from "./route-context.js";
import type { HostVmRecord } from "./index.js";
import { findOrphanUnits, type DiskFileEntry } from "./disk-units.js";

export interface HostdOrphanDisk {
  datastore: string;
  path: string;
  size_bytes: number;
  modified: string;
  /** Every file of the disk unit (descriptor + extents + snapshot chain), absolute paths. */
  files?: Array<{ path: string; size_bytes: number }>;
  /** The same files relative to the datastore root ("/"-separated), for checks against hosts that mount it elsewhere. */
  rel_files?: string[];
  format?: "vmdk" | "qcow2" | "raw";
  /** True for configured datastores (may be shared with other hosts); false for this host's private disk dir. */
  shared_datastore?: boolean;
}

export interface Qcow2Snapshot {
  id: string;
  name: string;
  created_at: string;
  date_nsec: number;
  vm_state_bytes: number;
}

export interface Qcow2Info {
  backing_file: string | null;
  virtual_size: number;
  snapshots: Qcow2Snapshot[];
}

const QCOW2_MAGIC = 0x514649fb;
const MAX_SNAPSHOTS = 1024;
const MAX_SNAPSHOT_TABLE = 4 * 1024 * 1024;
const MAX_WALK_ENTRIES = 20_000;
const MAX_WALK_DEPTH = 4;

function readAt(fd: number, offset: number, length: number): Buffer {
  const buf = Buffer.alloc(length);
  const n = fs.readSync(fd, buf, 0, length, offset);
  return n === length ? buf : buf.subarray(0, n);
}

/** Parse a qcow2 header (backing file + internal snapshot table). Null when the file is not qcow2. */
export function readQcow2Info(file: string): Qcow2Info | null {
  let fd: number;
  try {
    fd = fs.openSync(file, "r");
  } catch {
    return null;
  }
  try {
    const h = readAt(fd, 0, 104);
    if (h.length < 72 || h.readUInt32BE(0) !== QCOW2_MAGIC) return null;
    const backingOffset = Number(h.readBigUInt64BE(8));
    const backingSize = h.readUInt32BE(16);
    const virtualSize = Number(h.readBigUInt64BE(24));
    const nbSnapshots = Math.min(h.readUInt32BE(60), MAX_SNAPSHOTS);
    const snapshotsOffset = Number(h.readBigUInt64BE(64));
    let backing: string | null = null;
    if (backingOffset > 0 && backingSize > 0 && backingSize <= 1023) {
      backing = readAt(fd, backingOffset, backingSize).toString("utf-8") || null;
    }
    const snapshots: Qcow2Snapshot[] = [];
    if (nbSnapshots > 0 && snapshotsOffset > 0) {
      const table = readAt(fd, snapshotsOffset, MAX_SNAPSHOT_TABLE);
      let off = 0;
      for (let i = 0; i < nbSnapshots && off + 40 <= table.length; i++) {
        const idLen = table.readUInt16BE(off + 12);
        const nameLen = table.readUInt16BE(off + 14);
        const dateSec = table.readUInt32BE(off + 16);
        const vmState32 = table.readUInt32BE(off + 32);
        const extraLen = table.readUInt32BE(off + 36);
        const extraStart = off + 40;
        const vmStateLarge = extraLen >= 8 && extraStart + 8 <= table.length ? Number(table.readBigUInt64BE(extraStart)) : 0;
        const idStart = extraStart + extraLen;
        const nameStart = idStart + idLen;
        const end = nameStart + nameLen;
        if (end > table.length) break;
        snapshots.push({
          id: table.subarray(idStart, nameStart).toString("utf-8"),
          name: table.subarray(nameStart, end).toString("utf-8"),
          created_at: new Date(dateSec * 1000).toISOString(),
          date_nsec: table.readUInt32BE(off + 20),
          vm_state_bytes: Math.max(vmState32, vmStateLarge),
        });
        off = end + ((8 - (end % 8)) % 8);
      }
    }
    return { backing_file: backing, virtual_size: virtualSize, snapshots };
  } finally {
    fs.closeSync(fd);
  }
}

/** Files a VMDK text descriptor points at (extents and the parent hint). Empty for non-descriptors. */
function readVmdkDescriptorRefs(file: string): string[] {
  let fd: number;
  try {
    fd = fs.openSync(file, "r");
  } catch {
    return [];
  }
  try {
    const text = readAt(fd, 0, 64 * 1024).toString("utf-8");
    if (!/^#\s*Disk DescriptorFile/m.test(text)) return [];
    const refs: string[] = [];
    for (const m of text.matchAll(/^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+\S+\s+"([^"]+)"/gm)) refs.push(m[1]!);
    const parent = /^\s*parentFileNameHint\s*=\s*"([^"]+)"/m.exec(text);
    if (parent) refs.push(parent[1]!);
    return refs;
  } finally {
    fs.closeSync(fd);
  }
}

function norm(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function realOrResolved(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

/** Every local file the VMs use: disks, their qcow2/VMDK backing chains (depth 16), base images and seed ISOs. */
export function referencedFiles(vms: Iterable<HostVmRecord>): Set<string> {
  const out = new Set<string>();
  const visit = (file: string, depth: number) => {
    if (!file || !path.isAbsolute(file) || depth > 16) return;
    const real = realOrResolved(file);
    const key = norm(real);
    if (out.has(key)) return;
    out.add(key);
    out.add(norm(file));
    const dir = path.dirname(real);
    const q = readQcow2Info(real);
    if (q?.backing_file) visit(path.isAbsolute(q.backing_file) ? q.backing_file : path.join(dir, q.backing_file), depth + 1);
    if (!q && real.toLowerCase().endsWith(".vmdk")) {
      for (const ref of readVmdkDescriptorRefs(real)) visit(path.isAbsolute(ref) ? ref : path.join(dir, ref), depth + 1);
    }
  };
  for (const vm of vms) {
    for (const f of [vm.disk_path, vm.base_image, vm.seed_iso]) if (typeof f === "string") visit(f, 0);
  }
  return out;
}

interface ScanRoot {
  datastore: string;
  root: string;
  shared: boolean;
}

function scanRoots(ctx: Pick<HostdRouteContext, "stateDir" | "datastores">): ScanRoot[] {
  const roots: ScanRoot[] = [{ datastore: "_local", root: path.join(ctx.stateDir, "disks"), shared: false }];
  for (const [name, root] of Object.entries(ctx.datastores)) {
    if (path.isAbsolute(root)) roots.push({ datastore: name, root, shared: true });
  }
  return roots;
}

function walkDiskFiles(root: string, skip: ReadonlySet<string>): DiskFileEntry[] {
  const out: DiskFileEntry[] = [];
  let seen = 0;
  const walk = (dir: string, rel: string, depth: number) => {
    if (depth > MAX_WALK_DEPTH || seen > MAX_WALK_ENTRIES) return;
    let items: fs.Dirent[];
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const item of items) {
      if (++seen > MAX_WALK_ENTRIES) return;
      const full = path.join(dir, item.name);
      if (item.isSymbolicLink()) continue;
      if (item.isDirectory()) {
        if (item.name.startsWith(".") || skip.has(norm(full))) continue;
        walk(full, rel ? `${rel}/${item.name}` : item.name, depth + 1);
      } else if (item.isFile()) {
        let st: fs.Stats;
        try {
          st = fs.statSync(full);
        } catch {
          continue;
        }
        out.push({ path: full, folder: rel, name: item.name, size_bytes: st.size, modified: st.mtime.toISOString() });
      }
    }
  };
  walk(root, "", 0);
  return out;
}

/** The orphan disk units on this host's file datastores. Never includes anything a VM record references. */
export function findHostdOrphanDisks(
  ctx: Pick<HostdRouteContext, "stateDir" | "datastores" | "vms">,
  minAgeMs: number,
  now = Date.now(),
): HostdOrphanDisk[] {
  const referenced = referencedFiles(ctx.vms.values());
  const internal = new Set([path.join(ctx.stateDir, "images"), path.join(ctx.stateDir, "replicas"), path.join(ctx.stateDir, "nvram"), path.join(ctx.stateDir, "run")].map(norm));
  const out: HostdOrphanDisk[] = [];
  for (const r of scanRoots(ctx)) {
    if (!fs.existsSync(r.root)) continue;
    const entries = walkDiskFiles(r.root, internal);
    const isRef = (p: string) => referenced.has(norm(p)) || referenced.has(norm(realOrResolved(p)));
    for (const unit of findOrphanUnits(entries, isRef, { now, minAgeMs })) {
      out.push({
        datastore: r.datastore,
        path: unit.root_path,
        size_bytes: unit.size_bytes,
        modified: unit.modified ?? new Date(0).toISOString(),
        files: unit.files.map((f) => ({ path: f.path, size_bytes: Number(f.size_bytes ?? 0) })),
        rel_files: unit.files.map((f) => (f.folder ? `${f.folder}/${f.name}` : f.name)),
        format: unit.format,
        shared_datastore: r.shared,
      });
    }
  }
  return out;
}

function httpError(status: number, message: string): Error {
  return Object.assign(new Error(message), { status });
}

function clampInt(raw: string | null, def: number, min: number, max: number): number {
  if (raw === null || raw === "") return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) throw httpError(400, `value must be an integer from ${min} to ${max}`);
  return n;
}

export const handleHygieneRoute: HostdRouteHandler = async (ctx) => {
  if (!ctx.pathname.startsWith("/host/v1/hygiene/")) return false;
  if (ctx.pathname === "/host/v1/hygiene/orphan-disks" && ctx.method === "GET") {
    const minAge = clampInt(ctx.url.searchParams.get("min_age_minutes"), 60, 0, 10_080);
    ctx.sendJson(200, { host_id: ctx.hostId, min_age_minutes: minAge, items: findHostdOrphanDisks(ctx, minAge * 60_000) });
    return true;
  }
  if (ctx.pathname === "/host/v1/hygiene/referenced" && ctx.method === "GET") {
    // what this host's VMs use, per datastore-relative path too, so the control plane can check shared datastores
    const files = [...referencedFiles(ctx.vms.values())];
    const byDatastore: Record<string, string[]> = {};
    for (const r of scanRoots(ctx)) {
      const root = norm(r.root);
      const rel = files.filter((f) => f.startsWith(root + path.sep)).map((f) => f.slice(root.length + 1).split(path.sep).join("/"));
      if (rel.length) byDatastore[r.datastore] = rel;
    }
    ctx.sendJson(200, { host_id: ctx.hostId, files, by_datastore: byDatastore });
    return true;
  }
  if (ctx.pathname === "/host/v1/hygiene/snapshots" && ctx.method === "GET") {
    const perVm = await Promise.all(
      [...ctx.vms.values()].map(async (vm) => {
        if (!vm.disk_path || !path.isAbsolute(vm.disk_path)) return [];
        const info = readQcow2Info(vm.disk_path);
        if (!info) return [];
        const diskBytes = await fs.promises.stat(vm.disk_path).then((st) => st.size, () => 0);
        return info.snapshots.map((snap) => ({ vm_id: vm.id, vm_name: vm.name, disk_path: vm.disk_path, snapshot: snap.name, snapshot_id: snap.id, created_at: snap.created_at, vm_state_bytes: snap.vm_state_bytes, disk_file_bytes: diskBytes }));
      }),
    );
    const items = perVm.flat();
    ctx.sendJson(200, { host_id: ctx.hostId, items });
    return true;
  }
  if (ctx.pathname === "/host/v1/hygiene/orphan-disks/reap" && ctx.method === "POST") {
    const body = await ctx.readJsonBody();
    const datastore = typeof body.datastore === "string" ? body.datastore : "";
    const target = typeof body.path === "string" ? body.path : "";
    if (!datastore || !target || !path.isAbsolute(target)) throw httpError(400, "datastore and an absolute path are required");
    const candidate = findHostdOrphanDisks(ctx, 0).find((c) => c.datastore === datastore && norm(c.path) === norm(target));
    if (!candidate) throw httpError(409, "not an unreferenced orphan disk on this host (it may be in use or already gone)");
    if (Number(body.size_bytes) !== candidate.size_bytes || String(body.modified ?? "") !== candidate.modified) {
      throw httpError(409, "the disk changed since it was scanned; rescan before reaping");
    }
    const files = (candidate.files ?? []).map((f) => f.path);
    if (body.dry_run === true) {
      ctx.sendJson(200, { dry_run: true, datastore, path: candidate.path, would_delete: files, size_bytes: candidate.size_bytes });
      return true;
    }
    await Promise.all(files.map((f) => fs.promises.rm(f, { force: true })));
    const deleted = files;
    ctx.sendJson(200, { dry_run: false, datastore, path: candidate.path, deleted, freed_bytes: candidate.size_bytes });
    return true;
  }
  return false;
};
