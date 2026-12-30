/**
 * Virtual-disk file grouping for the day-2 hygiene scanner. Pure (no I/O); used by hostd and by the control plane.
 *
 * A "disk unit" is everything that belongs to one virtual disk: a VMDK descriptor with its extents (-flat, -delta,
 * -sesparse, -sNNN, -fNNN, -rdm, -rdmp), its change-tracking file (-ctk) and its snapshot chain (-000001.vmdk and that
 * delta's own extents), or a single qcow2/raw image. A unit counts as in use when ANY of its files is referenced by a VM.
 * So a referenced snapshot delta keeps its base disk and companions off the orphan list, and the reverse holds too.
 */

export interface DiskFileEntry {
  /** Full path as the datastore reports it: "[ds1] vm/vm.vmdk" (vSphere) or an absolute path (hostd). */
  path: string;
  /** Folder relative to the datastore root, "/"-separated ("" for the root). */
  folder: string;
  /** File name only. */
  name: string;
  size_bytes: number | null;
  modified: string | null;
}

export type DiskFileRole = "descriptor" | "extent" | "ctk" | "image";

export interface DiskFileClass {
  role: DiskFileRole;
  /** The descriptor this file belongs to ("vm-000001.vmdk" for "vm-000001-delta.vmdk"). */
  owner: string;
  /** The base disk of the chain ("vm.vmdk" for every file of vm.vmdk's snapshot chain). */
  chain_root: string;
  /** True for files of a snapshot delta (-NNNNNN). */
  snapshot: boolean;
  format: "vmdk" | "qcow2" | "raw";
}

export interface DiskUnit {
  folder: string;
  /** chain_root file name, e.g. "vm.vmdk" or "data.qcow2". */
  root_name: string;
  /** chain_root path in the same notation as the entries (may not exist when only companions remain). */
  root_path: string;
  format: "vmdk" | "qcow2" | "raw";
  files: DiskFileEntry[];
  size_bytes: number;
  /** Latest modification time across the unit's files (ISO), or null when unknown. */
  modified: string | null;
  snapshot_chain: boolean;
}

const EXTENT_RE = /^(.+)-(flat|delta|sesparse|rdm|rdmp|s\d{3}|f\d{3})\.vmdk$/i;
const CTK_RE = /^(.+)-ctk\.vmdk$/i;
const SNAPSHOT_RE = /^(.+)-(\d{6})\.vmdk$/i;

/** Classify a datastore file name; null when it is not a virtual-disk file. */
export function classifyDiskFile(name: string): DiskFileClass | null {
  const lower = name.toLowerCase();
  if (lower.endsWith(".qcow2")) return { role: "image", owner: name, chain_root: name, snapshot: false, format: "qcow2" };
  if (lower.endsWith(".raw") || lower.endsWith(".img")) return { role: "image", owner: name, chain_root: name, snapshot: false, format: "raw" };
  if (!lower.endsWith(".vmdk")) return null;
  let role: DiskFileRole = "descriptor";
  let owner = name;
  const ctk = CTK_RE.exec(name);
  const extent = ctk ? null : EXTENT_RE.exec(name);
  if (ctk) {
    role = "ctk";
    owner = `${ctk[1]}.vmdk`;
  } else if (extent) {
    role = "extent";
    owner = `${extent[1]}.vmdk`;
  }
  const snap = SNAPSHOT_RE.exec(owner);
  return { role, owner, chain_root: snap ? `${snap[1]}.vmdk` : owner, snapshot: Boolean(snap), format: "vmdk" };
}

function replaceName(entry: DiskFileEntry, name: string): string {
  return entry.path.endsWith(entry.name) ? entry.path.slice(0, entry.path.length - entry.name.length) + name : name;
}

/** Group disk files into units (folder + chain root). Non-disk files are ignored. */
export function groupDiskUnits(entries: readonly DiskFileEntry[]): DiskUnit[] {
  const units = new Map<string, DiskUnit>();
  for (const entry of entries) {
    const cls = classifyDiskFile(entry.name);
    if (!cls) continue;
    const key = `${entry.folder.toLowerCase()}\u0000${cls.chain_root.toLowerCase()}`;
    let unit = units.get(key);
    if (!unit) {
      unit = { folder: entry.folder, root_name: cls.chain_root, root_path: replaceName(entry, cls.chain_root), format: cls.format, files: [], size_bytes: 0, modified: null, snapshot_chain: false };
      units.set(key, unit);
    }
    unit.files.push(entry);
    unit.size_bytes += Math.max(0, Number(entry.size_bytes ?? 0));
    if (cls.snapshot) unit.snapshot_chain = true;
    if (entry.modified && (!unit.modified || Date.parse(entry.modified) > Date.parse(unit.modified))) unit.modified = entry.modified;
  }
  return [...units.values()];
}

export interface OrphanUnitOptions {
  /** Epoch ms used for the minimum-age check. */
  now: number;
  /** Units with any file modified more recently than this are skipped (being created or copied). */
  minAgeMs: number;
  /** Extra folders to leave alone (e.g. folders of VMs whose disk layout could not be read). Lower-case compare. */
  excludeFolders?: ReadonlySet<string>;
}

/**
 * Units on the datastore that no VM references. Never reported: hidden or system folders (".snapshot", ".sdd.sf",
 * ".opensphere-hosts", ...), template folders (any folder holding a .vmtx), excluded folders, and units modified
 * within `minAgeMs` or with an unknown modification time.
 */
export function findOrphanUnits(
  entries: readonly DiskFileEntry[],
  isReferenced: (path: string) => boolean,
  opts: OrphanUnitOptions,
): DiskUnit[] {
  const templateFolders = new Set(entries.filter((e) => e.name.toLowerCase().endsWith(".vmtx")).map((e) => e.folder.toLowerCase()));
  const excluded = opts.excludeFolders ?? new Set<string>();
  const out: DiskUnit[] = [];
  for (const unit of groupDiskUnits(entries)) {
    const folder = unit.folder.toLowerCase();
    if (folder.split("/").some((seg) => seg.startsWith("."))) continue;
    if (templateFolders.has(folder) || excluded.has(folder)) continue;
    if (unit.files.some((f) => isReferenced(f.path)) || isReferenced(unit.root_path)) continue;
    const modified = unit.modified ? Date.parse(unit.modified) : NaN;
    if (!Number.isFinite(modified) || opts.now - modified < opts.minAgeMs) continue;
    out.push(unit);
  }
  return out.sort((a, b) => a.root_path.localeCompare(b.root_path));
}
