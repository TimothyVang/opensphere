/**
 * OpenSphere host ZFS storage — clean-room MIT.
 *
 * ZFS datastores (`OPENSPHERE_HOSTD_DATASTORES=name=zfs:<pool>/<dataset>`) hold VM disks as sparse zvols
 * (/dev/zvol/<pool>/<dataset>/<vm>), which QEMU opens raw. Asynchronous replication is snapshot based, like
 * vSphere Replication: every interval the source takes `<zvol>@os-repl-<ms>` and streams `zfs send` (full the
 * first time, then incremental from the previous snapshot) to the target hostd, which feeds it to `zfs recv -F`.
 * The RPO is the interval. Only the last two replication snapshots are kept on either side.
 * All commands run through execFile/spawn with argument arrays (no shell); names come from validated input.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { promisify } from "node:util";
import type { Readable } from "node:stream";

const execFileAsync = promisify(execFile);
export const ZFS_BIN = process.env.OPENSPHERE_ZFS_BIN || "zfs";
export const ZPOOL_BIN = process.env.OPENSPHERE_ZPOOL_BIN || "zpool";
const UDEVADM_BIN = process.env.OPENSPHERE_UDEVADM_BIN || "udevadm";

const DATASET_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(\/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,7}$/;
const SNAP_PREFIX = "os-repl-";
const SNAP_RE = /^os-repl-[A-Za-z0-9._-]{1,64}$/;

export function isZfsDatastore(root: string | null | undefined): boolean {
  return typeof root === "string" && root.startsWith("zfs:");
}
/** `zfs:<pool>/<dataset>` -> dataset (validated). */
export function zfsDataset(root: string): string {
  const ds = root.slice(4);
  if (!DATASET_RE.test(ds)) throw new Error(`invalid ZFS dataset ${ds}`);
  return ds;
}
export function isZvolPath(p: string | null | undefined): boolean {
  return typeof p === "string" && p.startsWith("/dev/zvol/");
}
/** /dev/zvol/<pool>/<ds>/<vm> -> <pool>/<ds>/<vm> */
export function zvolDataset(p: string): string {
  const ds = p.slice("/dev/zvol/".length);
  if (!DATASET_RE.test(ds)) throw new Error(`invalid zvol path ${p}`);
  return ds;
}

async function zfs(args: string[], timeoutMs = 60_000) {
  return (await execFileAsync(ZFS_BIN, args, { timeout: timeoutMs, maxBuffer: 8 << 20 })).stdout;
}

/** Create a sparse zvol (and its parent datasets) and wait for udev to publish the device node. */
export async function createZvol(dataset: string, sizeGb: number, exists: (p: string) => boolean): Promise<string> {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid zvol ${dataset}`);
  const dev = `/dev/zvol/${dataset}`;
  if (exists(dev)) return dev;
  // `create -p` succeeds silently when the zvol already exists, and then no udev "add" event will ever come.
  await zfs(["create", "-p", "-s", "-V", `${sizeGb}G`, "-o", "volmode=dev", dataset]);
  for (let i = 0; i < 100 && !exists(dev); i++) await new Promise((r) => setTimeout(r, 100));
  if (!exists(dev)) {
    // The zvol is there but its /dev/zvol link is not (removed out from under udev): ask udev to re-add the
    // zd block devices and wait for it, instead of failing on a link that would otherwise never come back.
    await execFileAsync(UDEVADM_BIN, ["trigger", "--action=add", "--subsystem-match=block", "--sysname-match=zd*"], { timeout: 30_000 }).catch(() => undefined);
    await execFileAsync(UDEVADM_BIN, ["settle", "--timeout=30"], { timeout: 35_000 }).catch(() => undefined);
  }
  if (!exists(dev)) throw new Error(`zvol ${dataset} created but ${dev} did not appear`);
  return dev;
}

/** Destroy a VM's zvol with its snapshots. The /dev/zvol link is udev's: never unlink it by hand. */
export async function destroyZvol(dataset: string): Promise<void> {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid zvol ${dataset}`);
  const destroy = () =>
    zfs(["destroy", "-r", dataset]).then(
      () => null,
      (e: unknown) => (e instanceof Error && /does not exist/.test(e.message) ? null : e),
    );
  const first = await destroy();
  if (!first) return;
  // right after create or close, udev may still be probing the device ("dataset is busy"): let it finish, retry once
  if (!(first instanceof Error) || !/busy/.test(first.message)) throw first;
  await execFileAsync(UDEVADM_BIN, ["settle", "--timeout=30"], { timeout: 35_000 }).catch(() => undefined);
  const second = await destroy();
  if (second) throw second;
}

export async function snapshot(dataset: string): Promise<string> {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid dataset ${dataset}`);
  const snap = `${SNAP_PREFIX}${Date.now()}`;
  await zfs(["snapshot", `${dataset}@${snap}`]);
  return snap;
}

/** Replication snapshots of a dataset, oldest first. */
export async function replicationSnapshots(dataset: string): Promise<string[]> {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid dataset ${dataset}`);
  const out = await zfs(["list", "-H", "-t", "snapshot", "-o", "name", "-s", "creation", "-d", "1", dataset]).catch(() => "");
  return out
    .split("\n")
    .map((l) => l.trim().split("@")[1])
    .filter((s): s is string => !!s && SNAP_RE.test(s));
}

/** Keep only the given replication snapshots (others are destroyed). */
export async function pruneSnapshots(dataset: string, keep: string[]) {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid dataset ${dataset}`);
  for (const s of await replicationSnapshots(dataset)) {
    if (!keep.includes(s)) await zfs(["destroy", `${dataset}@${s}`]).catch(() => undefined);
  }
}


/** Return true if the ZFS dataset/zvol uses native ZFS encryption (requires `-w` raw send stream). */
export async function isEncryptedDataset(dataset: string): Promise<boolean> {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid dataset ${dataset}`);
  const out = (await zfs(["get", "-H", "-o", "value", "encryption", dataset]).catch(() => "off")).trim().toLowerCase();
  return out !== "" && out !== "off" && out !== "-";
}
/** `zfs send [-i @from] dataset@snap` as a readable stream (raw stream: works for any zvol). */
export function sendStream(
  dataset: string,
  snap: string,
  from?: string | null,
  opts: { compressed?: boolean; raw?: boolean } = {},
): { stream: Readable; child: ChildProcess; done: Promise<void> } {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid dataset ${dataset}`);
  if (!SNAP_RE.test(snap)) throw new Error(`invalid snapshot ${snap}`);
  if (from && !SNAP_RE.test(from)) throw new Error(`invalid base snapshot ${from}`);
  const args = [
    "send",
    ...(opts.raw ? ["-w"] : opts.compressed !== false ? ["-c"] : []),
    ...(from ? ["-i", `@${from}`] : []),
    `${dataset}@${snap}`,
  ];
  const child = spawn(ZFS_BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
  let err = "";
  child.stderr!.on("data", (d) => (err += d));
  const done = new Promise<void>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`zfs send failed (${code}): ${err.trim().slice(0, 300)}`))));
  });
  return { stream: child.stdout!, child, done };
}

/** Pipe a send stream into `zfs recv -F dataset` (creates or rolls the target forward). */
export async function receive(dataset: string, input: Readable): Promise<void> {
  if (!DATASET_RE.test(dataset)) throw new Error(`invalid dataset ${dataset}`);
  // zfs recv does not create missing parents (first replica into a fresh pool)
  const parent = dataset.split("/").slice(0, -1).join("/");
  if (parent.includes("/")) await zfs(["create", "-p", parent]).catch(() => undefined);
  return new Promise((resolve, reject) => {
    const child = spawn(ZFS_BIN, ["recv", "-F", "-o", "volmode=dev", dataset], { stdio: ["pipe", "ignore", "pipe"] });
    let err = "";
    child.stderr!.on("data", (d) => (err += d));
    child.on("error", reject);
    child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`zfs recv failed (${code}): ${err.trim().slice(0, 300)}`))));
    input.on("error", (e) => {
      child.kill("SIGKILL");
      reject(e);
    });
    input.pipe(child.stdin!);
  });
}

/** Import the pools of the configured ZFS datastores if they are not imported (live hosts lose the cachefile). */
export async function importPools(datastoreRoots: string[]): Promise<string[]> {
  const imported: string[] = [];
  for (const root of datastoreRoots.filter(isZfsDatastore)) {
    const pool = zfsDataset(root).split("/")[0];
    const present = await execFileAsync(ZPOOL_BIN, ["list", "-H", "-o", "name", pool], { timeout: 15_000 }).then(() => true).catch(() => false);
    if (!present) {
      const ok = await execFileAsync(ZPOOL_BIN, ["import", "-N", pool], { timeout: 60_000 })
        .then(() => true)
        .catch(() => false);
      if (ok) imported.push(pool);
      else continue;
    }
    // Load encryption keys for encrypted root/child datasets after import (no-op if unencrypted or already loaded)
    await execFileAsync(ZFS_BIN, ["load-key", "-r", pool], { timeout: 30_000 }).catch(() => undefined);
  }
  return imported;
}

const POOL_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const DEV_RE = /^\/dev\/(disk\/by-[a-z]+\/[A-Za-z0-9:._-]+|[a-z]{2,4}[a-z0-9]{0,8}|nvme\d+n\d+)$/;

/**
 * Create a pool on whole disks. Refuses a device that has partitions, is mounted, or is part of an existing
 * filesystem / pool, so it cannot wipe a disk that is in use; `force` skips the "has a filesystem" check only.
 */
export type ZfsPoolLayout = "stripe" | "mirror" | "raidz1" | "raidz2" | "raidz3";

export interface CreateZfsPoolOptions {
  force?: boolean;
  layout?: ZfsPoolLayout;
  spares?: string[];
  log?: string[];
  cache?: string[];
  special?: string[];
  encryption?: { enabled: boolean; key_location?: string };
  ashift?: number;
}

/** Build validated `zpool create` argv supporting raidz1/2/3, spares, SLOG, L2ARC, special vdevs, and native AES-256-GCM encryption. */
export function buildZpoolCreateArgs(name: string, devices: string[], opts: CreateZfsPoolOptions = {}): string[] {
  if (!POOL_RE.test(name)) throw new Error("invalid pool name");
  if (!Array.isArray(devices) || devices.length === 0 || devices.length > 32) throw new Error("devices: 1..32 whole-disk paths");
  const layout: ZfsPoolLayout = opts.layout ?? "stripe";
  if (!["stripe", "mirror", "raidz1", "raidz2", "raidz3"].includes(layout)) throw new Error(`unsupported layout ${layout}`);
  if (layout === "mirror" && devices.length < 2) throw new Error("mirror requires at least 2 devices");
  if (layout === "raidz1" && devices.length < 3) throw new Error("raidz1 requires at least 3 devices");
  if (layout === "raidz2" && devices.length < 4) throw new Error("raidz2 requires at least 4 devices");
  if (layout === "raidz3" && devices.length < 5) throw new Error("raidz3 requires at least 5 devices");
  const allDevs = [...devices, ...(opts.spares || []), ...(opts.log || []), ...(opts.cache || []), ...(opts.special || [])];
  for (const d of allDevs) {
    if (!DEV_RE.test(d)) throw new Error(`invalid device ${d}`);
  }
  const ashift = opts.ashift && opts.ashift >= 9 && opts.ashift <= 16 ? Math.floor(opts.ashift) : 12;
  const args = ["create", "-f", "-o", `ashift=${ashift}`, "-O", "compression=lz4", "-O", "atime=off"];
  if (opts.encryption?.enabled) {
    const keyLoc = opts.encryption.key_location || `file:///etc/opensphere/zfs-${name}.key`;
    if (!/^(file:\/\/\/[A-Za-z0-9._/-]+|prompt)$/.test(keyLoc)) throw new Error("invalid ZFS keylocation");
    args.push("-O", "encryption=aes-256-gcm", "-O", "keyformat=raw", "-O", `keylocation=${keyLoc}`);
  }
  args.push(name);
  if (layout !== "stripe") args.push(layout);
  args.push(...devices);
  if (opts.log?.length) args.push("log", ...(opts.log.length >= 2 ? ["mirror"] : []), ...opts.log);
  if (opts.cache?.length) args.push("cache", ...opts.cache);
  if (opts.special?.length) args.push("special", ...(opts.special.length >= 2 ? ["mirror"] : []), ...opts.special);
  if (opts.spares?.length) args.push("spare", ...opts.spares);
  return args;
}

/** Auto-create a 0600 32-byte raw ZFS encryption keyfile when key_location is `file:///...` and missing. */
export function ensureZfsKeyfile(keyLocation: string): string | null {
  if (!keyLocation.startsWith("file:///")) return null;
  let keyPath = keyLocation.slice("file://".length);
  if (process.platform === "win32" && /^\/[A-Za-z]:\//.test(keyPath)) keyPath = keyPath.slice(1);
  if (keyPath.split(/[\\/]/).includes("..")) throw new Error("invalid ZFS keyfile path");
  if (!fs.existsSync(keyPath)) {
    fs.mkdirSync(path.dirname(keyPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(keyPath, crypto.randomBytes(32), { mode: 0o600 });
    try {
      fs.chmodSync(keyPath, 0o600);
    } catch {
      // non-POSIX filesystem
    }
  }
  return keyPath;
}

export async function createPool(name: string, devices: string[], opts: CreateZfsPoolOptions = {}) {
  const args = buildZpoolCreateArgs(name, devices, opts);
  const allDevs = [...devices, ...(opts.spares || []), ...(opts.log || []), ...(opts.cache || []), ...(opts.special || [])];
  for (const d of allDevs) {
    const info = JSON.parse((await execFileAsync("lsblk", ["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT", d], { timeout: 15_000 })).stdout) as {
      blockdevices: Array<{ type: string; fstype: string | null; mountpoint: string | null; children?: unknown[] }>;
    };
    const b = info.blockdevices[0];
    if (!b || b.type !== "disk") throw new Error(`${d} is not a whole disk`);
    if (b.children?.length) throw new Error(`${d} has partitions; refusing to use it`);
    if (b.mountpoint) throw new Error(`${d} is mounted at ${b.mountpoint}`);
    if (b.fstype && !opts.force) throw new Error(`${d} holds a ${b.fstype} signature; pass force=true to overwrite it`);
  }
  if (opts.encryption?.enabled) {
    const keyLoc = opts.encryption.key_location || `file:///etc/opensphere/zfs-${name}.key`;
    ensureZfsKeyfile(keyLoc);
  }
  await execFileAsync(ZPOOL_BIN, args, { timeout: 120_000 });
  const st = (await execFileAsync(ZPOOL_BIN, ["list", "-H", "-p", "-o", "name,size,free,health", name], { timeout: 15_000 })).stdout.trim().split("\t");
  return {
    name: st[0],
    size_bytes: Number(st[1]),
    free_bytes: Number(st[2]),
    health: st[3],
    devices,
    layout: opts.layout ?? "stripe",
    encrypted: !!opts.encryption?.enabled,
    spares: opts.spares ?? [],
    log: opts.log ?? [],
    cache: opts.cache ?? [],
  };
}

export async function scrubPool(name: string, stop = false) {
  if (!POOL_RE.test(name)) throw new Error("invalid pool name");
  await execFileAsync(ZPOOL_BIN, stop ? ["scrub", "-s", name] : ["scrub", name], { timeout: 30_000 });
  return { pool: name, action: stop ? "stopped" : "started" };
}

export async function poolHealthDetailed(name: string) {
  if (!POOL_RE.test(name)) throw new Error("invalid pool name");
  const statusOut = await execFileAsync(ZPOOL_BIN, ["status", "-p", name], { timeout: 15_000 }).then((r) => r.stdout).catch((e) => String(e));
  const state = /state:\s+(\S+)/.exec(statusOut)?.[1] ?? "UNKNOWN";
  const scan = /scan:\s+(.+)/.exec(statusOut)?.[1] ?? "none";
  const errors = /errors:\s+(.+)/.exec(statusOut)?.[1] ?? "unknown";
  return { pool: name, state, scan, errors, raw: statusOut };
}

export async function poolStatus() {
  const out = await execFileAsync(ZPOOL_BIN, ["list", "-H", "-p", "-o", "name,size,alloc,free,health"], { timeout: 15_000 }).then((r) => r.stdout).catch(() => "");
  return out
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const [name, size, alloc, free, health] = l.split("\t");
      return { name, size_bytes: Number(size), alloc_bytes: Number(alloc), free_bytes: Number(free), health };
    });
}
