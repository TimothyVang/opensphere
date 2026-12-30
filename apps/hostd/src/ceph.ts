/**
 * OpenSphere host Ceph deployment — clean-room MIT.
 *
 * Deploys a Ceph cluster across OpenSphere hosts with the distribution's packaged daemons and their systemd
 * units (no cephadm, no containers), the way an installed host keeps them across reboots:
 *   bootstrap  first host: fsid, ceph.conf, keyrings, monmap, `ceph-mon --mkfs`, ceph-mon@ + ceph-mgr@ units
 *   join       other hosts: ceph.conf + admin keyring (they become Ceph clients and can host OSDs)
 *   osd        `ceph-volume lvm create --bluestore --data <whole disk>` (refuses disks that are in use)
 *   pool       replicated RBD pool (size / min_size), `rbd pool init`
 * Commands run through execFile with argument arrays; every name and path is validated first.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const CEPH_DIR = process.env.OPENSPHERE_CEPH_DIR || "/etc/ceph";
const BOOTSTRAP_OSD_KEYRING = process.env.OPENSPHERE_CEPH_BOOTSTRAP_OSD_KEYRING || "/var/lib/ceph/bootstrap-osd/ceph.keyring";
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const CIDR4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/([0-9]|[12]\d|3[0-2])$/;
const NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;
const POOL_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DEV_RE = /^\/dev\/(disk\/by-[a-z]+\/[A-Za-z0-9:._-]+|[a-z]{2,4}[a-z0-9]{0,8}|nvme\d+n\d+)$/;

async function run(bin: string, args: string[], timeoutMs = 120_000) {
  try {
    return (await execFileAsync(bin, args, { timeout: timeoutMs, maxBuffer: 16 << 20 })).stdout;
  } catch (e) {
    const err = e as { stderr?: string; message: string };
    throw new Error(`${bin} ${args.slice(0, 3).join(" ")}: ${(err.stderr || err.message).trim().slice(0, 400)}`);
  }
}
const ceph = (args: string[], timeoutMs?: number) => run("ceph", args, timeoutMs);

/** Ceph daemon ids: the short hostname (lowercase, validated). */
export function cephId(hostname = os.hostname()): string {
  const id = hostname.toLowerCase().split(".")[0].replace(/[^a-z0-9-]/g, "-").slice(0, 32);
  if (!NAME_RE.test(id)) throw new Error(`cannot derive a Ceph daemon id from hostname ${hostname}`);
  return id;
}

/** Refuse anything but an unused whole disk (no partitions, not mounted, no filesystem/LVM signature unless forced). */
export async function assertUnusedDisk(dev: string, force = false) {
  if (!DEV_RE.test(dev)) throw new Error(`invalid device ${dev}`);
  const info = JSON.parse(await run("lsblk", ["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT", dev], 15_000)) as {
    blockdevices: Array<{ type: string; fstype: string | null; mountpoint: string | null; children?: unknown[] }>;
  };
  const b = info.blockdevices[0];
  if (!b || b.type !== "disk") throw new Error(`${dev} is not a whole disk`);
  if (b.children?.length) throw new Error(`${dev} has partitions; refusing to use it`);
  if (b.mountpoint) throw new Error(`${dev} is mounted at ${b.mountpoint}`);
  if (b.fstype && !force) throw new Error(`${dev} holds a ${b.fstype} signature; pass force=true to overwrite it`);
}

export function buildCephConf(opts: {
  fsid: string;
  monMembers: Array<{ id: string; ip: string }>;
  publicNetwork: string;
  clusterNetwork?: string;
  size: number;
  minSize: number;
  allowPoolSizeOne?: boolean;
}): string {
  const lines = [
    "[global]",
    `fsid = ${opts.fsid}`,
    `mon_initial_members = ${opts.monMembers.map((m) => m.id).join(", ")}`,
    `mon_host = ${opts.monMembers.map((m) => `[v2:${m.ip}:3300,v1:${m.ip}:6789]`).join(", ")}`,
    `public_network = ${opts.publicNetwork}`,
    ...(opts.clusterNetwork ? [`cluster_network = ${opts.clusterNetwork}`] : []),
    "auth_cluster_required = cephx",
    "auth_service_required = cephx",
    "auth_client_required = cephx",
    `osd_pool_default_size = ${opts.size}`,
    `osd_pool_default_min_size = ${opts.minSize}`,
  ];
  // NEVER allow pool size 1 on multi-node production clusters unless explicitly requested for single-node lab
  if (opts.allowPoolSizeOne === true) {
    lines.push("mon_allow_pool_size_one = true");
  }
  lines.push("");
  return lines.join("\n");
}

/** Append a newly added monitor's id and v2/v1 address to ceph.conf (idempotent). */
export function appendMonToCephConfContent(conf: string, monId: string, monIp: string): string {
  const addrEntry = `[v2:${monIp}:3300,v1:${monIp}:6789]`;
  const lines = conf.split(/\r?\n/);
  let sawMonHost = false;
  const out = lines.map((line) => {
    if (/^\s*mon_host\s*=/.test(line)) {
      sawMonHost = true;
      if (line.includes(monIp)) return line;
      return `${line.trimEnd()}, ${addrEntry}`;
    }
    if (/^\s*mon_initial_members\s*=/.test(line)) {
      const existing = line.split("=")[1]?.split(",").map((s) => s.trim()) ?? [];
      if (existing.includes(monId)) return line;
      return `${line.trimEnd()}, ${monId}`;
    }
    return line;
  });
  if (!sawMonHost) out.push(`mon_host = ${addrEntry}`);
  return out.join("\n");
}

function writeConf(
  fsid: string,
  monIp: string,
  monId: string,
  publicNetwork: string,
  size: number,
  minSize: number,
  allowPoolSizeOne = false,
  clusterNetwork?: string,
) {
  fs.mkdirSync(CEPH_DIR, { recursive: true });
  const conf = buildCephConf({
    fsid,
    monMembers: [{ id: monId, ip: monIp }],
    publicNetwork,
    clusterNetwork,
    size,
    minSize,
    allowPoolSizeOne,
  });
  fs.writeFileSync(path.join(CEPH_DIR, "ceph.conf"), conf, { mode: 0o644 });
  return conf;
}

/**
 * First host: a single-monitor cluster (mon + mgr on this host). Returns what joining hosts need.
 * Idempotent: an existing cluster on this host is reported, not re-created.
 */
export async function bootstrap(input: {
  mon_ip?: unknown;
  public_network?: unknown;
  cluster_network?: unknown;
  pool_size?: unknown;
  single_node_dev?: unknown;
}) {
  const monIp = String(input.mon_ip || "");
  const net = String(input.public_network || "");
  const clusterNet = input.cluster_network ? String(input.cluster_network) : undefined;
  if (!IPV4_RE.test(monIp)) throw new Error("mon_ip must be this host's IPv4 address on the storage network");
  if (!CIDR4_RE.test(net)) throw new Error("public_network must be an IPv4 CIDR");
  if (clusterNet && !CIDR4_RE.test(clusterNet)) throw new Error("cluster_network must be an IPv4 CIDR");
  const defaultSize = input.single_node_dev === true ? 1 : 3;
  const size = Math.max(1, Math.min(5, Math.floor(Number(input.pool_size ?? defaultSize)) || defaultSize));
  const minSize = size >= 3 ? 2 : Math.max(1, size - 1);
  const id = cephId();
  const monDir = `/var/lib/ceph/mon/ceph-${id}`;
  const adminKeyring = path.join(CEPH_DIR, "ceph.client.admin.keyring");
  if (fs.existsSync(path.join(monDir, "done"))) {
    return { created: false, ...(await joinInfo({ include_admin: true })) };
  }
  const fsid = crypto.randomUUID();
  writeConf(fsid, monIp, id, net, size, minSize, input.single_node_dev === true && size === 1, clusterNet);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "osceph-"));
  try {
    const monKeyring = path.join(tmp, "mon.keyring");
    await run("ceph-authtool", ["--create-keyring", monKeyring, "--gen-key", "-n", "mon.", "--cap", "mon", "allow *"]);
    await run("ceph-authtool", ["--create-keyring", adminKeyring, "--gen-key", "-n", "client.admin", "--cap", "mon", "allow *", "--cap", "osd", "allow *", "--cap", "mds", "allow *", "--cap", "mgr", "allow *"]);
    fs.chmodSync(adminKeyring, 0o600);
    await run("ceph-authtool", [monKeyring, "--import-keyring", adminKeyring]);
    const bootstrapOsd = path.join(tmp, "bootstrap-osd.keyring");
    await run("ceph-authtool", ["--create-keyring", bootstrapOsd, "--gen-key", "-n", "client.bootstrap-osd", "--cap", "mon", "profile bootstrap-osd", "--cap", "mgr", "allow r"]);
    await run("ceph-authtool", [monKeyring, "--import-keyring", bootstrapOsd]);
    fs.mkdirSync(path.dirname(BOOTSTRAP_OSD_KEYRING), { recursive: true });
    fs.copyFileSync(bootstrapOsd, BOOTSTRAP_OSD_KEYRING);
    fs.chmodSync(BOOTSTRAP_OSD_KEYRING, 0o600);
    await run("monmaptool", ["--create", "--addv", id, `[v2:${monIp}:3300,v1:${monIp}:6789]`, "--fsid", fsid, path.join(tmp, "monmap")]);
    fs.mkdirSync(monDir, { recursive: true });
    await run("ceph-mon", ["--mkfs", "-i", id, "--monmap", path.join(tmp, "monmap"), "--keyring", monKeyring]);
    fs.writeFileSync(path.join(monDir, "done"), "");
    await run("chown", ["-R", "ceph:ceph", monDir]);
    await run("systemctl", ["enable", "--now", `ceph-mon@${id}`]);
    for (let i = 0; i < 60; i++) {
      if (await ceph(["-s", "--connect-timeout", "5"], 15_000).then(() => true).catch(() => false)) break;
      await new Promise((r) => setTimeout(r, 1000));
    }
    const mgrDir = `/var/lib/ceph/mgr/ceph-${id}`;
    fs.mkdirSync(mgrDir, { recursive: true });
    await ceph(["auth", "get-or-create", `mgr.${id}`, "mon", "allow profile mgr", "osd", "allow *", "mds", "allow *", "-o", path.join(mgrDir, "keyring")]);
    await run("chown", ["-R", "ceph:ceph", mgrDir]);
    await run("systemctl", ["enable", "--now", `ceph-mgr@${id}`]);
    await ceph(["config", "set", "mon", "auth_allow_insecure_global_id_reclaim", "false"]).catch(() => undefined);
    await ceph(["mon", "enable-msgr2"]).catch(() => undefined);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  // Provision scoped client.opensphere-rbd keyring so compute/OSD joiners don't need client.admin
  const rbdKeyring = path.join(CEPH_DIR, "ceph.client.opensphere-rbd.keyring");
  await ceph(["auth", "get-or-create", "client.opensphere-rbd", "mon", "profile rbd", "osd", "profile rbd", "-o", rbdKeyring]).catch(() => undefined);
  if (fs.existsSync(rbdKeyring)) fs.chmodSync(rbdKeyring, 0o600);
  return { created: true, ...(await joinInfo()) };
}

/**
 * Return join material for cluster peers. By default returns scoped keyrings (`bootstrap-osd` + `opensphere-rbd`)
 * rather than leaking `client.admin`. Only mon/mgr promotion passes `include_admin: true`.
 */
export async function joinInfo(opts: { include_admin?: boolean } = {}) {
  const conf = fs.readFileSync(path.join(CEPH_DIR, "ceph.conf"), "utf-8");
  const fsid = /fsid = (\S+)/.exec(conf)?.[1] ?? null;
  const rbdPath = path.join(CEPH_DIR, "ceph.client.opensphere-rbd.keyring");
  const bootPath = BOOTSTRAP_OSD_KEYRING;
  const rbdKeyring = fs.existsSync(rbdPath) ? fs.readFileSync(rbdPath, "utf-8") : undefined;
  const bootstrapOsdKeyring = fs.existsSync(bootPath) ? fs.readFileSync(bootPath, "utf-8") : undefined;
  const adminPath = path.join(CEPH_DIR, "ceph.client.admin.keyring");
  const adminKeyring = opts.include_admin && fs.existsSync(adminPath) ? fs.readFileSync(adminPath, "utf-8") : undefined;
  return {
    fsid,
    conf,
    scoped: !opts.include_admin,
    ...(rbdKeyring ? { rbd_keyring: rbdKeyring } : {}),
    ...(bootstrapOsdKeyring ? { bootstrap_osd_keyring: bootstrapOsdKeyring } : {}),
    ...(adminKeyring ? { admin_keyring: adminKeyring } : {}),
  };
}

export function join(input: { conf?: unknown; admin_keyring?: unknown; rbd_keyring?: unknown; bootstrap_osd_keyring?: unknown }) {
  const conf = String(input.conf || "");
  const adminKeyring = input.admin_keyring ? String(input.admin_keyring) : "";
  const rbdKeyring = input.rbd_keyring ? String(input.rbd_keyring) : "";
  const bootKeyring = input.bootstrap_osd_keyring ? String(input.bootstrap_osd_keyring) : "";
  if (!/^\[global\][\s\S]*fsid = [0-9a-f-]{36}/.test(conf) || conf.length > 16_384) throw new Error("conf must be a ceph.conf with a [global] fsid");
  for (const rawLine of conf.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    if (/^\[(global|mon|mgr|osd|mds|client)(\.[A-Za-z0-9._-]+)?\]$/.test(line)) continue;
    const kv = /^([a-z][a-z0-9_]{0,63})\s*=\s*[^\r\n\0]+$/.exec(line);
    if (!kv || /(^|_)(hook|script|command)$/i.test(kv[1])) {
      throw new Error(`disallowed or malformed ceph.conf directive: ${line.slice(0, 64)}`);
    }
  }
  if (!adminKeyring && !rbdKeyring && !bootKeyring) {
    throw new Error("at least one keyring (rbd_keyring, bootstrap_osd_keyring, or admin_keyring) is required");
  }
  const assertKeyring = (k: string, entity: string) => {
    if (!new RegExp(`\\[${entity.replace(".", "\\.")}\\]\\s+key = [A-Za-z0-9+/=]+`).test(k) || k.length > 4096 || /[\0]/.test(k)) {
      throw new Error(`invalid ${entity} keyring`);
    }
  };
  fs.mkdirSync(CEPH_DIR, { recursive: true });
  fs.writeFileSync(path.join(CEPH_DIR, "ceph.conf"), conf, { mode: 0o644 });
  if (adminKeyring) {
    assertKeyring(adminKeyring, "client.admin");
    fs.writeFileSync(path.join(CEPH_DIR, "ceph.client.admin.keyring"), adminKeyring, { mode: 0o600 });
  }
  if (rbdKeyring) {
    assertKeyring(rbdKeyring, "client.opensphere-rbd");
    fs.writeFileSync(path.join(CEPH_DIR, "ceph.client.opensphere-rbd.keyring"), rbdKeyring, { mode: 0o600 });
  }
  if (bootKeyring) {
    assertKeyring(bootKeyring, "client.bootstrap-osd");
    fs.mkdirSync(path.dirname(BOOTSTRAP_OSD_KEYRING), { recursive: true });
    fs.writeFileSync(BOOTSTRAP_OSD_KEYRING, bootKeyring, { mode: 0o600 });
  }
  return { joined: true, scoped: !adminKeyring, fsid: /fsid = (\S+)/.exec(conf)?.[1] };
}

/** Promote this host to an additional Ceph Monitor (for 3-mon / 5-mon HA quorum). */
export async function addMon(input: { mon_ip?: unknown; mon_id?: unknown }) {
  const monIp = String(input.mon_ip || "");
  if (!IPV4_RE.test(monIp)) throw new Error("mon_ip must be a valid IPv4 address");
  const id = input.mon_id ? String(input.mon_id) : cephId();
  if (!NAME_RE.test(id)) throw new Error(`invalid mon_id ${id}`);
  const monDir = `/var/lib/ceph/mon/ceph-${id}`;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "osceph-mon-"));
  try {
    const monKeyring = path.join(tmp, "mon.keyring");
    const monMap = path.join(tmp, "monmap");
    await ceph(["auth", "get", "mon.", "-o", monKeyring]);
    // Register the new monitor in the cluster monmap BEFORE fetching monmap for --mkfs
    await ceph(["mon", "add", id, monIp]);
    await ceph(["mon", "getmap", "-o", monMap]);
    fs.mkdirSync(monDir, { recursive: true });
    await run("ceph-mon", ["--mkfs", "-i", id, "--monmap", monMap, "--keyring", monKeyring]);
    fs.writeFileSync(path.join(monDir, "done"), "");
    await run("chown", ["-R", "ceph:ceph", monDir]);
    const confPath = path.join(CEPH_DIR, "ceph.conf");
    if (fs.existsSync(confPath)) {
      const updatedConf = appendMonToCephConfContent(fs.readFileSync(confPath, "utf-8"), id, monIp);
      fs.writeFileSync(confPath, updatedConf, { mode: 0o644 });
    }
    await run("systemctl", ["enable", "--now", `ceph-mon@${id}`]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return { added: true, mon_id: id, mon_ip: monIp };
}

export async function removeMon(monId: string) {
  if (!NAME_RE.test(monId)) throw new Error(`invalid mon_id ${monId}`);
  await run("systemctl", ["disable", "--now", `ceph-mon@${monId}`]).catch(() => undefined);
  await ceph(["mon", "remove", monId]);
  return { removed: true, mon_id: monId };
}

/** Deploy a standby/active Ceph Manager daemon on this host for MGR HA. */
export async function addMgr(mgrId = cephId()) {
  if (!NAME_RE.test(mgrId)) throw new Error(`invalid mgr_id ${mgrId}`);
  const mgrDir = `/var/lib/ceph/mgr/ceph-${mgrId}`;
  fs.mkdirSync(mgrDir, { recursive: true });
  await ceph(["auth", "get-or-create", `mgr.${mgrId}`, "mon", "allow profile mgr", "osd", "allow *", "mds", "allow *", "-o", path.join(mgrDir, "keyring")]);
  await run("chown", ["-R", "ceph:ceph", mgrDir]);
  await run("systemctl", ["enable", "--now", `ceph-mgr@${mgrId}`]);
  return { added: true, mgr_id: mgrId };
}

/** One BlueStore OSD with optional --dmcrypt encryption, NVMe WAL/DB split, and CRUSH device class. */
export async function addOsd(input: {
  device?: unknown;
  force?: unknown;
  dmcrypt?: unknown;
  block_db?: unknown;
  block_wal?: unknown;
  crush_device_class?: unknown;
}) {
  const dev = String(input.device || "");
  await assertUnusedDisk(dev, input.force === true);
  const bootstrap = BOOTSTRAP_OSD_KEYRING;
  if (!fs.existsSync(bootstrap)) {
    fs.mkdirSync(path.dirname(bootstrap), { recursive: true });
    await ceph(["auth", "get", "client.bootstrap-osd", "-o", bootstrap]);
  }
  if (input.force === true) await run("wipefs", ["-a", dev]);
  const args = ["lvm", "create", "--bluestore", "--data", dev];
  if (input.dmcrypt === true) args.push("--dmcrypt");
  if (input.block_db) {
    const dbDev = String(input.block_db);
    if (!DEV_RE.test(dbDev)) throw new Error(`invalid block_db device ${dbDev}`);
    args.push("--block.db", dbDev);
  }
  if (input.block_wal) {
    const walDev = String(input.block_wal);
    if (!DEV_RE.test(walDev)) throw new Error(`invalid block_wal device ${walDev}`);
    args.push("--block.wal", walDev);
  }
  if (input.crush_device_class) {
    const cls = String(input.crush_device_class);
    if (!["nvme", "ssd", "hdd"].includes(cls)) throw new Error("crush_device_class must be nvme, ssd, or hdd");
    args.push("--crush-device-class", cls);
  }
  await run("ceph-volume", args, 600_000);
  const list = JSON.parse(await run("ceph-volume", ["lvm", "list", "--format", "json", dev], 60_000)) as Record<string, Array<{ tags?: Record<string, string> }>>;
  const osdId = Object.keys(list)[0] ?? null;
  return { device: dev, osd_id: osdId === null ? null : Number(osdId), dmcrypt: input.dmcrypt === true };
}

/** Safe OSD drain & removal lifecycle (out -> stop -> purge). */
export async function removeOsd(osdId: number) {
  if (!Number.isInteger(osdId) || osdId < 0 || osdId > 65535) throw new Error("invalid osd_id");
  await ceph(["osd", "out", `osd.${osdId}`]);
  await run("systemctl", ["stop", `ceph-osd@${osdId}`]).catch(() => undefined);
  await ceph(["osd", "purge", String(osdId), "--yes-i-really-mean-it"]);
  return { removed: true, osd_id: osdId };
}

/** Create an erasure-coded pool (e.g. k=4, m=2) with failure domain host/rack. */
export async function createErasurePool(input: { name?: unknown; k?: unknown; m?: unknown; pg_num?: unknown; failure_domain?: unknown }) {
  const name = String(input.name || "");
  if (!POOL_RE.test(name)) throw new Error("invalid pool name");
  const k = Math.max(2, Math.min(16, Math.floor(Number(input.k ?? 4))));
  const m = Math.max(1, Math.min(4, Math.floor(Number(input.m ?? 2))));
  const pg = Math.max(8, Math.min(1024, Math.floor(Number(input.pg_num ?? 32))));
  const domain = String(input.failure_domain || "host");
  if (!["host", "rack", "osd"].includes(domain)) throw new Error("invalid failure_domain");
  const profile = `os-ec-${k}-${m}-${domain}`;
  await ceph(["osd", "erasure-code-profile", "set", profile, `k=${k}`, `m=${m}`, `crush-failure-domain=${domain}`, "--force"]);
  await ceph(["osd", "pool", "create", name, String(pg), "erasure", profile]);
  await ceph(["osd", "pool", "set", name, "allow_ec_overwrites", "true"]);
  return { pool: name, type: "erasure", profile, k, m, pg_num: pg, failure_domain: domain };
}

/** Deploy CephFS metadata/data pools and MDS daemon on this host. */
export async function createCephFs(input: { name?: unknown; metadata_pool?: unknown; data_pool?: unknown; size?: unknown }) {
  const name = String(input.name || "openspherefs");
  const metaPool = String(input.metadata_pool || `${name}_metadata`);
  const dataPool = String(input.data_pool || `${name}_data`);
  if (!POOL_RE.test(name) || !POOL_RE.test(metaPool) || !POOL_RE.test(dataPool)) throw new Error("invalid CephFS or pool name");
  const size = Math.max(2, Math.min(5, Math.floor(Number(input.size ?? 3))));
  await ceph(["osd", "pool", "create", metaPool, "16"]);
  await ceph(["osd", "pool", "set", metaPool, "size", String(size)]);
  await ceph(["osd", "pool", "create", dataPool, "32"]);
  await ceph(["osd", "pool", "set", dataPool, "size", String(size)]);
  await ceph(["fs", "new", name, metaPool, dataPool]);
  const mdsId = cephId();
  const mdsDir = `/var/lib/ceph/mds/ceph-${mdsId}`;
  fs.mkdirSync(mdsDir, { recursive: true });
  await ceph(["auth", "get-or-create", `mds.${mdsId}`, "mon", "profile mds", "mgr", "profile mds", "mds", "allow *", "osd", "allow *", "-o", path.join(mdsDir, "keyring")]);
  await run("chown", ["-R", "ceph:ceph", mdsDir]);
  await run("systemctl", ["enable", "--now", `ceph-mds@${mdsId}`]);
  return { fs: name, metadata_pool: metaPool, data_pool: dataPool, mds_id: mdsId };
}

export async function createPool(input: { name?: unknown; size?: unknown; min_size?: unknown; pg_num?: unknown }) {
  const name = String(input.name || "");
  if (!POOL_RE.test(name)) throw new Error("invalid pool name");
  const size = Math.max(1, Math.min(3, Math.floor(Number(input.size ?? 2)) || 2));
  const minSize = Math.max(1, Math.min(size, Math.floor(Number(input.min_size ?? Math.max(1, size - 1))) || 1));
  const pg = Math.max(8, Math.min(1024, Math.floor(Number(input.pg_num ?? 32)) || 32));
  await ceph(["osd", "pool", "create", name, String(pg)]);
  await ceph(["osd", "pool", "set", name, "size", String(size), "--yes-i-really-mean-it"]);
  await ceph(["osd", "pool", "set", name, "min_size", String(minSize)]);
  await run("rbd", ["pool", "init", name]);
  return { pool: name, size, min_size: minSize, pg_num: pg };
}

export async function status() {
  if (!fs.existsSync(path.join(CEPH_DIR, "ceph.conf"))) return { configured: false };
  const s = await ceph(["-s", "--format", "json", "--connect-timeout", "5"], 20_000).then((o) => JSON.parse(o) as Record<string, unknown>).catch((e) => ({ error: String(e) }));
  if ("error" in s) return { configured: true, reachable: false, error: s.error };
  const health = (s.health as { status?: string })?.status;
  const osdmap = s.osdmap as { num_osds?: number; num_up_osds?: number; num_in_osds?: number } | undefined;
  const monmap = s.monmap as { num_mons?: number; mons?: Array<{ name: string }> } | undefined;
  const quorum = (s.quorum_names as string[] | undefined) ?? [];
  const mgrmap = s.mgrmap as { active_name?: string; standbys?: Array<{ name: string }> } | undefined;
  const pgmap = s.pgmap as { pgs_by_state?: Array<{ state_name: string; count: number }>; num_pools?: number } | undefined;
  return {
    configured: true,
    reachable: true,
    fsid: s.fsid,
    health,
    mons: { total: monmap?.num_mons ?? quorum.length, quorum, ha_quorum: quorum.length >= 3 },
    mgrs: { active: mgrmap?.active_name ?? null, standbys: (mgrmap?.standbys ?? []).map((m) => m.name) },
    osds: osdmap,
    pgs_by_state: pgmap?.pgs_by_state ?? [],
    num_pools: pgmap?.num_pools ?? 0,
  };
}
