/**
 * OpenSphere Bare-Metal Hypervisor Host Daemon (`opensphere-hostd`) — Clean-Room MIT.
 * Replaces proprietary ESXi `hostd` + `vpxa` + FDM on bare-metal Linux/KVM servers (x86_64 & ARM64).
 *
 * Capabilities:
 * - /dev/kvm QEMU VM lifecycle (create, power on/off/reset/suspend, delete), QCOW2 disks + internal snapshots
 * - Guest UEFI (OVMF / AAVMF), legacy BIOS, or direct kernel boot; VNC framebuffer; QMP control
 * - Datastores (local or shared NFS/CephFS/any POSIX mount) — `OPENSPHERE_HOSTD_DATASTORES=name=/path,...`
 * - Overlay networking: kernel VXLAN / Geneve tunnels + bridges + VM taps; nftables DFW apply (inet or bridge family)
 * - Live migration (vMotion-class): QMP RAM pre-copy over TCP; shared storage or non-shared storage
 *   (block mirror to the target's NBD export during the migration)
 * - Synchronous disk replication to a peer host (blockdev-mirror, copy-mode=write-blocking, qemu-nbd target)
 * - HA agent: network + datastore heartbeats, Redfish/IPMI fencing, restart from shared storage or replica
 * - Host Client Web UI (`GET /`) + authenticated REST API (`/host/v1/*`)
 * - Only `execFile`/`spawn` with `shell: false` (no shell interpolation)
 */
import crypto from "node:crypto";
import fs from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { QmpClient, qmpOnce } from "./qmp.js";
import { OverlayManager } from "./overlay.js";
import { Readable } from "node:stream";
import * as zfsStore from "./zfs.js";
import * as cephStore from "./ceph.js";
import { HaAgent, haPriorityOf, mergePreservedPeerSecrets, normalizeHaConfig, type HaLocalReplica, type HaPriority } from "./ha.js";
import type { HostdRouteContext } from "./route-context.js";
import { guestAgentQemuArgs, guestPower, handleGuestAgentRoute } from "./guest-agent.js";
import { handleBackupStreamRoute } from "./backup-stream.js";
import { diskBackend, nativeSnapshotIdentity, nativeSnapshotOp } from "./native-snapshot.js";
import { handleHygieneRoute, readQcow2Info } from "./hygiene.js";
import {
  assertSafePciPassthrough,
  buildDiskBlockdevArgs,
  buildEnterpriseQemuArgs,
  checkEvcCompatibility,
  detectHostCpuCapabilities,
  normalizeVmDisks,
  prepareSecureBootNvram,
  resolveEvcCpuModel,
  sealHaConfigForProfile,
  sealLocalSecret,
  unsealHaConfigFromProfile,
  unsealLocalSecret,
  type HostVmDisk,
  type HostVmEnterpriseFields,
} from "./compute-enterprise.js";
import { HostSanManager } from "./san.js";
import { isLvmSharedDatastore, isLvmSharedDiskPath, lvmSharedVg, parseLvmDiskPath, SharedLvmManager } from "./lvm-shared.js";
import { HostEnterpriseNetworking } from "./network-enterprise.js";
import { handleEnterpriseHostdRoute } from "./enterprise-routes.js";

const execFileAsync = promisify(execFile);
const HOSTD_VERSION = "3.1.0";

export interface VmNic {
  segment_id: string;
  mac: string;
  tap?: string | null;
}

export interface HostVmRecord extends HostVmEnterpriseFields {
  id: string;
  name: string;
  guest_os: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  disk_path: string;
  datastore?: string | null;
  iso_path?: string | null;
  kernel?: string | null;
  initrd?: string | null;
  append?: string | null;
  firmware?: "uefi" | "bios";
  mac_address: string;
  networks?: VmNic[];
  vnc_display: number;
  vnc_port: number;
  vnc_backend: string;
  qmp_socket: string;
  serial_log?: string;
  /** qcow2 backing image (file in <stateDir>/images) the disk was created from. */
  base_image?: string | null;
  /** cloud-init / config ISO (file in <stateDir>/images) attached read-only as a second CD drive. */
  seed_iso?: string | null;
  power_state: "poweredOff" | "poweredOn" | "suspended" | "migrating" | "incoming";
  pid: number | null;
  accel: "kvm" | "tcg";
  arch: string;
  /** Operator-requested guest shutdown still in progress; the exit of this QEMU process is an administrative stop. */
  guest_shutdown?: { pid: number; requested_at: number } | null;
  ha_protected?: boolean;
  /** HA restart priority: high restarts first, "disabled" is never restarted. */
  ha_priority?: HaPriority;
  replication?: { target_host: string; target_url: string; nbd: string; state: string; started_at: string; target_token_sealed?: string | null } | null;
  /** Asynchronous snapshot replication of a zvol disk (zfs send/recv every interval_sec; RPO = interval). */
  zfs_replication?: {
    target_url: string;
    target_host: string | null;
    interval_sec: number;
    last_snapshot: string | null;
    last_sync_at: string | null;
    last_sync_ms: number | null;
    last_bytes: number | null;
    syncs: number;
    state: "starting" | "ok" | "error";
    last_error: string | null;
    started_at: string;
    target_token_sealed?: string | null;
  } | null;
  last_migration?: Record<string, unknown> | null;
  created_at: string;
}

export interface HostdOptions {
  host?: string;
  port?: number;
  advertiseHost?: string;
  stateDir?: string;
  token?: string;
  allowUnauthenticatedRemote?: boolean;
  vncBindHost?: string;
  vncPortBase?: number;
  hostId?: string;
  datastores?: Record<string, string>;
  vtepIp?: string;
  underlayDev?: string;
  migrationAddress?: string;
  ha?: Record<string, unknown> | null;
  tlsCertPath?: string;
  tlsKeyPath?: string;
  tlsCaPath?: string;
  requireClientCert?: boolean;
  migrationTlsDir?: string;
  sealKeyPath?: string;
  pciSysfsRoot?: string;
  lvmManager?: SharedLvmManager;
}
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function assertSafeId(val: unknown, label: string): string {
  const s = typeof val === "string" ? val.trim() : "";
  if (!SAFE_ID_RE.test(s)) {
    throw new Error(`Invalid ${label}: must match ${SAFE_ID_RE.source}`);
  }
  return s;
}

function firstExisting(paths: string[]): string | null {
  for (const p of paths) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function parseDatastores(spec: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (spec || "").split(",").map((s) => s.trim()).filter(Boolean)) {
    const [name, p] = part.split("=");
    if (!name || !p || !SAFE_ID_RE.test(name)) continue;
    // `rbd:<pool>` = Ceph RBD pool (replicated by Ceph); anything else is a POSIX mount (local, NFS, CephFS...).
    if (p.startsWith("rbd:")) {
      if (RBD_POOL_RE.test(p.slice(4))) out[name] = p;
    } else if (zfsStore.isZfsDatastore(p)) {
      // `zfs:<pool>/<dataset>` = ZFS datastore: VM disks are zvols (local; replicated with zfs send/recv)
      try {
        zfsStore.zfsDataset(p);
        out[name] = p;
      } catch {
        /* invalid dataset name: ignored */
      }
    } else if (isLvmSharedDatastore(p)) {
      try {
        lvmSharedVg(p);
        out[name] = p;
      } catch {
        /* invalid lvm-shared VG: ignored */
      }
    } else out[name] = path.resolve(p);
  }
  return out;
}

const RBD_POOL_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export function isRbd(p: string | null | undefined): boolean {
  return typeof p === "string" && p.startsWith("rbd:");
}
/** `rbd:<pool>/<image>` -> {pool, image} (both validated). */
export function parseRbd(p: string): { pool: string; image: string } {
  const m = p.match(/^rbd:([A-Za-z0-9][A-Za-z0-9._-]{0,63})\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/);
  if (!m) throw new Error(`invalid RBD disk path ${p}`);
  return { pool: m[1], image: m[2] };
}
const RBD_BIN = process.env.OPENSPHERE_RBD_BIN || "rbd";

/** Is the disk reachable from this host? (POSIX path exists, RBD image exists, or shared LVM LV exists in VG metadata) */
async function diskVisible(p: string, lvm?: SharedLvmManager): Promise<boolean> {
  if (!p) return false;
  if (isRbd(p)) {
    const { pool, image } = parseRbd(p);
    try {
      await execFileAsync(RBD_BIN, ["info", `${pool}/${image}`], { timeout: 15_000 });
      return true;
    } catch {
      return false;
    }
  }
  if (isLvmSharedDiskPath(p)) {
    if (fs.existsSync(p)) return true;
    const { vg, lv } = parseLvmDiskPath(p);
    try {
      const lvs = await (lvm ?? new SharedLvmManager()).listLvs(vg);
      return lvs.some((item) => item.lv_name === lv);
    } catch {
      return false;
    }
  }
  if (fs.existsSync(p)) return true;
  // here. Re-read the parent directories (revalidates them) and try to open the file before saying no.
  const dir = path.dirname(p);
  const parents = [dir, path.dirname(dir), path.dirname(path.dirname(dir))];
  await Promise.all(parents.map((d) => fs.promises.readdir(d).catch(() => null)));
  if (fs.existsSync(p)) return true;
  return fs.promises.open(p, "r").then(
    (fh) => fh.close().then(() => true),
    () => false,
  );
}

/** What this host sees of a disk path it could not find, for the "not visible" error (absent parent? empty dir?). */
async function diskVisibilityDetail(p: string): Promise<string> {
  const dir = path.dirname(p);
  const entries = await fs.promises.readdir(dir).catch((e: NodeJS.ErrnoException) => e.code ?? "error");
  if (typeof entries === "string") return `parent ${dir}: ${entries}`;
  return `parent ${dir} has ${entries.length} entr${entries.length === 1 ? "y" : "ies"}${entries.length ? ` (${entries.slice(0, 5).join(", ")})` : ""}`;
}

/**
 * Delete a VM disk in its own storage: RBD image, ZFS zvol (with snapshots) or file. A zvol's /dev/zvol path is
 * udev's symlink: unlinking it would leak the zvol and leave a same-named re-create waiting for a link that
 * never comes back.
 */
async function removeDisk(p: string, lvm?: SharedLvmManager): Promise<void> {
  if (isRbd(p)) {
    const { pool, image } = parseRbd(p);
    await execFileAsync(RBD_BIN, ["rm", "--no-progress", `${pool}/${image}`], { timeout: 60_000 }).catch(() => undefined);
  } else if (zfsStore.isZvolPath(p)) {
    await zfsStore.destroyZvol(zfsStore.zvolDataset(p));
  } else if (isLvmSharedDiskPath(p)) {
    const { vg, lv } = parseLvmDiskPath(p);
    await (lvm ?? new SharedLvmManager()).deleteLv(vg, lv).catch(() => undefined);
  } else if (fs.existsSync(p)) {
    fs.rmSync(p, { force: true });
  }
}

function detectHardware() {
  const arch = os.arch();
  const cpus = os.cpus();
  const hasKvm = fs.existsSync("/dev/kvm");
  let kvmWritable = false;
  if (hasKvm) {
    try {
      fs.accessSync("/dev/kvm", fs.constants.R_OK | fs.constants.W_OK);
      kvmWritable = true;
    } catch {
      kvmWritable = false;
    }
  }
  const qemuBin =
    arch === "arm64"
      ? firstExisting(["/usr/bin/qemu-system-aarch64", "/usr/local/bin/qemu-system-aarch64"])
      : firstExisting(["/usr/bin/qemu-system-x86_64", "/usr/local/bin/qemu-system-x86_64"]);
  const qemuImgBin = process.env.OPENSPHERE_QEMU_IMG_BIN || firstExisting(["/usr/bin/qemu-img", "/usr/local/bin/qemu-img"]);
  const qemuNbdBin = process.env.OPENSPHERE_QEMU_NBD_BIN || firstExisting(["/usr/bin/qemu-nbd", "/usr/local/bin/qemu-nbd"]);
  const swtpmBin = process.env.OPENSPHERE_SWTPM_BIN || firstExisting(["/usr/bin/swtpm", "/usr/local/bin/swtpm"]);
  const uefiFirmware =
    arch === "arm64"
      ? firstExisting(["/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "/usr/share/edk2/aarch64/QEMU_EFI.fd"])
      : firstExisting(["/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_CODE.fd"]);
  const nftBin = firstExisting(["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]);

  return {
    hostname: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch,
    cpu_model: cpus[0]?.model || `${arch} Bare-Metal CPU`,
    cpu_cores: cpus.length,
    memory_mb: Math.round(os.totalmem() / (1024 * 1024)),
    free_memory_mb: Math.round(os.freemem() / (1024 * 1024)),
    uptime_sec: Math.round(os.uptime()),
    kvm_present: hasKvm,
    kvm_ready: kvmWritable,
    qemu_bin: qemuBin,
    qemu_img_bin: qemuImgBin,
    qemu_nbd_bin: qemuNbdBin,
    swtpm_bin: swtpmBin,
    uefi_firmware: uefiFirmware,
    nft_bin: nftBin,
    secure_boot: secureBootState(),
  };
}

/** UEFI Secure Boot state of this host: true/false from the SecureBoot EFI variable, null on BIOS/non-EFI. */
export function secureBootState(): boolean | null {
  try {
    const dir = "/sys/firmware/efi/efivars";
    const f = fs.readdirSync(dir).find((n) => n.startsWith("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"));
    if (!f) return fs.existsSync("/sys/firmware/efi") ? false : null;
    const b = fs.readFileSync(path.join(dir, f)); // 4 attribute bytes + 1 data byte
    return b.length >= 5 ? b[4] === 1 : null;
  } catch {
    return null;
  }
}

const VIRTUAL_IFACE = /^(lo|os[bgv]|osvx|docker|br-|virbr|veth|tap|vnet|tailscale|wg|zt)/;

/**
 * This host's primary IPv4: the address on the interface carrying the default route (lowest metric), else the
 * first non-virtual interface address. Used as the advertise / migration / VTEP default on DHCP-addressed hosts,
 * where those addresses cannot be written into the provisioning seed ahead of time.
 */
export function primaryIpv4(routeTable?: string, ifaces: NodeJS.Dict<os.NetworkInterfaceInfo[]> = os.networkInterfaces()): string | null {
  const v4 = (name: string) => (ifaces[name] ?? []).find((a) => a.family === "IPv4" && !a.internal)?.address ?? null;
  try {
    const table = routeTable ?? fs.readFileSync("/proc/net/route", "utf-8");
    const defaults = table
      .split("\n")
      .slice(1)
      .map((l) => l.trim().split(/\s+/))
      .filter((c) => c.length > 7 && c[1] === "00000000" && c[7] === "00000000")
      .sort((a, b) => Number(a[6]) - Number(b[6]));
    for (const c of defaults) {
      const ip = v4(c[0]);
      if (ip) return ip;
    }
  } catch {
    /* no /proc/net/route (non-Linux): fall through */
  }
  for (const name of Object.keys(ifaces).sort()) {
    if (VIRTUAL_IFACE.test(name)) continue;
    const ip = v4(name);
    if (ip) return ip;
  }
  return null;
}

function parseCpuList(list: string): number[] {
  const out: number[] = [];
  for (const part of list.trim().split(",").filter(Boolean)) {
    const [a, b] = part.split("-").map(Number);
    for (let c = a; c <= (Number.isFinite(b) ? b : a); c++) out.push(c);
  }
  return out;
}

/**
 * KVM `-cpu host` on a heterogeneous arm64 SoC (e.g. NVIDIA GB10: Cortex-X925 + Cortex-A725) breaks
 * guests when a vCPU thread migrates between core types: the guest-visible ID registers change
 * underneath it. Pin QEMU to one homogeneous cluster (highest cpu_capacity among the CPUs this
 * process may use). OPENSPHERE_HOSTD_CPUSET overrides. Returns null when no pinning is needed.
 */
export function kvmCpuAffinity(): { cpus: string; reason: string } | null {
  if (process.env.OPENSPHERE_HOSTD_CPUSET) return { cpus: process.env.OPENSPHERE_HOSTD_CPUSET, reason: "OPENSPHERE_HOSTD_CPUSET" };
  if (os.arch() !== "arm64") return null;
  let allowed: number[];
  try {
    const m = fs.readFileSync("/proc/self/status", "utf-8").match(/Cpus_allowed_list:\s*(\S+)/);
    allowed = m ? parseCpuList(m[1]) : [];
  } catch {
    return null;
  }
  const groups = new Map<string, { cpus: number[]; capacity: number }>();
  for (const c of allowed) {
    try {
      const midr = fs.readFileSync(`/sys/devices/system/cpu/cpu${c}/regs/identification/midr_el1`, "utf-8").trim();
      const cap = Number(fs.readFileSync(`/sys/devices/system/cpu/cpu${c}/cpu_capacity`, "utf-8").trim()) || 0;
      const g = groups.get(midr) || { cpus: [], capacity: 0 };
      g.cpus.push(c);
      g.capacity = Math.max(g.capacity, cap);
      groups.set(midr, g);
    } catch {
      return null;
    }
  }
  if (groups.size <= 1) return null;
  const [midr, best] = Array.from(groups.entries()).sort((a, b) => b[1].capacity - a[1].capacity || b[1].cpus.length - a[1].cpus.length)[0];
  return { cpus: best.cpus.join(","), reason: `heterogeneous arm64 cores (${groups.size} MIDR types); pinned to MIDR ${midr}` };
}

function isProcessAlive(pid: number | null | undefined): boolean {
  if (!pid || pid <= 0) return false;
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  // A zombie (exited, not yet reaped) still answers signal 0.
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf-8");
    return stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) !== "Z";
  } catch {
    return true;
  }
}

/** How long after a guest shutdown request an exit still counts as that shutdown rather than a crash. */
const GUEST_SHUTDOWN_WINDOW_MS = 10 * 60_000;

async function waitForExit(pid: number | null, ms: number): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (!isProcessAlive(pid)) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return !isProcessAlive(pid);
}

async function freePort(start: number, end: number, avoid: Set<number>): Promise<number> {
  for (let p = start; p < end; p++) {
    if (avoid.has(p)) continue;
    const ok = await new Promise<boolean>((resolve) => {
      const s = net.createServer();
      s.once("error", () => resolve(false));
      s.listen(p, "0.0.0.0", () => s.close(() => resolve(true)));
    });
    if (ok) return p;
  }
  throw new Error(`no free TCP port in ${start}-${end}`);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    total += buf.length;
    if (total > 2 * 1024 * 1024) throw new Error("Request body too large");
    chunks.push(buf);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf-8")) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(data));
}

function escapeHtml(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

async function callPeer(baseUrl: string, token: string | undefined, method: string, route: string, body?: unknown, timeoutMs = 60_000) {
  const r = await fetch(`${baseUrl.replace(/\/+$/, "")}${route}`, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const json = (await r.json().catch(() => ({}))) as Record<string, unknown>;
  if (!r.ok) throw new Error(`peer ${method} ${route} -> HTTP ${r.status}: ${String(json.error || "")}`);
  return json;
}

/** Portable VM definition (what migrates / what HA restarts). */
function vmSpec(vm: HostVmRecord): Record<string, unknown> {
  return {
    id: vm.id,
    name: vm.name,
    guest_os: vm.guest_os,
    vcpus: vm.vcpus,
    memory_mb: vm.memory_mb,
    disk_gb: vm.disk_gb,
    disk_path: vm.disk_path,
    datastore: vm.datastore ?? null,
    disks: vm.disks,
    evc_mode: vm.evc_mode ?? null,
    vtpm: !!vm.vtpm,
    secure_boot: !!vm.secure_boot,
    numa: vm.numa ?? null,
    balloon: !!vm.balloon,
    pci_devices: vm.pci_devices ?? [],
    usb_devices: vm.usb_devices ?? [],
    iso_path: vm.iso_path ?? null,
    base_image: vm.base_image ? path.basename(vm.base_image) : null,
    seed_iso: vm.seed_iso ? path.basename(vm.seed_iso) : null,
    kernel: vm.kernel ?? null,
    initrd: vm.initrd ?? null,
    append: vm.append ?? null,
    firmware: vm.firmware,
    mac_address: vm.mac_address,
    networks: (vm.networks || []).map((n) => ({ segment_id: n.segment_id, mac: n.mac })),
    ha_protected: !!vm.ha_protected,
    ha_priority: vm.ha_priority ?? "medium",
  };
}

export function createHostdApp(opts: HostdOptions = {}) {
  const normalizeBindHost = (h: string) => {
    const trimmed = h.trim();
    return trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  };
  const host = normalizeBindHost(opts.host ?? process.env.OPENSPHERE_HOSTD_HOST ?? "127.0.0.1");
  const port = opts.port ?? Number(process.env.OPENSPHERE_HOSTD_PORT || 8445);
  const token = opts.token ?? process.env.OPENSPHERE_HOSTD_TOKEN ?? "";
  const allowUnauthenticatedRemote = opts.allowUnauthenticatedRemote === true || process.env.OPENSPHERE_HOSTD_ALLOW_INSECURE_NO_AUTH === "1";
  const isLoopback = (address: string) => address === "127.0.0.1" || address === "::1" || address === "localhost";
  const assertSafeBind = (address: string) => {
    if (!isLoopback(address) && !token.trim() && !allowUnauthenticatedRemote) {
      throw new Error("Non-loopback hostd binding requires OPENSPHERE_HOSTD_TOKEN or explicit insecure opt-in");
    }
  };
  assertSafeBind(host);
  const expectedAuthDigest = token.trim() ? crypto.createHash("sha256").update(`Bearer ${token}`).digest() : null;
  // Listening beyond loopback without an explicit advertise address (DHCP bare-metal hosts): advertise the
  // default-route address so migration targets and HA peers hand out a reachable endpoint, not 127.0.0.1.
  const detectedIp = isLoopback(host) ? null : primaryIpv4();
  const advertiseHost = opts.advertiseHost ?? process.env.OPENSPHERE_HOSTD_ADVERTISE ?? detectedIp ?? "127.0.0.1";
  const vncBindHost = normalizeBindHost(opts.vncBindHost ?? process.env.OPENSPHERE_HOSTD_VNC_BIND ?? (isLoopback(host) ? "127.0.0.1" : host));
  const vncAdvertiseHost = isLoopback(vncBindHost)
    ? (vncBindHost === "::1" ? "[::1]" : "127.0.0.1")
    : (advertiseHost.includes(":") && !advertiseHost.startsWith("[") ? `[${advertiseHost}]` : advertiseHost);
  const vncPortBase = opts.vncPortBase ?? Number(process.env.OPENSPHERE_HOSTD_VNC_BASE || 5901);
  const stateDir = path.resolve(opts.stateDir ?? process.env.OPENSPHERE_HOSTD_STATE_DIR ?? "/var/lib/opensphere-hostd");
  const hostId = opts.hostId ?? process.env.OPENSPHERE_HOSTD_ID ?? os.hostname();
  const datastores = opts.datastores ?? parseDatastores(process.env.OPENSPHERE_HOSTD_DATASTORES);
  // datastores added at runtime (e.g. an RBD pool hostd just deployed), persisted next to the other state
  const runtimeDsFile = path.join(stateDir, "datastores.json");
  const runtimeDatastores: Record<string, string> = {};
  try {
    Object.assign(runtimeDatastores, JSON.parse(fs.readFileSync(runtimeDsFile, "utf-8")) as Record<string, string>);
  } catch {
    /* none yet */
  }
  const datastoreShared = new Map<string, boolean>();
  const addDatastore = (name: string, root: string, shared?: boolean) => {
    if (!SAFE_ID_RE.test(name)) throw Object.assign(new Error("invalid datastore name"), { status: 400 });
    const parsed = parseDatastores(`${name}=${root}`);
    if (!parsed[name]) throw Object.assign(new Error(`invalid datastore root ${root} (rbd:<pool>, zfs:<pool>/<dataset>, lvm-shared:<vg> or an absolute path)`), { status: 400 });
    if (datastores[name] && datastores[name] !== parsed[name]) throw Object.assign(new Error(`datastore ${name} already points to ${datastores[name]}`), { status: 409 });
    datastores[name] = parsed[name];
    runtimeDatastores[name] = parsed[name];
    if (typeof shared === "boolean") datastoreShared.set(name, shared);
    fs.mkdirSync(path.dirname(runtimeDsFile), { recursive: true });
    fs.writeFileSync(runtimeDsFile, JSON.stringify(runtimeDatastores, null, 2));
    return { name, root: parsed[name], ...(typeof shared === "boolean" ? { shared } : {}) };
  };
  for (const [n, r] of Object.entries(runtimeDatastores)) if (!datastores[n]) datastores[n] = r;
  const sanManager = new HostSanManager();
  const lvmManager = opts.lvmManager ?? new SharedLvmManager();
  const netEnterprise = new HostEnterpriseNetworking(stateDir);
  const sealKeyPath = opts.sealKeyPath ?? process.env.OPENSPHERE_HOSTD_SEAL_KEY_FILE ?? undefined;
  const pciSysfsRoot = opts.pciSysfsRoot ?? "/sys/bus/pci/devices";
  const migrationTlsDir = opts.migrationTlsDir ?? process.env.OPENSPHERE_HOSTD_MIGRATION_TLS_DIR ?? null;
  const migrationAddress = opts.migrationAddress ?? process.env.OPENSPHERE_HOSTD_MIGRATION_ADDR ?? advertiseHost;
  const disksDir = path.join(stateDir, "disks");
  const replicasDir = path.join(stateDir, "replicas");
  const runDir = path.join(stateDir, "run");
  const stateFile = path.join(stateDir, "vms.json");
  const replicaFile = path.join(stateDir, "replicas.json");
  const nvramDir = path.join(stateDir, "nvram");
  const imagesDir = path.join(stateDir, "images");

  /** An image library file by plain name only (no paths), so callers cannot reach outside <stateDir>/images. */
  const imageFile = (value: unknown, label: string): string | null => {
    if (value === undefined || value === null || value === "") return null;
    const name = String(value);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) throw new Error(`Invalid ${label}: use a plain file name from the image library`);
    const file = path.join(imagesDir, name);
    if (!fs.existsSync(file)) throw new Error(`${label} ${name} not found in ${imagesDir}`);
    return file;
  };

  /**
   * UEFI firmware arguments. Split edk2 images (`*_CODE*.fd`, e.g. Ubuntu 24.04's OVMF_CODE_4M.fd) cannot be loaded
   * with `-bios`; they need a read-only code pflash plus a writable per-VM variable store copied from the matching
   * `*_VARS*.fd` template (kept under stateDir so it survives reboots). Combined images keep using `-bios`.
   */
  const uefiArgs = (firmware: string, vmId: string): string[] => {
    const base = path.basename(firmware);
    if (!/_CODE/i.test(base)) return ["-bios", firmware];
    const template = [path.join(path.dirname(firmware), base.replace(/_CODE(\.secboot|\.ms|\.snakeoil)?/i, "_VARS")), path.join(path.dirname(firmware), base.replace(/_CODE/i, "_VARS"))].find((p) => fs.existsSync(p));
    if (!template) return ["-bios", firmware];
    fs.mkdirSync(nvramDir, { recursive: true });
    const vars = path.join(nvramDir, `${vmId}_VARS.fd`);
    if (!fs.existsSync(vars)) fs.copyFileSync(template, vars);
    return [
      "-drive", `if=pflash,format=raw,unit=0,readonly=on,file=${firmware}`,
      "-drive", `if=pflash,format=raw,unit=1,file=${vars}`,
    ];
  };

  fs.mkdirSync(disksDir, { recursive: true });
  fs.mkdirSync(replicasDir, { recursive: true });
  fs.mkdirSync(runDir, { recursive: true });

  const overlay = new OverlayManager(stateDir, {
    local_ip: opts.vtepIp ?? process.env.OPENSPHERE_HOSTD_VTEP_IP ?? detectedIp ?? undefined,
    underlay_dev: opts.underlayDev ?? process.env.OPENSPHERE_HOSTD_UNDERLAY_DEV,
  });

  const vms = new Map<string, HostVmRecord>();
  /** kind: "sync" = qemu-nbd target of a write-blocking mirror; "zfs" = zvol fed by zfs recv (async, RPO > 0). */
  type ReplicaRec = HaLocalReplica & { port: number; pid: number | null; created_at: string; kind?: "sync" | "zfs"; last_snapshot?: string | null; last_sync_at?: string | null };
  const replicas = new Map<string, ReplicaRec>();
  const usedPorts = new Set<number>();

  const persistState = () => {
    fs.writeFileSync(stateFile, JSON.stringify(Array.from(vms.values()), null, 2), "utf-8");
  };
  const persistReplicas = () => {
    fs.writeFileSync(replicaFile, JSON.stringify(Array.from(replicas.values()), null, 2), "utf-8");
  };

  if (fs.existsSync(stateFile)) {
    try {
      const loaded = JSON.parse(fs.readFileSync(stateFile, "utf-8")) as HostVmRecord[];
      for (const rec of loaded) {
        // a requested guest shutdown that finished while hostd was down is completed once HA is up
        if (!isProcessAlive(rec.pid) && !rec.guest_shutdown) {
          rec.pid = null;
          rec.power_state = "poweredOff";
        }
        vms.set(rec.id, rec);
      }
      persistState();
    } catch {
      // Ignore corrupt initial state file
    }
  }
  if (fs.existsSync(replicaFile)) {
    try {
      for (const r of JSON.parse(fs.readFileSync(replicaFile, "utf-8")) as ReplicaRec[]) {
        if (!isProcessAlive(r.pid)) r.pid = null;
        replicas.set(r.vm_id, r);
      }
    } catch {
      // ignore
    }
  }

  const allocateVncDisplay = (): { display: number; port: number } => {
    const used = new Set(Array.from(vms.values()).map((v) => v.vnc_port));
    for (let p = vncPortBase; p < vncPortBase + 200; p++) {
      if (!used.has(p)) {
        return { display: p - 5900, port: p };
      }
    }
    throw new Error("No free VNC display ports available on host");
  };

  /** Cleanup after guest shutdowns that have exited; a new power action on the VM waits for it. */
  const guestShutdownCleanup = new Map<string, Promise<void>>();

  /** Same end state as an administrative power-off: HA must not restart the VM, and its replica is retired. */
  const finishGuestShutdown = (vm: HostVmRecord) => {
    ha?.unregister(vm.id);
    const cleanup = (async () => {
      await stopReplication(vm).catch(() => undefined);
      await stopSwtpm(vm.id).catch(() => undefined);
      await activateVmLvmDisks(vm, "inactive").catch(() => undefined);
      await detachNics(vm).catch(() => undefined);
      persistState();
    })().finally(() => guestShutdownCleanup.delete(vm.id));
    guestShutdownCleanup.set(vm.id, cleanup);
  };

  const refreshVmStates = () => {
    let changed = false;
    for (const vm of vms.values()) {
      if ((vm.power_state === "poweredOn" || vm.power_state === "suspended") && !isProcessAlive(vm.pid)) {
        const requested = vm.guest_shutdown;
        vm.guest_shutdown = null;
        if (requested && requested.pid === vm.pid && Date.now() - requested.requested_at < GUEST_SHUTDOWN_WINDOW_MS) finishGuestShutdown(vm);
        vm.pid = null;
        vm.power_state = "poweredOff";
        changed = true;
      }
    }
    if (changed) persistState();
  };

  const isSharedPath = (p: string) => {
    if (isRbd(p) || isLvmSharedDiskPath(p)) return true;
    if (zfsStore.isZvolPath(p)) return false;
    for (const [name, ds] of Object.entries(datastores)) {
      if (isRbd(ds) || zfsStore.isZfsDatastore(ds) || isLvmSharedDatastore(ds)) continue;
      if (p.startsWith(ds + path.sep)) return datastoreShared.get(name) !== false;
    }
    return false;
  };

  const resolveDiskPath = (id: string, datastore: unknown): { diskPath: string; ds: string | null } => {
    if (datastore === undefined || datastore === null || datastore === "") {
      return { diskPath: path.join(disksDir, `${id}.qcow2`), ds: null };
    }
    const name = String(datastore);
    const root = datastores[name];
    if (!root) throw new Error(`Unknown datastore ${name} (configured: ${Object.keys(datastores).join(", ") || "none"})`);
    if (isRbd(root)) return { diskPath: `${root}/${id}`, ds: name };
    if (zfsStore.isZfsDatastore(root)) return { diskPath: `/dev/zvol/${zfsStore.zfsDataset(root)}/${id}`, ds: name };
    if (isLvmSharedDatastore(root)) return { diskPath: `/dev/${lvmSharedVg(root)}/${id}`, ds: name };
    fs.mkdirSync(path.join(root, id), { recursive: true });
    return { diskPath: path.join(root, id, `${id}.qcow2`), ds: name };
  };

  const safeGuestFile = (v: unknown, label: string): string | null => {
    if (v === undefined || v === null || v === "") return null;
    if (typeof v !== "string" || !path.isAbsolute(v) || /[,;\x00-\x1f\x7f]/.test(v) || v.split(/[\\/]/).includes("..")) {
      throw new Error(`${label} must be a safe absolute file path without commas or traversal`);
    }
    if (!fs.existsSync(v)) throw new Error(`${label} must be an existing absolute path`);
    const real = fs.realpathSync(v);
    if (/[,;\x00-\x1f\x7f]/.test(real) || !fs.statSync(real).isFile()) {
      throw new Error(`${label} must resolve to a regular file`);
    }
    const realStateDir = fs.realpathSync(stateDir);
    const imageRoot = path.join(realStateDir, "images");
    const allowedRoots = [
      fs.existsSync(imageRoot) ? fs.realpathSync(imageRoot) : path.resolve(imageRoot),
      ...(process.env.OPENSPHERE_GUEST_MEDIA_DIRS ?? "").split(":").filter(Boolean),
      "/var/lib/libvirt/images",
      "/usr/share/OVMF",
      "/usr/share/AAVMF",
      "/usr/share/qemu",
    ];
    const allowed = allowedRoots.some((root) => {
      if (!path.isAbsolute(root) || !fs.existsSync(root)) return false;
      const canonicalRoot = fs.realpathSync(root);
      const relative = path.relative(canonicalRoot, real);
      return relative !== "" && relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
    });
    if (!allowed) throw new Error(`${label} must reside inside an allowed guest media directory`);
    return real;
  };

  const assertSafeTrustedDiskPath = (p: string): string => {
    if (/[,;\x00-\x1f\x7f]/.test(p) || p.split(/[\\/]/).includes("..") || (!isRbd(p) && !path.isAbsolute(p))) {
      throw new Error("invalid disk_path");
    }
    if (isRbd(p)) {
      parseRbd(p);
      return p;
    }
    if (zfsStore.isZvolPath(p)) {
      zfsStore.zvolDataset(p);
      return p;
    }
    if (isLvmSharedDiskPath(p)) {
      const { vg } = parseLvmDiskPath(p);
      const allowedVgs = Object.values(datastores)
        .filter(isLvmSharedDatastore)
        .map((d) => lvmSharedVg(d));
      if (!allowedVgs.includes(vg)) {
        throw new Error(`disk_path VG ${vg} is not a configured lvm-shared datastore`);
      }
      return p;
    }
    const resolved = path.resolve(p);
    const norm = resolved.replace(/\\/g, "/");
    if (norm.includes("/.opensphere-hosts/") || norm.includes("/.opensphere-ha/")) {
      throw new Error("disk_path may not reference internal cluster metadata");
    }
    const allowedRoots = [
      disksDir,
      replicasDir,
      ...Object.values(datastores).filter((d) => !isRbd(d) && !zfsStore.isZfsDatastore(d) && !isLvmSharedDatastore(d)),
    ].map((r) => path.resolve(r).replace(/\\/g, "/").replace(/\/+$/, ""));
    if (!allowedRoots.some((r) => norm.startsWith(`${r}/`))) {
      throw new Error("disk_path must reside inside a configured datastore or hostd disk directory");
    }
    return resolved;
  };

  const parseNics = (v: unknown): VmNic[] => {
    if (!Array.isArray(v)) return [];
    return v.slice(0, 8).map((n) => {
      const o = n as Record<string, unknown>;
      const seg = assertSafeId(o.segment_id, "network segment_id");
      const mac = typeof o.mac === "string" && MAC_RE.test(o.mac) ? o.mac.toLowerCase() : `52:54:00:${crypto.randomBytes(3).toString("hex").match(/.{2}/g)!.join(":")}`;
      return { segment_id: seg, mac };
    });
  };

  /** Build a VM record. `trusted` specs (migration / HA) may carry their own disk_path. */
  const buildRecord = async (body: Record<string, unknown>, trusted = false): Promise<HostVmRecord> => {
    const hw = detectHardware();
    const id = body.id ? assertSafeId(body.id, "vm id") : `vm-${crypto.randomUUID().slice(0, 8)}`;
    const name = assertSafeId(body.name || id, "vm name");
    const vcpus = Math.max(1, Math.min(hw.cpu_cores, Number(body.vcpus || 2)));
    const memoryMb = Math.max(64, Math.min(Math.floor(hw.memory_mb * 0.8), Number(body.memory_mb || 1024)));
    const diskGb = Math.max(1, Math.min(2048, Number(body.disk_gb || 10)));
    const guestOs = String(body.guest_os || "Linux 6.x Bare-Metal KVM Guest");
    const mac = typeof body.mac_address === "string" && MAC_RE.test(body.mac_address) ? body.mac_address : `52:54:00:${crypto.randomBytes(3).toString("hex").match(/.{2}/g)!.join(":")}`;

    let diskPath: string;
    let ds: string | null;
    if (trusted && typeof body.disk_path === "string" && (path.isAbsolute(body.disk_path) || isRbd(body.disk_path))) {
      diskPath = assertSafeTrustedDiskPath(body.disk_path);
      ds = body.datastore ? String(body.datastore) : null;
    } else {
      ({ diskPath, ds } = resolveDiskPath(id, body.datastore));
    }
    const { display, port: vncPort } = allocateVncDisplay();
    const firmware = body.firmware === "bios" ? "bios" : "uefi";
    const normalizedDisks = normalizeVmDisks(
      body.disks,
      { disk_path: diskPath, disk_gb: diskGb, datastore: ds },
      (diskId, targetDs) => resolveDiskPath(`${id}-${diskId}`, targetDs).diskPath,
    ).map((d, idx) => {
      if (idx === 0) return { ...d, path: diskPath };
      if (trusted) return { ...d, path: assertSafeTrustedDiskPath(d.path) };
      return d;
    });
    return {
      id,
      name,
      guest_os: guestOs,
      vcpus,
      memory_mb: memoryMb,
      disk_gb: diskGb,
      disk_path: diskPath,
      datastore: ds,
      disks: normalizedDisks,
      evc_mode: body.evc_mode ? (String(body.evc_mode) as HostVmRecord["evc_mode"]) : null,
      vtpm: body.vtpm === true,
      secure_boot: body.secure_boot === true,
      pci_devices: Array.isArray(body.pci_devices) ? (body.pci_devices as HostVmRecord["pci_devices"]) : undefined,
      usb_devices: Array.isArray(body.usb_devices) ? (body.usb_devices as HostVmRecord["usb_devices"]) : undefined,
      numa: body.numa && typeof body.numa === "object" ? (body.numa as HostVmRecord["numa"]) : null,
      balloon: body.balloon === true,
      iso_path: safeGuestFile(body.iso_path, "iso_path"),
      base_image: imageFile(body.base_image, "base_image"),
      seed_iso: imageFile(body.seed_iso, "seed_iso"),
      kernel: safeGuestFile(body.kernel, "kernel"),
      initrd: safeGuestFile(body.initrd, "initrd"),
      append: typeof body.append === "string" ? body.append.slice(0, 2048) : null,
      firmware,
      mac_address: mac,
      networks: parseNics(body.networks),
      vnc_display: display,
      vnc_port: vncPort,
      vnc_backend: `tcp://${vncAdvertiseHost}:${vncPort}`,
      qmp_socket: path.join(runDir, `${id}.qmp`),
      serial_log: path.join(runDir, `${id}.serial.log`),
      power_state: "poweredOff",
      pid: null,
      accel: hw.kvm_ready ? "kvm" : "tcg",
      arch: hw.arch,
      ha_protected: !!body.ha_protected,
      ha_priority: haPriorityOf(body),
      replication: null,
      last_migration: null,
      created_at: new Date().toISOString(),
    };
  };

  const ensureDisk = async (diskPath: string, sizeGb: number, baseImage?: string | null) => {
    if (zfsStore.isZvolPath(diskPath)) {
      await zfsStore.createZvol(zfsStore.zvolDataset(diskPath), sizeGb, fs.existsSync);
      return;
    }
    if (isLvmSharedDiskPath(diskPath)) {
      if (fs.existsSync(diskPath)) return;
      const { vg, lv } = parseLvmDiskPath(diskPath);
      await lvmManager.createVmLv(vg, lv, sizeGb);
      return;
    }
    if (isRbd(diskPath)) {
      if (await diskVisible(diskPath)) return;
      const { pool, image } = parseRbd(diskPath);
      await execFileAsync(RBD_BIN, ["create", "--size", `${sizeGb}G`, `${pool}/${image}`], { timeout: 60_000 });
      return;
    }
    if (fs.existsSync(diskPath)) return;
    const hw = detectHardware();
    if (hw.qemu_img_bin && baseImage) {
      // Copy-on-write layer over the image; grows to sizeGb (never smaller than the image).
      const info = JSON.parse((await execFileAsync(hw.qemu_img_bin, ["info", "--output=json", baseImage], { timeout: 30_000 })).stdout) as { format?: string; "virtual-size"?: number };
      const size = Math.max(sizeGb * 1024 ** 3, Number(info["virtual-size"] ?? 0));
      await execFileAsync(hw.qemu_img_bin, ["create", "-q", "-f", "qcow2", "-F", info.format ?? "qcow2", "-b", baseImage, diskPath, String(size)], { timeout: 60_000 });
    } else if (hw.qemu_img_bin) {
      await execFileAsync(hw.qemu_img_bin, ["create", "-q", "-f", "qcow2", diskPath, `${sizeGb}G`], { timeout: 30_000 });
    } else {
      fs.writeFileSync(diskPath, Buffer.alloc(1024));
    }
  };

  const resizeDisk = async (diskPath: string, currentSizeGb: number, newSizeGb: number) => {
    if (newSizeGb < currentSizeGb) {
      throw Object.assign(new Error(`Refusing to shrink disk ${diskPath} from ${currentSizeGb}G to ${newSizeGb}G`), { status: 400 });
    }
    if (newSizeGb === currentSizeGb) return;
    if (isRbd(diskPath)) {
      const { pool, image } = parseRbd(diskPath);
      await execFileAsync(RBD_BIN, ["resize", "--size", `${newSizeGb}G`, `${pool}/${image}`], { timeout: 60_000 });
      return;
    }
    if (zfsStore.isZvolPath(diskPath)) {
      await execFileAsync(zfsStore.ZFS_BIN, ["set", `volsize=${newSizeGb}G`, zfsStore.zvolDataset(diskPath)], { timeout: 60_000 });
      return;
    }
    if (isLvmSharedDiskPath(diskPath)) {
      const { vg, lv } = parseLvmDiskPath(diskPath);
      await lvmManager.extendLv(vg, lv, newSizeGb);
      return;
    }
    const hw = detectHardware();
    if (hw.qemu_img_bin) {
      await execFileAsync(hw.qemu_img_bin, ["resize", diskPath, `${newSizeGb}G`], { timeout: 60_000 });
    }
  };

  const vmAllDisks = (vm: Pick<HostVmRecord, "disks" | "disk_path" | "disk_gb" | "datastore">): HostVmDisk[] =>
    vm.disks?.length
      ? vm.disks
      : [{ id: "disk0", bus: "virtio-blk", path: vm.disk_path, size_gb: vm.disk_gb, datastore: vm.datastore ?? null, boot_order: 1 }];

  const activateVmLvmDisks = async (vm: Pick<HostVmRecord, "disks" | "disk_path" | "disk_gb" | "datastore">, mode: "exclusive" | "shared" | "inactive") => {
    for (const d of vmAllDisks(vm)) {
      if (isLvmSharedDiskPath(d.path)) {
        const { vg, lv } = parseLvmDiskPath(d.path);
        await lvmManager.activateLv(vg, lv, mode);
      }
    }
  };

  /** HA admission control for user-initiated power-ons of protected VMs (HA restarts and migrations are exempt). */
  const admit = (vm: Pick<HostVmRecord, "id" | "memory_mb" | "vcpus" | "ha_protected" | "ha_priority">) => {
    if (!ha || !vm.ha_protected || vm.ha_priority === "disabled") return;
    const adm = ha.admissionCheck(vm.id, vm.memory_mb, vm.vcpus);
    if (!adm.ok) throw Object.assign(new Error(String(adm.reason)), { status: 409 });
  };

  const createVm = async (body: Record<string, unknown>): Promise<HostVmRecord> => {
    const rec = await buildRecord(body);
    if (vms.has(rec.id)) throw new Error(`VM ${rec.id} already exists on this host`);
    if (body.power_on) admit(rec); // refuse before creating anything
    const allDisks = rec.disks?.length ? rec.disks : [{ id: "disk0", bus: "virtio-blk" as const, path: rec.disk_path, size_gb: rec.disk_gb }];
    for (let i = 0; i < allDisks.length; i++) {
      await ensureDisk(allDisks[i].path, allDisks[i].size_gb, i === 0 ? rec.base_image : null);
    }
    vms.set(rec.id, rec);
    persistState();
    if (body.power_on) {
      return await powerVm(rec.id, "on");
    }
    return rec;
  };

  /** Single source of truth for the QEMU device model (power-on and incoming migration must match). */
  const buildQemuArgs = (vm: HostVmRecord, mode: { incoming?: boolean; paused?: boolean } = {}): string[] => {
    const hw = detectHardware();
    const useKvm = hw.kvm_ready;
    const args: string[] = [];
    const cpuModel = resolveEvcCpuModel(vm.evc_mode, hw.arch, useKvm);
    if (hw.arch === "arm64") {
      args.push("-machine", useKvm ? "virt,accel=kvm,gic-version=host" : "virt,accel=tcg", "-cpu", cpuModel);
    } else {
      const smm = vm.secure_boot ? ",smm=on" : "";
      args.push("-machine", useKvm ? `q35,accel=kvm${smm}` : `q35,accel=tcg${smm}`, "-cpu", cpuModel);
    }
    const primaryDisk = vm.disks?.[0]
      ? { ...vm.disks[0], path: vm.disk_path }
      : { id: "disk0", bus: "virtio-blk" as const, path: vm.disk_path, size_gb: vm.disk_gb };
    args.push(
      "-name",
      vm.name,
      "-smp",
      String(vm.vcpus),
      "-m",
      String(vm.memory_mb),
      "-qmp",
      `unix:${vm.qmp_socket},server=on,wait=off`,
      "-vnc",
      `${vncBindHost}:${vm.vnc_display}`,
      "-chardev",
      `file,id=ser0,path=${vm.serial_log || path.join(runDir, `${vm.id}.serial.log`)},append=on`,
      "-serial",
      "chardev:ser0",
      ...buildDiskBlockdevArgs(primaryDisk, 0, {
        isRbd,
        parseRbd,
        isRawBlock: (p) => zfsStore.isZvolPath(p) || isLvmSharedDiskPath(p),
        isShared: isSharedPath,
      }),
      "-device",
      "virtio-blk-pci,drive=disk0,id=vdisk0",
    );
    const nics = vm.networks || [];
    if (nics.length === 0) {
      args.push("-netdev", "user,id=net0", "-device", `virtio-net-pci,netdev=net0,mac=${vm.mac_address},romfile=`);
    } else {
      nics.forEach((n, i) => {
        args.push("-netdev", `tap,id=net${i},ifname=${n.tap},script=no,downscript=no`, "-device", `virtio-net-pci,netdev=net${i},mac=${n.mac},romfile=`);
      });
    }
    args.push("-device", "qemu-xhci", "-device", "usb-kbd", "-device", "usb-tablet");
    if (hw.arch === "arm64") {
      args.push("-device", "virtio-gpu-pci");
    } else {
      args.push("-vga", "std");
    }
    // QEMU guest agent channel (org.qemu.guest_agent.0): guest-exec, fs-freeze. It is added AFTER every device that
    // existed before it: QEMU hands out PCI slots in command-line order, so putting virtio-serial-pci earlier would
    // move the disk and NIC to new slots (new guest NIC names, lost static IPs) and break incoming migration from a
    // source started with the older device order.
    args.push(...guestAgentQemuArgs(vm));
    args.push(
      ...buildEnterpriseQemuArgs({
        vmId: vm.id,
        memoryMb: vm.memory_mb,
        vcpus: vm.vcpus,
        arch: hw.arch,
        disks: vm.disks || [],
        isRbd,
        parseRbd,
        isRawBlock: (p) => zfsStore.isZvolPath(p) || isLvmSharedDiskPath(p),
        isShared: isSharedPath,
        vtpm: vm.vtpm,
        vtpmSockPath: path.join(runDir, `${vm.id}.swtpm.sock`),
        secureBoot: vm.secure_boot,
        nvramPath: path.join(nvramDir, `${vm.id}_VARS.secboot.fd`),
        pciDevices: vm.pci_devices,
        usbDevices: vm.usb_devices,
        numa: vm.numa,
        balloon: vm.balloon,
        migrationTlsDir,
        migrationTlsEndpoint: mode.incoming ? "server" : "client",
      }),
    );
    if (vm.kernel) {
      args.push("-kernel", vm.kernel);
      if (vm.initrd) args.push("-initrd", vm.initrd);
      if (vm.append) args.push("-append", vm.append);
    } else if (!vm.secure_boot && hw.uefi_firmware && (vm.firmware !== "bios" || hw.arch === "arm64")) {
      args.push(...uefiArgs(hw.uefi_firmware, vm.id));
    }
    if (vm.iso_path && fs.existsSync(vm.iso_path)) {
      args.push("-cdrom", vm.iso_path, "-boot", "d");
    }
    if (vm.seed_iso && fs.existsSync(vm.seed_iso)) {
      // Read-only data CD (e.g. cloud-init NoCloud "cidata"); does not change the boot order.
      args.push("-drive", `file=${vm.seed_iso},media=cdrom,readonly=on,if=none,id=seed0`, "-device", "ide-cd,drive=seed0");
    }
    if (mode.incoming) args.push("-incoming", "defer");
    if (mode.paused) args.push("-S");
    return args;
  };

  const attachNics = async (vm: HostVmRecord) => {
    for (const [i, n] of (vm.networks || []).entries()) {
      n.tap = await overlay.attachTap(n.segment_id, vm.id, i);
    }
  };

  const detachNics = async (vm: HostVmRecord) => {
    for (const [i] of (vm.networks || []).entries()) await overlay.detachTap(vm.id, i).catch(() => undefined);
  };

  const swtpmPids = new Map<string, number>();

  const stopSwtpm = async (vmId: string) => {
    const pidFile = path.join(runDir, `${vmId}.swtpm.pid`);
    const sockPath = path.join(runDir, `${vmId}.swtpm.sock`);
    let pid = swtpmPids.get(vmId) ?? null;
    if (!pid && fs.existsSync(pidFile)) {
      const parsed = Number(fs.readFileSync(pidFile, "utf-8").trim());
      if (Number.isInteger(parsed) && parsed > 0) pid = parsed;
    }
    if (pid && isProcessAlive(pid)) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        // already exited
      }
      if (!(await waitForExit(pid, 2000))) {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          // already exited
        }
        await waitForExit(pid, 1000);
      }
    }
    swtpmPids.delete(vmId);
    if (fs.existsSync(pidFile)) fs.rmSync(pidFile, { force: true });
    if (fs.existsSync(sockPath)) fs.rmSync(sockPath, { force: true });
  };

  const startSwtpm = async (vm: HostVmRecord) => {
    if (!vm.vtpm) return;
    const hw = detectHardware();
    if (!hw.swtpm_bin) throw new Error("swtpm binary not installed on host (required for vtpm=true)");
    await stopSwtpm(vm.id);
    const tpmDir = path.join(stateDir, "tpm", vm.id);
    const sockPath = path.join(runDir, `${vm.id}.swtpm.sock`);
    const pidFile = path.join(runDir, `${vm.id}.swtpm.pid`);
    fs.mkdirSync(tpmDir, { recursive: true, mode: 0o700 });
    await execFileAsync(
      hw.swtpm_bin,
      [
        "socket",
        "--tpm2",
        "--tpmstate",
        `dir=${tpmDir}`,
        "--ctrl",
        `type=unixio,path=${sockPath}`,
        "--pid",
        `file=${pidFile}`,
        "--daemon",
      ],
      { timeout: 15_000 },
    );
    for (let i = 0; i < 40 && !fs.existsSync(sockPath); i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    if (fs.existsSync(pidFile)) {
      const parsed = Number(fs.readFileSync(pidFile, "utf-8").trim());
      if (Number.isInteger(parsed) && parsed > 0) swtpmPids.set(vm.id, parsed);
    }
  };

  const launchQemu = async (vm: HostVmRecord, mode: { incoming?: boolean; paused?: boolean } = {}) => {
    if (vm.pci_devices?.length) {
      assertSafePciPassthrough(vm.pci_devices, pciSysfsRoot);
    }
    const hw = detectHardware();
    if (!hw.qemu_bin) throw new Error(`QEMU binary not installed on bare-metal host (${hw.arch})`);
    if (vm.secure_boot) {
      prepareSecureBootNvram(path.join(nvramDir, `${vm.id}_VARS.secboot.fd`));
    }
    if (fs.existsSync(vm.qmp_socket)) fs.rmSync(vm.qmp_socket, { force: true });
    await attachNics(vm);
    if (vm.vtpm) {
      try {
        await startSwtpm(vm);
      } catch (err) {
        await detachNics(vm);
        throw err;
      }
    }
    const args = buildQemuArgs(vm, mode);
    const logFile = path.join(runDir, `${vm.id}.qemu.log`);
    const outFd = fs.openSync(logFile, "a");
    const pin = hw.kvm_ready ? kvmCpuAffinity() : null;
    const taskset = pin ? firstExisting(["/usr/bin/taskset", "/bin/taskset"]) : null;
    const [bin, argv] = pin && taskset ? [taskset, ["-c", pin.cpus, hw.qemu_bin, ...args]] : [hw.qemu_bin, args];
    if (pin) fs.appendFileSync(logFile, `[hostd] ${pin.reason}: cpus ${pin.cpus}\n`);
    const child = spawn(bin, argv, { stdio: ["ignore", outFd, outFd], shell: false, detached: true });
    child.unref();
    fs.closeSync(outFd);
    vm.pid = child.pid ?? null;
    vm.accel = hw.kvm_ready ? "kvm" : "tcg";
    await new Promise((r) => setTimeout(r, 400));
    if (!isProcessAlive(vm.pid)) {
      vm.pid = null;
      vm.power_state = "poweredOff";
      await stopSwtpm(vm.id).catch(() => undefined);
      await detachNics(vm).catch(() => undefined);
      persistState();
      const stderr = fs.existsSync(logFile) ? fs.readFileSync(logFile, "utf-8").slice(-600) : "unknown QEMU exit";
      throw new Error(`QEMU exited immediately: ${stderr}`);
    }
  };

  /** Stop QEMU. `hard` = immediate SIGKILL (HA isolation response: storage may be unreachable and a
   *  graceful quit would block flushing to it). */
  const killQemu = async (vm: HostVmRecord, opts: { hard?: boolean } = {}) => {
    if (vm.pid && isProcessAlive(vm.pid) && opts.hard) {
      try {
        process.kill(vm.pid, "SIGKILL");
      } catch {
        // already gone
      }
      await waitForExit(vm.pid, 5000);
    }
    if (vm.pid && isProcessAlive(vm.pid)) {
      await qmpOnce(vm.qmp_socket, "quit").catch(() => undefined);
      if (!(await waitForExit(vm.pid, 3000))) {
        try {
          process.kill(vm.pid, "SIGKILL");
        } catch {
          // already gone
        }
        await waitForExit(vm.pid, 2000);
      }
    }
    vm.pid = null;
    await stopSwtpm(vm.id).catch(() => undefined);
    await activateVmLvmDisks(vm, "inactive").catch(() => undefined);
  };

  /** Ask the guest OS to stop or restart. Returns once the guest has the request; the VM is off when QEMU exits. */
  const guestPowerVm = async (id: string, action: "shutdown" | "reboot"): Promise<HostVmRecord & { guest_power_method: "guest-agent" | "acpi" }> => {
    refreshVmStates();
    const vm = vms.get(id);
    if (!vm) throw new Error(`Host VM ${id} not found`);
    const pid = vm.pid;
    if (vm.power_state !== "poweredOn" || !pid) throw Object.assign(new Error(`VM ${id} is ${vm.power_state}; guest ${action} needs a running guest`), { status: 409 });
    const earlier = vm.guest_shutdown ?? null;
    // recorded before the request: a fast guest can be gone before the agent call returns
    if (action === "shutdown") {
      vm.guest_shutdown = { pid, requested_at: Date.now() };
      persistState();
    }
    try {
      const method = await guestPower(vm, action);
      if (action === "reboot") {
        vm.guest_shutdown = null;
        persistState();
      }
      if (action === "shutdown") {
        const watch = setInterval(() => {
          if (isProcessAlive(pid) && vm.guest_shutdown?.pid === pid && Date.now() - vm.guest_shutdown.requested_at < GUEST_SHUTDOWN_WINDOW_MS) return;
          clearInterval(watch);
          refreshVmStates();
        }, 500);
        watch.unref();
      }
      return { ...vm, guest_power_method: method };
    } catch (err) {
      // a refused request does not withdraw a shutdown the guest accepted before
      vm.guest_shutdown = earlier;
      persistState();
      throw err;
    }
  };

  const powerVm = async (id: string, action: "on" | "off" | "reset" | "suspend"): Promise<HostVmRecord> => {
    refreshVmStates();
    const vm = vms.get(id);
    if (!vm) throw new Error(`Host VM ${id} not found`);
    await guestShutdownCleanup.get(id);
    if (vm.power_state === "migrating" || vm.power_state === "incoming") throw new Error(`VM ${id} is ${vm.power_state}`);
    vm.guest_shutdown = null;

    if (action === "off") {
      // Administrative power-off: HA must not restart this VM, and its replica is retired.
      await stopReplication(vm).catch(() => undefined);
      await killQemu(vm);
      await detachNics(vm);
      vm.power_state = "poweredOff";
      persistState();
      ha?.unregister(vm.id);
      return vm;
    }
    if (action === "suspend") {
      if (vm.pid && isProcessAlive(vm.pid)) {
        await qmpOnce(vm.qmp_socket, "stop");
        vm.power_state = "suspended";
        persistState();
      }
      return vm;
    }
    if (action === "reset") {
      if (vm.pid && isProcessAlive(vm.pid)) {
        await qmpOnce(vm.qmp_socket, "system_reset");
        vm.power_state = "poweredOn";
        persistState();
        return vm;
      }
      return powerVm(id, "on");
    }
    // on
    if (vm.power_state === "suspended" && vm.pid && isProcessAlive(vm.pid)) {
      await qmpOnce(vm.qmp_socket, "cont");
      vm.power_state = "poweredOn";
      persistState();
      return vm;
    }
    if (vm.power_state === "poweredOn" && isProcessAlive(vm.pid)) return vm;
    if (ha && vm.ha_protected && ha.ownedElsewhere(vm.id)) {
      throw new Error(`VM ${vm.id} is owned by host ${ha.getRegistryEntry(vm.id)?.owner} (HA registry); refusing a second copy`);
    }
    if (vm.evc_mode) {
      const evc = checkEvcCompatibility(detectHostCpuCapabilities(), vm.evc_mode);
      if (!evc.compatible) {
        throw Object.assign(new Error(evc.reason || `Host CPU incompatible with EVC mode ${vm.evc_mode}`), { status: 409 });
      }
    }
    if (vm.pci_devices?.length) {
      assertSafePciPassthrough(vm.pci_devices, pciSysfsRoot);
    }
    admit(vm);
    const allDisks = vmAllDisks(vm);
    for (let i = 0; i < allDisks.length; i++) {
      await ensureDisk(allDisks[i].path, allDisks[i].size_gb, i === 0 ? vm.base_image : null);
    }
    await activateVmLvmDisks(vm, "exclusive");
    try {
      await launchQemu(vm);
    } catch (err) {
      await activateVmLvmDisks(vm, "inactive").catch(() => undefined);
      throw err;
    }
    vm.power_state = "poweredOn";
    persistState();
    if (ha && vm.ha_protected) ha.claim(vm.id, vmSpec(vm), { replica_host: vm.replication?.target_host ?? null });
    return vm;
  };

  const deleteVm = async (id: string): Promise<void> => {
    const vm = vms.get(id);
    if (!vm) return;
    await powerVm(id, "off").catch(() => undefined);
    await stopSwtpm(id).catch(() => undefined);
    const seenPaths = new Set<string>();
    for (const d of vmAllDisks(vm)) {
      if (seenPaths.has(d.path)) continue;
      seenPaths.add(d.path);
      await removeDisk(d.path, lvmManager);
    }
    if (fs.existsSync(vm.qmp_socket)) fs.rmSync(vm.qmp_socket, { force: true });
    fs.rmSync(path.join(stateDir, "tpm", id), { recursive: true, force: true });
    fs.rmSync(path.join(nvramDir, `${id}_VARS.fd`), { force: true });
    fs.rmSync(path.join(nvramDir, `${id}_VARS.secboot.fd`), { force: true });
    ha?.unregister(id);
    vms.delete(id);
    persistState();
  };

  const qcow2Snapshot = (vm: HostVmRecord, name: string) => {
    const matches = readQcow2Info(vm.disk_path)?.snapshots.filter((snap) => snap.name === name);
    const snap = matches?.[0];
    if (!snap?.id || matches?.length !== 1) return undefined;
    return {
      external_id: JSON.stringify(["qcow2", snap.id, snap.created_at, snap.date_nsec]),
      hasVmState: snap.vm_state_bytes > 0,
    };
  };

  const snapshotOp = async (id: string, op: "create" | "revert" | "delete", snapName: string, snapOpts: { protect?: boolean; expectedIdentity?: string } = {}) => {
    const vm = vms.get(id);
    if (!vm) throw new Error(`Host VM ${id} not found`);
    const safeSnap = assertSafeId(snapName, "snapshot name");
    const running = Boolean(vm.pid && isProcessAlive(vm.pid));
    const native = await nativeSnapshotOp(vm, op, safeSnap, { running, ...snapOpts });
    if (native) return native;

    let external_id: string | undefined;
    if (op === "create" && readQcow2Info(vm.disk_path)?.snapshots.some((snap) => snap.name === safeSnap)) {
      throw Object.assign(new Error("A snapshot with the exact name already exists."), { status: 409 });
    }
    if (op === "revert" && snapOpts.expectedIdentity !== undefined) {
      const snapshot = qcow2Snapshot(vm, safeSnap);
      if (snapshot?.external_id !== snapOpts.expectedIdentity) {
        throw Object.assign(new Error("The approved snapshot identity is missing or differs from the live snapshot."), { status: 409 });
      }
      if (snapshot.hasVmState !== running) {
        throw Object.assign(new Error(snapshot.hasVmState
          ? "Power on the VM before reverting a QCOW2 snapshot with VM state."
          : "Power off the VM before reverting a disk-only QCOW2 snapshot."), { status: 409 });
      }
      external_id = snapshot.external_id;
    }
    if (running) {
      // Running VM: internal snapshot through QEMU itself (the image is locked by the process).
      const hmp = op === "create" ? `savevm ${safeSnap}` : op === "revert" ? `loadvm ${safeSnap}` : `delvm ${safeSnap}`;
      const out = await qmpOnce<string>(vm.qmp_socket, "human-monitor-command", { "command-line": hmp });
      if (out && /error/i.test(out)) throw new Error(out.trim());
    } else {
      const hw = detectHardware();
      if (!hw.qemu_img_bin) throw new Error("qemu-img not available on host");
      const flag = op === "create" ? "-c" : op === "revert" ? "-a" : "-d";
      await execFileAsync(hw.qemu_img_bin, ["snapshot", flag, safeSnap, vm.disk_path], { timeout: 30_000 });
    }
    if (op === "create") {
      external_id = qcow2Snapshot(vm, safeSnap)?.external_id;
      if (!external_id) throw new Error("Created QCOW2 snapshot identity could not be read.");
    }
    return { ok: true, vm_id: id, snapshot: safeSnap, op, live: running, external_id };
  };

  // ------------------------------------------------------------------
  // Live migration
  // ------------------------------------------------------------------
  const incoming = new Map<
    string,
    { vm: HostVmRecord; storage: "shared" | "copy"; port: number; nbdPort?: number; createdDisks: string[]; exportIds: string[] }
  >();

  const prepareIncoming = async (body: Record<string, unknown>) => {
    const spec = (body.vm || {}) as Record<string, unknown>;
    const storage = body.storage === "copy" ? "copy" : "shared";
    const id = assertSafeId(spec.id, "vm id");
    if (
      (Array.isArray(spec.pci_devices) && spec.pci_devices.length > 0) ||
      (Array.isArray(spec.usb_devices) && spec.usb_devices.length > 0)
    ) {
      throw Object.assign(new Error(`VM ${id} has host PCI/USB passthrough devices attached and cannot be live-migrated`), { status: 409 });
    }
    if (spec.evc_mode) {
      const evc = checkEvcCompatibility(detectHostCpuCapabilities(), String(spec.evc_mode));
      if (!evc.compatible) {
        throw Object.assign(new Error(evc.reason || `Target host CPU incompatible with EVC mode ${String(spec.evc_mode)}`), { status: 409 });
      }
    }
    const existing = vms.get(id);
    if (existing && isProcessAlive(existing.pid)) throw new Error(`VM ${id} already running on this host`);
    if (existing) vms.delete(id);

    const createdDisks: string[] = [];
    let diskSpec = spec;
    if (storage === "copy") {
      const sizeEntries = Array.isArray(body.disk_virtual_sizes)
        ? (body.disk_virtual_sizes as Array<{ id?: string; node?: string; size_bytes?: number }>)
        : [{ id: "disk0", node: "disk0", size_bytes: Number(body.disk_virtual_size || 0) }];
      if (!sizeEntries.length || !Number(sizeEntries[0]?.size_bytes || 0)) {
        throw new Error("disk_virtual_size required for storage=copy");
      }
      const hw = detectHardware();
      if (!hw.qemu_img_bin) throw new Error("qemu-img not available");
      const specDisks = Array.isArray(spec.disks) ? (spec.disks as Array<Record<string, unknown>>) : [];
      const nextDisks: Array<Record<string, unknown>> = [];
      for (let i = 0; i < sizeEntries.length; i++) {
        const entry = sizeEntries[i];
        const diskId = String(entry.id || specDisks[i]?.id || `disk${i}`);
        const sizeBytes = Number(entry.size_bytes || 0);
        if (!sizeBytes) throw new Error(`disk_virtual_size required for disk ${diskId}`);
        const diskPath = i === 0 ? path.join(disksDir, `${id}.qcow2`) : path.join(disksDir, `${id}-${diskId}.qcow2`);
        if (fs.existsSync(diskPath)) fs.rmSync(diskPath);
        await execFileAsync(hw.qemu_img_bin, ["create", "-q", "-f", "qcow2", diskPath, String(sizeBytes)], { timeout: 30_000 });
        createdDisks.push(diskPath);
        nextDisks.push({ ...(specDisks[i] || {}), id: diskId, path: diskPath, datastore: null });
      }
      diskSpec = { ...spec, disk_path: createdDisks[0], datastore: null, ...(nextDisks.length ? { disks: nextDisks } : {}) };
    } else {
      if (typeof spec.disk_path !== "string" || !(await diskVisible(spec.disk_path, lvmManager))) {
        throw new Error(`shared storage migration: disk ${String(spec.disk_path)} is not visible on this host (${typeof spec.disk_path === "string" ? await diskVisibilityDetail(spec.disk_path) : "no disk path"})`);
      }
      if (Array.isArray(spec.disks)) {
        for (const rawDisk of spec.disks as Array<{ path?: unknown }>) {
          if (typeof rawDisk?.path === "string" && rawDisk.path !== spec.disk_path && !(await diskVisible(rawDisk.path, lvmManager))) {
            throw new Error(`shared storage migration: disk ${rawDisk.path} is not visible on this host (${await diskVisibilityDetail(rawDisk.path)})`);
          }
        }
      }
    }
    const vm = await buildRecord(diskSpec, true);
    vm.power_state = "incoming";
    vms.set(id, vm);
    persistState();
    const exportIds: string[] = [];
    try {
      if (storage === "shared") {
        await activateVmLvmDisks(vm, "shared");
      }
      await launchQemu(vm, { incoming: true });
      const qmp = await QmpClient.connectRetry(vm.qmp_socket);
      try {
        await qmp.execute("migrate-set-capabilities", { capabilities: [{ capability: "events", state: true }] });
        if (migrationTlsDir) {
          await qmp.execute("migrate-set-parameters", { "tls-creds": "mig-tls" });
        }
        const migPort = await freePort(49152, 49352, usedPorts);
        usedPorts.add(migPort);
        await qmp.execute("migrate-incoming", { uri: `tcp:0.0.0.0:${migPort}` });
        let nbdPort: number | undefined;
        const nbdExports: string[] = [];
        if (storage === "copy") {
          nbdPort = await freePort(10809, 11009, usedPorts);
          usedPorts.add(nbdPort);
          await qmp.execute("nbd-server-start", {
            addr: { type: "inet", data: { host: "0.0.0.0", port: String(nbdPort) } },
            ...(migrationTlsDir ? { "tls-creds": "mig-tls" } : {}),
          });
          const disksCount = vmAllDisks(vm).length;
          for (let i = 0; i < disksCount; i++) {
            const expId = i === 0 ? "mig-export" : `mig-export-${i}`;
            const nodeName = `disk${i}`;
            await qmp.execute("block-export-add", { type: "nbd", id: expId, "node-name": nodeName, name: nodeName, writable: true });
            exportIds.push(expId);
            nbdExports.push(nodeName);
          }
        }
        incoming.set(id, { vm, storage, port: migPort, nbdPort, createdDisks, exportIds });
        return {
          vm_id: id,
          migration_uri: `tcp:${migrationAddress}:${migPort}`,
          nbd: nbdPort ? { host: migrationAddress, port: nbdPort, export: "disk0", exports: nbdExports } : null,
        };
      } finally {
        qmp.close();
      }
    } catch (e) {
      await killQemu(vm);
      await detachNics(vm);
      vms.delete(id);
      for (const p of createdDisks) fs.rmSync(p, { force: true });
      persistState();
      throw e;
    }
  };

  const completeIncoming = async (id: string) => {
    const inc = incoming.get(id);
    if (!inc) throw new Error(`no incoming migration for ${id}`);
    const qmp = await QmpClient.connect(inc.vm.qmp_socket);
    try {
      if (inc.storage === "copy") {
        for (const expId of inc.exportIds) {
          await qmp.execute("block-export-del", { id: expId }).catch(() => undefined);
        }
        await qmp.execute("nbd-server-stop").catch(() => undefined);
      }
      if (inc.storage === "shared") {
        await activateVmLvmDisks(inc.vm, "exclusive");
      }
      const st = await qmp.execute<{ status: string; running: boolean }>("query-status");
      if (!st.running) await qmp.execute("cont");
      const after = await qmp.execute<{ status: string; running: boolean }>("query-status");
      inc.vm.power_state = after.running ? "poweredOn" : "suspended";
    } finally {
      qmp.close();
    }
    usedPorts.delete(inc.port);
    if (inc.nbdPort) usedPorts.delete(inc.nbdPort);
    incoming.delete(id);
    persistState();
    if (ha && inc.vm.ha_protected) ha.claim(inc.vm.id, vmSpec(inc.vm), { replica_host: null });
    return inc.vm;
  };

  const abortIncoming = async (id: string) => {
    const inc = incoming.get(id);
    if (!inc) return { aborted: false };
    await killQemu(inc.vm);
    await detachNics(inc.vm);
    for (const p of inc.createdDisks) fs.rmSync(p, { force: true });
    vms.delete(id);
    incoming.delete(id);
    usedPorts.delete(inc.port);
    if (inc.nbdPort) usedPorts.delete(inc.nbdPort);
    persistState();
    return { aborted: true };
  };

  const migrateVm = async (id: string, body: Record<string, unknown>) => {
    refreshVmStates();
    const vm = vms.get(id);
    if (!vm) throw new Error(`Host VM ${id} not found`);
    if ((vm.pci_devices && vm.pci_devices.length > 0) || (vm.usb_devices && vm.usb_devices.length > 0)) {
      throw Object.assign(new Error(`VM ${id} has host PCI/USB passthrough devices attached and cannot be live-migrated`), { status: 409 });
    }
    if (vm.power_state !== "poweredOn" || !isProcessAlive(vm.pid)) throw new Error(`VM ${id} must be powered on for live migration`);
    if (vm.replication) throw new Error(`stop replication of ${id} before migrating it`);
    const targetUrl = String(body.target_url || "");
    if (!/^https?:\/\/\S+$/.test(targetUrl)) throw new Error("target_url required");
    const targetToken = body.target_token ? String(body.target_token) : undefined;
    const targetHostname = body.tls_hostname ? String(body.tls_hostname) : new URL(targetUrl).hostname;
    const allDisks = vmAllDisks(vm);
    const storage = body.storage === "copy" ? "copy" : allDisks.every((d) => isSharedPath(d.path)) ? "shared" : "copy";
    const downtimeMs = Math.max(10, Math.min(5000, Number(body.max_downtime_ms || 300)));
    const bandwidthMbps = Math.max(100, Math.min(400_000, Number(body.max_bandwidth_mbps || 10_000)));

    const t0 = Date.now();
    const diskVirtualSizes: Array<{ id: string; node: string; size_bytes: number }> = [];
    if (storage === "copy") {
      const hw = detectHardware();
      for (let i = 0; i < allDisks.length; i++) {
        const { stdout } = await execFileAsync(hw.qemu_img_bin || "qemu-img", ["info", "-U", "--output=json", allDisks[i].path], { timeout: 15_000 });
        diskVirtualSizes.push({
          id: allDisks[i].id,
          node: `disk${i}`,
          size_bytes: Number((JSON.parse(stdout) as { "virtual-size": number })["virtual-size"]),
        });
      }
    } else {
      await activateVmLvmDisks(vm, "shared");
    }
    const prep = await callPeer(targetUrl, targetToken, "POST", "/host/v1/migrations/incoming", {
      vm: vmSpec(vm),
      storage,
      disk_virtual_size: diskVirtualSizes[0]?.size_bytes || 0,
      ...(diskVirtualSizes.length ? { disk_virtual_sizes: diskVirtualSizes } : {}),
    });
    const tPrepared = Date.now();
    vm.power_state = "migrating";
    persistState();

    const qmp = await QmpClient.connect(vm.qmp_socket);
    const stats: Record<string, unknown> = { vm_id: id, storage, target_url: targetUrl, migration_uri: prep.migration_uri };
    const mirrorJobs: Array<{ jobId: string; targetNode: string }> = [];
    try {
      if (storage === "copy") {
        const nbd = prep.nbd as { host: string; port: number; export: string; exports?: string[] };
        const exportNames = nbd.exports?.length ? nbd.exports : [nbd.export];
        const tMirror = Date.now();
        for (let i = 0; i < exportNames.length; i++) {
          const targetNode = i === 0 ? "mig-target" : `mig-target-${i}`;
          const jobId = i === 0 ? "mig-mirror" : `mig-mirror-${i}`;
          const deviceNode = exportNames[i];
          await qmp.execute("blockdev-add", {
            driver: "nbd",
            "node-name": targetNode,
            server: { type: "inet", host: nbd.host, port: String(nbd.port) },
            export: deviceNode,
            ...(migrationTlsDir ? { "tls-creds": "mig-tls", "tls-hostname": String(body.tls_hostname || nbd.host || targetHostname) } : {}),
          });
          await qmp.execute("blockdev-mirror", { "job-id": jobId, device: deviceNode, target: targetNode, sync: "full" });
          mirrorJobs.push({ jobId, targetNode });
        }
        for (;;) {
          const jobs = await qmp.execute<Array<{ device: string; ready: boolean; offset: number; len: number; status?: string }>>("query-block-jobs");
          let allReady = true;
          let totalMirrored = 0;
          for (const mj of mirrorJobs) {
            const j = jobs.find((x) => x.device === mj.jobId);
            if (!j) throw new Error(`block mirror job ${mj.jobId} disappeared`);
            totalMirrored += j.len;
            if (!j.ready) allReady = false;
          }
          if (allReady) {
            stats.disk_bytes_mirrored = totalMirrored;
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        stats.disk_mirror_ms = Date.now() - tMirror;
      }
      await qmp.execute("migrate-set-capabilities", {
        capabilities: [
          { capability: "events", state: true },
          // Non-shared storage: stop at pre-switchover (guest CPUs paused) so the disk mirror can be
          // drained and detached before block devices are inactivated and handed to the target.
          { capability: "pause-before-switchover", state: storage === "copy" },
        ],
      });
      await qmp.execute("migrate-set-parameters", {
        "downtime-limit": downtimeMs,
        "max-bandwidth": Math.floor((bandwidthMbps * 1_000_000) / 8),
        ...(migrationTlsDir ? { "tls-creds": "mig-tls", "tls-hostname": targetHostname } : {}),
      });
      const tMigrate = Date.now();
      await qmp.execute("migrate", { uri: String(prep.migration_uri) });
      let info: Record<string, unknown> = {};
      for (;;) {
        info = await qmp.execute<Record<string, unknown>>("query-migrate");
        if (info.status === "completed") break;
        if (info.status === "pre-switchover") {
          const tSwitch = Date.now();
          for (const mj of mirrorJobs) {
            await qmp.execute("block-job-cancel", { device: mj.jobId });
            // A READY mirror that is cancelled completes as a point-in-time copy: BLOCK_JOB_COMPLETED.
            await qmp.waitEvent(["BLOCK_JOB_COMPLETED", "BLOCK_JOB_CANCELLED"], (e) => e.data?.device === mj.jobId, 30_000);
            await qmp.execute("blockdev-del", { "node-name": mj.targetNode }).catch(() => undefined);
          }
          stats.mirror_drain_ms = Date.now() - tSwitch;
          await qmp.execute("migrate-continue", { state: "pre-switchover" });
          continue;
        }
        if (info.status === "failed" || info.status === "cancelled") throw new Error(`migration ${String(info.status)}: ${String(info["error-desc"] || "")}`);
        await new Promise((r) => setTimeout(r, 10));
      }
      const tCompleted = Date.now();
      const done = await callPeer(targetUrl, targetToken, "POST", `/host/v1/migrations/${encodeURIComponent(id)}/complete`, {});
      const tResumed = Date.now();
      const ram = (info.ram || {}) as Record<string, unknown>;
      Object.assign(stats, {
        status: "completed",
        qemu_downtime_ms: info.downtime,
        qemu_total_time_ms: info["total-time"],
        qemu_setup_time_ms: info["setup-time"],
        ram_transferred_bytes: ram.transferred,
        ram_total_bytes: ram.total,
        ram_dirty_sync_count: ram["dirty-sync-count"],
        ram_mbps: ram.mbps,
        precopy_ms: tCompleted - tMigrate,
        switchover_to_resume_ms: tResumed - tCompleted,
        prepare_target_ms: tPrepared - t0,
        end_to_end_ms: tResumed - t0,
        target_power_state: done.power_state,
      });
    } catch (e) {
      // Roll back: keep the VM running here and tear down the target side.
      await qmp.execute("migrate_cancel").catch(() => undefined);
      if (storage === "copy") {
        for (const mj of mirrorJobs) {
          await qmp.execute("block-job-cancel", { device: mj.jobId, force: true }).catch(() => undefined);
          await qmp.execute("blockdev-del", { "node-name": mj.targetNode }).catch(() => undefined);
        }
      }
      const st = await qmp.execute<{ running: boolean }>("query-status").catch(() => ({ running: true }));
      if (!st.running) await qmp.execute("cont").catch(() => undefined);
      qmp.close();
      await callPeer(targetUrl, targetToken, "POST", `/host/v1/migrations/${encodeURIComponent(id)}/abort`, {}).catch(() => undefined);
      vm.power_state = "poweredOn";
      persistState();
      throw e;
    }
    qmp.close();
    // Source cleanup: the guest now runs on the target.
    await killQemu(vm);
    await detachNics(vm);
    if (storage === "copy") {
      for (const d of allDisks) await removeDisk(d.path, lvmManager);
    }
    vms.delete(id);
    persistState();
    return stats;
  };

  // ------------------------------------------------------------------
  // Synchronous replication (vSAN-style FTT=1 mirror to a peer host)
  // ------------------------------------------------------------------
  const createReplicaTarget = async (body: Record<string, unknown>) => {
    const spec = (body.vm || {}) as Record<string, unknown>;
    const vmId = assertSafeId(spec.id, "vm id");
    const sourceHost = assertSafeId(body.source_host, "source_host");
    const sizeBytes = Number(body.disk_virtual_size || 0);
    if (!sizeBytes) throw new Error("disk_virtual_size required");
    const hw = detectHardware();
    if (!hw.qemu_img_bin || !hw.qemu_nbd_bin) throw new Error("qemu-img/qemu-nbd not available");
    const old = replicas.get(vmId);
    if (old?.pid && isProcessAlive(old.pid)) {
      process.kill(old.pid, "SIGTERM");
      await waitForExit(old.pid, 3000);
    }
    const diskPath = path.join(replicasDir, `${vmId}.qcow2`);
    if (fs.existsSync(diskPath)) fs.rmSync(diskPath);
    await execFileAsync(hw.qemu_img_bin, ["create", "-q", "-f", "qcow2", diskPath, String(sizeBytes)], { timeout: 30_000 });
    const nbdPort = await freePort(11010, 11210, usedPorts);
    usedPorts.add(nbdPort);
    const logFd = fs.openSync(path.join(runDir, `${vmId}.replica.log`), "a");
    const qemuNbdArgs = [
      "--persistent",
      "--shared=2",
      "--format=qcow2",
      "--cache=writethrough",
      `--export-name=${vmId}`,
      "--bind=0.0.0.0",
      `--port=${nbdPort}`,
      ...(migrationTlsDir
        ? ["--object", `tls-creds-x509,id=mig-tls,dir=${migrationTlsDir},endpoint=server,verify-peer=yes`, "--tls-creds=mig-tls"]
        : []),
      diskPath,
    ];
    const child = spawn(hw.qemu_nbd_bin, qemuNbdArgs, { stdio: ["ignore", logFd, logFd], detached: true, shell: false });
    fs.closeSync(logFd);
    await new Promise((r) => setTimeout(r, 300));
    if (!isProcessAlive(child.pid ?? null)) throw new Error("qemu-nbd exited immediately");
    const rec: ReplicaRec = {
      vm_id: vmId,
      source_host: sourceHost,
      disk_path: diskPath,
      spec: { ...spec, disk_path: diskPath, datastore: null },
      port: nbdPort,
      pid: child.pid ?? null,
      created_at: new Date().toISOString(),
    };
    replicas.set(vmId, rec);
    persistReplicas();
    return { vm_id: vmId, nbd: { host: migrationAddress, port: nbdPort, export: vmId }, host_id: ha?.config.host_id ?? hostId }; // the HA id: what the registry and the replica-holder check compare
  };

  const releaseReplica = async (vmId: string) => {
    const r = replicas.get(vmId);
    if (!r) return;
    if (r.pid && isProcessAlive(r.pid)) {
      process.kill(r.pid, "SIGTERM");
      await waitForExit(r.pid, 5000);
    }
    usedPorts.delete(r.port);
    r.pid = null;
    replicas.delete(vmId);
    persistReplicas();
  };

  const resolvePeerToken = (targetUrl: string, sealedToken?: string | null): string | undefined => {
    if (sealedToken) {
      return unsealLocalSecret(sealedToken, stateDir, sealKeyPath);
    }
    const normUrl = targetUrl.replace(/\/+$/, "");
    const haPeer = ha?.config.peers.find((p) => p.url.replace(/\/+$/, "") === normUrl);
    if (haPeer?.token) return haPeer.token;
    return token || undefined;
  };

  const startReplication = async (id: string, body: Record<string, unknown>) => {
    const vm = vms.get(id);
    if (!vm || !isProcessAlive(vm.pid)) throw new Error(`VM ${id} must be running to start replication`);
    if (vm.replication) throw new Error(`VM ${id} is already replicating to ${vm.replication.target_host}`);
    const targetUrl = String(body.target_url || "");
    if (!/^https?:\/\/\S+$/.test(targetUrl)) throw new Error("target_url required");
    const targetToken = body.target_token ? String(body.target_token) : undefined;
    const effectiveToken = targetToken ?? resolvePeerToken(targetUrl);
    const hw = detectHardware();
    const { stdout } = await execFileAsync(hw.qemu_img_bin || "qemu-img", ["info", "-U", "--output=json", vm.disk_path], { timeout: 15_000 });
    const size = Number((JSON.parse(stdout) as { "virtual-size": number })["virtual-size"]);
    const t = await callPeer(targetUrl, effectiveToken, "POST", "/host/v1/replicas", {
      vm: vmSpec(vm),
      // HA matches replicas to failed peers by HA host id (set by the control plane), not hostd's env id.
      source_host: ha?.config.host_id ?? hostId,
      disk_virtual_size: size,
    });
    const nbd = t.nbd as { host: string; port: number; export: string };
    const targetHostname = body.tls_hostname ? String(body.tls_hostname) : nbd.host || new URL(targetUrl).hostname;
    const t0 = Date.now();
    const qmp = await QmpClient.connect(vm.qmp_socket);
    try {
      await qmp.execute("blockdev-add", {
        driver: "nbd",
        "node-name": "rep-target",
        server: { type: "inet", host: nbd.host, port: String(nbd.port) },
        export: nbd.export,
        ...(migrationTlsDir ? { "tls-creds": "mig-tls", "tls-hostname": targetHostname } : {}),
      });
      await qmp.execute("blockdev-mirror", { "job-id": "rep0", device: "disk0", target: "rep-target", sync: "full", "copy-mode": "write-blocking" });
      for (;;) {
        const jobs = await qmp.execute<Array<{ device: string; ready: boolean }>>("query-block-jobs");
        const j = jobs.find((x) => x.device === "rep0");
        if (!j) throw new Error("replication job failed to start");
        if (j.ready) break;
        await new Promise((r) => setTimeout(r, 100));
      }
    } finally {
      qmp.close();
    }
    vm.replication = {
      target_host: String(t.host_id),
      target_url: targetUrl,
      nbd: `nbd://${nbd.host}:${nbd.port}/${nbd.export}`,
      state: "in-sync",
      started_at: new Date().toISOString(),
      target_token_sealed: targetToken ? sealLocalSecret(targetToken, stateDir, sealKeyPath) : null,
    };
    persistState();
    if (ha && vm.ha_protected) ha.claim(vm.id, vmSpec(vm), { replica_host: vm.replication.target_host });
    const { target_token_sealed: _sealed, ...publicRep } = vm.replication;
    return { ...publicRep, initial_sync_ms: Date.now() - t0 };
  };

  const replicationStatus = async (vm: HostVmRecord) => {
    if (!vm.replication) return { replicating: false };
    const jobs = await qmpOnce<Array<Record<string, unknown>>>(vm.qmp_socket, "query-block-jobs").catch(() => []);
    const j = jobs.find((x) => x.device === "rep0");
    const { target_token_sealed: _sealed, ...publicRep } = vm.replication;
    return { replicating: true, ...publicRep, job: j || null, state: j ? (j.ready ? "in-sync" : "syncing") : "broken" };
  };

  async function stopReplication(vm: HostVmRecord) {
    if (!vm.replication) return { stopped: false };
    if (isProcessAlive(vm.pid)) {
      const qmp = await QmpClient.connect(vm.qmp_socket);
      try {
        await qmp.execute("block-job-cancel", { device: "rep0", force: true }).catch(() => undefined);
        await qmp.waitEvent(["BLOCK_JOB_COMPLETED", "BLOCK_JOB_CANCELLED"], (e) => e.data?.device === "rep0", 10_000).catch(() => undefined);
        await qmp.execute("blockdev-del", { "node-name": "rep-target" }).catch(() => undefined);
      } finally {
        qmp.close();
      }
    }
    const prev = vm.replication;
    vm.replication = null;
    persistState();
    const peerTok = resolvePeerToken(prev.target_url, prev.target_token_sealed);
    await callPeer(prev.target_url, peerTok, "DELETE", `/host/v1/replicas/${encodeURIComponent(vm.id)}`).catch(() => undefined);
    if (ha && vm.ha_protected) ha.claim(vm.id, vmSpec(vm), { replica_host: null });
    return { stopped: true };
  }

  // ------------------------------------------------------------------
  // ZFS asynchronous replication (source side: snapshot + send; target side: recv + replica record)
  // ------------------------------------------------------------------
  const zrepTimers = new Map<string, NodeJS.Timeout>();
  const zrepBusy = new Set<string>();

  const zfsSyncOnce = async (vm: HostVmRecord) => {
    const z = vm.zfs_replication;
    if (!z || zrepBusy.has(vm.id)) return;
    zrepBusy.add(vm.id);
    const t0 = Date.now();
    try {
      const ds = zfsStore.zvolDataset(vm.disk_path);
      const prev = z.last_snapshot;
      const snap = await zfsStore.snapshot(ds);
      const encrypted = await zfsStore.isEncryptedDataset(ds).catch(() => false);
      const send = zfsStore.sendStream(ds, snap, prev, encrypted ? { raw: true } : {});
      let bytes = 0;
      send.stream.on("data", (c: Buffer) => (bytes += c.length));
      const spec = Buffer.from(JSON.stringify(vmSpec(vm))).toString("base64");
      const peerTok = resolvePeerToken(z.target_url, z.target_token_sealed);
      const r = await fetch(`${z.target_url.replace(/\/+$/, "")}/host/v1/zfs/receive?vm=${encodeURIComponent(vm.id)}&snap=${encodeURIComponent(snap)}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-OpenSphere-Vm-Spec": spec,
          "X-OpenSphere-Source-Host": ha?.config.host_id ?? hostId,
          ...(peerTok ? { Authorization: `Bearer ${peerTok}` } : {}),
        },
        body: Readable.toWeb(send.stream) as unknown as BodyInit,
        duplex: "half",
      } as RequestInit);
      const out = (await r.json().catch(() => ({}))) as Record<string, unknown>;
      await send.done.catch((e) => {
        if (r.ok) throw e;
      });
      if (!r.ok) {
        // the target lost the base snapshot (destroyed / rolled back): next round sends a full stream
        if (/does not exist|incremental|destination .* modified/i.test(String(out.error))) z.last_snapshot = null;
        throw new Error(`target: ${String(out.error || `HTTP ${r.status}`)}`);
      }
      Object.assign(z, { target_host: String(out.host_id), last_snapshot: snap, last_sync_at: new Date().toISOString(), last_sync_ms: Date.now() - t0, last_bytes: bytes, syncs: z.syncs + 1, state: "ok", last_error: null });
      await zfsStore.pruneSnapshots(ds, prev ? [prev, snap] : [snap]);
      if (ha && vm.ha_protected) ha.claim(vm.id, vmSpec(vm), { replica_host: z.target_host, protection: null });
    } catch (e) {
      Object.assign(z, { state: "error", last_error: e instanceof Error ? e.message : String(e) });
    } finally {
      zrepBusy.delete(vm.id);
      persistState();
    }
  };

  const scheduleZrep = (vm: HostVmRecord) => {
    clearInterval(zrepTimers.get(vm.id));
    if (!vm.zfs_replication) return;
    zrepTimers.set(vm.id, setInterval(() => void zfsSyncOnce(vm), vm.zfs_replication.interval_sec * 1000));
  };

  const startZfsReplication = async (vmId: string, body: Record<string, unknown>) => {
    const vm = vms.get(vmId);
    if (!vm) throw new Error(`VM ${vmId} not found`);
    if (!zfsStore.isZvolPath(vm.disk_path)) throw Object.assign(new Error(`VM ${vmId} is not on a ZFS datastore (zfs send/recv needs a zvol disk)`), { status: 409 });
    if (vm.zfs_replication) throw Object.assign(new Error(`VM ${vmId} already replicates to ${vm.zfs_replication.target_url}`), { status: 409 });
    const targetUrl = String(body.target_url || "");
    if (!/^https?:\/\/\S+$/.test(targetUrl)) throw new Error("target_url required");
    const targetToken = body.target_token ? String(body.target_token) : undefined;
    const interval = Math.max(5, Math.min(86_400, Math.floor(Number(body.interval_sec ?? 60)) || 60));
    vm.zfs_replication = {
      target_url: targetUrl,
      target_host: null,
      interval_sec: interval,
      last_snapshot: null,
      last_sync_at: null,
      last_sync_ms: null,
      last_bytes: null,
      syncs: 0,
      state: "starting",
      last_error: null,
      started_at: new Date().toISOString(),
      target_token_sealed: targetToken ? sealLocalSecret(targetToken, stateDir, sealKeyPath) : null,
    };
    await zfsSyncOnce(vm); // initial full sync, synchronously, so the caller sees whether it worked
    if (vm.zfs_replication.state !== "ok") {
      const err = vm.zfs_replication.last_error;
      vm.zfs_replication = null;
      persistState();
      throw new Error(`initial ZFS sync failed: ${err}`);
    }
    scheduleZrep(vm);
    const { target_token_sealed: _sealed, ...publicZrep } = vm.zfs_replication;
    return publicZrep;
  };

  const stopZfsReplication = async (vm: HostVmRecord) => {
    const z = vm.zfs_replication;
    if (!z) return { stopped: false };
    clearInterval(zrepTimers.get(vm.id));
    zrepTimers.delete(vm.id);
    vm.zfs_replication = null;
    persistState();
    const peerTok = resolvePeerToken(z.target_url, z.target_token_sealed);
    await callPeer(z.target_url, peerTok, "DELETE", `/host/v1/zfs/replicas/${encodeURIComponent(vm.id)}`).catch(() => undefined);
    await zfsStore.pruneSnapshots(zfsStore.zvolDataset(vm.disk_path), []).catch(() => undefined);
    if (ha && vm.ha_protected) ha.claim(vm.id, vmSpec(vm), { replica_host: null });
    return { stopped: true };
  };

  /** Target side: receive a send stream into <first ZFS datastore>/<vm> and keep it as an HA replica. */
  const zfsReceive = async (req: IncomingMessage, vmId: string, snap: string) => {
    const root = Object.values(datastores).find((d) => zfsStore.isZfsDatastore(d));
    if (!root) throw Object.assign(new Error("this host has no ZFS datastore to receive into"), { status: 409 });
    const local = vms.get(vmId);
    if (local && isProcessAlive(local.pid)) throw Object.assign(new Error(`VM ${vmId} runs on this host; refusing to overwrite its disk`), { status: 409 });
    if (!/^os-repl-\d+$/.test(snap)) throw Object.assign(new Error("invalid snapshot name"), { status: 400 });
    const ds = `${zfsStore.zfsDataset(root)}/${vmId}`;
    await zfsStore.receive(ds, req);
    const spec = JSON.parse(Buffer.from(String(req.headers["x-opensphere-vm-spec"] || "e30="), "base64").toString("utf-8")) as Record<string, unknown>;
    const snaps = await zfsStore.replicationSnapshots(ds);
    await zfsStore.pruneSnapshots(ds, snaps.slice(-2));
    const disk = `/dev/zvol/${ds}`;
    replicas.set(vmId, {
      vm_id: vmId,
      source_host: String(req.headers["x-opensphere-source-host"] || "unknown"),
      disk_path: disk,
      spec: { ...spec, disk_path: disk, datastore: null },
      port: 0,
      pid: null,
      created_at: replicas.get(vmId)?.created_at ?? new Date().toISOString(),
      kind: "zfs",
      last_snapshot: snap,
      last_sync_at: new Date().toISOString(),
    });
    persistReplicas();
    return { host_id: ha?.config.host_id ?? hostId, dataset: ds, snapshot: snap };
  };

  // ------------------------------------------------------------------
  // HA agent
  // ------------------------------------------------------------------
  let ha: HaAgent | null = null;
  const haConfigFile = path.join(stateDir, "ha.json");
  const restartFromSpec = async (spec: Record<string, unknown>, diskPath?: string) => {
    const id = assertSafeId(spec.id, "vm id");
    const existing = vms.get(id);
    if (existing && isProcessAlive(existing.pid)) return;
    const disk = diskPath || String(spec.disk_path || "");
    if (!(await diskVisible(disk, lvmManager))) throw new Error(`${id}: disk ${disk} is not visible from ${hostId} (local disk on the failed host and no replica here)`);
    if (existing) vms.delete(id);
    const rec = await buildRecord({ ...spec, ...(diskPath ? { disk_path: diskPath, datastore: null } : {}) }, true);
    vms.set(id, rec);
    persistState();
    // A fenced host's image lock on NFS / sanlock lingers until its lease expires; QEMU / lvmlockd refuses to
    // open the image until then (that refusal is the split-brain guard). Retry until released.
    const deadline = Date.now() + Number(process.env.OPENSPHERE_HA_LOCK_WAIT_MS || 120_000);
    for (let attempt = 1; ; attempt++) {
      try {
        await activateVmLvmDisks(rec, "exclusive");
        await launchQemu(rec);
        break;
      } catch (e) {
        await activateVmLvmDisks(rec, "inactive").catch(() => undefined);
        const msg = e instanceof Error ? e.message : String(e);
        if (!/lock/i.test(msg) || Date.now() > deadline) throw e;
        ha?.events.push({ at: new Date().toISOString(), type: "ha.restart.wait-lock", detail: `${id}: image still locked (attempt ${attempt}); waiting for lease expiry` });
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
    rec.power_state = "poweredOn";
    persistState();
  };
  const startHa = (cfgInput: Record<string, unknown>) => {
    const mergedInput = mergePreservedPeerSecrets(cfgInput, ha?.config);
    const cfg = normalizeHaConfig(mergedInput, hostId);
    ha?.stop();
    ha = new HaAgent(cfg, {
      protectedLocalVms: () => Array.from(vms.values()).filter((v) => v.ha_protected && isProcessAlive(v.pid)).map((v) => v.id),
      restartVm: restartFromSpec,
      // Isolation response: stop the guest locally but keep its HA registration and peer replica,
      // so the surviving hosts can restart it.
      powerOffVm: async (vmId) => {
        const vm = vms.get(vmId);
        if (!vm) return;
        await killQemu(vm, { hard: true });
        await detachNics(vm);
        vm.power_state = "poweredOff";
        vm.replication = null;
        persistState();
      },
      localReplicas: () => Array.from(replicas.values()),
      releaseReplica,
      canRun: (spec, diskPath) => diskVisible(diskPath || String(spec.disk_path || ""), lvmManager),
      // re-protection after a failover: a new synchronous replica on a live peer (peer token, else ours: one
      // cluster usually shares the hostd token)
      replicateTo: async (vmId, peer) => {
        await startReplication(vmId, { target_url: peer.url, target_token: peer.token || token || undefined });
      },
      isRunningLocally: (vmId) => {
        const v = vms.get(vmId);
        return !!v && isProcessAlive(v.pid) && v.power_state === "poweredOn";
      },
      memoryCapacityMb: () => detectHardware().memory_mb,
      cpuCoresCapacity: () => detectHardware().cpu_cores,
    });
    // A host coming back after being fenced must not resurrect VMs that now run elsewhere.
    for (const vm of Array.from(vms.values())) {
      if (vm.ha_protected && !isProcessAlive(vm.pid) && ha.ownedElsewhere(vm.id)) {
        vms.delete(vm.id);
        ha.events.push({ at: new Date().toISOString(), type: "ha.stale.dropped", detail: `${vm.id} now owned by ${ha.getRegistryEntry(vm.id)?.owner}` });
      }
    }
    persistState();
    ha.start();
    const sealedLocalHa = sealHaConfigForProfile(mergedInput, stateDir, sealKeyPath);
    fs.writeFileSync(haConfigFile, JSON.stringify(sealedLocalHa, null, 2), { mode: 0o600 });
    return ha.status();
  };
  const haInput = opts.ha ?? (fs.existsSync(haConfigFile) ? unsealHaConfigFromProfile(JSON.parse(fs.readFileSync(haConfigFile, "utf-8")) as Record<string, unknown>, stateDir, sealKeyPath) : null);
  if (haInput) startHa(haInput);
  refreshVmStates();
  // resume ZFS replication schedules after a hostd restart
  for (const vm of vms.values()) if (vm.zfs_replication) scheduleZrep(vm);

  // ------------------------------------------------------------------
  // Host profile on the shared datastore
  // ------------------------------------------------------------------
  // A live-booted host keeps its state dir in RAM, so after a reboot (e.g. after being fenced) it would come back
  // without its overlay segments and HA config, and HA restarts of VMs on those segments would fail. Every change
  // made through the API is therefore also written to <first POSIX datastore>/.opensphere-hosts/<host_id>.json,
  // and a host that starts with no local network/HA state restores itself from there (installed hosts keep
  // network.json / ha.json locally and never need it). The file holds fence credentials: mode 0600.
  const profileFile = () => {
    const root = Object.values(datastores).find((d) => !isRbd(d) && !zfsStore.isZfsDatastore(d) && !isLvmSharedDatastore(d));
    return root ? path.join(root, ".opensphere-hosts", `${hostId}.json`) : null;
  };
  let profileChain: Promise<void> = Promise.resolve();
  const saveProfile = () => {
    const f = profileFile();
    if (!f) return;
    profileChain = profileChain
      .then(async () => {
        const haCfg = fs.existsSync(haConfigFile) ? (JSON.parse(fs.readFileSync(haConfigFile, "utf-8")) as Record<string, unknown>) : null;
        const sealedHa = ha && haCfg ? sealHaConfigForProfile(haCfg, stateDir, sealKeyPath) : null;
        const body = JSON.stringify({ host_id: hostId, saved_at: new Date().toISOString(), ha: sealedHa, segments: overlay.list(), datastores: runtimeDatastores }, null, 2);
        await fs.promises.mkdir(path.dirname(f), { recursive: true, mode: 0o700 });
        await fs.promises.writeFile(`${f}.tmp`, body, { mode: 0o600 });
        await fs.promises.rename(`${f}.tmp`, f);
      })
      .catch((e) => console.error(`[hostd] host profile not saved: ${e instanceof Error ? e.message : String(e)}`));
  };
  let profileRestore: { restored: boolean; segments: number; ha: boolean; reason?: string; at?: string } = { restored: false, segments: 0, ha: false, reason: "not attempted" };
  const restoreProfile = async () => {
    const f = profileFile();
    const done = (r: Omit<typeof profileRestore, "at">) => (profileRestore = { ...r, at: new Date().toISOString() });
    if (!f) return done({ restored: false, segments: 0, ha: false, reason: "no POSIX datastore configured" });
    if (ha || overlay.list().length) return done({ restored: false, segments: 0, ha: false, reason: "local state present" });
    const raw = await Promise.race([fs.promises.readFile(f, "utf-8").catch(() => null), new Promise<null>((r) => setTimeout(() => r(null), 5000))]);
    if (!raw) return done({ restored: false, segments: 0, ha: false, reason: "no profile on the datastore (or datastore unreachable)" });
    const prof = JSON.parse(raw) as { host_id?: string; ha?: Record<string, unknown> | null; segments?: Array<Record<string, unknown>>; datastores?: Record<string, string> };
    for (const [n, r] of Object.entries(prof.datastores ?? {})) {
      try {
        addDatastore(n, r);
      } catch {
        /* conflicting or invalid entry: skipped */
      }
    }
    if (prof.host_id !== hostId) return done({ restored: false, segments: 0, ha: false, reason: `profile belongs to ${String(prof.host_id)}` });
    const local = new Set(Object.values(os.networkInterfaces()).flatMap((a) => (a ?? []).map((x) => x.address)));
    let n = 0;
    for (const s of prof.segments ?? []) {
      const seg = { ...s };
      if (seg.local_ip && !local.has(String(seg.local_ip))) delete seg.local_ip; // address changed: this boot's default VTEP
      try {
        await overlay.apply(seg as never);
        n++;
      } catch (e) {
        console.error(`[hostd] profile segment ${String(s.id)} not restored: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    if (prof.ha) startHa(unsealHaConfigFromProfile(prof.ha, stateDir, sealKeyPath));
    return done({ restored: true, segments: n, ha: !!prof.ha });
  };

  // ------------------------------------------------------------------
  // HTTP API
  // ------------------------------------------------------------------
  const renderHostClientHtml = () => {
    refreshVmStates();
    const hw = detectHardware();
    const list = Array.from(vms.values());
    const rows = list
      .map(
        (v) =>
          `<tr><td><code>${escapeHtml(v.id)}</code></td><td>${escapeHtml(v.name)}</td><td>${escapeHtml(v.power_state)}</td><td>${v.accel.toUpperCase()}</td><td>${v.pid ?? "-"}</td><td>${v.vcpus}c / ${v.memory_mb} MiB / ${v.disk_gb}G</td><td>${escapeHtml(v.datastore || "local")}</td><td><code>${escapeHtml(v.vnc_backend)}</code></td></tr>`,
      )
      .join("");
    const segs = overlay
      .list()
      .map((s) => `<tr><td>${escapeHtml(s.id)}</td><td>${s.type.toUpperCase()} ${s.vni}</td><td>${escapeHtml(s.local_ip)}</td><td>${escapeHtml(s.peers.join(", "))}</td><td>${s.mtu}</td></tr>`)
      .join("");
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OpenSphere Host Client — ${escapeHtml(hw.hostname)}</title>
<style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0e141b;color:#e6edf5;margin:0;padding:24px}
.card{background:#151f2b;border:1px solid #263547;border-radius:8px;padding:16px;margin-bottom:16px}
.badge{display:inline-block;padding:3px 8px;border-radius:4px;font-size:12px;font-weight:600;background:${hw.kvm_ready ? "#114b34;color:#6ff0b8" : "#4b3811;color:#f0c96f"}}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px 10px;border-bottom:1px solid #223040;text-align:left}
code{background:#0b1016;padding:2px 6px;border-radius:4px;color:#8ad0ff}</style></head><body>
<h1>OpenSphere Bare-Metal Host Client (<code>opensphere-hostd</code> ${HOSTD_VERSION})</h1>
<div class="card"><strong>${escapeHtml(hw.hostname)}</strong> (host id <code>${escapeHtml(hostId)}</code>) · Linux ${escapeHtml(hw.release)} (${hw.arch}) · ${hw.cpu_cores} cores · ${(hw.memory_mb / 1024).toFixed(1)} GiB RAM
&nbsp;<span class="badge">${hw.kvm_ready ? "/dev/kvm HARDWARE ACCEL READY" : "SOFTWARE TCG"}</span> · HA: ${ha ? "enabled" : "off"}</div>
<div class="card"><h3>Virtual Machines (${list.length})</h3>
<table><thead><tr><th>ID</th><th>Name</th><th>State</th><th>Accel</th><th>QEMU PID</th><th>Resources</th><th>Datastore</th><th>VNC</th></tr></thead>
<tbody>${rows || '<tr><td colspan="8">No VMs provisioned yet.</td></tr>'}</tbody></table></div>
<div class="card"><h3>Overlay Segments</h3><table><thead><tr><th>ID</th><th>Encap</th><th>Local VTEP</th><th>Peers</th><th>MTU</th></tr></thead>
<tbody>${segs || '<tr><td colspan="5">No overlay segments.</td></tr>'}</tbody></table></div></body></html>`;
  };

  const tlsCertPath = opts.tlsCertPath ?? process.env.OPENSPHERE_HOSTD_TLS_CERT;
  const tlsKeyPath = opts.tlsKeyPath ?? process.env.OPENSPHERE_HOSTD_TLS_KEY;
  const tlsCaPath = opts.tlsCaPath ?? process.env.OPENSPHERE_HOSTD_TLS_CA;
  const requireClientCert = opts.requireClientCert === true || process.env.OPENSPHERE_HOSTD_MTLS === "1";
  let httpsServerRef: https.Server | null = null;
  const reloadTlsContext = (next: { cert: string; key: string; ca?: string }) => {
    if (!httpsServerRef) throw new Error("hostd is not running in HTTPS/TLS mode");
    httpsServerRef.setSecureContext({ key: next.key, cert: next.cert, ...(next.ca ? { ca: next.ca } : {}) });
    return { reloaded: true };
  };

  const requestHandler = async (req: IncomingMessage, res: ServerResponse) => {
    const u = new URL(req.url || "/", `${httpsServerRef ? "https" : "http"}://${req.headers.host || "127.0.0.1"}`);
    const pathname = u.pathname;

    if (pathname === "/host/v1/health" && req.method === "GET") {
      refreshVmStates();
      const hw = detectHardware();
      return sendJson(res, 200, {
        status: "ok",
        service: "opensphere-hostd",
        version: HOSTD_VERSION,
        host_id: hostId,
        ...hw,
        datastores: Object.keys(datastores),
        vm_count: vms.size,
        running_vms: Array.from(vms.values()).filter((v) => v.power_state === "poweredOn").length,
        overlay_segments: overlay.list().length,
        profile_restore: profileRestore,
        kvm_cpu_affinity: kvmCpuAffinity(),
        ha: ha ? { enabled: true, isolated: ha.isIsolated } : { enabled: false },
      });
    }

    if (expectedAuthDigest) {
      const actualAuthDigest = crypto.createHash("sha256").update(req.headers.authorization || "").digest();
      if (!crypto.timingSafeEqual(actualAuthDigest, expectedAuthDigest)) {
        return sendJson(res, 401, { error: "Unauthorized: valid hostd Bearer token required" });
      }
    }

    if (pathname === "/" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderHostClientHtml());
      return;
    }

    try {
      // Feature route modules (guest-agent.ts, backup-stream.ts, hygiene.ts) answer their own paths; false = not theirs.
      const routeCtx: HostdRouteContext = {
        req,
        res,
        url: u,
        pathname,
        method: req.method || "GET",
        hostId,
        stateDir,
        datastores,
        vms,
        readJsonBody: () => readJsonBody(req),
        sendJson: (status, data) => sendJson(res, status, data),
      };
      if (await handleHygieneRoute(routeCtx)) return;
      if (
        await handleEnterpriseHostdRoute({
          req,
          res,
          pathname,
          url: u,
          stateDir,
          vms,
          datastores,
          datastoreShared,
          san: sanManager,
          lvm: lvmManager,
          netEnt: netEnterprise,
          readJsonBody,
          sendJson,
          persistState,
          saveProfile,
          addDatastore,
          resolveDiskPath,
          ensureDisk,
          resizeDisk,
          reloadTls: httpsServerRef ? reloadTlsContext : undefined,
        })
      ) {
        return;
      }

      if (pathname === "/host/v1/vms" && req.method === "GET") {
        refreshVmStates();
        return sendJson(res, 200, { items: Array.from(vms.values()) });
      }
      if (pathname === "/host/v1/vms" && req.method === "POST") {
        const body = await readJsonBody(req);
        const vm = await createVm(body);
        return sendJson(res, 201, vm);
      }

      // ---- migrations (target side) ----
      if (pathname === "/host/v1/migrations/incoming" && req.method === "POST") {
        return sendJson(res, 201, await prepareIncoming(await readJsonBody(req)));
      }
      const migMatch = pathname.match(/^\/host\/v1\/migrations\/([^/]+)\/(complete|abort)$/);
      if (migMatch && req.method === "POST") {
        const vmId = assertSafeId(decodeURIComponent(migMatch[1]), "vm id");
        return sendJson(res, 200, migMatch[2] === "complete" ? await completeIncoming(vmId) : await abortIncoming(vmId));
      }

      // ---- storage: ZFS pools / datastores, zfs send/recv replicas ----
      if (pathname === "/host/v1/storage/datastores" && req.method === "POST") {
        const b = await readJsonBody(req);
        const added = addDatastore(String(b.name || ""), String(b.root || ""), typeof b.shared === "boolean" ? b.shared : undefined);
        saveProfile();
        return sendJson(res, 201, added);
      }
      const cephMatch = pathname.match(/^\/host\/v1\/storage\/ceph\/(bootstrap|join|join-info|osd|pool|status)$/);
      if (cephMatch) {
        const op = cephMatch[1];
        if (op === "status" && req.method === "GET") return sendJson(res, 200, await cephStore.status());
        if (op === "join-info" && req.method === "GET") return sendJson(res, 200, await cephStore.joinInfo({ include_admin: u.searchParams.get("include_admin") === "1" }));
        if (req.method === "POST") {
          const b = await readJsonBody(req);
          if (op === "bootstrap") return sendJson(res, 201, await cephStore.bootstrap(b));
          if (op === "join") return sendJson(res, 201, cephStore.join(b));
          if (op === "osd") return sendJson(res, 201, await cephStore.addOsd(b));
          if (op === "pool") {
            const pool = await cephStore.createPool(b);
            // the new pool becomes an RBD datastore on this host right away
            const ds = b.datastore ? addDatastore(String(b.datastore), `rbd:${pool.pool}`) : null;
            if (ds) saveProfile();
            return sendJson(res, 201, { ...pool, datastore: ds });
          }
        }
      }
      if (pathname === "/host/v1/storage/zfs/pools" && req.method === "POST") {
        const b = await readJsonBody(req);
        return sendJson(
          res,
          201,
          await zfsStore.createPool(String(b.name || ""), (b.devices as string[]) || [], {
            force: b.force === true,
            layout: (b.layout as zfsStore.ZfsPoolLayout | undefined) ?? "stripe",
            spares: Array.isArray(b.spares) ? (b.spares as string[]) : undefined,
            log: Array.isArray(b.log) ? (b.log as string[]) : undefined,
            cache: Array.isArray(b.cache) ? (b.cache as string[]) : undefined,
            special: Array.isArray(b.special) ? (b.special as string[]) : undefined,
            encryption: b.encryption && typeof b.encryption === "object" ? (b.encryption as { enabled: boolean; key_location?: string }) : undefined,
            ashift: b.ashift !== undefined ? Number(b.ashift) : undefined,
          }),
        );
      }
      if (pathname === "/host/v1/zfs/receive" && req.method === "POST") {
        const vmId = assertSafeId(u.searchParams.get("vm") || "", "vm id");
        return sendJson(res, 200, await zfsReceive(req, vmId, String(u.searchParams.get("snap") || "")));
      }
      const zrepMatch = pathname.match(/^\/host\/v1\/zfs\/replicas\/([^/]+)$/);
      if (zrepMatch && req.method === "DELETE") {
        const vmId = assertSafeId(decodeURIComponent(zrepMatch[1]), "vm id");
        const r = replicas.get(vmId);
        if (r?.kind !== "zfs") return sendJson(res, 404, { error: `no ZFS replica of ${vmId} here` });
        await releaseReplica(vmId);
        await execFileAsync(zfsStore.ZFS_BIN, ["destroy", "-r", zfsStore.zvolDataset(r.disk_path)], { timeout: 60_000 }).catch(() => undefined);
        return sendJson(res, 200, { deleted: vmId });
      }

      // ---- replicas (target side) ----
      if (pathname === "/host/v1/replicas" && req.method === "GET") {
        return sendJson(res, 200, { items: Array.from(replicas.values()).map((r) => ({ ...r, serving: isProcessAlive(r.pid) })) });
      }
      if (pathname === "/host/v1/replicas" && req.method === "POST") {
        return sendJson(res, 201, await createReplicaTarget(await readJsonBody(req)));
      }
      const repMatch = pathname.match(/^\/host\/v1\/replicas\/([^/]+)$/);
      if (repMatch && req.method === "DELETE") {
        const vmId = assertSafeId(decodeURIComponent(repMatch[1]), "vm id");
        const r = replicas.get(vmId);
        await releaseReplica(vmId);
        if (r) fs.rmSync(r.disk_path, { force: true });
        return sendJson(res, 200, { deleted: vmId });
      }

      // ---- overlay network + DFW ----
      if (pathname === "/host/v1/network/segments" && req.method === "GET") {
        return sendJson(res, 200, { items: overlay.list() });
      }
      if (pathname === "/host/v1/network/segments" && req.method === "POST") {
        const created = await overlay.apply(await readJsonBody(req));
        saveProfile();
        return sendJson(res, 201, created);
      }
      const segMatch = pathname.match(/^\/host\/v1\/network\/segments\/([^/]+)$/);
      if (segMatch) {
        const segId = assertSafeId(decodeURIComponent(segMatch[1]), "segment id");
        if (req.method === "GET") return sendJson(res, 200, await overlay.status(segId));
        if (req.method === "PUT") {
          const body = await readJsonBody(req);
          const updated = await overlay.apply({ ...overlay.get(segId), ...body, id: segId });
          saveProfile();
          return sendJson(res, 200, updated);
        }
        if (req.method === "DELETE") {
          const deleted = await overlay.remove(segId);
          saveProfile();
          return sendJson(res, 200, { deleted });
        }
      }
      if (pathname === "/host/v1/network/dfw") {
        const family = u.searchParams.get("family") === "bridge" ? "bridge" : "inet";
        if (req.method === "GET") return sendJson(res, 200, await overlay.listDfw(family));
        if (req.method === "DELETE") return sendJson(res, 200, await overlay.removeDfw(family));
        if (req.method === "POST") {
          const body = await readJsonBody(req);
          const fam = body.family === "bridge" ? "bridge" : family;
          return sendJson(res, 200, await overlay.applyDfw(String(body.ruleset || ""), fam));
        }
      }

      // ---- HA ----
      if (pathname === "/host/v1/ha" && req.method === "GET") {
        return sendJson(res, 200, ha ? ha.status() : { enabled: false });
      }
      if (pathname === "/host/v1/ha" && req.method === "PUT") {
        const st = startHa(await readJsonBody(req));
        saveProfile();
        return sendJson(res, 200, st);
      }
      if (pathname === "/host/v1/ha" && req.method === "DELETE") {
        ha?.stop();
        ha = null;
        fs.rmSync(haConfigFile, { force: true });
        saveProfile();
        return sendJson(res, 200, { enabled: false });
      }

      const vmMatch = pathname.match(/^\/host\/v1\/vms\/([^/]+)(?:\/(.+))?$/);
      if (vmMatch) {
        const vmId = assertSafeId(decodeURIComponent(vmMatch[1]), "vm id");
        const sub = vmMatch[2] || "";
        if (!sub && req.method === "GET") {
          refreshVmStates();
          const vm = vms.get(vmId);
          return vm ? sendJson(res, 200, vm) : sendJson(res, 404, { error: `VM ${vmId} not found` });
        }
        if (!sub && req.method === "DELETE") {
          await deleteVm(vmId);
          return sendJson(res, 200, { deleted: vmId });
        }
        if (sub === "power" && req.method === "POST") {
          const body = await readJsonBody(req);
          const action = String(body.action || "") as "on" | "off" | "reset" | "suspend" | "shutdown" | "reboot";
          if (!["on", "off", "reset", "suspend", "shutdown", "reboot"].includes(action)) {
            return sendJson(res, 400, { error: "action must be on, off, reset, suspend, shutdown, or reboot" });
          }
          if (action === "shutdown" || action === "reboot") return sendJson(res, 202, await guestPowerVm(vmId, action));
          const vm = await powerVm(vmId, action);
          return sendJson(res, 200, vm);
        }
        if (sub === "migrate" && req.method === "POST") {
          return sendJson(res, 200, await migrateVm(vmId, await readJsonBody(req)));
        }
        if (sub === "zfs-replication") {
          const vm = vms.get(vmId);
          if (!vm) return sendJson(res, 404, { error: `VM ${vmId} not found` });
          if (req.method === "POST") return sendJson(res, 201, await startZfsReplication(vmId, await readJsonBody(req)));
          if (req.method === "GET") {
            if (!vm.zfs_replication) return sendJson(res, 200, { replicating: false });
            const { target_token_sealed: _sealed, ...publicZrep } = vm.zfs_replication;
            return sendJson(res, 200, { replicating: true, ...publicZrep });
          }
          if (req.method === "DELETE") return sendJson(res, 200, await stopZfsReplication(vm));
        }
        if (sub === "replication") {
          const vm = vms.get(vmId);
          if (!vm) return sendJson(res, 404, { error: `VM ${vmId} not found` });
          if (req.method === "POST") return sendJson(res, 201, await startReplication(vmId, await readJsonBody(req)));
          if (req.method === "GET") return sendJson(res, 200, await replicationStatus(vm));
          if (req.method === "DELETE") return sendJson(res, 200, await stopReplication(vm));
        }
        if (sub === "serial" && req.method === "GET") {
          const vm = vms.get(vmId);
          if (!vm?.serial_log || !fs.existsSync(vm.serial_log)) return sendJson(res, 404, { error: "no serial log" });
          const data = fs.readFileSync(vm.serial_log, "utf-8");
          return sendJson(res, 200, { vm_id: vmId, tail: data.slice(-Math.min(65536, Number(u.searchParams.get("bytes") || 4096))) });
        }
        if (sub === "snapshots" && req.method === "POST") {
          const body = await readJsonBody(req);
          return sendJson(res, 201, await snapshotOp(vmId, "create", String(body.name || "snap"), { protect: body.protect === true }));
        }
        const snapAct = sub.match(/^snapshots\/([^/]+)\/(revert)$/);
        if (snapAct && req.method === "POST") {
          const body = await readJsonBody(req);
          const expectedIdentity = typeof body.expected_identity === "string" ? body.expected_identity : undefined;
          return sendJson(res, 200, await snapshotOp(vmId, "revert", decodeURIComponent(snapAct[1]), { expectedIdentity }));
        }
        const snapDel = sub.match(/^snapshots\/([^/]+)$/);
        if (snapDel && req.method === "GET") {
          const vm = vms.get(vmId);
          if (!vm) return sendJson(res, 404, { error: `VM ${vmId} not found` });
          const name = assertSafeId(decodeURIComponent(snapDel[1]), "snapshot name");
          const external_id = diskBackend(vm.disk_path).kind === "file" ? qcow2Snapshot(vm, name)?.external_id
            : await nativeSnapshotIdentity(vm, name);
          return sendJson(res, 200, { external_id });
        }
        if (snapDel && req.method === "DELETE") {
          return sendJson(res, 200, await snapshotOp(vmId, "delete", decodeURIComponent(snapDel[1])));
        }
        const routedVm = sub ? vms.get(vmId) : undefined;
        if (routedVm) {
          const vmCtx = { ...routeCtx, vm: routedVm, sub };
          if ((await handleGuestAgentRoute(vmCtx)) || (await handleBackupStreamRoute(vmCtx))) return;
        }
      }

      return sendJson(res, 404, { error: `No route for ${req.method} ${pathname}` });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // explicit 4xx from the operation (409 admission control / conflicts, 404, ...); everything else is a 400
      const st = Number((err as { status?: unknown }).status);
      return sendJson(res, st >= 400 && st < 500 ? st : 400, { error: msg });
    }
  };
  const server: http.Server | https.Server =
    tlsCertPath && tlsKeyPath && fs.existsSync(tlsCertPath) && fs.existsSync(tlsKeyPath)
      ? (httpsServerRef = https.createServer(
          {
            cert: fs.readFileSync(tlsCertPath),
            key: fs.readFileSync(tlsKeyPath),
            minVersion: "TLSv1.3",
            ...(tlsCaPath && fs.existsSync(tlsCaPath) ? { ca: fs.readFileSync(tlsCaPath), requestCert: requireClientCert, rejectUnauthorized: requireClientCert } : {}),
          },
          requestHandler,
        ))
      : http.createServer(requestHandler);

  return {
    server,
    tlsEnabled: !!httpsServerRef,
    reloadTlsContext,
    host,
    vncBindHost,
    vms,
    overlay,
    get ha() {
      return ha;
    },
    async reconcileNetwork() {
      return overlay.reconcileAll();
    },
    /** Live hosts: restore segments + HA config from the shared datastore when there is no local state. */
    restoreProfile,
    /** Resolves once queued host-profile writes have finished (tests, shutdown). */
    flushProfile: () => profileChain,
    /** The QEMU argv a VM would be started with (tests check the device model without running QEMU). */
    qemuArgsFor: buildQemuArgs,
    async listen(p = port, h = host): Promise<number> {
      const bindHost = normalizeBindHost(h);
      assertSafeBind(bindHost);
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(p, bindHost, () => {
          server.off("error", reject);
          resolve();
        });
      });
      const addr = server.address();
      return typeof addr === "object" && addr ? addr.port : p;
    },
    async close(): Promise<void> {
      ha?.stop();
      for (const t of zrepTimers.values()) clearInterval(t);
      for (const id of Array.from(vms.keys())) {
        const vm = vms.get(id);
        if (vm?.pid && isProcessAlive(vm.pid)) {
          await powerVm(id, "off").catch(() => undefined);
        }
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

export { IPV4_RE };

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const app = createHostdApp();
  const boundPort = await app.listen();
  // live hosts lose the ZFS cachefile on reboot: import the pools our datastores live on
  const pools = await zfsStore.importPools(Object.values(parseDatastores(process.env.OPENSPHERE_HOSTD_DATASTORES))).catch(() => []);
  if (pools.length) console.log(`[hostd] imported ZFS pool(s): ${pools.join(", ")}`);
  const prof = await app.restoreProfile();
  if (prof.restored) console.log(`[hostd] restored host profile from the shared datastore: ${prof.segments} segment(s), HA ${prof.ha ? "on" : "off"}`);
  const net0 = await app.reconcileNetwork();
  const hw = detectHardware();
  console.log(
    `OpenSphere Bare-Metal Host Daemon (opensphere-hostd v${HOSTD_VERSION}) listening on http://${app.host}:${boundPort} | arch=${hw.arch} cores=${hw.cpu_cores} kvm=${hw.kvm_ready} overlays=${net0.length}`,
  );
}
