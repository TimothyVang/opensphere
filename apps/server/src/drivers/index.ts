/**
 * Pluggable Multi-Hypervisor Execution Drivers (MIT).
 * Unlike vCenter (locked strictly to proprietary ESXi), OpenSphere manages
 * Simulator, Linux KVM/QEMU (Libvirt), Windows Hyper-V, and legacy ESXi hosts
 * under one unified control plane — plus 1-click ESXi -> KVM migration.
 *
 * Security: All subprocess execution uses strict child_process.execFile/spawn
 * with explicit argument arrays and shell: false (NEVER shell string interpolation).
 */
import crypto from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { recordDriverOpMetric } from "../observability/metrics.js";
import { createPinnedFetch, type PinLookup } from "./vcenter/pinned-fetch.js";
import { VcenterTransport } from "./vcenter/transport.js";
import { listVcenterRelocateTargets, relocateVcenterVm, type VcenterRelocateTargets } from "./vcenter/relocate.js";
import {
  acquireStandaloneWebMksTicket,
  cloneStandaloneEsxiVm,
  createStandaloneEsxiVm,
  deleteStandaloneEsxiVm,
  guestPowerStandaloneEsxiVm,
  listStandaloneEsxiVms,
  powerStandaloneEsxiVm,
  probeStandaloneEsxi,
  reconfigureStandaloneEsxiVm,
} from "./vcenter/standalone-esxi.js";
import { ProxmoxAdapter } from "./proxmox/driver.js";
import { ESXI_MIGRATION_TARGETS, executeEsxiMigration, planEsxiMigration, type EsxiMigrationOptions } from "./esxi-to-kvm.js";

const execFileAsync = promisify(execFile);

/** Keep in sync with hosts.driver CHECK in db/schema.sql and ALL_DRIVER_KINDS below. */
export type DriverKind = "simulator" | "hostd" | "kvm-ssh" | "hyperv" | "esxi-bridge" | "proxmox";

/** Every driver kind, in registration order (host registration, MCP enums). */
export const ALL_DRIVER_KINDS: readonly DriverKind[] = ["simulator", "hostd", "kvm-ssh", "hyperv", "esxi-bridge", "proxmox"];

export interface DriverCapabilities {
  kind: DriverKind;
  label: string;
  live_migration: boolean;
  standalone_clone: boolean;
  snapshots: boolean;
  console_protocol: string;
  live_exec_enabled: boolean;
  notes: string;
}

export interface HostProbeResult {
  reachable: boolean;
  driver: DriverKind;
  address: string;
  hypervisor_version: string;
  latency_ms: number;
  live_executed: boolean;
  detail: string;
}

/** What a hypervisor says about its own machine. A driver leaves out what it cannot read. */
export interface HostHardware {
  cpu_model?: string;
  cpu_cores?: number;
  cpu_mhz?: number;
  cpu_usage_pct?: number;
  memory_mb?: number;
  memory_used_mb?: number;
  vendor?: string;
  model?: string;
  hypervisor_version?: string;
}

export interface CommandResult {
  stdout: string;
  stderr: string;
  code: number;
}

export interface CommandRunnerOptions {
  timeoutMs?: number;
  stdin?: string;
  env?: Record<string, string>;
}

export type CommandRunner = (
  cmd: string,
  args: string[],
  opts?: CommandRunnerOptions,
) => Promise<CommandResult>;

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface HypervisorHost {
  id: string;
  name: string;
  address: string;
  driver: DriverKind;
  cpu_cores?: number;
  memory_mb?: number;
  hypervisor_version?: string;
  cluster_id?: string;
  credentials?: {
    username?: string;
    password?: string;
    ssh_user?: string;
    libvirt_uri?: string;
  };
}

export interface HypervisorVmDiskSpec {
  id?: string;
  bus?: "virtio-blk" | "virtio-scsi" | "nvme" | "sata";
  path?: string;
  size_gb: number;
  datastore?: string | null;
  boot_order?: number;
  iops_limit?: number;
  bps_limit?: number;
  readonly?: boolean;
  serial?: string;
}

export interface HypervisorVmSpec {
  id: string;
  /** The hypervisor's own id for this VM (vCenter `vm-123`), when known. */
  external_id?: string;
  /** hostd: image-library file to build the disk from, and an optional cloud-init/config ISO. */
  base_image?: string;
  seed_iso?: string;
  /** hostd: named host datastore for the disk (default: the host state directory), and HA protection. */
  hostd_datastore?: string;
  ha_protected?: boolean;
  name: string;
  guest_os: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  mac_address?: string;
  network_name?: string;
  datastore_path?: string;
  power_state?: string;
  disks?: HypervisorVmDiskSpec[];
  evc_mode?: string | null;
  vtpm?: boolean;
  secure_boot?: boolean;
  numa?: Record<string, unknown> | null;
  balloon?: boolean;
}
export type HypervisorPowerAction = "on" | "off" | "destroy" | "reset" | "reboot" | "suspend" | "resume";

export interface DriverExecutionResult {
  ok: boolean;
  driver: DriverKind;
  operation: string;
  live_executed: boolean;
  dry_run: boolean;
  commands: Array<{ cmd: string; args: string[] }>;
  detail: string;
  stdout?: string;
  stderr?: string;
  data?: Record<string, unknown>;
}

export interface RemoteVmSummary {
  external_id: string;
  name: string;
  power_state: "poweredOn" | "poweredOff" | "suspended" | "unknown";
  vcpus?: number;
  memory_mb?: number;
  disk_gb?: number;
  guest_os?: string;
  /** First NIC's MAC as the hypervisor reports it. */
  mac_address?: string;
  /** Guest IP from the in-guest tools (null when tools are not running). */
  ip_address?: string | null;
  tools_status?: "toolsOk" | "toolsNotRunning";
  is_template?: boolean;
}

export interface ConsoleEndpointInfo {
  protocol: "rfb" | "vnc" | "spice" | "vmconnect" | "wss";
  host: string;
  port: number;
  uri: string;
  live_executed: boolean;
  detail: string;
}

export interface EsxiToKvmMigrationStep {
  step: number;
  name: string;
  description: string;
  cmd: string;
  args: string[];
  /** Runs even after an earlier step failed (cleanup). */
  always?: boolean;
}

export interface EsxiToKvmMigrationPlan {
  plan_id: string;
  source_esxi_host: { id: string; name: string; address: string };
  /** The target host (kvm-ssh, hostd or proxmox; the name is kept for API compatibility). */
  target_kvm_host: { id: string; name: string; address: string; libvirt_uri: string };
  target_driver?: DriverKind;
  /** user@host the pipeline runs on over ssh. */
  ssh_target?: string;
  vm: HypervisorVmSpec;
  target_disk_format: "qcow2";
  /** virt-v2v output (qcow2) in the staging directory on the target. */
  source_vmdk_path: string;
  target_disk_path: string;
  staging_dir?: string;
  /** 0600 vCenter password file on the target, removed by the final always-run step. */
  passfile?: string;
  preserved_macs?: string[];
  /** Static IP configuration to re-apply in the guest. */
  network_reapply?: Array<{ mac: string; address: string; prefix: number; gateway: string; dns?: string[] }>;
  virtio_win_iso?: string | null;
  warnings?: string[];
  estimated_transfer_mb: number;
  steps: EsxiToKvmMigrationStep[];
}

export interface EsxiToKvmMigrationResult {
  ok: boolean;
  plan: EsxiToKvmMigrationPlan;
  live_executed: boolean;
  dry_run: boolean;
  executed_commands: Array<{ cmd: string; args: string[]; code: number; stdout: string; stderr: string }>;
  detail: string;
}

/** In-place VM changes (vSphere "Edit Settings" / "Rename" / "Edit Notes"). Omitted fields are left as they are. */
export interface VmReconfigure {
  name?: string;
  vcpus?: number;
  memory_mb?: number;
  /** Add one new thin disk of this size. */
  add_disk_gb?: number;
  /** Mount this ISO (`[datastore] path/file.iso`) on the first CD/DVD drive; `null` ejects. */
  cdrom_iso?: string | null;
  notes?: string;
  disks?: HypervisorVmDiskSpec[];
  evc_mode?: string | null;
  vtpm?: boolean;
  secure_boot?: boolean;
  numa?: Record<string, unknown> | null;
  balloon?: boolean;
  pci_devices?: unknown[];
  usb_devices?: unknown[];
}
/** Live performance figures from the hypervisor (percent of configured capacity). */
export interface VmQuickStats {
  external_id: string;
  cpu_usage_pct: number;
  memory_usage_pct: number;
}

/** Per-migration tuning (host evacuation throttling). Drivers that cannot honour a field ignore it. */
export interface MigrateOptions {
  /** Cap for this one migration's transfer, in Mbit/s. */
  max_bandwidth_mbps?: number;
  /** hostd: "copy" mirrors the disk to the target host over NBD even when it sits on shared storage. */
  storage?: "copy" | "shared";
  /** Allow cold disk-copy migration for powered-off VMs. */
  cold?: boolean;
  /** Explicit Proxmox cross-cluster storage/bridge mappings and source deletion flag. */
  target_storage?: string;
  target_bridge?: string;
  delete_source?: boolean;
}

export interface HypervisorAdapter {
  readonly kind: DriverKind;
  /** Optional: drivers without it report "unsupported" instead of pretending. */
  reconfigureVm?(host: HypervisorHost, vm: HypervisorVmSpec, change: VmReconfigure): Promise<DriverExecutionResult>;
  /** Optional: guest-OS power through the hypervisor's guest tools (VMware Tools, QEMU guest agent / ACPI). */
  guestPower?(host: HypervisorHost, vm: HypervisorVmSpec, action: "shutdown" | "reboot"): Promise<DriverExecutionResult>;
  /** Optional: live CPU/memory figures for every VM on the host. */
  vmQuickStats?(host: HypervisorHost): Promise<VmQuickStats[]>;
  probe(host: HypervisorHost): Promise<HostProbeResult>;
  listHostVms(host: HypervisorHost): Promise<RemoteVmSummary[]>;
  /** Optional: the host's real CPU and memory, or null when live drivers are off. */
  readHardware?(host: HypervisorHost): Promise<HostHardware | null>;
  /** Optional: one VM's power read from the VM itself, for drivers whose `listHostVms` lags behind it. */
  livePower?(host: HypervisorHost, vm: HypervisorVmSpec): Promise<RemoteVmSummary["power_state"]>;
  /** HA ownership records on this host (`GET /host/v1/ha`), when its HA agent is enabled. */
  listHostHaRegistry?(host: HypervisorHost): Promise<Array<{ vm_id: string; owner: string; epoch: number }>>;
  createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult>;
  powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult>;
  cloneVm(host: HypervisorHost, sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult>;
  migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec, opts?: MigrateOptions): Promise<DriverExecutionResult>;
  createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult>;
  revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string, expectedIdentity?: string): Promise<DriverExecutionResult>;
  deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult>;
  deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult>;
  getConsoleEndpoint(host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo>;
  /** CD/DVD drives and what backs them (ISO path or host device), per VM. Only drivers that can read it implement this. */
  listVmMedia?(host: HypervisorHost, externalIds: string[]): Promise<VmMediaInfo[]>;
  /** Files on every datastore matching the patterns (e.g. *.iso), found with the hypervisor's datastore browser. */
  findDatastoreFiles?(host: HypervisorHost, patterns: string[]): Promise<{ files: DatastoreFile[]; datastores: string[]; errors: string[] }>;
}

export interface DatastoreFile {
  /** Full datastore path, e.g. "[datastore2] ISO/Win11_24H2.iso". */
  path: string;
  datastore: string;
  /** Folder inside the datastore ("" for the root), e.g. "ISO" or "lab_win10_edge_0". */
  folder: string;
  name: string;
  size_bytes: number | null;
  modified: string | null;
}

export interface VmMediaDrive {
  drive: string;
  label: string | null;
  /** ISO_FILE, HOST_DEVICE, CLIENT_DEVICE, ... as the hypervisor reports it. */
  backing_type: string;
  /** Datastore path such as "[datastore2] ISO/win11.iso" when backing_type is ISO_FILE. */
  iso_file: string | null;
  /** Datastore name parsed from iso_file ("datastore2"), else null. */
  datastore: string | null;
  connected: boolean | null;
}

export interface VmMediaInfo {
  external_id: string;
  drives: VmMediaDrive[];
  error?: string;
}

const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const SAFE_ADDR_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:@/+[\]-]{0,255}$/;
const FORBIDDEN_METACHARS_RE = /[;&|`$()<>\\'"\r\n\t\0\s]/;
const SAFE_PATH_RE = /^[a-zA-Z0-9/_.:\\-]{1,256}$/;

export function isLiveDriversEnabled(): boolean {
  return process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS === "1";
}

export function assertSafeIdentifier(value: string, label: string): string {
  const trimmed = String(value ?? "").trim();
  if (!trimmed || !SAFE_ID_RE.test(trimmed) || FORBIDDEN_METACHARS_RE.test(trimmed)) {
    throw new Error(`Invalid ${label}: "${trimmed}" contains disallowed characters or leading dash`);
  }
  return trimmed;
}

export function assertSafeHostAddress(value: string, label = "host address"): string {
  const trimmed = String(value ?? "").trim();
  if (
    !trimmed ||
    trimmed.startsWith("-") ||
    FORBIDDEN_METACHARS_RE.test(trimmed) ||
    !SAFE_ADDR_RE.test(trimmed) ||
    trimmed.includes("..")
  ) {
    throw new Error(`Invalid ${label}: "${trimmed}" rejected by strict command-safety validation`);
  }
  return trimmed;
}

export function assertSafeDiskPath(value: string, label = "disk path"): string {
  const trimmed = String(value ?? "").trim();
  if (
    !trimmed ||
    trimmed.startsWith("-") ||
    trimmed.includes("..") ||
    FORBIDDEN_METACHARS_RE.test(trimmed) ||
    !SAFE_PATH_RE.test(trimmed)
  ) {
    throw new Error(`Invalid ${label}: "${trimmed}" rejected by path safety validation`);
  }
  return trimmed;
}

function assertPositiveInt(value: number, label: string, min: number, max: number): number {
  const n = Math.floor(Number(value));
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`Invalid ${label}: expected integer between ${min} and ${max}`);
  }
  return n;
}

/**
 * Default CommandRunner backed strictly by child_process.execFile / spawn(shell: false).
 * NEVER invokes a shell.
 */
export const defaultCommandRunner: CommandRunner = async (
  cmd: string,
  args: string[],
  opts?: CommandRunnerOptions,
): Promise<CommandResult> => {
  const timeout = opts?.timeoutMs ?? 15_000;
  if (opts?.stdin !== undefined) {
    return new Promise<CommandResult>((resolve, reject) => {
      const child = spawn(cmd, args, {
        shell: false,
        env: opts.env ? { ...process.env, ...opts.env } : process.env,
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          child.kill("SIGKILL");
          reject(new Error(`Command ${cmd} timed out after ${timeout}ms`));
        }
      }, timeout);
      child.stdout.on("data", (d) => {
        stdout += String(d);
      });
      child.stderr.on("data", (d) => {
        stderr += String(d);
      });
      child.on("error", (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      });
      child.on("close", (code) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({ stdout, stderr, code: code ?? 0 });
        }
      });
      child.stdin.end(opts.stdin);
    });
  }

  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      timeout,
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
      env: opts?.env ? { ...process.env, ...opts.env } : process.env,
    });
    return { stdout: String(stdout ?? ""), stderr: String(stderr ?? ""), code: 0 };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; code?: number | string; message?: string };
    if (typeof e.code === "number") {
      return {
        stdout: String(e.stdout ?? ""),
        stderr: String(e.stderr ?? e.message ?? ""),
        code: e.code,
      };
    }
    throw err;
  }
};

function buildLibvirtUri(host: HypervisorHost): string {
  if (host.credentials?.libvirt_uri) {
    return assertSafeHostAddress(host.credentials.libvirt_uri, "libvirt URI");
  }
  const addr = assertSafeHostAddress(host.address, "KVM host address");
  if (addr.startsWith("qemu+") || addr.startsWith("qemu://")) {
    return addr;
  }
  if (addr === "localhost" || addr === "127.0.0.1") {
    return "qemu:///system";
  }
  const userPrefix = host.credentials?.ssh_user
    ? `${assertSafeIdentifier(host.credentials.ssh_user, "ssh user")}@`
    : "";
  const target = addr.includes("@") ? addr : `${userPrefix}${addr}`;
  return `qemu+ssh://${target}/system`;
}

function escapeXml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function generateLibvirtDomainXml(vm: HypervisorVmSpec, diskPath: string): string {
  const safeName = assertSafeIdentifier(vm.name, "VM name");
  const safeDisk = assertSafeDiskPath(diskPath, "disk path");
  const vcpus = assertPositiveInt(vm.vcpus, "vcpus", 1, 256);
  const memMb = assertPositiveInt(vm.memory_mb, "memory_mb", 128, 4_194_304);
  const netName = vm.network_name ? assertSafeIdentifier(vm.network_name, "network name") : "default";
  const macXml = vm.mac_address && /^[0-9a-fA-F:]{17}$/.test(vm.mac_address)
    ? `\n      <mac address='${vm.mac_address}'/>`
    : "";
  return `<domain type='kvm'>
  <name>${escapeXml(safeName)}</name>
  <memory unit='MiB'>${memMb}</memory>
  <vcpu placement='static'>${vcpus}</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features><acpi/><apic/></features>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='${escapeXml(safeDisk)}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>${macXml}
      <source network='${escapeXml(netName)}'/>
      <model type='virtio'/>
    </interface>
    <graphics type='vnc' port='-1' autoport='yes' listen='0.0.0.0'/>
  </devices>
</domain>
`;
}

function parseVirshDomdisplay(raw: string, fallbackHost: string): { protocol: "vnc" | "spice"; host: string; port: number; uri: string } {
  const line = raw.trim().split(/\r?\n/)[0]?.trim() || "";
  const m = line.match(/^(vnc|spice):\/\/([^:/\s]+):(\d+)/i);
  if (m) {
    const protocol = m[1].toLowerCase() as "vnc" | "spice";
    const host = m[2] === "0.0.0.0" || m[2] === "::" ? fallbackHost : m[2];
    const port = Number(m[3]);
    return { protocol, host, port, uri: `${protocol}://${host}:${port}` };
  }
  return { protocol: "vnc", host: fallbackHost, port: 5900, uri: `vnc://${fallbackHost}:5900` };
}

export class SnapshotIdentityError extends Error {
  static readonly detail = "The approved snapshot identity is missing or differs from the live snapshot.";

  constructor() {
    super(SnapshotIdentityError.detail);
  }
}

export function libvirtDomainUuid(value: unknown): string | undefined {
  return typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)
    ? value.toLowerCase()
    : undefined;
}

function libvirtDomain(vm: HypervisorVmSpec): string {
  return libvirtDomainUuid(vm.external_id) ?? assertSafeIdentifier(vm.name, "VM name");
}

function parseVirshListOutput(stdout: string): Array<Pick<RemoteVmSummary, "name" | "power_state">> {
  const results: Array<Pick<RemoteVmSummary, "name" | "power_state">> = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("Id") || line.startsWith("---")) continue;
    const m = line.match(/^(\d+|-)\s+(\S+)\s+(.+)$/);
    if (!m) continue;
    const state = m[3]!.trim().toLowerCase();
    const power_state = state === "running" || state === "idle" || state === "blocked" ? "poweredOn"
      : state === "paused" || state === "pmsuspended" ? "suspended"
      : state === "shut off" ? "poweredOff" : "unknown";
    results.push({ name: m[2]!, power_state });
  }
  return results;
}

// ============================================================================
// 1. SimulatorAdapter (default, deterministic, instant)
// ============================================================================
export class SimulatorAdapter implements HypervisorAdapter {
  readonly kind: DriverKind = "simulator";

  async probe(host: HypervisorHost): Promise<HostProbeResult> {
    const t0 = Date.now();
    recordDriverOpMetric(this.kind, "probe", "success");
    return {
      reachable: true,
      driver: this.kind,
      address: host.address,
      hypervisor_version: host.hypervisor_version || "OpenSphere HV 3.0 (Built-In Engine)",
      latency_ms: Math.max(1, Date.now() - t0),
      live_executed: true,
      detail: "In-process deterministic multi-host simulator online.",
    };
  }

  async listHostVms(_host: HypervisorHost): Promise<RemoteVmSummary[]> {
    recordDriverOpMetric(this.kind, "listHostVms", "success");
    return [];
  }

  async createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "createVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "createVm",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator provisioned ${vm.name} (${vm.vcpus} vCPU / ${vm.memory_mb} MiB) on ${host.name}`,
    };
  }

  async powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, `powerVm.${action}`, "success");
    return {
      ok: true,
      driver: this.kind,
      operation: `powerVm.${action}`,
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator power action "${action}" applied to ${vm.name} on ${host.name}`,
    };
  }

  async cloneVm(host: HypervisorHost, sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "cloneVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "cloneVm",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator cloned ${sourceVm.name} -> ${targetVm.name} on ${host.name}`,
    };
  }

  async migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "migrateVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "migrateVm",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator migrated ${vm.name} from ${sourceHost.name} -> ${targetHost.name}`,
    };
  }

  async createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "createSnapshot", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "createSnapshot",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator snapshot "${snapName}" captured for ${vm.name} on ${host.name}`,
    };
  }

  async revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "revertSnapshot", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "revertSnapshot",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator reverted ${vm.name} to snapshot "${snapName}" on ${host.name}`,
    };
  }

  async deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "deleteSnapshot", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "deleteSnapshot",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator deleted snapshot "${snapName}" on ${vm.name} (${host.name})`,
    };
  }

  async deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    recordDriverOpMetric(this.kind, "deleteVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "deleteVm",
      live_executed: true,
      dry_run: false,
      commands: [],
      detail: `Simulator destroyed ${vm.name} on ${host.name}`,
    };
  }

  async getConsoleEndpoint(_host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo> {
    recordDriverOpMetric(this.kind, "getConsoleEndpoint", "success");
    return {
      protocol: "rfb",
      host: "127.0.0.1",
      port: 5900,
      uri: `rfb://127.0.0.1:5900/${vm.id}`,
      live_executed: true,
      detail: "Built-in OpenSphere RFB 3.8 framebuffer endpoint.",
    };
  }
}

// ============================================================================
// 2. KvmLibvirtAdapter (real virsh + qemu-img, strict arg arrays, zero shell)
// ============================================================================
const numberOf = (value: unknown): number | undefined => {
  const n = typeof value === "string" && value.trim() ? Number(value) : value;
  return typeof n === "number" && Number.isFinite(n) ? n : undefined;
};
const textOf = (value: unknown): string | undefined => (typeof value === "string" && value.trim() ? value.trim() : undefined);

export class KvmLibvirtAdapter implements HypervisorAdapter {
  readonly kind: DriverKind = "kvm-ssh";
  private readonly runner: CommandRunner;
  private readonly hasCustomRunner: boolean;

  constructor(runner?: CommandRunner) {
    this.hasCustomRunner = typeof runner === "function";
    this.runner = runner ?? defaultCommandRunner;
  }

  private canExecuteLive(): boolean {
    return this.hasCustomRunner || isLiveDriversEnabled();
  }

  private diskPathFor(vm: HypervisorVmSpec): string {
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    const baseDir = vm.datastore_path ? assertSafeDiskPath(vm.datastore_path, "datastore path").replace(/\/+$/, "") : "/var/lib/libvirt/images";
    return assertSafeDiskPath(`${baseDir}/${safeName}.qcow2`, "qcow2 disk path");
  }

  private async runSteps(
    operation: string,
    steps: Array<{ cmd: string; args: string[]; stdin?: string }>,
    detailOnSuccess: string,
  ): Promise<DriverExecutionResult> {
    const commands = steps.map(({ cmd, args }) => ({ cmd, args }));
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, operation, "dry_run");
      return {
        ok: true,
        driver: this.kind,
        operation,
        live_executed: false,
        dry_run: true,
        commands,
        detail: `${detailOnSuccess} (dry-run; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to execute)`,
      };
    }

    let lastStdout = "";
    let lastStderr = "";
    for (const s of steps) {
      const res = await this.runner(s.cmd, s.args, s.stdin !== undefined ? { stdin: s.stdin } : undefined);
      lastStdout = res.stdout;
      lastStderr = res.stderr;
      if (res.code !== 0) {
        recordDriverOpMetric(this.kind, operation, "error");
        return {
          ok: false,
          driver: this.kind,
          operation,
          live_executed: true,
          dry_run: false,
          commands,
          stdout: lastStdout,
          stderr: lastStderr,
          detail: `${s.cmd} exited with code ${res.code}: ${lastStderr.trim() || lastStdout.trim()}`,
        };
      }
    }

    recordDriverOpMetric(this.kind, operation, "success");
    return {
      ok: true,
      driver: this.kind,
      operation,
      live_executed: true,
      dry_run: false,
      commands,
      stdout: lastStdout,
      stderr: lastStderr,
      detail: detailOnSuccess,
    };
  }

  async probe(host: HypervisorHost): Promise<HostProbeResult> {
    const t0 = Date.now();
    const uri = buildLibvirtUri(host);
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "probe", "dry_run");
      return {
        reachable: true,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "KVM/QEMU 9.1 (Dry-Run Mode)",
        latency_ms: Math.max(1, Date.now() - t0),
        live_executed: false,
        detail: `Live driver execution is opt-in (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1). Prepared virsh -c ${uri} version.`,
      };
    }

    try {
      const res = await this.runner("virsh", ["-c", uri, "version"], { timeoutMs: 6000 });
      const ok = res.code === 0;
      recordDriverOpMetric(this.kind, "probe", ok ? "success" : "error");
      return {
        reachable: ok,
        driver: this.kind,
        address: host.address,
        hypervisor_version: ok ? `Libvirt/KVM ${res.stdout.trim().split(/\r?\n/)[0] || "online"}` : "unreachable",
        latency_ms: Date.now() - t0,
        live_executed: true,
        detail: ok ? `Live virsh probe succeeded against ${uri}.` : res.stderr.trim() || `virsh exited ${res.code}`,
      };
    } catch (err) {
      recordDriverOpMetric(this.kind, "probe", "error");
      return {
        reachable: false,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "unreachable",
        latency_ms: Date.now() - t0,
        live_executed: true,
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async readHardware(host: HypervisorHost): Promise<HostHardware | null> {
    if (!this.canExecuteLive()) return null;
    const uri = buildLibvirtUri(host);
    const info = await this.runner("virsh", ["-c", uri, "nodeinfo"]);
    recordDriverOpMetric(this.kind, "readHardware", info.code === 0 ? "success" : "error");
    if (info.code !== 0) throw new Error(`virsh nodeinfo failed (code ${info.code}): ${info.stderr.trim()}`);
    const field = (text: string, label: string) => numberOf(new RegExp(`^${label}\\s*:\\s*(\\d+)`, "m").exec(text)?.[1]);
    const memoryKb = field(info.stdout, "Memory size");
    const stats = await this.runner("virsh", ["-c", uri, "nodememstats"]);
    const freeKb = stats.code === 0 ? field(stats.stdout, "free") : undefined;
    const reclaimableKb = (field(stats.stdout, "buffers") ?? 0) + (field(stats.stdout, "cached") ?? 0);
    return {
      cpu_cores: field(info.stdout, "CPU\\(s\\)"),
      cpu_mhz: field(info.stdout, "CPU frequency"),
      memory_mb: memoryKb === undefined ? undefined : Math.round(memoryKb / 1024),
      memory_used_mb:
        memoryKb === undefined || freeKb === undefined ? undefined : Math.max(0, Math.round((memoryKb - freeKb - reclaimableKb) / 1024)),
    };
  }

  async listHostVms(host: HypervisorHost): Promise<RemoteVmSummary[]> {
    const uri = buildLibvirtUri(host);
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "listHostVms", "dry_run");
      return [];
    }
    const res = await this.runner("virsh", ["-c", uri, "list", "--all"]);
    if (res.code !== 0) {
      recordDriverOpMetric(this.kind, "listHostVms", "error");
      throw new Error(`virsh list --all failed (code ${res.code}): ${res.stderr.trim()}`);
    }
    const domains: RemoteVmSummary[] = [];
    for (const row of parseVirshListOutput(res.stdout)) {
      const name = assertSafeIdentifier(row.name, "VM name");
      const identity = await this.runner("virsh", ["-c", uri, "domuuid", name]);
      const uuid = libvirtDomainUuid(identity.stdout.trim());
      if (identity.code !== 0 || !uuid) throw new Error(`Unable to read the libvirt domain UUID for ${name}.`);
      domains.push({ ...row, external_id: uuid });
    }
    recordDriverOpMetric(this.kind, "listHostVms", "success");
    return domains;
  }

  async createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    const diskGb = assertPositiveInt(vm.disk_gb, "disk_gb", 1, 65536);
    const diskPath = this.diskPathFor(vm);
    const xml = generateLibvirtDomainXml(vm, diskPath);
    const steps: Array<{ cmd: string; args: string[]; stdin?: string }> = [
      { cmd: "qemu-img", args: ["create", "-f", "qcow2", diskPath, `${diskGb}G`] },
      { cmd: "virsh", args: ["-c", uri, "define", "/dev/stdin"], stdin: xml },
    ];
    if (vm.power_state === "poweredOn") {
      steps.push({ cmd: "virsh", args: ["-c", uri, "start", safeName] });
    }
    return this.runSteps("createVm", steps, `KVM created ${safeName} (${diskGb}G qcow2) via ${uri}`);
  }

  async powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    const subcmdMap: Record<HypervisorPowerAction, string> = {
      on: "start",
      off: "shutdown",
      destroy: "destroy",
      reset: "reboot",
      reboot: "reboot",
      suspend: "suspend",
      resume: "resume",
    };
    const subcmd = subcmdMap[action];
    if (!subcmd) throw new Error(`Unsupported KVM power action: ${action}`);
    return this.runSteps(
      `powerVm.${action}`,
      [{ cmd: "virsh", args: ["-c", uri, subcmd, libvirtDomain(vm)] }],
      `KVM executed virsh ${subcmd} ${safeName}`,
    );
  }

  async guestPower(host: HypervisorHost, vm: HypervisorVmSpec, action: "shutdown" | "reboot"): Promise<DriverExecutionResult> {
    return this.powerVm(host, vm, action === "shutdown" ? "off" : "reboot");
  }

  async cloneVm(host: HypervisorHost, sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const srcDisk = this.diskPathFor(sourceVm);
    const dstDisk = this.diskPathFor(targetVm);
    const xml = generateLibvirtDomainXml(targetVm, dstDisk);
    return this.runSteps(
      "cloneVm",
      [
        { cmd: "qemu-img", args: ["create", "-f", "qcow2", "-b", srcDisk, "-F", "qcow2", dstDisk] },
        { cmd: "virsh", args: ["-c", uri, "define", "/dev/stdin"], stdin: xml },
      ],
      `KVM cloned ${sourceVm.name} -> ${targetVm.name} on ${uri}`,
    );
  }

  async migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec, opts?: MigrateOptions): Promise<DriverExecutionResult> {
    const srcUri = buildLibvirtUri(sourceHost);
    const dstUri = buildLibvirtUri(targetHost);
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    // virsh takes MiB/s.
    const bw = opts?.max_bandwidth_mbps ? ["--bandwidth", String(Math.max(1, Math.round(opts.max_bandwidth_mbps / 8)))] : [];
    return this.runSteps(
      "migrateVm",
      [
        {
          cmd: "virsh",
          args: ["-c", srcUri, "migrate", "--live", "--persistent", "--undefinesource", ...bw, safeName, dstUri],
        },
      ],
      `KVM live-migrated ${safeName} from ${srcUri} to ${dstUri}`,
    );
  }

  private async snapshotIdentity(uri: string, domain: string, name: string): Promise<string | undefined> {
    const xml = await this.runner("virsh", ["-c", uri, "snapshot-dumpxml", "--domain", domain, "--snapshotname", name]);
    const timestamp = /<creationTime>\s*([1-9]\d*)\s*<\/creationTime>/.exec(xml.stdout)?.[1];
    return xml.code === 0 && timestamp ? `libvirt:${timestamp}` : undefined;
  }

  async createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const domain = libvirtDomain(vm);
    const safeSnap = assertSafeIdentifier(snapName, "snapshot name");
    const result = await this.runSteps(
      "createSnapshot",
      [{ cmd: "virsh", args: ["-c", uri, "snapshot-create-as", "--domain", domain, "--name", safeSnap, "--atomic"] }],
      `KVM snapshot "${safeSnap}" created for ${vm.name}`,
    );
    if (result.ok && result.live_executed) {
      const external_id = await this.snapshotIdentity(uri, domain, safeSnap);
      if (!external_id) throw new Error("Created snapshot identity could not be read from libvirt.");
      result.data = { external_id };
    }
    return result;
  }

  async revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string, expectedIdentity?: string): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const domain = libvirtDomain(vm);
    const safeSnap = assertSafeIdentifier(snapName, "snapshot name");
    if (expectedIdentity !== undefined && this.canExecuteLive() &&
      await this.snapshotIdentity(uri, domain, safeSnap).catch(() => undefined) !== expectedIdentity) {
      throw new SnapshotIdentityError();
    }
    return this.runSteps(
      "revertSnapshot",
      [{ cmd: "virsh", args: ["-c", uri, "snapshot-revert", "--domain", domain, "--snapshotname", safeSnap] }],
      `KVM reverted ${vm.name} to snapshot "${safeSnap}"`,
    );
  }

  async deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const domain = libvirtDomain(vm);
    const safeSnap = assertSafeIdentifier(snapName, "snapshot name");
    return this.runSteps(
      "deleteSnapshot",
      [{ cmd: "virsh", args: ["-c", uri, "snapshot-delete", "--domain", domain, "--snapshotname", safeSnap] }],
      `KVM deleted snapshot "${safeSnap}" on ${vm.name}`,
    );
  }

  async deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const uri = buildLibvirtUri(host);
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    return this.runSteps(
      "deleteVm",
      [{ cmd: "virsh", args: ["-c", uri, "undefine", "--remove-all-storage", safeName] }],
      `KVM undefined ${safeName} and removed storage`,
    );
  }

  async getConsoleEndpoint(host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo> {
    const uri = buildLibvirtUri(host);
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    const fallbackHost = assertSafeHostAddress(host.address).replace(/^[^@]+@/, "").replace(/^qemu\+ssh:\/\//, "").split("/")[0] || "127.0.0.1";
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "getConsoleEndpoint", "dry_run");
      return {
        protocol: "vnc",
        host: fallbackHost,
        port: 5900,
        uri: `vnc://${fallbackHost}:5900`,
        live_executed: false,
        detail: `Dry-run VNC endpoint (would run virsh -c ${uri} domdisplay ${safeName}).`,
      };
    }

    const res = await this.runner("virsh", ["-c", uri, "domdisplay", safeName]);
    if (res.code !== 0) {
      recordDriverOpMetric(this.kind, "getConsoleEndpoint", "error");
      throw new Error(`virsh domdisplay failed (code ${res.code}): ${res.stderr.trim()}`);
    }
    const parsed = parseVirshDomdisplay(res.stdout, fallbackHost);
    recordDriverOpMetric(this.kind, "getConsoleEndpoint", "success");
    return {
      ...parsed,
      live_executed: true,
      detail: `Resolved live KVM display via virsh domdisplay (${parsed.uri}).`,
    };
  }
}

const HYPERV_GUID_RE = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
export function hypervVmId(value: unknown): string | undefined {
  return typeof value === "string" && HYPERV_GUID_RE.test(value) ? value.toLowerCase() : undefined;
}
/** Line written to a VM's Notes naming the disk OpenSphere created for it; only that file is removed with the VM. */
const HYPERV_DISK_MARKER = "OpenSphere disk: ";

/** PowerShell single-quoted literal. PowerShell also ends such strings on typographic quotes, so those are doubled too. */
function psLiteral(value: string, label: string): string {
  const trimmed = String(value ?? "").trim();
  if (!trimmed || trimmed.length > 256 || /[\u0000-\u001f\u007f]/.test(trimmed)) throw new Error(`Invalid ${label}: "${trimmed}"`);
  return `'${trimmed.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
}

// ============================================================================
// 3. HyperVAdapter (Windows PowerShell Hyper-V cmdlets with strict validation)
// ============================================================================
export class HyperVAdapter implements HypervisorAdapter {
  readonly kind: DriverKind = "hyperv";
  private readonly runner: CommandRunner;
  private readonly hasCustomRunner: boolean;

  constructor(runner?: CommandRunner) {
    this.hasCustomRunner = typeof runner === "function";
    this.runner = runner ?? defaultCommandRunner;
  }

  private canExecuteLive(): boolean {
    return this.hasCustomRunner || isLiveDriversEnabled();
  }

  private isLocal(host: HypervisorHost): boolean {
    const addr = assertSafeHostAddress(host.address, "Hyper-V host address").toLowerCase();
    return addr === "localhost" || addr === "127.0.0.1";
  }

  /** Every script stops at its first error, prints one line on failure, and reaches the host through `@h`. */
  private script(host: HypervisorHost, steps: string[]): string[] {
    const target = this.isLocal(host) ? "@{}" : `@{ComputerName='${assertSafeHostAddress(host.address, "Hyper-V host address")}'}`;
    const body = [
      "$ErrorActionPreference='Stop'",
      "$ProgressPreference='SilentlyContinue'",
      "$WarningPreference='SilentlyContinue'",
      "[Console]::OutputEncoding=[Text.Encoding]::UTF8",
      `$h=${target}`,
      ...steps,
    ].join("; ");
    return ["-NoProfile", "-NonInteractive", "-Command", `try { ${body} } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }`];
  }

  /** Sets `$vm`: by Hyper-V's own Id when inventory has it, otherwise by a name that must match exactly one VM. */
  private findVm(vm: HypervisorVmSpec, variable = "$vm"): string {
    const id = hypervVmId(vm.external_id);
    const filter = id ? `-Id '${id}'` : `-Name '${assertSafeIdentifier(vm.name, "VM name")}'`;
    return `${variable}=@(Get-VM @h ${filter}); if (${variable}.Count -ne 1) { throw 'The VM name matches more than one VM on this host. Synchronize the host inventory first.' }; ${variable}=${variable}[0]`;
  }

  private async runPowerShell(
    host: HypervisorHost,
    operation: string,
    steps: string[],
    detailOnSuccess: string,
    timeoutMs = 60_000,
  ): Promise<DriverExecutionResult> {
    const args = this.script(host, steps);
    const commands = [{ cmd: "powershell.exe", args }];
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, operation, "dry_run");
      return {
        ok: true,
        driver: this.kind,
        operation,
        live_executed: false,
        dry_run: true,
        commands,
        detail: `${detailOnSuccess} (dry-run; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to execute)`,
      };
    }
    const res = await this.runner("powershell.exe", args, { timeoutMs });
    const ok = res.code === 0;
    recordDriverOpMetric(this.kind, operation, ok ? "success" : "error");
    const executed = { driver: this.kind, operation, live_executed: true, dry_run: false, commands, stdout: res.stdout, stderr: res.stderr };
    if (!ok) {
      return { ...executed, ok, detail: `powershell.exe exited with code ${res.code}: ${res.stderr.trim() || res.stdout.trim()}` };
    }
    const json = res.stdout.trim();
    const data = json.startsWith("{") ? (JSON.parse(json) as Record<string, unknown>) : undefined;
    const note = typeof data?.note === "string" && data.note ? `. ${data.note}` : "";
    return { ...executed, ok, detail: `${detailOnSuccess}${note}`, ...(data ? { data } : {}) };
  }

  async probe(host: HypervisorHost): Promise<HostProbeResult> {
    const t0 = Date.now();
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "probe", "dry_run");
      return {
        reachable: true,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "Microsoft Hyper-V (Dry-Run Mode)",
        latency_ms: Math.max(1, Date.now() - t0),
        live_executed: false,
        detail: "Live driver execution is opt-in (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1). Probe succeeded in dry-run mode.",
      };
    }
    try {
      const res = await this.runner("powershell.exe", this.script(host, ["(Get-VMHost @h).ComputerName"]), { timeoutMs: 15_000 });
      const ok = res.code === 0;
      recordDriverOpMetric(this.kind, "probe", ok ? "success" : "error");
      return {
        reachable: ok,
        driver: this.kind,
        address: host.address,
        hypervisor_version: ok ? `Microsoft Hyper-V (${res.stdout.trim() || host.address})` : "unreachable",
        latency_ms: Date.now() - t0,
        live_executed: true,
        detail: ok ? "Live Hyper-V Get-VMHost probe succeeded." : res.stderr.trim() || `PowerShell exited ${res.code}`,
      };
    } catch (err) {
      recordDriverOpMetric(this.kind, "probe", "error");
      return {
        reachable: false,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "unreachable",
        latency_ms: Date.now() - t0,
        live_executed: true,
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async readHardware(host: HypervisorHost): Promise<HostHardware | null> {
    if (!this.canExecuteLive()) return null;
    // Get-VMHost answers wherever Get-VM does; the CIM queries need WinRM on a remote host, so they may be missing.
    // Win32_Processor's own load figure only covers the parent partition; the hypervisor counter includes the VMs.
    const res = await this.runner("powershell.exe", this.script(host, [
      "$v=Get-VMHost @h",
      "$q=@{ErrorAction='SilentlyContinue'}",
      "$c=@(Get-CimInstance @h @q -ClassName Win32_Processor -Property Name,MaxClockSpeed,NumberOfCores)",
      "$o=Get-CimInstance @h @q -ClassName Win32_OperatingSystem -Property Version,FreePhysicalMemory",
      "$s=Get-CimInstance @h @q -ClassName Win32_ComputerSystem -Property Manufacturer,Model",
      "$p=Get-CimInstance @h @q -ClassName Win32_PerfFormattedData_HvStats_HyperVHypervisorLogicalProcessor -Filter \"Name='_Total'\"",
      "ConvertTo-Json -Compress -InputObject @{ Logical=$v.LogicalProcessorCount; Memory=$v.MemoryCapacity; Cpu=$c[0].Name; Mhz=$c[0].MaxClockSpeed; Cores=($c | Measure-Object NumberOfCores -Sum).Sum; FreeKb=$o.FreePhysicalMemory; Version=$o.Version; Vendor=$s.Manufacturer; Model=$s.Model; Usage=$p.PercentTotalRunTime }",
    ]), { timeoutMs: 60_000 });
    recordDriverOpMetric(this.kind, "readHardware", res.code === 0 ? "success" : "error");
    if (res.code !== 0) throw new Error(`Hyper-V Get-VMHost failed (code ${res.code}): ${res.stderr.trim()}`);
    const json = res.stdout.trim();
    if (!json.startsWith("{")) return null;
    const raw = JSON.parse(json) as Record<string, unknown>;
    const memory = numberOf(raw.Memory);
    const freeKb = numberOf(raw.FreeKb);
    const version = textOf(raw.Version);
    return {
      cpu_model: textOf(raw.Cpu),
      cpu_cores: numberOf(raw.Cores) ?? numberOf(raw.Logical),
      cpu_mhz: numberOf(raw.Mhz),
      cpu_usage_pct: numberOf(raw.Usage),
      memory_mb: memory === undefined ? undefined : Math.round(memory / 1_048_576),
      memory_used_mb: memory === undefined || freeKb === undefined ? undefined : Math.round(memory / 1_048_576 - freeKb / 1024),
      vendor: textOf(raw.Vendor),
      model: textOf(raw.Model),
      hypervisor_version: version && `Microsoft Hyper-V (Windows ${version})`,
    };
  }

  async listHostVms(host: HypervisorHost): Promise<RemoteVmSummary[]> {
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "listHostVms", "dry_run");
      return [];
    }
    // One stale VM registration makes Get-VM report ObjectNotFound next to the VMs it can read. Only that error is
    // tolerated, and never when nothing was readable: an empty answer would drop every VM from inventory.
    const res = await this.runner("powershell.exe", this.script(host, [
      "$e=@()",
      "$vms=@(Get-VM @h -ErrorAction SilentlyContinue -ErrorVariable e)",
      "foreach ($x in $e) { if ($vms.Count -eq 0 -or $x.CategoryInfo.Category -ne 'ObjectNotFound') { throw $x } }",
      "$rows=@($vms | ForEach-Object {",
      "  $nic=@($_.NetworkAdapters)[0]; $size=0",
      "  foreach ($d in @($_.HardDrives)) { if ($d.Path) { $size+=[long](Get-VHD @h -Path $d.Path -ErrorAction SilentlyContinue).Size } }",
      "  @{ Id=[string]$_.Id; Name=$_.Name; State=[int]$_.State; ProcessorCount=$_.ProcessorCount; MemoryStartup=$_.MemoryStartup;",
      "    DiskBytes=$size; Mac=[string]$nic.MacAddress; Ips=@($nic.IPAddresses); Heartbeat=[string]$_.Heartbeat }",
      "})",
      "ConvertTo-Json -Compress -InputObject $rows",
    ]), { timeoutMs: 60_000 });
    if (res.code !== 0) {
      recordDriverOpMetric(this.kind, "listHostVms", "error");
      throw new Error(`Hyper-V Get-VM failed (code ${res.code}): ${res.stderr.trim()}`);
    }
    recordDriverOpMetric(this.kind, "listHostVms", "success");
    const raw = res.stdout.trim();
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Record<string, unknown> | Array<Record<string, unknown>>;
    const arr = Array.isArray(parsed) ? parsed : [parsed];
    return arr.map((item) => {
      const st = String(item.State ?? "").toLowerCase();
      const power_state: RemoteVmSummary["power_state"] =
        st === "running" || st === "2" ? "poweredOn"
          : ["paused", "saved", "6", "9"].includes(st) ? "suspended"
          : st === "off" || st === "3" ? "poweredOff" : "unknown";
      const macDigits = String(item.Mac ?? "").toLowerCase();
      const ips = Array.isArray(item.Ips) ? item.Ips.filter(Boolean).map(String) : [];
      return {
        external_id: String(item.Id ?? item.Name),
        name: String(item.Name),
        disk_gb: item.DiskBytes ? Math.round(Number(item.DiskBytes) / 1024 ** 3) : undefined,
        mac_address: /^(?!0{12})[0-9a-f]{12}$/.test(macDigits) ? macDigits.match(/../g)?.join(":") : undefined,
        ip_address: ips.find((ip) => ip.includes(".")) ?? ips[0] ?? null,
        tools_status: String(item.Heartbeat ?? "").startsWith("Ok") ? "toolsOk" : "toolsNotRunning",
        power_state,
        vcpus: item.ProcessorCount ? Number(item.ProcessorCount) : undefined,
        memory_mb: item.MemoryStartup ? Math.round(Number(item.MemoryStartup) / (1024 * 1024)) : undefined,
      };
    });
  }

  /**
   * Steps shared by create and clone: make `$new` from a disk at `$disk`, apply `configure`, and undo both if anything
   * after New-VM fails. The disk sits in the host's own default folder because nothing else is known to exist there.
   */
  private newVmSteps(host: HypervisorHost, safeName: string, prepare: string[], newVm: string, configure: string[]): string[] {
    const dropDisk = this.isLocal(host) ? "if (Test-Path -LiteralPath $disk) { Remove-Item -LiteralPath $disk -Force }" : "";
    return [
      `if (@(Get-VM @h -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq '${safeName}' }).Count) { throw 'A VM named ${safeName} already exists on this host.' }`,
      `$disk=(Get-VMHost @h).VirtualHardDiskPath.TrimEnd('\\')+'\\${safeName}.vhdx'`,
      "$note=''; $new=$null; $copied=$false",
      `try { ${[
        ...prepare,
        newVm,
        `Set-VM -VM $new -Notes ('${HYPERV_DISK_MARKER}'+$disk)`,
        "if ($new.PSObject.Properties['AutomaticCheckpointsEnabled']) { Set-VM -VM $new -AutomaticCheckpointsEnabled $false }",
        ...configure,
      ].join("; ")} } catch { $failed=$_; if ($new) { Remove-VM -VM $new -Force }; if ($new -or $copied) { ${dropDisk} }; throw $failed }`,
      "ConvertTo-Json -Compress @{ external_id=[string]$new.Id; disk_path=$disk; note=$note }",
    ];
  }

  async createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    const vcpus = assertPositiveInt(vm.vcpus, "vcpus", 1, 240);
    const memBytes = assertPositiveInt(vm.memory_mb, "memory_mb", 128, 4_194_304) * 1024 * 1024;
    const diskBytes = assertPositiveInt(vm.disk_gb, "disk_gb", 1, 65536) * 1024 * 1024 * 1024;
    const configure = [`Set-VMProcessor -VM $new -Count ${vcpus}`];
    if (vm.secure_boot === false) configure.push("Set-VMFirmware -VM $new -EnableSecureBoot Off");
    else if (!/windows/i.test(vm.guest_os)) configure.push("Set-VMFirmware -VM $new -SecureBootTemplate MicrosoftUEFICertificateAuthority");
    if (vm.network_name) {
      const network = psLiteral(vm.network_name, "network name");
      configure.push(
        `$switch=@(Get-VMSwitch @h | Where-Object { $_.Name -eq ${network} })`,
        `if ($switch.Count -eq 1) { Get-VMNetworkAdapter -VM $new | Connect-VMNetworkAdapter -SwitchName $switch[0].Name } else { $note='The network adapter is not connected: this host has no single virtual switch named '+${network}+'.' }`,
      );
    }
    const steps = this.newVmSteps(
      host,
      safeName,
      [],
      `$new=New-VM @h -Name '${safeName}' -MemoryStartupBytes ${memBytes} -Generation 2 -NewVHDPath $disk -NewVHDSizeBytes ${diskBytes}`,
      configure,
    );
    return this.runPowerShell(host, "createVm", steps, `Hyper-V created VM ${safeName} (${vcpus} vCPU)`, 180_000);
  }

  async powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult> {
    const cmdMap: Record<HypervisorPowerAction, string> = {
      on: "if ($vm.State -eq 'Paused') { Resume-VM -VM $vm } else { Start-VM -VM $vm }",
      off: "Stop-VM -VM $vm -TurnOff -Force",
      destroy: "Stop-VM -VM $vm -TurnOff -Force",
      reset: "Restart-VM -VM $vm -Type Reset -Force",
      reboot: "Restart-VM -VM $vm -Type Reset -Force",
      suspend: "Suspend-VM -VM $vm",
      resume: "if ($vm.State -eq 'Saved') { Start-VM -VM $vm } else { Resume-VM -VM $vm }",
    };
    const ps = cmdMap[action];
    if (!ps) throw new Error(`Unsupported Hyper-V power action: ${action}`);
    return this.runPowerShell(host, `powerVm.${action}`, [this.findVm(vm), ps], `Hyper-V executed ${action} on ${vm.name}`);
  }

  /** Asks the guest through Hyper-V integration services and gives it five minutes to shut down. */
  async guestPower(host: HypervisorHost, vm: HypervisorVmSpec, action: "shutdown" | "reboot"): Promise<DriverExecutionResult> {
    // Stop-VM -Force cuts the power when the guest does not answer, so the shutdown service is called directly.
    const steps =
      action === "shutdown"
        ? [
            "$cs=Get-CimInstance @h -Namespace root/virtualization/v2 -ClassName Msvm_ComputerSystem -Filter \"Name='$($vm.Id)'\"",
            "$svc=Get-CimAssociatedInstance -InputObject $cs -ResultClassName Msvm_ShutdownComponent",
            "$code=if ($svc) { (Invoke-CimMethod -InputObject $svc -MethodName InitiateShutdown -Arguments @{ Force=$true; Reason='OpenSphere' }).ReturnValue } else { 'none' }",
            "if (@('0','4096') -notcontains [string]$code) { throw \"The guest cannot shut itself down: its Hyper-V shutdown service did not answer (code $code). Use power off to cut the power.\" }",
            "$until=(Get-Date).AddMinutes(5)",
            "while ([string](Get-VM @h -Id $vm.Id).State -ne 'Off') { if ((Get-Date) -gt $until) { throw 'The guest did not shut down within five minutes. It is still on.' }; Start-Sleep -Seconds 1 }",
          ]
        : ["Restart-VM -VM $vm -Type Reboot -Force"];
    return this.runPowerShell(host, `guestPower.${action}`, [this.findVm(vm), ...steps], `The guest of ${vm.name} accepted the ${action}`, 330_000);
  }

  async cloneVm(host: HypervisorHost, sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const safeDst = assertSafeIdentifier(targetVm.name, "target VM name");
    const vcpus = assertPositiveInt(targetVm.vcpus, "vcpus", 1, 240);
    const memBytes = assertPositiveInt(targetVm.memory_mb, "memory_mb", 128, 4_194_304) * 1024 * 1024;
    const steps = [
      this.findVm(sourceVm, "$src"),
      "if ($src.State -ne 'Off') { throw 'Power off the source VM before cloning it.' }",
      "$disks=@(Get-VMHardDiskDrive -VM $src)",
      "if ($disks.Count -ne 1 -or $disks[0].Path -notmatch '\\.a?vhdx?$') { throw 'Cloning needs a source VM with exactly one virtual disk file.' }",
      ...this.newVmSteps(
        host,
        safeDst,
        // Convert-VHD writes one standalone disk even when the source has checkpoints.
        ["Convert-VHD @h -Path $disks[0].Path -DestinationPath $disk -VHDType Dynamic", "$copied=$true"],
        `$new=New-VM @h -Name '${safeDst}' -MemoryStartupBytes ${memBytes} -Generation $src.Generation -VHDPath $disk`,
        [
          `Set-VMProcessor -VM $new -Count ${vcpus}`,
          "if ($src.Generation -eq 2) { $fw=Get-VMFirmware -VM $src; Set-VMFirmware -VM $new -EnableSecureBoot $fw.SecureBoot; if ($fw.SecureBoot -eq 'On') { Set-VMFirmware -VM $new -SecureBootTemplate $fw.SecureBootTemplate } }",
          "$switch=@(Get-VMNetworkAdapter -VM $src | Where-Object { $_.SwitchName })",
          "if ($switch.Count) { Get-VMNetworkAdapter -VM $new | Connect-VMNetworkAdapter -SwitchName $switch[0].SwitchName }",
        ],
      ),
    ];
    return this.runPowerShell(host, "cloneVm", steps, `Hyper-V cloned ${sourceVm.name} -> ${safeDst}`, 1_800_000);
  }

  async migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const safeTarget = assertSafeHostAddress(targetHost.address, "target Hyper-V host");
    const steps = [
      this.findVm(vm),
      `$dest=(Get-VMHost -ComputerName '${safeTarget}').VirtualHardDiskPath.TrimEnd('\\')+'\\'+[string]$vm.Id`,
      `Move-VM -VM $vm -DestinationHost '${safeTarget}' -IncludeStorage -DestinationStoragePath $dest`,
    ];
    return this.runPowerShell(sourceHost, "migrateVm", steps, `Hyper-V Move-VM migrated ${vm.name} -> ${safeTarget}`, 3_600_000);
  }

  async createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const snap = psLiteral(snapName, "snapshot name");
    const steps = [
      this.findVm(vm),
      `if (@(Get-VMSnapshot -VM $vm | Where-Object { $_.Name -eq ${snap} }).Count) { throw 'This VM already has a checkpoint with that name.' }`,
      "$suspended=@('Paused','Saved') -contains [string]$vm.State",
      `$s=Checkpoint-VM -VM $vm -SnapshotName ${snap} -Passthru`,
      // A production checkpoint of a running VM holds disks only, so restoring it leaves the VM off.
      "$off=[string]$s.State -eq 'Off'",
      "ConvertTo-Json -Compress @{ external_id='hyperv:'+[string]$s.Id+$(if ($suspended) { ':suspended' }); restore_power_state=$(if ($off) { 'poweredOff' }) }",
    ];
    return this.runPowerShell(host, "createSnapshot", steps, `Hyper-V Checkpoint-VM created "${snapName}" for ${vm.name}`, 600_000);
  }

  /** Sets `$s` to the one checkpoint with this name. */
  private findSnapshot(snapName: string): string {
    return `$s=@(Get-VMSnapshot -VM $vm | Where-Object { $_.Name -eq ${psLiteral(snapName, "snapshot name")} }); if ($s.Count -ne 1) { throw ('Expected one checkpoint with that name, found '+$s.Count+'.') }; $s=$s[0]`;
  }

  async revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string, expectedIdentity?: string): Promise<DriverExecutionResult> {
    const [, id, suspended] = /^hyperv:([0-9a-f-]{36})(:suspended)?$/i.exec(expectedIdentity ?? "") ?? [];
    if (expectedIdentity !== undefined && !hypervVmId(id)) throw new SnapshotIdentityError();
    const steps = [this.findVm(vm), this.findSnapshot(snapName)];
    if (id) steps.push(`if ([string]$s.Id -ne '${id}') { throw '${SnapshotIdentityError.detail}' }`);
    steps.push(
      "$want=if ([string]$s.State -eq 'Off') { 'Off' } else { 'Saved' }",
      "$t0=Get-Date; $until=$t0.AddMinutes(1)",
      "Restore-VMSnapshot -VMSnapshot $s -Confirm:$false",
      // Get-VM can report the state from before the restore for about a second. Hyper-V resumes a VM that was
      // running by itself, and only an uptime that began after the restore tells that from the old state.
      "while ($true) { $now=Get-VM @h -Id $vm.Id; $state=[string]$now.State; if ($state -eq $want -or ($want -eq 'Saved' -and $state -eq 'Running' -and $now.Uptime -le ((Get-Date)-$t0))) { break }; if ((Get-Date) -gt $until) { throw \"The VM did not reach the $want state after the revert.\" }; Start-Sleep -Milliseconds 250 }",
      suspended ? "if ($state -eq 'Running') { Save-VM -VM $now }" : "if ($state -eq 'Saved') { Start-VM -VM $now }",
    );
    const res = await this.runPowerShell(host, "revertSnapshot", steps, `Hyper-V Restore-VMSnapshot reverted ${vm.name} to "${snapName}"`, 600_000);
    if (!res.ok && res.stderr?.includes(SnapshotIdentityError.detail)) throw new SnapshotIdentityError();
    return res;
  }

  async deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const steps = [this.findVm(vm), this.findSnapshot(snapName), "Remove-VMSnapshot -VMSnapshot $s -Confirm:$false"];
    return this.runPowerShell(host, "deleteSnapshot", steps, `Hyper-V Remove-VMSnapshot deleted "${snapName}" on ${vm.name}`, 600_000);
  }

  /** Removes the VM and the disk OpenSphere made for it. Any other disk stays, and the result names it. */
  async deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const steps = [
      this.findVm(vm),
      "if (@('Off','Saved') -notcontains [string]$vm.State) { throw 'Power off the VM before deleting it.' }",
      `$own=if ($vm.Notes -match '(?m)^${HYPERV_DISK_MARKER}(.+?)\\s*$') { $Matches[1] }`,
      "Get-VMSnapshot -VM $vm | Remove-VMSnapshot -Confirm:$false",
      // Checkpoint removal merges in the background; until it ends the VM still runs from .avhdx files.
      "$until=(Get-Date).AddMinutes(25)",
      "while (@(Get-VMHardDiskDrive -VM $vm | Where-Object { $_.Path -like '*.avhd*' }).Count) { if ((Get-Date) -gt $until) { throw 'Timed out waiting for checkpoints to merge; the VM was not deleted.' }; Start-Sleep -Milliseconds 500 }",
      "$left=@(Get-VMHardDiskDrive -VM $vm | Where-Object { $_.Path } | ForEach-Object { $_.Path })",
      "Remove-VM -VM $vm -Force",
      ...(this.isLocal(host)
        ? ["if ($own -and $left -contains $own) { try { Remove-Item -LiteralPath $own -Force; $left=@($left | Where-Object { $_ -ne $own }) } catch { } }"]
        : []),
      "ConvertTo-Json -Compress @{ note=$(if ($left.Count) { 'Disk files left on the host: '+($left -join ', ') } else { '' }) }",
    ];
    return this.runPowerShell(host, "deleteVm", steps, `Hyper-V Remove-VM deleted ${vm.name}`, 1_800_000);
  }

  async getConsoleEndpoint(host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo> {
    const safeAddr = assertSafeHostAddress(host.address, "Hyper-V host address");
    recordDriverOpMetric(this.kind, "getConsoleEndpoint", "success");
    return {
      protocol: "vmconnect",
      host: safeAddr,
      port: 2179,
      uri: `vmconnect://${safeAddr}/${encodeURIComponent(vm.name)}`,
      live_executed: this.canExecuteLive(),
      detail: `Hyper-V VMConnect endpoint for ${vm.name} on ${safeAddr}.`,
    };
  }
}

// ============================================================================
// 4. EsxiBridgeAdapter (TLS-verified HTTPS vSphere REST + 1-click ESXi -> KVM)
// ============================================================================
/** Sends one vim25 SOAP body in a logged-in session; `collector` is that server's property collector. */
type SoapCall = ((body: string) => Promise<string>) & { collector: string };

/** Error text that means the host has no vCenter REST API: a standalone ESXi answers the sign-in with HTTP 400 or 404. */
const NO_REST_API = /HTTP (404|405|501|503)|\/api\/session/i;

export class EsxiBridgeAdapter implements HypervisorAdapter {
  readonly kind: DriverKind = "esxi-bridge";
  private readonly runner: CommandRunner;
  private readonly fetchFn: FetchLike;
  private readonly hasCustomRunner: boolean;
  private readonly hasCustomFetch: boolean;
  private pinFor: PinLookup = () => null;
  readonly transport: VcenterTransport;

  constructor(runner?: CommandRunner, fetchFn?: FetchLike) {
    this.hasCustomRunner = typeof runner === "function";
    this.hasCustomFetch = typeof fetchFn === "function";
    this.runner = runner ?? defaultCommandRunner;
    this.fetchFn = fetchFn ?? createPinnedFetch((endpoint) => this.pinFor(endpoint));
    this.transport = new VcenterTransport(this.fetchFn, this.hasCustomFetch);
  }

  /** Tells the adapter where enrolled hosts' pinned certificate fingerprints are stored. */
  usePins(pinFor: PinLookup): void {
    this.pinFor = pinFor;
  }

  private canExecuteLiveCommands(): boolean {
    return this.hasCustomRunner || isLiveDriversEnabled();
  }

  private canExecuteLiveHttp(): boolean {
    return this.hasCustomFetch || isLiveDriversEnabled();
  }

  private baseUrl(host: HypervisorHost): string {
    const safeAddr = assertSafeHostAddress(host.address, "ESXi host address");
    if (safeAddr.startsWith("https://") || safeAddr.startsWith("http://")) {
      return safeAddr.replace(/\/+$/, "");
    }
    return `https://${safeAddr}`;
  }

  /** vCenter's id for a VM (`vm-123`): the stored external id when known, else OpenSphere's id (legacy callers). */
  private vmRef(vm: HypervisorVmSpec): string {
    return assertSafeIdentifier(vm.external_id ?? vm.id, "VM id");
  }

  private async createSessionToken(host: HypervisorHost): Promise<string | null> {
    const url = `${this.baseUrl(host)}/api/session`;
    const user = host.credentials?.username ?? process.env.OPENSPHERE_ESXI_USER ?? "root";
    const pass = host.credentials?.password ?? process.env.OPENSPHERE_ESXI_PASSWORD ?? "";
    const basic = Buffer.from(`${user}:${pass}`).toString("base64");
    const res = await this.fetchFn(url, {
      method: "POST",
      headers: { Authorization: `Basic ${basic}`, Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) {
      throw new Error(`vCenter /api/session authentication failed with HTTP ${res.status}`);
    }
    const text = (await res.text()).trim();
    if (!text) return null;
    try {
      const parsed = JSON.parse(text) as unknown;
      if (typeof parsed === "string") return parsed;
      if (parsed && typeof parsed === "object" && "value" in parsed) {
        return String((parsed as { value: unknown }).value);
      }
      return text.replace(/^"|"$/g, "");
    } catch {
      return text.replace(/^"|"$/g, "");
    }
  }

  /** Run `fn` with a vCenter API session and always log the session out (the inventory sync runs every minute). */
  private async withSession<T>(
    host: HypervisorHost,
    fn: (call: (method: string, path: string, body?: unknown) => Promise<Response>) => Promise<T>,
    opts: { awaitLogout?: boolean } = {},
  ): Promise<T> {
    const base = this.baseUrl(host);
    const sessionId = await this.createSessionToken(host);
    const headers = (extra: Record<string, string> = {}) => ({ Accept: "application/json", ...(sessionId ? { "vmware-api-session-id": sessionId } : {}), ...extra });
    const call = (method: string, path: string, body?: unknown) =>
      this.fetchFn(`${base}${path}`, {
        method,
        headers: headers(body === undefined ? {} : { "Content-Type": "application/json" }),
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(30_000),
      });
    try {
      return await fn(call);
    } finally {
      if (sessionId) {
        const logout = call("DELETE", "/api/session").catch(() => undefined);
        if (opts.awaitLogout !== false) await logout;
      }
    }
  }

  /**
   * Console tickets reuse one vCenter API session per host (re-created after 10 minutes or on 401), so opening a
   * console costs one request instead of login + request + logout. vCenter's idle timeout (30 min default) is longer.
   */
  private readonly consoleSessions = new Map<string, { id: string | null; at: number }>();
  private async consoleTicketCall(host: HypervisorHost, path: string): Promise<Response> {
    const key = `${host.id}\u0000${host.address}`;
    const post = (sessionId: string | null) =>
      this.fetchFn(`${this.baseUrl(host)}${path}`, {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json", ...(sessionId ? { "vmware-api-session-id": sessionId } : {}) },
        body: JSON.stringify({ type: "WEBMKS" }),
        signal: AbortSignal.timeout(15_000),
      });
    const cached = this.consoleSessions.get(key);
    if (cached && Date.now() - cached.at < 10 * 60_000) {
      const res = await post(cached.id);
      if (res.status !== 401) return res;
      this.consoleSessions.delete(key);
    }
    const id = await this.createSessionToken(host);
    this.consoleSessions.set(key, { id, at: Date.now() });
    return post(id);
  }

  private static async errorText(res: Response): Promise<string> {
    const text = await res.text().catch(() => "");
    try {
      const j = JSON.parse(text) as { messages?: Array<{ default_message?: string }>; error_type?: string };
      const msg = j.messages?.map((m) => m.default_message).filter(Boolean).join("; ");
      return `HTTP ${res.status}${j.error_type ? ` ${j.error_type}` : ""}${msg ? `: ${msg}` : ""}`;
    } catch {
      return `HTTP ${res.status}`;
    }
  }

  /** Where new VMs go: VM folder, resource pool and datastore (OPENSPHERE_VCENTER_DATASTORE, else the one with most free space). */
  private async placement(call: (method: string, path: string) => Promise<Response>): Promise<{ folder: string; resource_pool: string; datastore: string }> {
    const list = async <T>(path: string): Promise<T[]> => {
      const res = await call("GET", path);
      if (!res.ok) throw new Error(`vCenter ${path}: ${await EsxiBridgeAdapter.errorText(res)}`);
      return (await res.json()) as T[];
    };
    const folders = await list<{ folder: string; name: string }>("/api/vcenter/folder?type=VIRTUAL_MACHINE");
    const pools = await list<{ resource_pool: string; name: string }>("/api/vcenter/resource-pool");
    const stores = await list<{ datastore: string; name: string; free_space?: number }>("/api/vcenter/datastore");
    const wanted = process.env.OPENSPHERE_VCENTER_DATASTORE;
    const ds = wanted ? stores.find((d) => d.name === wanted) : [...stores].sort((a, b) => (b.free_space ?? 0) - (a.free_space ?? 0))[0];
    const folder = folders.find((f) => f.name === "vm") ?? folders[0];
    if (!folder || !pools[0] || !ds) throw new Error("vCenter placement incomplete (folder, resource pool or datastore not found)");
    return { folder: folder.folder, resource_pool: pools[0].resource_pool, datastore: ds.datastore };
  }

  private static guestOs(guest: string): string {
    const g = guest.toLowerCase();
    if (g.includes("server 2022") || g.includes("server 2025")) return "WINDOWS_SERVER_2021";
    if (g.includes("server 2019") || g.includes("server 2016")) return "WINDOWS_9_SERVER_64";
    if (g.includes("windows")) return "WINDOWS_9_64";
    if (g.includes("ubuntu")) return "UBUNTU_64";
    if (g.includes("debian")) return "DEBIAN_12_64";
    if (g.includes("rhel") || g.includes("rocky") || g.includes("alma")) return "RHEL_9_64";
    return "OTHER_LINUX_64";
  }

  async probe(host: HypervisorHost): Promise<HostProbeResult> {
    const t0 = Date.now();
    const base = this.baseUrl(host);
    if (!this.canExecuteLiveHttp()) {
      recordDriverOpMetric(this.kind, "probe", "dry_run");
      return {
        reachable: true,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "vCenter REST bridge (Dry-Run Mode)",
        latency_ms: Math.max(1, Date.now() - t0),
        live_executed: false,
        detail: `TLS-verified HTTPS probe prepared for ${base}/api/session (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to execute).`,
      };
    }
    try {
      const result = await this.withSession(host, async (call) => {
        const vms = await call("GET", "/api/vcenter/vm");
        const ver = await call("GET", "/api/appliance/system/version");
        const v = ver.ok ? ((await ver.json()) as { version?: string; build?: string }) : {};
        const count = vms.ok ? ((await vms.json()) as unknown[]).length : 0;
        return { ok: vms.ok, status: vms.status, version: v.version ? `vCenter ${v.version} build ${v.build ?? "?"}` : `vCenter REST (${vms.status})`, count };
      });
      recordDriverOpMetric(this.kind, "probe", result.ok ? "success" : "error");
      return {
        reachable: result.ok,
        driver: this.kind,
        address: host.address,
        hypervisor_version: result.version,
        latency_ms: Date.now() - t0,
        live_executed: true,
        detail: result.ok ? `Connected to ${result.version}; ${result.count} VMs visible.` : `vCenter /api/vcenter/vm returned HTTP ${result.status}.`,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // Standalone ESXi hosts expose /sdk (vim25 SOAP) with no /api/session REST API
      if (NO_REST_API.test(msg)) {
        const soapProbe = await probeStandaloneEsxi(this.transport, host);
        if (soapProbe.reachable) {
          recordDriverOpMetric(this.kind, "probe", "success");
          return soapProbe;
        }
      }
      recordDriverOpMetric(this.kind, "probe", "error");
      return {
        reachable: false,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "unreachable",
        latency_ms: Date.now() - t0,
        live_executed: true,
        detail: msg,
      };
    }
  }

  async listHostVms(host: HypervisorHost): Promise<RemoteVmSummary[]> {
    if (!this.canExecuteLiveHttp()) {
      recordDriverOpMetric(this.kind, "listHostVms", "dry_run");
      return [];
    }
    let list: Array<Record<string, unknown>>;
    try {
      list = await this.withSession(host, async (call) => {
        const res = await call("GET", "/api/vcenter/vm");
        if (!res.ok) throw new Error(`vCenter /api/vcenter/vm: ${await EsxiBridgeAdapter.errorText(res)}`);
        const body = (await res.json()) as Array<Record<string, unknown>> | { value?: Array<Record<string, unknown>> };
        return Array.isArray(body) ? body : Array.isArray(body.value) ? body.value : [];
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (NO_REST_API.test(msg)) {
        const soapVms = await listStandaloneEsxiVms(this.transport, host);
        recordDriverOpMetric(this.kind, "listHostVms", "success");
        return soapVms;
      }
      throw err;
    }
    recordDriverOpMetric(this.kind, "listHostVms", "success");
    const summaries: RemoteVmSummary[] = list.map((v) => {
      const ps = String(v.power_state ?? "").toUpperCase();
      const power_state = ps === "POWERED_ON" ? "poweredOn" : ps === "SUSPENDED" ? "suspended"
        : ps === "POWERED_OFF" ? "poweredOff" : "unknown";
      return {
        external_id: String(v.vm ?? v.id ?? v.name),
        name: String(v.name ?? v.vm),
        power_state,
        vcpus: v.cpu_count !== undefined ? Number(v.cpu_count) : undefined,
        memory_mb: v.memory_size_MiB !== undefined ? Number(v.memory_size_MiB) : undefined,
      };
    });
    await this.addVmDetails(host, summaries).catch(() => undefined); // details are best effort; the list above is authoritative
    const merged: RemoteVmSummary[] = summaries.map((s) => ({ ...s, ...this.detailCache.get(`${host.id}\u0000${s.external_id}`)?.details }));
    const seen = new Set(merged.map((s) => s.external_id));
    const templates = await this.transport
      .withSoap(host, async (soap) => {
        const view = await soap.createContainerView("VirtualMachine");
        try {
          const objs = await soap.retrieveProps("VirtualMachine", view.refs, [
            "name",
            "config.template",
            "config.hardware.numCPU",
            "config.hardware.memoryMB",
            "config.guestFullName",
          ]);
          return objs.filter((o) => o.bool("config.template") === true);
        } finally {
          await view.destroy();
        }
      })
      .catch(() => []);
    for (const o of templates) {
      if (!o.ref) continue;
      if (seen.has(o.ref)) {
        const existing = merged.find((m) => m.external_id === o.ref);
        if (existing) existing.is_template = true;
        continue;
      }
      seen.add(o.ref);
      merged.push({
        external_id: o.ref,
        name: o.text("name")?.trim() || o.ref,
        power_state: "poweredOff",
        vcpus: o.num("config.hardware.numCPU") ?? undefined,
        memory_mb: o.num("config.hardware.memoryMB") ?? undefined,
        guest_os: o.text("config.guestFullName")?.trim() || undefined,
        is_template: true,
      });
    }
    return merged;
  }

  /** Per-VM details from vCenter, refreshed at most every DETAIL_TTL_MS so the 60 s inventory sync stays cheap. */
  private readonly detailCache = new Map<string, { at: number; power: string; details: Partial<RemoteVmSummary> }>();
  private static readonly DETAIL_TTL_MS = 5 * 60_000;

  private async addVmDetails(host: HypervisorHost, vms: RemoteVmSummary[]): Promise<void> {
    const now = Date.now();
    const stale = vms.filter((v) => {
      const c = this.detailCache.get(`${host.id}\u0000${v.external_id}`);
      return !c || c.power !== v.power_state || now - c.at > EsxiBridgeAdapter.DETAIL_TTL_MS;
    });
    if (stale.length === 0) return;
    await this.withSession(host, async (call) => {
      for (let i = 0; i < stale.length; i += 6) {
        await Promise.all(
          stale.slice(i, i + 6).map(async (v) => {
            let ref: string;
            try {
              ref = assertSafeIdentifier(v.external_id, "VM id");
            } catch {
              return;
            }
            const details: Partial<RemoteVmSummary> = {};
            const res = await call("GET", `/api/vcenter/vm/${ref}`).catch(() => null);
            if (!res?.ok) return;
            const info = (await res.json()) as {
              guest_OS?: string;
              disks?: Record<string, { capacity?: number }>;
              nics?: Record<string, { mac_address?: string }>;
            };
            const capacity = Object.values(info.disks ?? {}).reduce((sum, d) => sum + (Number(d.capacity) || 0), 0);
            details.disk_gb = Math.round(capacity / 1024 ** 3);
            const nicKeys = Object.keys(info.nics ?? {}).sort((a, b) => Number(a) - Number(b));
            const mac = nicKeys.length ? info.nics![nicKeys[0]].mac_address : undefined;
            if (mac && /^[0-9a-fA-F:]{17}$/.test(mac)) details.mac_address = mac.toLowerCase();
            if (info.guest_OS) details.guest_os = EsxiBridgeAdapter.guestOsLabel(info.guest_OS);
            details.ip_address = null;
            details.tools_status = "toolsNotRunning";
            if (v.power_state === "poweredOn") {
              const id = await call("GET", `/api/vcenter/vm/${ref}/guest/identity`).catch(() => null);
              if (id?.ok) {
                const g = (await id.json()) as { full_name?: { default_message?: string }; ip_address?: string };
                if (g.full_name?.default_message) details.guest_os = g.full_name.default_message;
                if (g.ip_address) details.ip_address = g.ip_address;
                details.tools_status = "toolsOk";
              }
            }
            this.detailCache.set(`${host.id}\u0000${v.external_id}`, { at: now, power: v.power_state, details });
          }),
        );
      }
    });
  }

  /** vCenter guest_OS enum (`RHEL_9_64`) as a readable label (`RHEL 9 (64-bit)`), used until the guest reports its own name. */
  private static guestOsLabel(id: string): string {
    const m = /^(.*?)(?:_(64))?(?:_GUEST)?$/i.exec(id);
    const base = (m?.[1] ?? id).replace(/_/g, " ").replace(/\b([A-Z])([A-Z]+)\b/g, (w) => (/^(RHEL|SLES|CENTOS|OTHER|DOS|NETWARE|ASIANUX|VMWARE)$/.test(w) ? w : w[0] + w.slice(1).toLowerCase()));
    return m?.[2] ? `${base} (64-bit)` : base;
  }

  /** CD/DVD drives of each VM (templates included) from /api/vcenter/vm/{vm}/hardware/cdrom, six VMs at a time. */
  async listVmMedia(host: HypervisorHost, externalIds: string[]): Promise<VmMediaInfo[]> {
    if (!this.canExecuteLiveHttp()) {
      recordDriverOpMetric(this.kind, "listVmMedia", "dry_run");
      throw new Error("Reading CD/DVD media needs live drivers (OPENSPHERE_ENABLE_LIVE_DRIVERS=1)");
    }
    const out = await this.withSession(host, async (call) => {
      const one = async (external: string): Promise<VmMediaInfo> => {
        const ref = assertSafeIdentifier(external, "VM id");
        try {
          const res = await call("GET", `/api/vcenter/vm/${ref}/hardware/cdrom`);
          if (!res.ok) return { external_id: external, drives: [], error: await EsxiBridgeAdapter.errorText(res) };
          const body = (await res.json()) as Array<{ cdrom: string }>;
          const drives: VmMediaDrive[] = [];
          for (const c of body) {
            const id = assertSafeIdentifier(String(c.cdrom), "CD-ROM id");
            const d = await call("GET", `/api/vcenter/vm/${ref}/hardware/cdrom/${id}`);
            if (!d.ok) {
              drives.push({ drive: id, label: null, backing_type: `unreadable (${await EsxiBridgeAdapter.errorText(d)})`, iso_file: null, datastore: null, connected: null });
              continue;
            }
            const info = (await d.json()) as { label?: string; state?: string; backing?: { type?: string; iso_file?: string; host_device?: string } };
            const iso = typeof info.backing?.iso_file === "string" ? info.backing.iso_file : null;
            drives.push({
              drive: id,
              label: info.label ?? null,
              backing_type: String(info.backing?.type ?? "UNKNOWN"),
              iso_file: iso,
              datastore: iso ? (/^\[([^\]]+)\]/.exec(iso)?.[1] ?? null) : null,
              connected: info.state ? info.state === "CONNECTED" : null,
            });
          }
          return { external_id: external, drives };
        } catch (err) {
          return { external_id: external, drives: [], error: err instanceof Error ? err.message : String(err) };
        }
      };
      const results: VmMediaInfo[] = [];
      for (let i = 0; i < externalIds.length; i += 6) results.push(...(await Promise.all(externalIds.slice(i, i + 6).map(one))));
      return results;
    });
    recordDriverOpMetric(this.kind, "listVmMedia", "success");
    return out;
  }

  private dryRun(operation: string, commands: DriverExecutionResult["commands"], detail: string): DriverExecutionResult {
    recordDriverOpMetric(this.kind, operation, "dry_run");
    return { ok: true, driver: this.kind, operation, live_executed: false, dry_run: true, commands, detail: `${detail} (dry-run)` };
  }

  private unsupported(operation: string, detail: string): DriverExecutionResult {
    recordDriverOpMetric(this.kind, operation, "error");
    return { ok: false, driver: this.kind, operation, live_executed: false, dry_run: false, commands: [], detail };
  }

  async createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const base = this.baseUrl(host);
    const safeName = assertSafeIdentifier(vm.name, "VM name");
    if (!this.canExecuteLiveHttp()) return this.dryRun("createVm", [{ cmd: "HTTPS POST", args: [`${base}/api/vcenter/vm`, safeName] }], `vCenter createVm prepared for ${safeName}`);
    try {
      return await this.withSession(host, async (call) => {
        const placement = await this.placement(call);
      // NIC on OPENSPHERE_VCENTER_NETWORK (default "VM Network"), when that network exists.
      const nets = await call("GET", "/api/vcenter/network").then((r) => (r.ok ? (r.json() as Promise<Array<{ network: string; name: string; type: string }>>) : []));
      const wantedNet = process.env.OPENSPHERE_VCENTER_NETWORK || "VM Network";
      const net = nets.find((n) => n.name === wantedNet);
      const nicBacking =
        net && (net.type === "STANDARD_PORTGROUP" || net.type === "DISTRIBUTED_PORTGROUP") ? { type: net.type, network: net.network } : null;
      const spec = {
        name: safeName,
        guest_OS: EsxiBridgeAdapter.guestOs(vm.guest_os ?? ""),
        placement,
        cpu: { count: vm.vcpus },
        memory: { size_MiB: vm.memory_mb },
        ...(vm.disk_gb > 0 ? { disks: [{ new_vmdk: { capacity: vm.disk_gb * 1024 ** 3 } }] } : {}),
        sata_adapters: [{}],
        cdroms: [{ type: "SATA", backing: { type: "CLIENT_DEVICE" }, start_connected: false }],
        ...(nicBacking ? { nics: [{ type: "VMXNET3", backing: nicBacking, start_connected: true }] } : {}),
      };
      const res = await call("POST", "/api/vcenter/vm", spec);
      const external = res.ok ? String(JSON.parse(await res.text())) : null;
      const detail = res.ok ? `vCenter created ${safeName} as ${external}` : `vCenter create ${safeName} failed: ${await EsxiBridgeAdapter.errorText(res)}`;
      let powered = "";
      if (res.ok && external && vm.power_state === "poweredOn") {
        const on = await call("POST", `/api/vcenter/vm/${assertSafeIdentifier(external, "VM id")}/power?action=start`);
        powered = on.ok ? "; powered on" : `; power on failed: ${await EsxiBridgeAdapter.errorText(on)}`;
      }
      recordDriverOpMetric(this.kind, "createVm", res.ok ? "success" : "error");
      return {
        ok: res.ok,
        driver: this.kind,
        operation: "createVm",
        live_executed: true,
        dry_run: false,
        commands: [{ cmd: "HTTPS POST", args: [`${base}/api/vcenter/vm`] }],
        detail: detail + powered,
        data: external ? { external_id: external } : undefined,
      };
    });
    } catch (err) {
      if (NO_REST_API.test(err instanceof Error ? err.message : String(err))) {
        return createStandaloneEsxiVm(this.transport, host, vm);
      }
      throw err;
    }
  }
  async powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult> {
    const base = this.baseUrl(host);
    const ref = this.vmRef(vm);
    const map: Record<HypervisorPowerAction, string> = { on: "start", off: "stop", destroy: "stop", reset: "reset", reboot: "reset", suspend: "suspend", resume: "start" };
    const verb = map[action];
    const path = `/api/vcenter/vm/${ref}/power?action=${verb}`;
    if (!this.canExecuteLiveHttp()) return this.dryRun(`powerVm.${action}`, [{ cmd: "HTTPS POST", args: [`${base}${path}`] }], `vCenter power ${verb} prepared for ${ref}`);
    let res: { ok: boolean; detail: string };
    try {
      res = await this.withSession(host, async (call) => {
        const r = await call("POST", path);
        if (r.ok) return { ok: true, detail: `vCenter power ${verb} ${ref}: OK` };
        const err = await EsxiBridgeAdapter.errorText(r);
        if (verb !== "reset" && /ALREADY_IN_DESIRED_STATE/.test(err)) return { ok: true, detail: `vCenter power ${verb} ${ref}: already in that state` };
        return { ok: false, detail: `vCenter power ${verb} ${ref} failed: ${err}` };
      });
    } catch (err) {
      if (NO_REST_API.test(err instanceof Error ? err.message : String(err))) {
        return powerStandaloneEsxiVm(this.transport, host, vm, action);
      }
      throw err;
    }
    recordDriverOpMetric(this.kind, `powerVm.${action}`, res.ok ? "success" : "error");
    return { ok: res.ok, driver: this.kind, operation: `powerVm.${action}`, live_executed: true, dry_run: false, commands: [{ cmd: "HTTPS POST", args: [`${base}${path}`] }], detail: res.detail };
  }

  async cloneVm(host: HypervisorHost, sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const base = this.baseUrl(host);
    const src = this.vmRef(sourceVm);
    const safeDst = assertSafeIdentifier(targetVm.name, "target VM name");
    if (!this.canExecuteLiveHttp()) return this.dryRun("cloneVm", [{ cmd: "HTTPS POST", args: [`${base}/api/vcenter/vm?action=clone`, src, safeDst] }], `vCenter clone ${src} -> ${safeDst} prepared`);
    try {
      return await this.withSession(host, async (call) => {
        const placement = await this.placement(call);
        const res = await call("POST", "/api/vcenter/vm?action=clone", { source: src, name: safeDst, placement, power_on: targetVm.power_state === "poweredOn" });
      const external = res.ok ? String(JSON.parse(await res.text())) : null;
      recordDriverOpMetric(this.kind, "cloneVm", res.ok ? "success" : "error");
      return {
        ok: res.ok,
        driver: this.kind,
        operation: "cloneVm",
        live_executed: true,
        dry_run: false,
        commands: [{ cmd: "HTTPS POST", args: [`${base}/api/vcenter/vm?action=clone`, src, safeDst] }],
        detail: res.ok ? `vCenter cloned ${src} -> ${safeDst} as ${external}` : `vCenter clone failed: ${await EsxiBridgeAdapter.errorText(res)}`,
        data: external ? { external_id: external } : undefined,
      };
    });
    } catch (err) {
      if (NO_REST_API.test(err instanceof Error ? err.message : String(err))) {
        return cloneStandaloneEsxiVm(this.transport, host, sourceVm, targetVm);
      }
      throw err;
    }
  }

  async migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    if (ESXI_MIGRATION_TARGETS.includes(targetHost.driver)) {
      const exec = await this.executeEsxiToKvmMigration(sourceHost, targetHost, vm);
      return {
        ok: exec.ok,
        driver: this.kind,
        operation: `migrateVm.esxi_to_${targetHost.driver.replace("-", "_")}`,
        live_executed: exec.live_executed,
        dry_run: exec.dry_run,
        commands: exec.plan.steps.map((s) => ({ cmd: s.cmd, args: s.args })),
        detail: exec.detail,
        data: { plan: exec.plan },
      };
    }
    const ref = this.vmRef(vm);
    const base = this.baseUrl(sourceHost);
    if (!this.canExecuteLiveHttp()) return this.dryRun("migrateVm", [{ cmd: "HTTPS POST", args: [`${base}/api/vcenter/vm/${ref}?action=relocate`] }], `vCenter relocate ${ref} prepared`);
    let targets: VcenterRelocateTargets;
    try {
      targets = await listVcenterRelocateTargets(this.transport, sourceHost);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return this.unsupported("migrateVm", `vCenter relocate target lookup failed on ${sourceHost.name}: ${msg}`);
    }
    const targetAddrNorm = targetHost.address.replace(/^https?:\/\//i, "").replace(/\/+$/, "").trim().toLowerCase();
    const targetNameNorm = targetHost.name.trim().toLowerCase();
    const match = targets.hosts.find((h) => {
      const remoteNameNorm = h.name.trim().toLowerCase();
      const remoteAddrNorm = remoteNameNorm.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
      const remoteRefNorm = h.host.trim().toLowerCase();
      return (
        remoteNameNorm === targetNameNorm ||
        remoteAddrNorm === targetAddrNorm ||
        remoteRefNorm === targetNameNorm ||
        remoteRefNorm === targetAddrNorm
      );
    });
    if (!match) {
      return this.unsupported(
        "migrateVm",
        `Target ESXi host ${targetHost.name} (${targetHost.address}) was not found on ${sourceHost.name}'s vCenter.`,
      );
    }
    return relocateVcenterVm(this.transport, sourceHost, vm, {
      target_host_external_id: match.host,
    });
  }

  // ---- Snapshots over the vSphere Web Services (SOAP, /sdk) API: vCenter 8.0's REST API has no snapshot endpoints. ----

  private static xmlEscape(s: string): string {
    return s.replace(/[<>&'"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;" })[c] as string);
  }

  /** Run `fn` with a logged-in vim25 SOAP session (cookie auth) and always log out. */
  private async withSoap<T>(
    host: HypervisorHost,
    fn: (call: SoapCall, fileStatus: (path: string) => Promise<number>) => Promise<T>,
  ): Promise<T> {
    const url = `${this.baseUrl(host)}/sdk`;
    let cookie = "";
    const send = async (body: string): Promise<string> => {
      const res = await this.fetchFn(url, {
        method: "POST",
        headers: { "Content-Type": "text/xml; charset=utf-8", SOAPAction: "urn:vim25/8.0.0.0", ...(cookie ? { Cookie: cookie } : {}) },
        body: `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25"><soapenv:Body>${body}</soapenv:Body></soapenv:Envelope>`,
        signal: AbortSignal.timeout(30_000),
      });
      const setCookie = res.headers.get("set-cookie");
      if (setCookie) cookie = setCookie.split(";")[0];
      const text = await res.text();
      if (!res.ok) {
        const fault = /<faultstring>([\s\S]*?)<\/faultstring>/.exec(text)?.[1] ?? `HTTP ${res.status}`;
        throw new Error(`vCenter SOAP: ${fault}`);
      }
      return text;
    };
    const content = await send('<vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this></vim25:RetrieveServiceContent>');
    const sessionManager = /<sessionManager type="SessionManager">([^<]+)<\/sessionManager>/.exec(content)?.[1] ?? "SessionManager";
    // vCenter and a standalone host name their property collector differently, so use the name this one reported.
    const collector = /<propertyCollector[^>]*>([^<]+)<\/propertyCollector>/.exec(content)?.[1] ?? "propertyCollector";
    const call: SoapCall = Object.assign(send, { collector });
    const user = host.credentials?.username ?? process.env.OPENSPHERE_ESXI_USER ?? "root";
    const pass = host.credentials?.password ?? process.env.OPENSPHERE_ESXI_PASSWORD ?? "";
    await call(
      `<vim25:Login><vim25:_this type="SessionManager">${sessionManager}</vim25:_this><vim25:userName>${EsxiBridgeAdapter.xmlEscape(user)}</vim25:userName><vim25:password>${EsxiBridgeAdapter.xmlEscape(pass)}</vim25:password></vim25:Login>`,
    );
    // HTTP status of a vCenter datastore file URL (`/folder/...`), authenticated with this SOAP session's cookie.
    const fileStatus = async (path: string): Promise<number> => {
      const res = await this.fetchFn(`${this.baseUrl(host)}${path}`, { method: "HEAD", headers: cookie ? { Cookie: cookie } : {}, signal: AbortSignal.timeout(15_000) });
      return res.status;
    };
    try {
      return await fn(call, fileStatus);
    } finally {
      await call(`<vim25:Logout><vim25:_this type="SessionManager">${sessionManager}</vim25:_this></vim25:Logout>`).catch(() => undefined);
    }
  }

  /** Whether `[datastore] path/file` exists, checked through the host's datastore file service (any datacenter). */
  private async datastoreFileExists(host: HypervisorHost, dsPath: string): Promise<boolean> {
    const m = /^\[([^\]]+)\] (.+)$/.exec(dsPath);
    if (!m) return false;
    const [, ds, file] = m;
    const datacenters = await this.withSession(host, async (call) => {
      const r = await call("GET", "/api/vcenter/datacenter");
      return r.ok ? ((await r.json()) as Array<{ name: string }>).map((d) => d.name) : [];
    }).catch((err: unknown) => {
      // A standalone host has no REST API and one fixed datacenter.
      if (err instanceof Error && NO_REST_API.test(err.message)) return ["ha-datacenter"];
      throw err;
    });
    return this.withSoap(host, async (_call, fileStatus) => {
      for (const dc of datacenters) {
        const path = `/folder/${file.split("/").map(encodeURIComponent).join("/")}?dcPath=${encodeURIComponent(dc)}&dsName=${encodeURIComponent(ds)}`;
        if ((await fileStatus(path)) === 200) return true;
      }
      return false;
    });
  }

  /** Poll a vCenter task until it finishes; resolves with its error message, or null on success. */
  private static async waitSoapTask(call: SoapCall, taskId: string, timeoutMs = 600_000): Promise<string | null> {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const xml = await call(
        `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${call.collector}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>Task</vim25:type><vim25:pathSet>info.state</vim25:pathSet><vim25:pathSet>info.error</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="Task">${taskId}</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
      );
      const state = /<name>info\.state<\/name><val[^>]*>(\w+)<\/val>/.exec(xml)?.[1];
      if (state === "success") return null;
      if (state === "error") return /<localizedMessage>([\s\S]*?)<\/localizedMessage>/.exec(xml)?.[1] ?? "task failed";
      await new Promise((r) => setTimeout(r, 1000));
    }
    return "timed out waiting for the vCenter task";
  }

  /**
   * Every file matching `patterns` on every datastore, via each datastore's HostDatastoreBrowser
   * (SearchDatastoreSubFolders_Task). vCenter's REST API cannot list datastore files, so this uses the vim25 SOAP API.
   */
  async findDatastoreFiles(host: HypervisorHost, patterns: string[]): Promise<{ files: DatastoreFile[]; datastores: string[]; errors: string[] }> {
    if (!this.canExecuteLiveHttp()) throw new Error("Searching datastores needs live drivers (OPENSPHERE_ENABLE_LIVE_DRIVERS=1)");
    for (const p of patterns) if (!/^[A-Za-z0-9*?._ -]{1,64}$/.test(p)) throw new Error(`Invalid file pattern ${p}`);
    const stores = await this.withSession(host, async (call) => {
      const res = await call("GET", "/api/vcenter/datastore");
      if (!res.ok) throw new Error(`vCenter /api/vcenter/datastore: ${await EsxiBridgeAdapter.errorText(res)}`);
      return (await res.json()) as Array<{ datastore: string; name: string }>;
    });
    const unxml = (s: string) => s.replace(/&lt;|&gt;|&amp;|&apos;|&quot;/g, (e) => ({ "&lt;": "<", "&gt;": ">", "&amp;": "&", "&apos;": "'", "&quot;": '"' })[e] as string);
    const files: DatastoreFile[] = [];
    const errors: string[] = [];
    await this.withSoap(host, async (call) => {
      for (const ds of stores) {
        try {
          const ref = assertSafeIdentifier(ds.datastore, "datastore id");
          const props = await call(
            `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${call.collector}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>Datastore</vim25:type><vim25:pathSet>browser</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="Datastore">${ref}</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
          );
          const browserRef = /<name>browser<\/name><val[^>]*>([^<]+)<\/val>/.exec(props)?.[1];
          if (!browserRef) throw new Error("no datastore browser");
          const taskXml = await call(
            `<vim25:SearchDatastoreSubFolders_Task><vim25:_this type="HostDatastoreBrowser">${EsxiBridgeAdapter.xmlEscape(browserRef)}</vim25:_this><vim25:datastorePath>[${EsxiBridgeAdapter.xmlEscape(ds.name)}]</vim25:datastorePath><vim25:searchSpec><vim25:details><vim25:fileType>true</vim25:fileType><vim25:fileSize>true</vim25:fileSize><vim25:modification>true</vim25:modification><vim25:fileOwner>false</vim25:fileOwner></vim25:details>${patterns.map((p) => `<vim25:matchPattern>${EsxiBridgeAdapter.xmlEscape(p)}</vim25:matchPattern>`).join("")}</vim25:searchSpec></vim25:SearchDatastoreSubFolders_Task>`,
          );
          const task = /<returnval type="Task">([^<]+)<\/returnval>/.exec(taskXml)?.[1];
          if (!task) throw new Error("vCenter did not start the search");
          const err = await EsxiBridgeAdapter.waitSoapTask(call, task, 300_000);
          if (err) throw new Error(err);
          const result = await call(
            `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${call.collector}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>Task</vim25:type><vim25:pathSet>info.result</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="Task">${task}</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
          );
          for (const block of result.split(/<HostDatastoreBrowserSearchResults[^>]*>/).slice(1)) {
            const folderPath = unxml(/<folderPath>([^<]*)<\/folderPath>/.exec(block)?.[1] ?? `[${ds.name}]`);
            const folder = folderPath.replace(/^\[[^\]]*\]\s*/, "").replace(/\/+$/, "");
            for (const f of block.matchAll(/<file\b[^>]*>([\s\S]*?)<\/file>/g)) {
              const name = unxml(/<path>([^<]*)<\/path>/.exec(f[1]!)?.[1] ?? "");
              if (!name) continue;
              const size = /<fileSize>(\d+)<\/fileSize>/.exec(f[1]!)?.[1];
              files.push({
                path: `[${ds.name}] ${folder ? `${folder}/` : ""}${name}`,
                datastore: ds.name,
                folder,
                name,
                size_bytes: size ? Number(size) : null,
                modified: /<modification>([^<]*)<\/modification>/.exec(f[1]!)?.[1] ?? null,
              });
            }
          }
        } catch (e) {
          errors.push(`${ds.name}: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
    });
    recordDriverOpMetric(this.kind, "findDatastoreFiles", errors.length ? "error" : "success");
    return { files, datastores: stores.map((s) => s.name), errors };
  }

  /** Snapshot morefs of a VM by name (the whole tree, depth-first). */
  private static async snapshotTree(call: SoapCall, vmRef: string): Promise<Array<{ ref: string; name: string }>> {
    const xml = await call(
      `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${call.collector}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>VirtualMachine</vim25:type><vim25:pathSet>snapshot</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="VirtualMachine">${vmRef}</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
    );
    const out: Array<{ ref: string; name: string }> = [];
    const re = /<snapshot type="VirtualMachineSnapshot">([^<]+)<\/snapshot>\s*<vm type="VirtualMachine">[^<]*<\/vm>\s*<name>([^<]*)<\/name>/g;
    for (let m = re.exec(xml); m; m = re.exec(xml)) out.push({ ref: m[1], name: m[2].replace(/&lt;|&gt;|&amp;|&apos;|&quot;/g, (e) => ({ "&lt;": "<", "&gt;": ">", "&amp;": "&", "&apos;": "'", "&quot;": '"' })[e] as string) });
    return out;
  }

  private async snapshotOp(
    operation: "createSnapshot" | "revertSnapshot" | "deleteSnapshot",
    host: HypervisorHost,
    vm: HypervisorVmSpec,
    snapName: string,
  ): Promise<DriverExecutionResult> {
    const ref = this.vmRef(vm);
    const safeSnap = assertSafeIdentifier(snapName, "snapshot name");
    const cmd = { cmd: "SOAP", args: [`${this.baseUrl(host)}/sdk`, operation, ref, safeSnap] };
    if (!this.canExecuteLiveHttp()) return this.dryRun(operation, [cmd], `vCenter ${operation} "${safeSnap}" on ${ref} prepared`);
    try {
      const detail = await this.withSoap(host, async (call) => {
        let taskXml: string;
        if (operation === "createSnapshot") {
          taskXml = await call(
            `<vim25:CreateSnapshot_Task><vim25:_this type="VirtualMachine">${ref}</vim25:_this><vim25:name>${EsxiBridgeAdapter.xmlEscape(safeSnap)}</vim25:name><vim25:description>OpenSphere</vim25:description><vim25:memory>false</vim25:memory><vim25:quiesce>false</vim25:quiesce></vim25:CreateSnapshot_Task>`,
          );
        } else {
          const matches = (await EsxiBridgeAdapter.snapshotTree(call, ref)).filter((s) => s.name === safeSnap);
          if (matches.length === 0) throw new Error(`snapshot "${safeSnap}" not found on ${ref}`);
          if (matches.length > 1) throw new Error(`${matches.length} snapshots named "${safeSnap}" on ${ref}; refusing to guess`);
          taskXml =
            operation === "revertSnapshot"
              ? await call(`<vim25:RevertToSnapshot_Task><vim25:_this type="VirtualMachineSnapshot">${matches[0].ref}</vim25:_this></vim25:RevertToSnapshot_Task>`)
              : await call(`<vim25:RemoveSnapshot_Task><vim25:_this type="VirtualMachineSnapshot">${matches[0].ref}</vim25:_this><vim25:removeChildren>false</vim25:removeChildren></vim25:RemoveSnapshot_Task>`);
        }
        const task = /<returnval type="Task">([^<]+)<\/returnval>/.exec(taskXml)?.[1];
        if (!task) throw new Error("vCenter did not return a task");
        const err = await EsxiBridgeAdapter.waitSoapTask(call, task);
        if (err) throw new Error(err);
        return `vCenter ${operation} "${safeSnap}" on ${ref}: OK (${task})`;
      });
      recordDriverOpMetric(this.kind, operation, "success");
      return { ok: true, driver: this.kind, operation, live_executed: true, dry_run: false, commands: [cmd], detail };
    } catch (err) {
      recordDriverOpMetric(this.kind, operation, "error");
      return { ok: false, driver: this.kind, operation, live_executed: true, dry_run: false, commands: [cmd], detail: `vCenter ${operation} failed: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  /** Rename/notes via SOAP (Rename_Task, ReconfigVM_Task annotation); CPU, memory, disks and CD/DVD via the REST hardware API. */
  async reconfigureVm(host: HypervisorHost, vm: HypervisorVmSpec, change: VmReconfigure): Promise<DriverExecutionResult> {
    const ref = this.vmRef(vm);
    const base = this.baseUrl(host);
    const commands: DriverExecutionResult["commands"] = [];
    if (change.name !== undefined) commands.push({ cmd: "SOAP", args: [`${base}/sdk`, "Rename_Task", ref, assertSafeIdentifier(change.name, "VM name")] });
    if (change.notes !== undefined) commands.push({ cmd: "SOAP", args: [`${base}/sdk`, "ReconfigVM_Task", ref, "annotation"] });
    if (change.vcpus !== undefined) commands.push({ cmd: "HTTPS PATCH", args: [`${base}/api/vcenter/vm/${ref}/hardware/cpu`, String(change.vcpus)] });
    if (change.memory_mb !== undefined) commands.push({ cmd: "HTTPS PATCH", args: [`${base}/api/vcenter/vm/${ref}/hardware/memory`, String(change.memory_mb)] });
    if (change.add_disk_gb !== undefined) commands.push({ cmd: "HTTPS POST", args: [`${base}/api/vcenter/vm/${ref}/hardware/disk`, `${change.add_disk_gb} GB`] });
    if (change.cdrom_iso !== undefined) commands.push({ cmd: "HTTPS PATCH", args: [`${base}/api/vcenter/vm/${ref}/hardware/cdrom`, change.cdrom_iso ?? "eject"] });
    if (commands.length === 0) return this.unsupported("reconfigureVm", "nothing to change");
    if (!this.canExecuteLiveHttp()) return this.dryRun("reconfigureVm", commands, `vCenter reconfigure ${ref} prepared`);
    const done: string[] = [];
    try {
      // vCenter accepts a missing ISO on a powered-off VM and only fails at boot; check it up front instead.
      if (change.cdrom_iso && !(await this.datastoreFileExists(host, change.cdrom_iso))) {
        throw new Error(`ISO not found on the datastore: ${change.cdrom_iso}`);
      }
      const needsRest =
        change.vcpus !== undefined ||
        change.memory_mb !== undefined ||
        change.add_disk_gb !== undefined ||
        change.cdrom_iso !== undefined;
      if (change.name !== undefined || change.notes !== undefined) {
        await this.withSoap(host, async (call) => {
          const run = async (xml: string, what: string) => {
            const task = /<returnval type="Task">([^<]+)<\/returnval>/.exec(await call(xml))?.[1];
            if (!task) throw new Error(`vCenter did not return a task for ${what}`);
            const err = await EsxiBridgeAdapter.waitSoapTask(call, task, 120_000);
            if (err) throw new Error(`${what}: ${err}`);
            done.push(what);
          };
          if (change.name !== undefined) {
            await run(`<vim25:Rename_Task><vim25:_this type="VirtualMachine">${ref}</vim25:_this><vim25:newName>${EsxiBridgeAdapter.xmlEscape(change.name)}</vim25:newName></vim25:Rename_Task>`, "rename");
          }
          if (change.notes !== undefined) {
            await run(
              `<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${ref}</vim25:_this><vim25:spec><vim25:annotation>${EsxiBridgeAdapter.xmlEscape(change.notes)}</vim25:annotation></vim25:spec></vim25:ReconfigVM_Task>`,
              "notes",
            );
          }
        });
      }
      if (needsRest) {
        await this.withSession(host, async (call) => {
          const must = async (res: Response, what: string) => {
            if (!res.ok) throw new Error(`${what}: ${await EsxiBridgeAdapter.errorText(res)}`);
            done.push(what);
          };
          if (change.vcpus !== undefined) await must(await call("PATCH", `/api/vcenter/vm/${ref}/hardware/cpu`, { count: change.vcpus }), "cpu");
          if (change.memory_mb !== undefined) await must(await call("PATCH", `/api/vcenter/vm/${ref}/hardware/memory`, { size_MiB: change.memory_mb }), "memory");
          if (change.add_disk_gb !== undefined) {
            await must(await call("POST", `/api/vcenter/vm/${ref}/hardware/disk`, { new_vmdk: { capacity: change.add_disk_gb * 1024 ** 3 } }), "disk");
          }
          if (change.cdrom_iso !== undefined) {
            const list = await call("GET", `/api/vcenter/vm/${ref}/hardware/cdrom`);
            if (!list.ok) throw new Error(`cdrom list: ${await EsxiBridgeAdapter.errorText(list)}`);
            const drives = (await list.json()) as Array<{ cdrom: string }>;
            const iso = change.cdrom_iso;
            const backing = iso ? { type: "ISO_FILE", iso_file: iso } : { type: "CLIENT_DEVICE" };
            if (drives.length === 0) {
              if (!iso) {
                done.push("cdrom (none to eject)");
                return;
              }
              // No drive yet: add one on SATA, adding a SATA controller first when the VM has none (IDE slots may be full).
              const sata = await call("GET", `/api/vcenter/vm/${ref}/hardware/adapter/sata`);
              if (sata.ok && ((await sata.json()) as unknown[]).length === 0) {
                await must(await call("POST", `/api/vcenter/vm/${ref}/hardware/adapter/sata`, {}), "sata controller");
              }
              await must(await call("POST", `/api/vcenter/vm/${ref}/hardware/cdrom`, { type: "SATA", backing, start_connected: true }), "cdrom add");
              return;
            }
            const id = drives[0].cdrom;
            await must(await call("PATCH", `/api/vcenter/vm/${ref}/hardware/cdrom/${id}`, { backing, start_connected: Boolean(iso) }), iso ? "cdrom mount" : "cdrom eject");
            // A running VM needs the drive connected to see the new media (refused harmlessly when powered off).
            if (iso) await call("POST", `/api/vcenter/vm/${ref}/hardware/cdrom/${id}/connect`).catch(() => undefined);
          }
        });
      }
      recordDriverOpMetric(this.kind, "reconfigureVm", "success");
      return { ok: true, driver: this.kind, operation: "reconfigureVm", live_executed: true, dry_run: false, commands, detail: `vCenter reconfigured ${ref}: ${done.join(", ")}` };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (NO_REST_API.test(msg)) {
        const remaining: VmReconfigure = {
          ...(done.includes("rename") ? {} : change.name !== undefined ? { name: change.name } : {}),
          ...(done.includes("notes") ? {} : change.notes !== undefined ? { notes: change.notes } : {}),
          ...(change.vcpus !== undefined ? { vcpus: change.vcpus } : {}),
          ...(change.memory_mb !== undefined ? { memory_mb: change.memory_mb } : {}),
          ...(change.add_disk_gb !== undefined ? { add_disk_gb: change.add_disk_gb } : {}),
          ...(change.cdrom_iso !== undefined ? { cdrom_iso: change.cdrom_iso } : {}),
        };
        if (done.length > 0 && Object.keys(remaining).length === 0) {
          recordDriverOpMetric(this.kind, "reconfigureVm", "success");
          return { ok: true, driver: this.kind, operation: "reconfigureVm", live_executed: true, dry_run: false, commands, detail: `Standalone ESXi reconfigured ${ref}: ${done.join(", ")}` };
        }
        const rest = await reconfigureStandaloneEsxiVm(this.transport, host, vm, remaining);
        return done.length > 0 ? { ...rest, detail: `${rest.detail} (already applied: ${done.join(", ")})` } : rest;
      }
      recordDriverOpMetric(this.kind, "reconfigureVm", "error");
      return {
        ok: false,
        driver: this.kind,
        operation: "reconfigureVm",
        live_executed: true,
        dry_run: false,
        commands,
        detail: `vCenter reconfigure ${ref} failed${done.length ? ` after ${done.join(", ")}` : ""}: ${msg}`,
      };
    }
  }

  /** Guest OS shutdown/restart through VMware Tools (`POST /api/vcenter/vm/{vm}/guest/power`, with standalone ESXi SOAP fallback). */
  async guestPower(host: HypervisorHost, vm: HypervisorVmSpec, action: "shutdown" | "reboot"): Promise<DriverExecutionResult> {
    const ref = this.vmRef(vm);
    const path = `/api/vcenter/vm/${ref}/guest/power?action=${action}`;
    const cmd = { cmd: "HTTPS POST", args: [`${this.baseUrl(host)}${path}`] };
    if (!this.canExecuteLiveHttp()) return this.dryRun(`guestPower.${action}`, [cmd], `vCenter guest ${action} prepared for ${ref}`);
    try {
      const r = await this.withSession(host, (call) => call("POST", path));
      const ok = r.ok;
      recordDriverOpMetric(this.kind, `guestPower.${action}`, ok ? "success" : "error");
      return {
        ok,
        driver: this.kind,
        operation: `guestPower.${action}`,
        live_executed: true,
        dry_run: false,
        commands: [cmd],
        detail: ok ? `vCenter guest ${action} ${ref}: requested through VMware Tools` : `vCenter guest ${action} ${ref} failed: ${await EsxiBridgeAdapter.errorText(r)}`,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (NO_REST_API.test(msg)) {
        return guestPowerStandaloneEsxiVm(this.transport, host, vm, action);
      }
      recordDriverOpMetric(this.kind, `guestPower.${action}`, "error");
      return { ok: false, driver: this.kind, operation: `guestPower.${action}`, live_executed: true, dry_run: false, commands: [cmd], detail: `vCenter guest ${action} failed: ${msg}` };
    }
  }

  /**
   * Live CPU and memory for every VM in one SOAP property read (summary.quickStats), as percentages of the VM's
   * configured capacity: CPU MHz used / max CPU MHz, guest memory used / configured memory.
   */
  async vmQuickStats(host: HypervisorHost): Promise<VmQuickStats[]> {
    if (!this.canExecuteLiveHttp()) return [];
    let ids: string[];
    try {
      ids = await this.withSession(host, async (call) => {
        const res = await call("GET", "/api/vcenter/vm");
        if (!res.ok) return [];
        return ((await res.json()) as Array<{ vm: string }>).map((v) => v.vm);
      });
    } catch (err) {
      if (!(err instanceof Error) || !NO_REST_API.test(err.message)) throw err;
      ids = (await listStandaloneEsxiVms(this.transport, host)).map((vm) => vm.external_id);
    }
    ids = ids.filter((id) => SAFE_ID_RE.test(id));
    if (ids.length === 0) return [];
    return this.withSoap(host, async (call) => {
      const objs = ids.map((id) => `<vim25:objectSet><vim25:obj type="VirtualMachine">${id}</vim25:obj></vim25:objectSet>`).join("");
      const paths = ["summary.quickStats.overallCpuUsage", "summary.runtime.maxCpuUsage", "summary.quickStats.guestMemoryUsage", "summary.config.memorySizeMB"];
      const xml = await call(
        `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${call.collector}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>VirtualMachine</vim25:type>${paths.map((p) => `<vim25:pathSet>${p}</vim25:pathSet>`).join("")}</vim25:propSet>${objs}</vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
      );
      const out: VmQuickStats[] = [];
      for (const chunk of xml.split("<objects>").slice(1)) {
        const id = /<obj type="VirtualMachine">([^<]+)<\/obj>/.exec(chunk)?.[1];
        if (!id) continue;
        const num = (name: string) => Number(new RegExp(`<name>${name.replace(/\./g, "\\.")}</name><val[^>]*>([\\d.]+)</val>`).exec(chunk)?.[1] ?? NaN);
        const cpu = num("summary.quickStats.overallCpuUsage");
        const cpuMax = num("summary.runtime.maxCpuUsage");
        const mem = num("summary.quickStats.guestMemoryUsage");
        const memMax = num("summary.config.memorySizeMB");
        const pct = (a: number, b: number) => (Number.isFinite(a) && Number.isFinite(b) && b > 0 ? Math.min(100, Math.round((a / b) * 1000) / 10) : 0);
        out.push({ external_id: id, cpu_usage_pct: pct(cpu, cpuMax), memory_usage_pct: pct(mem, memMax) });
      }
      return out;
    });
  }

  async createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    return this.snapshotOp("createSnapshot", host, vm, snapName);
  }

  async revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    return this.snapshotOp("revertSnapshot", host, vm, snapName);
  }

  async deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    return this.snapshotOp("deleteSnapshot", host, vm, snapName);
  }

  async deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const base = this.baseUrl(host);
    const ref = this.vmRef(vm);
    if (!this.canExecuteLiveHttp()) return this.dryRun("deleteVm", [{ cmd: "HTTPS DELETE", args: [`${base}/api/vcenter/vm/${ref}`] }], `vCenter delete prepared for ${ref}`);
    let res: { ok: boolean; detail: string };
    try {
      res = await this.withSession(host, async (call) => {
        const power = await call("GET", `/api/vcenter/vm/${ref}/power`);
        if (power.ok && String(((await power.json()) as { state?: string }).state).toUpperCase() !== "POWERED_OFF") {
          const stop = await call("POST", `/api/vcenter/vm/${ref}/power?action=stop`);
          if (!stop.ok) return { ok: false, detail: `vCenter power off before delete failed: ${await EsxiBridgeAdapter.errorText(stop)}` };
        }
        const r = await call("DELETE", `/api/vcenter/vm/${ref}`);
        return { ok: r.ok, detail: r.ok ? `vCenter deleted ${ref}` : `vCenter delete ${ref} failed: ${await EsxiBridgeAdapter.errorText(r)}` };
      });
    } catch (err) {
      if (NO_REST_API.test(err instanceof Error ? err.message : String(err))) {
        return deleteStandaloneEsxiVm(this.transport, host, vm);
      }
      throw err;
    }
    recordDriverOpMetric(this.kind, "deleteVm", res.ok ? "success" : "error");
    return { ok: res.ok, driver: this.kind, operation: "deleteVm", live_executed: true, dry_run: false, commands: [{ cmd: "HTTPS DELETE", args: [`${base}/api/vcenter/vm/${ref}`] }], detail: res.detail };
  }

  /**
   * The VM's real screen: a single-use WEBMKS ticket from the public vSphere Automation API
   * (`POST /api/vcenter/vm/{vm}/console/tickets`). The ticket URL points at the ESXi host that runs the VM,
   * which speaks plain RFB 3.8 over the WebSocket (security type None; the ticket is the credential).
   * `uri` carries the ticket, so it is a secret: callers must not log or return it.
   */
  async getConsoleEndpoint(host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo> {
    const safeAddr = assertSafeHostAddress(host.address, "ESXi host address").replace(/^https?:\/\//, "");
    const safeId = this.vmRef(vm);
    const path = `/api/vcenter/vm/${safeId}/console/tickets`;
    if (!this.canExecuteLiveHttp()) {
      recordDriverOpMetric(this.kind, "getConsoleEndpoint", "dry_run");
      return {
        protocol: "wss",
        host: safeAddr,
        port: 443,
        uri: "",
        live_executed: false,
        detail: `Would request a WEBMKS console ticket with HTTPS POST ${path} (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1).`,
      };
    }
    let ticket: string;
    try {
      ticket = await this.consoleTicketCall(host, path).then(async (res) => {
        if (!res.ok) throw new Error(`vCenter console ticket for ${safeId}: ${await EsxiBridgeAdapter.errorText(res)}`);
        const body = (await res.json()) as { ticket?: string; value?: { ticket?: string } };
        return String(body.ticket ?? body.value?.ticket ?? "");
      });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      if (NO_REST_API.test(msg)) {
        const soapConsole = await acquireStandaloneWebMksTicket(this.transport, host, vm);
        recordDriverOpMetric(this.kind, "getConsoleEndpoint", "success");
        return soapConsole;
      }
      recordDriverOpMetric(this.kind, "getConsoleEndpoint", "error");
      throw e;
    }
    let url: URL;
    try {
      url = new URL(ticket);
    } catch {
      recordDriverOpMetric(this.kind, "getConsoleEndpoint", "error");
      throw new Error(`vCenter returned no usable console ticket for ${safeId}`);
    }
    if (url.protocol !== "wss:" || !url.pathname.startsWith("/ticket/")) {
      recordDriverOpMetric(this.kind, "getConsoleEndpoint", "error");
      throw new Error(`vCenter console ticket for ${safeId} is not a wss://…/ticket/ URL`);
    }
    recordDriverOpMetric(this.kind, "getConsoleEndpoint", "success");
    return {
      protocol: "wss",
      host: url.hostname,
      port: Number(url.port || 443),
      uri: url.toString(),
      live_executed: true,
      detail: `WEBMKS console ticket for ${safeId} on ESXi host ${url.hostname}.`,
    };
  }

  /**
   * 1-Click ESXi -> KVM / hostd / Proxmox migration planner (see drivers/esxi-to-kvm.ts): shell-free argv steps
   * that run on the target host over ssh. Never contains the vCenter password.
   */
  planEsxiToKvmMigration(
    esxiHost: HypervisorHost,
    targetHost: HypervisorHost,
    vmSpec: HypervisorVmSpec,
    migration?: EsxiMigrationOptions,
  ): EsxiToKvmMigrationPlan {
    const plan = planEsxiMigration(esxiHost, targetHost, vmSpec, this.transport.credentials(esxiHost).user, migration);
    return { ...plan, steps: plan.steps.map(({ remote: _r, stdin: _s, hostdCreate: _h, esxiPowerOff: _p, hostdDisks: _d, ...step }) => step) };
  }
  /**
   * `Datacenter/Cluster/Host` (or `Datacenter/Host` for a standalone host) of the ESXi host a VM runs on, from the
   * vCenter REST API: the path virt-v2v's vpx:// URI needs. Null when vCenter cannot tell (e.g. a bare ESXi host).
   */
  async resolveVcenterPath(host: HypervisorHost, vm: HypervisorVmSpec): Promise<string | null> {
    const ref = this.vmRef(vm);
    return this.withSession(host, async (call) => {
      const list = async (p: string): Promise<Array<Record<string, unknown>>> => {
        const r = await call("GET", p);
        if (!r.ok) throw new Error(`vCenter ${p}: HTTP ${r.status}`);
        const b = (await r.json()) as unknown;
        return Array.isArray(b) ? (b as Array<Record<string, unknown>>) : Array.isArray((b as { value?: unknown })?.value) ? ((b as { value: Array<Record<string, unknown>> }).value) : [];
      };
      const q = encodeURIComponent;
      /** The first item whose filtered vCenter list is non-empty; the per-item lookups run in parallel. */
      const firstMatch = async (items: Array<Record<string, unknown>>, path: (item: Record<string, unknown>) => string) => {
        const hit = await Promise.all(items.map(async (it) => (await list(path(it))).length > 0));
        return items.find((_, i) => hit[i]);
      };
      const [hosts, dcs, clusters] = await Promise.all([list("/api/vcenter/host"), list("/api/vcenter/datacenter"), list("/api/vcenter/cluster")]);
      const esx = await firstMatch(hosts, (h) => `/api/vcenter/vm?hosts=${q(String(h.host))}&vms=${q(ref)}`);
      if (!esx) return null;
      const hostId = q(String(esx.host));
      const [dc, cluster] = await Promise.all([
        firstMatch(dcs, (d) => `/api/vcenter/host?datacenters=${q(String(d.datacenter))}&hosts=${hostId}`),
        firstMatch(clusters, (c) => `/api/vcenter/host?clusters=${q(String(c.cluster))}&hosts=${hostId}`),
      ]);
      if (!dc) return null;
      const dcName = String(dc.name);
      const clusterName = cluster ? String(cluster.name) : null;
      // a standalone host is its own compute resource: Datacenter/Host; a clustered one is Datacenter/Cluster/Host
      const parts = clusterName ? [dcName, clusterName, String(esx.name)] : [dcName, String(esx.name)];
      return parts.map((p) => encodeURIComponent(p)).join("/");
    });
  }

  /** Runs the migration pipeline via the CommandRunner (dry-run unless live drivers are enabled or a runner was injected). */
  async executeEsxiToKvmMigration(
    esxiHost: HypervisorHost,
    targetHost: HypervisorHost,
    vmSpec: HypervisorVmSpec,
    opts?: { startOnTarget?: boolean; migration?: EsxiMigrationOptions },
  ): Promise<EsxiToKvmMigrationResult> {
    const { user, pass } = this.transport.credentials(esxiHost);
    // virt-v2v's vpx:// path must name the compute resource the VM runs on (Datacenter[/Cluster]/Host); the planner's
    // default (ha-datacenter/<address>) is only right when the address is that ESXi host. Ask vCenter when not given.
    let migration = opts?.migration;
    if (!migration?.vcenter_path && this.canExecuteLiveHttp()) {
      const vcPath = await this.resolveVcenterPath(esxiHost, vmSpec).catch(() => null);
      if (vcPath) migration = { ...(migration ?? {}), vcenter_path: vcPath };
    }
    const plan = planEsxiMigration(esxiHost, targetHost, vmSpec, user, migration);
    const live = this.canExecuteLiveCommands();
    const res = await executeEsxiMigration(
      {
        runner: this.runner,
        live,
        password: pass,
        hostdFetch: this.hasCustomFetch ? this.fetchFn : undefined,
        powerOffSource: () => this.powerVm(esxiHost, vmSpec, "off"),
      },
      plan,
      { startOnTarget: opts?.startOnTarget },
    );
    recordDriverOpMetric(this.kind, "esxiToKvmMigration", res.dry_run ? "dry_run" : res.ok ? "success" : "error");
    return res;
  }
}

// ============================================================================
// OpenSphere Bare-Metal Host Daemon Adapter (`opensphere-hostd`)
// ============================================================================
export class OpenSphereHostdAdapter implements HypervisorAdapter {
  readonly kind: DriverKind = "hostd";
  private readonly fetchFn: FetchLike;
  private readonly customFetch: boolean;

  constructor(fetchFn?: FetchLike) {
    this.fetchFn = fetchFn ?? ((input, init) => fetch(input, init));
    this.customFetch = Boolean(fetchFn);
  }

  private baseUrl(host: HypervisorHost): string {
    const addr = assertSafeHostAddress(host.address, "hostd address").replace(/\/+$/, "");
    if (addr.startsWith("http://") || addr.startsWith("https://")) return addr;
    return addr.includes(":") ? `http://${addr}` : `http://${addr}:8445`;
  }

  private headers(): Record<string, string> {
    const tok = process.env.OPENSPHERE_HOSTD_TOKEN || "";
    return {
      "Content-Type": "application/json",
      ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
    };
  }

  private canExecuteLive(): boolean {
    return this.customFetch || isLiveDriversEnabled();
  }

  /** The VM's id on the hostd host: VMs the control plane imported from a host keep the host's id in external_id. */
  private hid(vm: HypervisorVmSpec): string {
    return assertSafeIdentifier(vm.external_id ?? vm.id, "VM id");
  }

  private async callHostd(host: HypervisorHost, method: string, route: string, body?: unknown): Promise<Record<string, unknown>> {
    const url = `${this.baseUrl(host)}${route}`;
    const res = await this.fetchFn(url, {
      method,
      headers: this.headers(),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    if (!res.ok) {
      if (res.status === 409 && json.error === SnapshotIdentityError.detail) throw new SnapshotIdentityError();
      throw new Error(String(json.error || `hostd HTTP ${res.status}`));
    }
    return json;
  }

  async probe(host: HypervisorHost): Promise<HostProbeResult> {
    const started = Date.now();
    if (!this.canExecuteLive()) {
      return {
        reachable: false,
        driver: this.kind,
        address: host.address,
        hypervisor_version: host.hypervisor_version || "OpenSphere Bare-Metal Host 3.0",
        latency_ms: Date.now() - started,
        live_executed: false,
        detail: "Set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to probe live opensphere-hostd nodes.",
      };
    }
    try {
      const health = await this.callHostd(host, "GET", "/host/v1/health");
      return {
        reachable: true,
        driver: this.kind,
        address: host.address,
        hypervisor_version: `OpenSphere Host ${String(health.version || "3.0.0")} (${String(health.arch || "linux")} KVM=${Boolean(health.kvm_ready)})`,
        latency_ms: Date.now() - started,
        live_executed: true,
        detail: `Connected to bare-metal opensphere-hostd (${String(health.hostname || host.name)}, ${String(health.cpu_cores || "?")} cores, KVM=${Boolean(health.kvm_ready)})`,
      };
    } catch (err) {
      return {
        reachable: false,
        driver: this.kind,
        address: host.address,
        hypervisor_version: "unreachable",
        latency_ms: Date.now() - started,
        live_executed: true,
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async readHardware(host: HypervisorHost): Promise<HostHardware | null> {
    if (!this.canExecuteLive()) return null;
    const health = await this.callHostd(host, "GET", "/host/v1/health");
    const memory = numberOf(health.memory_mb);
    const free = numberOf(health.free_memory_mb);
    return {
      cpu_model: textOf(health.cpu_model),
      cpu_cores: numberOf(health.cpu_cores),
      memory_mb: memory,
      memory_used_mb: memory === undefined || free === undefined ? undefined : Math.max(0, memory - free),
    };
  }

  async listHostVms(host: HypervisorHost): Promise<RemoteVmSummary[]> {
    if (!this.canExecuteLive()) return [];
    const data = await this.callHostd(host, "GET", "/host/v1/vms");
    const items = (data.items as Array<Record<string, unknown>>) || [];
    return items.map((v) => ({
      external_id: String(v.id),
      name: String(v.name),
      power_state: v.power_state === "poweredOn" || v.power_state === "poweredOff" || v.power_state === "suspended"
        ? v.power_state : "unknown",
      vcpus: Number(v.vcpus || 2),
      memory_mb: Number(v.memory_mb || 1024),
      disk_gb: Number(v.disk_gb || 10),
      guest_os: String(v.guest_os || "Linux KVM Guest"),
    }));
  }

  async listHostHaRegistry(host: HypervisorHost): Promise<Array<{ vm_id: string; owner: string; epoch: number }>> {
    if (!this.canExecuteLive()) return [];
    const data = await this.callHostd(host, "GET", "/host/v1/ha");
    if (data.enabled !== true || !Array.isArray(data.registry)) return [];
    const out: Array<{ vm_id: string; owner: string; epoch: number }> = [];
    for (const raw of data.registry) {
      if (!raw || typeof raw !== "object") continue;
      const entry = raw as Record<string, unknown>;
      if (typeof entry.vm_id === "string" && typeof entry.owner === "string" && typeof entry.epoch === "number") {
        out.push({ vm_id: entry.vm_id, owner: entry.owner, epoch: entry.epoch });
      }
    }
    return out;
  }

  async createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const url = `${this.baseUrl(host)}/host/v1/vms`;
    const cmd = { cmd: "POST", args: [url, vm.id] };
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "createVm", "dry_run");
      return { ok: true, driver: this.kind, operation: "createVm", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd create ${vm.name}` };
    }
    const created = await this.callHostd(host, "POST", "/host/v1/vms", {
      id: vm.id,
      name: vm.name,
      guest_os: vm.guest_os,
      vcpus: vm.vcpus,
      memory_mb: vm.memory_mb,
      disk_gb: vm.disk_gb,
      ...(vm.base_image ? { base_image: vm.base_image } : {}),
      ...(vm.seed_iso ? { seed_iso: vm.seed_iso } : {}),
      ...(vm.hostd_datastore ? { datastore: vm.hostd_datastore } : {}),
      ...(vm.ha_protected ? { ha_protected: true } : {}),
      ...(vm.disks !== undefined ? { disks: vm.disks } : {}),
      ...(vm.evc_mode !== undefined ? { evc_mode: vm.evc_mode } : {}),
      ...(vm.vtpm !== undefined ? { vtpm: vm.vtpm } : {}),
      ...(vm.secure_boot !== undefined ? { secure_boot: vm.secure_boot } : {}),
      ...(vm.numa !== undefined ? { numa: vm.numa } : {}),
      ...(vm.balloon !== undefined ? { balloon: vm.balloon } : {}),
      mac_address: vm.mac_address,
      power_on: vm.power_state === "poweredOn",
    });
    recordDriverOpMetric(this.kind, "createVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "createVm",
      live_executed: true,
      dry_run: false,
      commands: [cmd],
      detail: `Bare-metal hostd provisioned ${vm.name} (accel=${String(created.accel || "kvm")}, vnc=${String(created.vnc_backend || "")})`,
      data: { ...created, external_id: String(created.id ?? vm.id) },
    };
  }

  async reconfigureVm(host: HypervisorHost, vm: HypervisorVmSpec, change: VmReconfigure): Promise<DriverExecutionResult> {
    const route = `/host/v1/vms/${encodeURIComponent(this.hid(vm))}`;
    const url = `${this.baseUrl(host)}${route}`;
    const patchBody: Record<string, unknown> = {};
    if (change.vcpus !== undefined) patchBody.vcpus = change.vcpus;
    if (change.memory_mb !== undefined) patchBody.memory_mb = change.memory_mb;
    if (change.disks !== undefined) patchBody.disks = change.disks;
    if (change.evc_mode !== undefined) patchBody.evc_mode = change.evc_mode;
    if (change.vtpm !== undefined) patchBody.vtpm = change.vtpm;
    if (change.secure_boot !== undefined) patchBody.secure_boot = change.secure_boot;
    if (change.numa !== undefined) patchBody.numa = change.numa;
    if (change.balloon !== undefined) patchBody.balloon = change.balloon;
    if (change.pci_devices !== undefined) patchBody.pci_devices = change.pci_devices;
    if (change.usb_devices !== undefined) patchBody.usb_devices = change.usb_devices;
    if (Object.keys(patchBody).length === 0) {
      recordDriverOpMetric(this.kind, "reconfigureVm", "error");
      return { ok: false, driver: this.kind, operation: "reconfigureVm", live_executed: false, dry_run: false, commands: [], detail: "No supported hostd reconfigure fields provided" };
    }
    const cmd = { cmd: "PATCH", args: [url] };
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "reconfigureVm", "dry_run");
      return { ok: true, driver: this.kind, operation: "reconfigureVm", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd reconfigure ${vm.name}` };
    }
    const updated = await this.callHostd(host, "PATCH", route, patchBody);
    recordDriverOpMetric(this.kind, "reconfigureVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "reconfigureVm",
      live_executed: true,
      dry_run: false,
      commands: [cmd],
      detail: `Bare-metal hostd reconfigured ${vm.name}`,
      data: updated,
    };
  }

  async powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult> {
    const url = `${this.baseUrl(host)}/host/v1/vms/${encodeURIComponent(this.hid(vm))}/power`;
    const cmd = { cmd: "POST", args: [url, action] };
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "powerVm", "dry_run");
      return { ok: true, driver: this.kind, operation: "powerVm", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd power ${action}` };
    }
    const updated = await this.callHostd(host, "POST", `/host/v1/vms/${encodeURIComponent(this.hid(vm))}/power`, { action });
    recordDriverOpMetric(this.kind, "powerVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "powerVm",
      live_executed: true,
      dry_run: false,
      commands: [cmd],
      detail: `Bare-metal hostd power ${action} -> ${String(updated.power_state || action)} (pid=${String(updated.pid ?? "none")}, accel=${String(updated.accel || "kvm")})`,
      data: updated,
    };
  }

  /** Guest OS shutdown/restart: qemu-ga, or the ACPI power button for a shutdown when no agent answers. */
  async guestPower(host: HypervisorHost, vm: HypervisorVmSpec, action: "shutdown" | "reboot"): Promise<DriverExecutionResult> {
    const route = `/host/v1/vms/${encodeURIComponent(this.hid(vm))}/power`;
    const cmd = { cmd: "POST", args: [`${this.baseUrl(host)}${route}`, action] };
    const operation = `guestPower.${action}`;
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, operation, "dry_run");
      return { ok: true, driver: this.kind, operation, live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd guest ${action}` };
    }
    const updated = await this.callHostd(host, "POST", route, { action });
    recordDriverOpMetric(this.kind, operation, "success");
    return {
      ok: true,
      driver: this.kind,
      operation,
      live_executed: true,
      dry_run: false,
      commands: [cmd],
      detail: `Bare-metal hostd guest ${action} requested through ${updated.guest_power_method === "acpi" ? "the ACPI power button" : "the guest agent"}`,
      data: updated,
    };
  }

  async cloneVm(host: HypervisorHost, _sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    return this.createVm(host, targetVm);
  }

  /**
   * Live migration (vMotion-class) between two opensphere-hostd nodes: the source hostd streams
   * RAM pre-copy over QMP to a QEMU started with `-incoming` on the target, and mirrors the disk
   * over NBD first when the disk is not on a shared datastore. The guest keeps running.
   */
  async migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec, opts?: MigrateOptions): Promise<DriverExecutionResult> {
    const route = `/host/v1/vms/${encodeURIComponent(this.hid(vm))}/migrate`;
    const body = {
      target_url: this.baseUrl(targetHost),
      target_token: process.env.OPENSPHERE_HOSTD_TOKEN || undefined,
      max_downtime_ms: Number(process.env.OPENSPHERE_MIGRATION_MAX_DOWNTIME_MS || 300),
      ...(opts?.max_bandwidth_mbps ? { max_bandwidth_mbps: opts.max_bandwidth_mbps } : {}),
      ...(opts?.storage ? { storage: opts.storage } : {}),
    };
    const cmd = { cmd: "POST", args: [`${this.baseUrl(sourceHost)}${route}`, `target=${body.target_url}`] };
    if (!this.canExecuteLive()) {
      recordDriverOpMetric(this.kind, "migrateVm", "dry_run");
      return { ok: true, driver: this.kind, operation: "migrateVm", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd live migration ${vm.name} -> ${targetHost.name}` };
    }
    try {
      const stats = await this.callHostd(sourceHost, "POST", route, body);
      recordDriverOpMetric(this.kind, "migrateVm", "success");
      return {
        ok: true,
        driver: this.kind,
        operation: "migrateVm",
        live_executed: true,
        dry_run: false,
        commands: [cmd],
        detail: `Live-migrated ${vm.name} ${sourceHost.name} -> ${targetHost.name} (${String(stats.storage)} storage, downtime ${String(stats.qemu_downtime_ms)} ms, total ${String(stats.qemu_total_time_ms)} ms)`,
        data: stats,
      };
    } catch (e) {
      recordDriverOpMetric(this.kind, "migrateVm", "error");
      throw e;
    }
  }

  async createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const cmd = { cmd: "POST", args: [`${this.baseUrl(host)}/host/v1/vms/${this.hid(vm)}/snapshots`, snapName] };
    if (!this.canExecuteLive()) {
      return { ok: true, driver: this.kind, operation: "createSnapshot", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd snapshot ${snapName}` };
    }
    const res = await this.callHostd(host, "POST", `/host/v1/vms/${encodeURIComponent(this.hid(vm))}/snapshots`, { name: snapName });
    return { ok: true, driver: this.kind, operation: "createSnapshot", live_executed: true, dry_run: false, commands: [cmd], detail: `Created hostd snapshot ${snapName}`, data: res };
  }

  async revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string, expectedIdentity?: string): Promise<DriverExecutionResult> {
    const route = `/host/v1/vms/${encodeURIComponent(this.hid(vm))}/snapshots/${encodeURIComponent(snapName)}`;
    const cmd = { cmd: "POST", args: [`${this.baseUrl(host)}${route}/revert`] };
    if (!this.canExecuteLive()) {
      return { ok: true, driver: this.kind, operation: "revertSnapshot", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd revert ${snapName}` };
    }
    if (expectedIdentity !== undefined) {
      const live = await this.callHostd(host, "GET", route).catch(() => undefined);
      if (live?.external_id !== expectedIdentity) throw new SnapshotIdentityError();
    }
    const res = await this.callHostd(host, "POST", `${route}/revert`, { expected_identity: expectedIdentity });
    if (expectedIdentity !== undefined && res.external_id !== expectedIdentity) throw new SnapshotIdentityError();
    return { ok: true, driver: this.kind, operation: "revertSnapshot", live_executed: true, dry_run: false, commands: [cmd], detail: `Reverted hostd snapshot ${snapName}`, data: res };
  }

  async deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const cmd = { cmd: "DELETE", args: [`${this.baseUrl(host)}/host/v1/vms/${this.hid(vm)}/snapshots/${snapName}`] };
    if (!this.canExecuteLive()) {
      return { ok: true, driver: this.kind, operation: "deleteSnapshot", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd delete snapshot ${snapName}` };
    }
    const res = await this.callHostd(host, "DELETE", `/host/v1/vms/${encodeURIComponent(this.hid(vm))}/snapshots/${encodeURIComponent(snapName)}`);
    return { ok: true, driver: this.kind, operation: "deleteSnapshot", live_executed: true, dry_run: false, commands: [cmd], detail: `Deleted QCOW2 snapshot ${snapName}`, data: res };
  }

  async deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const cmd = { cmd: "DELETE", args: [`${this.baseUrl(host)}/host/v1/vms/${this.hid(vm)}`] };
    if (!this.canExecuteLive()) {
      return { ok: true, driver: this.kind, operation: "deleteVm", live_executed: false, dry_run: true, commands: [cmd], detail: `Dry-run hostd delete ${vm.name}` };
    }
    await this.callHostd(host, "DELETE", `/host/v1/vms/${encodeURIComponent(this.hid(vm))}`);
    recordDriverOpMetric(this.kind, "deleteVm", "success");
    return { ok: true, driver: this.kind, operation: "deleteVm", live_executed: true, dry_run: false, commands: [cmd], detail: `Deleted bare-metal KVM VM ${vm.name}` };
  }

  async getConsoleEndpoint(host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo> {
    if (this.canExecuteLive()) {
      const remote = await this.callHostd(host, "GET", `/host/v1/vms/${encodeURIComponent(this.hid(vm))}`);
      const vncBackend = String(remote.vnc_backend || "");
      if (vncBackend.startsWith("tcp://")) {
        const u = new URL(vncBackend);
        return {
          protocol: "vnc",
          host: u.hostname,
          port: Number(u.port || 5901),
          uri: vncBackend,
          live_executed: true,
          detail: `Live bare-metal QEMU VNC at ${vncBackend}`,
        };
      }
    }
    return {
      protocol: "vnc",
      host: host.address,
      port: 5901,
      uri: `tcp://${host.address}:5901`,
      live_executed: false,
      detail: "Dry-run hostd VNC endpoint",
    };
  }
}

// ============================================================================
// Registry & Backwards-Compatible Exports
// ============================================================================
export class HypervisorDriverRegistry {
  private readonly adapters = new Map<DriverKind, HypervisorAdapter>();

  constructor(runner?: CommandRunner, fetchFn?: FetchLike) {
    this.adapters.set("simulator", new SimulatorAdapter());
    this.adapters.set("hostd", new OpenSphereHostdAdapter(fetchFn));
    this.adapters.set("kvm-ssh", new KvmLibvirtAdapter(runner));
    this.adapters.set("hyperv", new HyperVAdapter(runner));
    this.adapters.set("esxi-bridge", new EsxiBridgeAdapter(runner, fetchFn));
    this.adapters.set("proxmox", new ProxmoxAdapter(fetchFn));
  }

  get(kind: DriverKind): HypervisorAdapter {
    const adapter = this.adapters.get(kind);
    if (!adapter) throw new Error(`Unknown hypervisor driver: ${kind}`);
    return adapter;
  }

  getEsxiAdapter(): EsxiBridgeAdapter {
    return this.adapters.get("esxi-bridge") as EsxiBridgeAdapter;
  }

  register(adapter: HypervisorAdapter): void {
    this.adapters.set(adapter.kind, adapter);
  }
}

export function createHypervisorAdapter(
  kind: DriverKind,
  runner?: CommandRunner,
  fetchFn?: FetchLike,
): HypervisorAdapter {
  switch (kind) {
    case "simulator":
      return new SimulatorAdapter();
    case "hostd":
      return new OpenSphereHostdAdapter(fetchFn);
    case "kvm-ssh":
      return new KvmLibvirtAdapter(runner);
    case "hyperv":
      return new HyperVAdapter(runner);
    case "esxi-bridge":
      return new EsxiBridgeAdapter(runner, fetchFn);
    case "proxmox":
      return new ProxmoxAdapter(fetchFn);
    default:
      throw new Error(`Unsupported hypervisor driver: ${String(kind)}`);
  }
}
export function listDriverCapabilities(): DriverCapabilities[] {
  const liveEnabled = isLiveDriversEnabled();
  return [
    {
      kind: "hostd",
      label: "OpenSphere Bare-Metal Host (opensphere-hostd /dev/kvm)",
      live_migration: true,
      standalone_clone: true,
      snapshots: true,
      console_protocol: "rfb-3.8 (direct QEMU VNC bridge)",
      live_exec_enabled: liveEnabled,
      notes: "Native OpenSphere bare-metal KVM hypervisor node (replaces ESXi hostd/vpxa with direct /dev/kvm, QCOW2 & live VNC).",
    },
    {
      kind: "simulator",
      label: "OpenSphere Built-In Multi-Host Engine",
      live_migration: true,
      standalone_clone: true,
      snapshots: true,
      console_protocol: "rfb-3.8",
      live_exec_enabled: true,
      notes: "Zero-hardware deterministic cluster engine with interactive RFB 3.8 framebuffer console.",
    },
    {
      kind: "kvm-ssh",
      label: "Linux KVM / QEMU / Libvirt (SSH)",
      live_migration: true,
      standalone_clone: true,
      snapshots: true,
      console_protocol: "rfb-3.8 (VNC/SPICE TCP tunnel)",
      live_exec_enabled: liveEnabled,
      notes: "Manages bare-metal Linux KVM hosts via virsh + qemu-img; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 for live execution.",
    },
    {
      kind: "hyperv",
      label: "Windows Hyper-V (Local/WinRM)",
      live_migration: true,
      standalone_clone: true,
      snapshots: true,
      console_protocol: "rfb-3.8 / vmconnect-bridge",
      live_exec_enabled: liveEnabled,
      notes: "Manages Windows Hyper-V hosts via strictly validated PowerShell Hyper-V cmdlets.",
    },
    {
      kind: "esxi-bridge",
      label: "VMware ESXi / vSphere Migration Bridge",
      live_migration: true,
      standalone_clone: true,
      snapshots: true,
      console_protocol: "rfb-3.8 / wss-bridge",
      live_exec_enabled: liveEnabled,
      notes: "Connects to vCenter/ESXi over TLS-verified HTTPS REST + vim25 SOAP + HttpNfcLease OVA/backup + ?action=relocate vMotion + 1-click ESXi -> KVM migration.",
    },
    {
      kind: "proxmox",
      label: "Proxmox VE (/api2/json API token)",
      live_migration: true,
      standalone_clone: false,
      snapshots: true,
      console_protocol: "vnc (vncproxy ticket via a single-use loopback VNC-auth proxy)",
      live_exec_enabled: liveEnabled,
      notes: "Enroll with opensphere_proxmox_enroll (API token from secret_ref, optional TLS pin). QEMU + LXC inventory sync, power, snapshots, delete, VNC console, PBS status, and cross-cluster live migration via remote_migrate. Creating and cloning guests are not implemented.",
    },
  ];
}

export async function probeHypervisorHost(
  driver: DriverKind,
  address: string,
  runner?: CommandRunner,
  fetchFn?: FetchLike,
): Promise<HostProbeResult> {
  const adapter = createHypervisorAdapter(driver, runner, fetchFn);
  return adapter.probe({
    id: `probe-${driver}`,
    name: address,
    address,
    driver,
  });
}
