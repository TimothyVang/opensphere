import crypto from "node:crypto";
import fs from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import type { SsoService } from "../sso/oidc.js";
import { EnterpriseRbacService } from "../sso/rbac.js";
import {
  HypervisorDriverRegistry,
  isLiveDriversEnabled,
  assertSafeHostAddress,
  assertSafeIdentifier,
  libvirtDomainUuid,
  SnapshotIdentityError,
  ALL_DRIVER_KINDS,
  EsxiBridgeAdapter,
  type ConsoleEndpointInfo,
  type DriverExecutionResult,
  type DriverKind,
  type EsxiToKvmMigrationPlan,
  type EsxiToKvmMigrationResult,
  type HostProbeResult,
  type HypervisorHost,
  type HypervisorVmSpec,
  type MigrateOptions,
  type RemoteVmSummary,
  type VmReconfigure,
} from "../drivers/index.js";
import { normalizeFingerprint } from "../drivers/proxmox/client.js";
import { endpointOf } from "../drivers/vcenter/pinned-fetch.js";
import { recordBackupPruneMetric, recordOvaExportMetric } from "../observability/metrics.js";
import type { EsxiMigrationOptions } from "../drivers/esxi-to-kvm.js";
import { buildParityServerContext } from "./parity-context.js";
import { syncHostStorageAndNetworks } from "./vcenter-storage-network.js";
import { syncHostHardwareStats, recordTelemetrySample } from "./vcenter-monitoring.js";
import { syncHostContentLibraries } from "./vcenter-templates-library.js";
import { SdnAndDataProtection } from "./sdn.js";
import { randomVmMac, UNKNOWN_MAC } from "./mac.js";

interface ClusterHostdState {
  runningByVm: Map<string, Set<string>>;
  answeredHosts: Set<string>;
  allPeersAnswered: boolean;
  haOwners: Map<string, string>;
}

function hostUrl(address: string): URL | null {
  const url = address.includes("://") ? address : `https://${address}`;
  return URL.canParse(url) ? new URL(url) : null;
}

/** on/off/reset/suspend act on the virtual hardware; shutdown/reboot ask the guest OS (VMware Tools / guest agent). */
export type PowerAction = "on" | "off" | "reset" | "suspend" | "shutdown" | "reboot";

/** Source of a console session's pixels (see `resolveConsoleBackend`). */
export type ConsoleBackend =
  | { kind: "simulated" }
  | { kind: "tcp"; url: string; source: string }
  | { kind: "wss"; url: string; source: string; pin?: string }
  | { kind: "unavailable"; reason: string };

export interface VmRow {
  id: string;
  host_id: string;
  datastore_id: string;
  network_id: string;
  name: string;
  guest_os: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  power_state: "poweredOn" | "poweredOff" | "suspended";
  ip_address: string | null;
  mac_address: string;
  cpu_usage_pct: number;
  memory_usage_pct: number;
  tools_status: string;
  is_template: number;
  vnc_backend: string | null;
  notes: string;
  created_at: string;
}

export interface OvaExportResult {
  filename: string;
  buffer: Buffer;
  manifestSha256: string;
  archiveSha256: string;
  sizeBytes: number;
  files: string[];
}

export interface BackupPruneResult {
  vm_id: string | null;
  retention_count: number;
  deleted_count: number;
  deleted_ids: string[];
  kept_count: number;
  freed_mb: number;
}

export interface TarEntrySpec {
  name: string;
  content: Buffer;
  mtimeSec?: number;
}

export interface ParsedTarEntry {
  name: string;
  size: number;
  content: Buffer;
  checksumValid: boolean;
}

/**
 * Build a genuine POSIX.1-1988 USTAR tar archive (512-byte headers with valid
 * octal checksums, 512-byte zero-padded data blocks, and 1024-byte EOF trailer).
 */
export function buildUstarTarArchive(entries: TarEntrySpec[]): Buffer {
  const chunks: Buffer[] = [];
  const defaultMtime = Math.floor(Date.now() / 1000);

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, "utf8");
    if (nameBytes.length === 0 || nameBytes.length > 100) {
      throw new Error(`USTAR entry name length invalid: "${entry.name}"`);
    }
    const header = Buffer.alloc(512, 0);
    nameBytes.copy(header, 0);
    header.write("0000644\0", 100, 8, "ascii"); // mode
    header.write("0000000\0", 108, 8, "ascii"); // uid
    header.write("0000000\0", 116, 8, "ascii"); // gid
    header.write(`${entry.content.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii"); // size
    const mtime = entry.mtimeSec ?? defaultMtime;
    header.write(`${mtime.toString(8).padStart(11, "0")}\0`, 136, 12, "ascii"); // mtime
    header.fill(0x20, 148, 156); // checksum placeholder = 8 spaces
    header.write("0", 156, 1, "ascii"); // typeflag = regular file
    header.write("ustar\0", 257, 6, "ascii"); // POSIX USTAR magic
    header.write("00", 263, 2, "ascii"); // USTAR version
    header.write("opensphere\0", 265, 11, "ascii"); // uname
    header.write("opensphere\0", 297, 11, "ascii"); // gname
    header.write("0000000\0", 329, 8, "ascii"); // devmajor
    header.write("0000000\0", 337, 8, "ascii"); // devminor

    let checksum = 0;
    for (let i = 0; i < 512; i++) checksum += header[i];
    header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");

    chunks.push(header);
    chunks.push(entry.content);
    const rem = entry.content.length % 512;
    if (rem !== 0) {
      chunks.push(Buffer.alloc(512 - rem, 0));
    }
  }

  // Two 512-byte zero blocks mark end-of-archive per POSIX USTAR
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

/**
 * Parse and validate a POSIX USTAR tar archive (checksums + payloads).
 */
export function parseUstarTarArchive(buffer: Buffer): ParsedTarEntry[] {
  if (buffer.length < 1024 || buffer.length % 512 !== 0) {
    throw new Error("Invalid or truncated POSIX USTAR tar archive");
  }
  const entries: ParsedTarEntry[] = [];
  let offset = 0;
  let sawZeroEof = false;

  while (offset + 512 <= buffer.length) {
    const header = buffer.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      sawZeroEof = true;
      break;
    }

    const rawName = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const rawSize = header.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
    if (rawSize !== "" && !/^[0-7]+$/.test(rawSize)) {
      throw new Error("Invalid POSIX USTAR tar header: malformed octal size");
    }
    const size = rawSize ? Number.parseInt(rawSize, 8) : 0;
    const paddedSize = Math.ceil(size / 512) * 512;
    if (!Number.isSafeInteger(size) || size < 0 || offset + 512 + paddedSize > buffer.length) {
      throw new Error("Invalid or truncated POSIX USTAR tar archive");
    }
    const rawChecksum = header.subarray(148, 156).toString("ascii").replace(/\0.*$/, "").trim();

    let computed = 0;
    for (let i = 0; i < 512; i++) {
      computed += i >= 148 && i < 156 ? 0x20 : header[i];
    }
    const checksumValid = /^[0-7]+$/.test(rawChecksum) && Number.parseInt(rawChecksum, 8) === computed;

    offset += 512;
    const content = Buffer.from(buffer.subarray(offset, offset + size));
    entries.push({
      name: rawName,
      size,
      content,
      checksumValid,
    });
    offset += paddedSize;
  }

  if (!sawZeroEof) {
    throw new Error("Invalid or truncated POSIX USTAR tar archive: missing end-of-archive marker");
  }
  return entries;
}

function escapeXml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function buildMinimalStreamOptimizedVmdk(vm: VmRow, diskFilename: string): Buffer {
  const sectorsPerGb = 2_097_152; // 1 GiB / 512 bytes
  const capacitySectors = Math.max(1, vm.disk_gb) * sectorsPerGb;
  const cid = crypto.createHash("sha256").update(`${vm.id}:${vm.name}:${vm.disk_gb}`).digest("hex").slice(0, 8);

  // Sector 0 (512 bytes): Sparse Extent Header (KDMV streamOptimized v3)
  const headerSector = Buffer.alloc(512, 0);
  headerSector.writeUInt32LE(0x564d444b, 0); // magic "KDMV"
  headerSector.writeUInt32LE(3, 4); // version 3 (streamOptimized)
  headerSector.writeUInt32LE(0x00030001, 8); // flags: validNewLineDetection + compressed + markers
  headerSector.writeBigUInt64LE(BigInt(capacitySectors), 12); // capacity in sectors
  headerSector.writeBigUInt64LE(128n, 20); // grainSize (128 sectors = 64 KiB)
  headerSector.writeBigUInt64LE(1n, 28); // descriptorOffset (sector 1)
  headerSector.writeBigUInt64LE(2n, 36); // descriptorSize (2 sectors = 1024 bytes)
  headerSector.writeUInt32LE(512, 44); // numGTEsPerGT
  headerSector.writeBigUInt64LE(0n, 48); // rgdOffset
  headerSector.writeBigUInt64LE(0n, 56); // gdOffset (streamOptimized footer)
  headerSector.writeBigUInt64LE(4n, 64); // overHead (4 sectors)
  headerSector.writeUInt8(0, 72); // uncleanShutdown
  headerSector.write("\n \r\n", 73, 4, "ascii"); // newline check bytes
  headerSector.writeUInt16LE(1, 77); // compressAlgorithm = deflate

  // Sectors 1..2 (1024 bytes): Embedded ASCII Disk DescriptorFile
  const descriptorText = [
    "# OpenSphere Clean-Room VMDK Disk DescriptorFile (MIT)",
    "version=1",
    `CID=${cid}`,
    "parentCID=ffffffff",
    'createType="streamOptimized"',
    "",
    "# Extent description",
    `RDONLY ${capacitySectors} SPARSE "${diskFilename}"`,
    "",
    "# The Disk Data Base",
    'ddb.virtualHWVersion = "21"',
    'ddb.adapterType = "lsilogic"',
    'ddb.geometry.cylinders = "16383"',
    'ddb.geometry.heads = "16"',
    'ddb.geometry.sectors = "63"',
    `ddb.opensphere.vmId = "${vm.id}"`,
    `ddb.opensphere.guestOs = "${vm.guest_os.replace(/"/g, "'")}"`,
    "",
  ].join("\n");
  const descriptorBuf = Buffer.alloc(1024, 0);
  Buffer.from(descriptorText, "utf8").copy(descriptorBuf, 0, 0, Math.min(1024, Buffer.byteLength(descriptorText, "utf8")));

  // Sector 3 (512 bytes): Stream End-of-Stream Marker (EOS marker = type 0)
  const eosMarker = Buffer.alloc(512, 0);
  eosMarker.writeBigUInt64LE(0n, 0); // val = 0
  eosMarker.writeUInt32LE(0, 8); // size = 0
  eosMarker.writeUInt32LE(0, 12); // type = MARKER_EOS

  return Buffer.concat([headerSector, descriptorBuf, eosMarker]);
}

function buildOvf2Xml(vm: VmRow, diskFilename: string, vmdkByteSize: number): string {
  const safeName = escapeXml(vm.name);
  const safeOs = escapeXml(vm.guest_os);
  return `<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/2"
          xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/2"
          xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
          xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"
          ovf:version="2.0">
  <References>
    <File ovf:href="${escapeXml(diskFilename)}" ovf:id="file1" ovf:size="${vmdkByteSize}"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="${vm.disk_gb}" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <NetworkSection>
    <Info>Logical networks used in the package</Info>
    <Network ovf:name="${escapeXml(vm.network_id)}">
      <Description>OpenSphere virtual network ${escapeXml(vm.network_id)}</Description>
    </Network>
  </NetworkSection>
  <VirtualSystem ovf:id="${safeName}">
    <Info>Exported by OpenSphere 3.0 (MIT)</Info>
    <Name>${safeName}</Name>
    <OperatingSystemSection ovf:id="100">
      <Info>${safeOs}</Info>
      <Description>${safeOs}</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>Virtual hardware requirements</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>${safeName}</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>opensphere-3.0</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:ElementName>${vm.vcpus} virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>${vm.vcpus}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:ElementName>${vm.memory_mb}MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>${vm.memory_mb}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:ElementName>Hard disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
`;
}

export class FleetEngine {
  private listeners = new Set<(ev: Record<string, unknown>) => void>();
  private pendingDriverOps = new Set<Promise<void>>();
  private driverOpByTask = new Map<string, Promise<void>>();

  constructor(
    private db: DatabaseSync,
    private sso: SsoService,
    private drivers: HypervisorDriverRegistry = new HypervisorDriverRegistry(),
  ) {
    // Only fail local-only running tasks on restart; tasks with an external_task_ref (vCenter/PVE/hostd) can be re-attached.
    const taskCols = (this.db.prepare("PRAGMA table_info(tasks)").all() as Array<{ name: string }>).map((c) => c.name);
    const restartWhere = taskCols.includes("external_task_ref")
      ? "status = 'running' AND (external_task_ref IS NULL OR external_task_ref = '')"
      : "status = 'running'";
    this.db
      .prepare(`UPDATE tasks SET status = 'error', detail = COALESCE(detail, '') || ' [interrupted: OpenSphere restarted before the hypervisor answered]', completed_at = ? WHERE ${restartWhere}`)
      .run(new Date().toISOString());
    this.shareHostPins();
  }

  /** Lets the ESXi adapter look up the certificate fingerprint pinned on an enrolled host. */
  private shareHostPins(): void {
    const esxi = this.drivers.get("esxi-bridge");
    if (!(esxi instanceof EsxiBridgeAdapter)) return;
    esxi.usePins((endpoint) => this.pinAt(endpoint));
  }

  private pinAt(endpoint: string): string | null {
    const pins = new Set(this.pinnedHostsAt(endpoint).map((host) => host.pin));
    if (pins.size > 1) throw new Error(`Enrolled hosts at ${endpoint} have different tls_fingerprint values; correct them first`);
    const [pin] = pins;
    return pin ?? null;
  }

  private pinnedHostsAt(endpoint: string): { id: string; name: string; pin: string }[] {
    return this.db
      .prepare("SELECT id, name, address, tls_fingerprint FROM hosts WHERE driver = 'esxi-bridge' AND tls_fingerprint IS NOT NULL")
      .all()
      .filter((host) => {
        const url = hostUrl(String(host.address));
        return url !== null && endpointOf(url) === endpoint;
      })
      .map((host) => ({ id: String(host.id), name: String(host.name), pin: String(host.tls_fingerprint) }));
  }

  /** Attach an external hypervisor task reference + durable checkpoint so HA failover or restart can resume polling. */
  setTaskExternalRef(taskId: string, externalRef: string, checkpoint?: Record<string, unknown>): void {
    this.db
      .prepare("UPDATE tasks SET external_task_ref = ?, checkpoint_json = COALESCE(?, checkpoint_json) WHERE id = ?")
      .run(externalRef, checkpoint ? JSON.stringify(checkpoint) : null, taskId);
  }

  /** Cancel a queued or running task cleanly. */
  cancelTask(taskId: string, actor: string): Record<string, unknown> {
    const row = this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown> | undefined;
    if (!row) throw Object.assign(new Error(`Task ${taskId} not found`), { status: 404 });
    if (row.status === "success" || row.status === "error" || row.status === "cancelled") {
      throw Object.assign(new Error(`Task ${taskId} is already terminal (${String(row.status)})`), { status: 409 });
    }
    const now = new Date().toISOString();
    this.db.prepare("UPDATE tasks SET status = 'cancelled', detail = COALESCE(detail, '') || ' [cancelled by operator]', completed_at = ? WHERE id = ?").run(now, taskId);
    this.sso.recordAudit(actor, "task.cancel", taskId, "success", { action: row.action });
    this.emitTask(taskId);
    return this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown>;
  }

  /** Mark a failed or cancelled replayable task (having a durable checkpoint_json or external_task_ref) as retrying. */
  retryTask(taskId: string, actor: string): Record<string, unknown> {
    const row = this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown> | undefined;
    if (!row) throw Object.assign(new Error(`Task ${taskId} not found`), { status: 404 });
    if (row.status !== "error" && row.status !== "cancelled") {
      throw Object.assign(new Error(`Only failed or cancelled tasks can be retried (current: ${String(row.status)})`), { status: 409 });
    }
    const hasCheckpoint = typeof row.checkpoint_json === "string" && row.checkpoint_json.trim().length > 0;
    const hasExternalRef = typeof row.external_task_ref === "string" && row.external_task_ref.trim().length > 0;
    if (!hasCheckpoint && !hasExternalRef) {
      throw Object.assign(
        new Error(`Task ${taskId} (${String(row.action)}) is not replayable: no durable checkpoint_json or external_task_ref is recorded`),
        { status: 501 },
      );
    }
    const nextAttempt = Number(row.attempt ?? 1) + 1;
    this.db
      .prepare("UPDATE tasks SET status = 'retrying', attempt = ?, progress = 0, completed_at = NULL, detail = ? WHERE id = ?")
      .run(nextAttempt, `Retry attempt #${nextAttempt} requested by ${actor}`, taskId);
    this.sso.recordAudit(actor, "task.retry", taskId, "success", { attempt: nextAttempt });
    this.emitTask(taskId);
    return this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown>;
  }

  /** Re-attach tasks that survived a restart/failover with an external_task_ref. */
  async reattachExternalTasks(
    resolver: (task: { id: string; action: string; external_task_ref: string; checkpoint: Record<string, unknown> | null }) => Promise<{ done: boolean; ok?: boolean; detail?: string; progress?: number }>,
  ): Promise<{ reattached: number; completed: number }> {
    const rows = this.db
      .prepare("SELECT id, action, external_task_ref, checkpoint_json FROM tasks WHERE status IN ('running', 'retrying') AND external_task_ref IS NOT NULL AND external_task_ref != ''")
      .all() as Array<{ id: string; action: string; external_task_ref: string; checkpoint_json: string | null }>;
    let completed = 0;
    for (const r of rows) {
      const checkpoint = r.checkpoint_json ? (JSON.parse(r.checkpoint_json) as Record<string, unknown>) : null;
      const res = await resolver({ id: r.id, action: r.action, external_task_ref: r.external_task_ref, checkpoint });
      if (res.done) {
        const upd = this.db
          .prepare("UPDATE tasks SET status = ?, progress = 100, detail = ?, completed_at = ? WHERE id = ? AND status != 'cancelled'")
          .run(res.ok === false ? "error" : "success", res.detail ?? "Re-attached task completed", new Date().toISOString(), r.id);
        if (Number(upd.changes ?? 0) > 0) completed++;
        this.emitTask(r.id);
      } else if (res.progress !== undefined) {
        this.db.prepare("UPDATE tasks SET progress = ?, detail = COALESCE(?, detail) WHERE id = ? AND status != 'cancelled'").run(res.progress, res.detail ?? null, r.id);
      }
    }
    return { reattached: rows.length, completed };
  }

  setDriverRegistry(registry: HypervisorDriverRegistry): void {
    this.drivers = registry;
    this.shareHostPins();
  }

  getDriverRegistry(): HypervisorDriverRegistry {
    return this.drivers;
  }

  getDb(): DatabaseSync {
    return this.db;
  }

  async flushDriverOps(): Promise<void> {
    while (this.pendingDriverOps.size > 0) {
      await Promise.allSettled(Array.from(this.pendingDriverOps));
    }
  }

  onEvent(fn: (ev: Record<string, unknown>) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /** Store a power state read back from the hypervisor after the action that caused it was already recorded. */
  recordObservedPower(id: string, state: "poweredOn" | "poweredOff"): void {
    const changed = this.db
      .prepare("UPDATE vms SET power_state = ?, cpu_usage_pct = CASE WHEN ? THEN 0 ELSE cpu_usage_pct END, memory_usage_pct = CASE WHEN ? THEN 0 ELSE memory_usage_pct END WHERE id = ? AND power_state <> ?")
      .run(state, state === "poweredOff" ? 1 : 0, state === "poweredOff" ? 1 : 0, id, state).changes;
    if (Number(changed)) this.emit("vm.changed", { vm: this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) });
  }

  private emit(type: string, payload: Record<string, unknown>): void {
    const ev = { type, timestamp: new Date().toISOString(), ...payload };
    for (const fn of this.listeners) {
      try {
        fn(ev);
      } catch {
        // ignore listener failure
      }
    }
  }

  private recordTask(
    action: string,
    targetType: string,
    targetId: string,
    targetName: string,
    actor: string,
    status: "running" | "success" | "error",
    detail = "",
  ): Record<string, unknown> {
    const id = `task-${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 100, ?, ?, ?)
    `,
      )
      .run(id, action, targetType, targetId, targetName, actor, status, detail, now, status === "running" ? null : now);
    const row = this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(id) as Record<string, unknown>;
    this.emit("task.updated", { task: row });
    return row;
  }

  private getHostRow(hostId: string): HypervisorHost | null {
    const row = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      name: String(row.name),
      address: String(row.address),
      driver: String(row.driver) as DriverKind,
      cpu_cores: Number(row.cpu_cores),
      memory_mb: Number(row.memory_mb),
      hypervisor_version: String(row.hypervisor_version ?? ""),
    };
  }

  private toVmSpec(vm: VmRow): HypervisorVmSpec {
    return {
      id: vm.id,
      external_id: (vm as VmRow & { external_id?: string | null }).external_id ?? undefined,
      name: vm.name,
      guest_os: vm.guest_os,
      vcpus: vm.vcpus,
      memory_mb: vm.memory_mb,
      disk_gb: vm.disk_gb,
      mac_address: vm.mac_address === UNKNOWN_MAC ? undefined : vm.mac_address, // let the host pick one; sync reads it back
      ...this.placementSpec(vm.datastore_id, vm.network_id),
      power_state: vm.power_state,
    };
  }

  private placementSpec(
    datastoreId: string,
    networkId: string,
  ): Pick<HypervisorVmSpec, "network_name" | "network_ref" | "datastore_path" | "datastore_ref"> {
    const ds = this.db.prepare("SELECT mount_path, external_id FROM datastores WHERE id = ?").get(datastoreId) as
      | { mount_path: string; external_id: string | null }
      | undefined;
    const net = networkId?.startsWith("net-import-") // a stand-in, not a network on the host
      ? undefined
      : (this.db.prepare("SELECT name, external_id FROM networks WHERE id = ?").get(networkId) as { name: string; external_id: string | null } | undefined);
    return {
      network_name: net?.name,
      network_ref: net?.external_id ?? undefined,
      datastore_path: ds?.mount_path,
      datastore_ref: ds?.external_id ?? undefined,
    };
  }

  private formatDriverSummary(res: DriverExecutionResult): string {
    const mode = res.live_executed ? "live" : "dry-run";
    const cmdList = res.commands.map((c) => `${c.cmd} ${c.args.join(" ")}`).join("; ");
    return `[driver=${res.driver} mode=${mode} ok=${res.ok}] ${res.detail}${cmdList ? ` | cmds: ${cmdList}` : ""}`;
  }

  /**
   * Dispatch non-simulator driver work asynchronously when invoked from legacy
   * synchronous methods so simulator hosts stay instant & existing sync callers remain compatible.
   */
  /**
   * VMs owned by an external tool (e.g. a Terraform workspace). OPENSPHERE_EXTERNAL_OWNERS_FILE is a JSON array of
   * {external_id, name, owner}; a VM matches only when BOTH its hypervisor id and its name agree, because ids can be
   * reused after the tool's VMs are gone (stale state must not lock unrelated VMs).
   */
  private externalOwnersCache: { mtimeMs: number; checkedAt: number; map: Map<string, string> } | null = null;
  private compiledSortRulesCache: Array<{
    id: string;
    kind: "owner" | "group";
    pattern: string;
    value: string;
    priority: number;
    created_by: string;
    re: RegExp | null;
  }> | null = null;

  private externalOwners(): Map<string, string> {
    const file = process.env.OPENSPHERE_EXTERNAL_OWNERS_FILE;
    if (!file) return new Map();
    const now = Date.now();
    if (this.externalOwnersCache && now - this.externalOwnersCache.checkedAt < 2_000) {
      return this.externalOwnersCache.map;
    }
    try {
      const st = fs.statSync(file);
      if (this.externalOwnersCache && this.externalOwnersCache.mtimeMs === st.mtimeMs) {
        this.externalOwnersCache.checkedAt = now;
        return this.externalOwnersCache.map;
      }
      const rows = JSON.parse(fs.readFileSync(file, "utf8")) as Array<{ external_id?: string; name?: string; owner?: string }>;
      const map = new Map<string, string>();
      for (const r of Array.isArray(rows) ? rows : []) if (r.external_id && r.name && r.owner) map.set(`${r.external_id}\u0000${r.name}`, r.owner);
      this.externalOwnersCache = { mtimeMs: st.mtimeMs, checkedAt: now, map };
      return map;
    } catch {
      return this.externalOwnersCache?.map ?? new Map();
    }
  }

  /** The external owner of a VM row, if any (fresh from the owners file, falling back to the stored marker). */
  externalOwnerOf(vm: { external_id?: string | null; name: string; managed_by?: string | null }): string | null {
    if (vm.external_id) {
      const owner = this.externalOwners().get(`${vm.external_id}\u0000${vm.name}`);
      if (owner) return owner;
    }
    return vm.managed_by ?? null;
  }

  /** Why a VM may not be deleted/migrated by OpenSphere, or null when it may. Shared by the engine guard and dry-run plans. */
  vmGuardReason(vmId: string, action: "delete" | "migrate" | "power" | "reconfigure"): string | null {
    const row = this.db.prepare("SELECT name, external_id, managed_by FROM vms WHERE id = ?").get(vmId) as
      | { name: string; external_id: string | null; managed_by: string | null }
      | undefined;
    if (!row) return null;
    if (this.protectedVmNames().has(row.name.toLowerCase())) return `ERR_PROTECTED_VM: ${row.name} is protected (OPENSPHERE_PROTECTED_VMS); this action is refused`;
    if (action === "power") return null;
    const owner = this.externalOwnerOf(row);
    if (owner && !this.allowManagedVmChanges()) return `ERR_MANAGED_VM: ${row.name} is managed by ${owner}; ${action} it there (power on/off is allowed here)`;
    return null;
  }

  /** OPENSPHERE_ALLOW_MANAGED_VM_CHANGES=1: delete and migrate VMs another tool owns too (that tool's state then drifts). */
  allowManagedVmChanges(): boolean {
    return process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES === "1";
  }

  private assertNotExternallyManaged(vmId: string, action: "delete" | "migrate"): void {
    const reason = this.vmGuardReason(vmId, action);
    if (reason?.startsWith("ERR_MANAGED_VM:")) throw Object.assign(new Error(reason), { code: "ERR_MANAGED_VM" });
  }

  // ---- Organizing: owner (person) and group (purpose) per VM ----

  /** Sort rules, highest priority (lowest number) first. Patterns are case-insensitive regular expressions on the VM name. */
  listSortRules(): Array<{ id: string; kind: "owner" | "group"; pattern: string; value: string; priority: number; created_by: string }> {
    return this.db.prepare("SELECT id, kind, pattern, value, priority, created_by FROM vm_sort_rules ORDER BY kind, priority, id").all() as never;
  }

  private compiledSortRules() {
    if (this.compiledSortRulesCache) return this.compiledSortRulesCache;
    this.compiledSortRulesCache = this.listSortRules().map((r) => {
      let re: RegExp | null = null;
      try {
        re = new RegExp(r.pattern, "i");
      } catch {
        re = null;
      }
      return { ...r, re };
    });
    return this.compiledSortRulesCache;
  }

  private static checkSortText(label: string, v: unknown, max = 64): string {
    const t = String(v ?? "").trim();
    if (!t || t.length > max || /[\u0000-\u001f]/.test(t)) throw new Error(`Invalid ${label}: 1-${max} printable characters`);
    return t;
  }

  addSortRule(input: { kind: string; pattern: string; value: string; priority?: number }, actor: string) {
    const kind = input.kind === "owner" ? "owner" : input.kind === "group" ? "group" : null;
    if (!kind) throw new Error('kind must be "owner" or "group"');
    const pattern = FleetEngine.checkSortText("pattern", input.pattern, 200);
    try {
      new RegExp(pattern, "i");
    } catch {
      throw new Error(`Invalid pattern: not a valid regular expression`);
    }
    const value = FleetEngine.checkSortText(kind, input.value);
    const priority = Number.isInteger(input.priority) ? Math.max(0, Math.min(10_000, Number(input.priority))) : 100;
    const id = `rule-${crypto.randomUUID().slice(0, 8)}`;
    this.db
      .prepare("INSERT INTO vm_sort_rules (id, kind, pattern, value, priority, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(id, kind, pattern, value, priority, actor, new Date().toISOString());
    this.compiledSortRulesCache = null;
    this.recordTask("vm.sort.rule", "rule", id, `${kind}: /${pattern}/ -> ${value}`, actor, "success", `Added ${kind} rule /${pattern}/i -> ${value} (priority ${priority})`);
    this.emit("inventory.changed", {});
    return { id, kind, pattern, value, priority };
  }

  removeSortRule(id: string, actor: string) {
    const r = this.db.prepare("DELETE FROM vm_sort_rules WHERE id = ?").run(id);
    if (!Number(r.changes ?? 0)) throw new Error(`Sort rule ${id} not found`);
    this.compiledSortRulesCache = null;
    this.recordTask("vm.sort.rule", "rule", id, id, actor, "success", `Removed sort rule ${id}`);
    this.emit("inventory.changed", {});
    return { removed: id };
  }

  /** Effective owner and group of a VM row, and where each came from (manual on the VM, a rule, or built in). */
  effectiveSort(
    vm: { name: string; owner?: unknown; vm_group?: unknown; managed_by?: unknown },
    isProtected: boolean,
    rules: Array<{ id: string; kind: "owner" | "group"; pattern: string; value: string; priority: number; created_by: string; re?: RegExp | null }> = this.compiledSortRules(),
  ): { owner: string | null; owner_source: string; group: string; group_source: string } {
    const match = (kind: "owner" | "group") =>
      rules.find((r) => {
        if (r.kind !== kind) return false;
        if (r.re !== undefined) return r.re ? r.re.test(vm.name) : false;
        try {
          return new RegExp(r.pattern, "i").test(vm.name);
        } catch {
          return false;
        }
      });
    let owner: string | null = null;
    let owner_source = "unassigned";
    if (typeof vm.owner === "string" && vm.owner) [owner, owner_source] = [vm.owner, "manual"];
    else {
      const r = match("owner");
      if (r) [owner, owner_source] = [r.value, `rule:${r.id}`];
    }
    let group = "Other";
    let group_source = "default";
    if (typeof vm.vm_group === "string" && vm.vm_group) [group, group_source] = [vm.vm_group, "manual"];
    else if (isProtected) [group, group_source] = ["Protected infrastructure", "protected"];
    else if (typeof vm.managed_by === "string" && vm.managed_by.startsWith("terraform")) [group, group_source] = ["Range (Terraform)", "terraform"];
    else {
      const r = match("group");
      if (r) [group, group_source] = [r.value, `rule:${r.id}`];
    }
    return { owner, owner_source, group, group_source };
  }

  /**
   * Set (or clear back to automatic) the owner and/or group of VMs. `undefined` leaves a field alone; `null` or ""
   * clears it so rules decide again.
   */
  organizeVms(vmIds: string[], change: { owner?: string | null; group?: string | null }, actor: string) {
    if (!vmIds.length) throw new Error("No VMs selected");
    if (change.owner === undefined && change.group === undefined) throw new Error("Nothing to change: give owner and/or group");
    const owner = change.owner === undefined ? undefined : change.owner === null || change.owner === "" ? null : FleetEngine.checkSortText("owner", change.owner);
    const group = change.group === undefined ? undefined : change.group === null || change.group === "" ? null : FleetEngine.checkSortText("group", change.group);
    const rows = vmIds.map((id) => this.db.prepare("SELECT id, name FROM vms WHERE id = ?").get(id) as { id: string; name: string } | undefined);
    const missing = vmIds.filter((_, i) => !rows[i]);
    if (missing.length) throw new Error(`VM(s) not found: ${missing.join(", ")}`);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const r of rows as Array<{ id: string; name: string }>) {
        if (owner !== undefined) this.db.prepare("UPDATE vms SET owner = ? WHERE id = ?").run(owner, r.id);
        if (group !== undefined) this.db.prepare("UPDATE vms SET vm_group = ? WHERE id = ?").run(group, r.id);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    const what = [owner !== undefined ? `owner=${owner ?? "auto"}` : "", group !== undefined ? `group=${group ?? "auto"}` : ""].filter(Boolean).join(", ");
    this.recordTask("vm.organize", "vm", rows.length === 1 ? rows[0]!.id : "many", rows.length === 1 ? rows[0]!.name : `${rows.length} VMs`, actor, "success", `Set ${what} on ${rows.length} VM(s)`);
    for (const r of rows as Array<{ id: string }>) this.emit("vm.changed", { vm: this.db.prepare("SELECT * FROM vms WHERE id = ?").get(r.id) });
    return { updated: rows.length, vms: (rows as Array<{ id: string; name: string }>).map((r) => ({ id: r.id, name: r.name })), owner: owner === undefined ? "unchanged" : owner ?? "auto", group: group === undefined ? "unchanged" : group ?? "auto" };
  }

  /** VM names that must never be powered, migrated, deleted or reverted (OPENSPHERE_PROTECTED_VMS, comma-separated). */
  private protectedVmNames(): Set<string> {
    return new Set(
      (process.env.OPENSPHERE_PROTECTED_VMS ?? "")
        .split(",")
        .map((n) => n.trim().toLowerCase())
        .filter(Boolean),
    );
  }

  private assertNotProtected(vmId: string): void {
    const row = this.db.prepare("SELECT name FROM vms WHERE id = ?").get(vmId) as { name: string } | undefined;
    if (row && this.protectedVmNames().has(row.name.toLowerCase())) {
      throw Object.assign(new Error(`ERR_PROTECTED_VM: ${row.name} is protected (OPENSPHERE_PROTECTED_VMS); this action is refused`), {
        code: "ERR_PROTECTED_VM",
      });
    }
  }

  /**
   * Live VM power states and HA ownership across the cluster's hostd hosts.
   * Used only when a VM moved between hosts or disappeared from one: `haOwners` picks the highest-epoch HA owner
   * (tie-breaking on smaller host id, matching `HaAgent`), and `allPeersAnswered` tells whether absence is proven.
   */
  private async clusterHostdState(host: HypervisorHost, selfRemote: RemoteVmSummary[]): Promise<ClusterHostdState> {
    const peerIds = this.db
      .prepare("SELECT id FROM hosts WHERE driver = 'hostd' AND id != ? AND cluster_id = (SELECT cluster_id FROM hosts WHERE id = ?)")
      .all(host.id, host.id) as Array<{ id: string }>;
    const peers = peerIds.flatMap((p) => this.getHostRow(p.id) ?? []);
    const adapter = this.drivers.get("hostd");
    const readHa = (h: HypervisorHost) => (adapter.listHostHaRegistry ? adapter.listHostHaRegistry(h).catch(() => []) : Promise.resolve([]));
    const [selfHa, peerLists, peerHa] = await Promise.all([
      readHa(host),
      Promise.allSettled(peers.map((p) => this.drivers.get(p.driver).listHostVms(p))),
      Promise.all(peers.map((p) => readHa(p))),
    ]);
    const runningByVm = new Map<string, Set<string>>();
    const noteRunning = (hid: string, vms: RemoteVmSummary[]) => {
      for (const vm of vms) {
        if (vm.power_state !== "poweredOn") continue;
        let set = runningByVm.get(vm.external_id);
        if (!set) {
          set = new Set();
          runningByVm.set(vm.external_id, set);
        }
        set.add(hid);
      }
    };
    noteRunning(host.id, selfRemote);
    const answeredHosts = new Set<string>([host.id]);
    let allPeersAnswered = true;
    for (const [i, peer] of peers.entries()) {
      const list = peerLists[i];
      if (list?.status !== "fulfilled") {
        allPeersAnswered = false;
        continue;
      }
      answeredHosts.add(peer.id);
      noteRunning(peer.id, list.value);
    }
    const bestByVm = new Map<string, { owner: string; epoch: number }>();
    for (const entries of [selfHa, ...peerHa]) {
      for (const entry of entries) {
        const prev = bestByVm.get(entry.vm_id);
        if (!prev || entry.epoch > prev.epoch || (entry.epoch === prev.epoch && entry.owner < prev.owner)) {
          bestByVm.set(entry.vm_id, { owner: entry.owner, epoch: entry.epoch });
        }
      }
    }
    const haOwners = new Map<string, string>();
    for (const [vmId, best] of bestByVm) haOwners.set(vmId, best.owner);
    return { runningByVm, answeredHosts, allPeersAnswered, haOwners };
  }

  /**
   * Make OpenSphere's view of a host match the hypervisor: import VMs created outside OpenSphere, refresh name, power
   * state and size, and drop VMs that no longer exist there. Matched by the hypervisor's own VM id (external_id);
   * hostd uses OpenSphere's VM id as its own. VMs still being created (no external_id yet) are never dropped.
   * A VM that another hostd host of the cluster used to run (an HA restart) moves here instead of being imported twice.
   */
  async syncHostInventory(hostId: string, actor: string): Promise<{ host_id: string; imported: number; updated: number; removed: number; total: number }> {
    const host = this.getHostRow(hostId);
    if (!host) throw new Error(`Host ${hostId} not found`);
    const remote = await this.drivers.get(host.driver).listHostVms(host);
    const localStmt = this.db.prepare(
      "SELECT id, name, power_state, vcpus, memory_mb, external_id, guest_os, disk_gb, mac_address, ip_address, tools_status, is_template FROM vms WHERE host_id = ?",
    );
    type LocalVmRow = {
      id: string;
      name: string;
      power_state: string;
      vcpus: number;
      memory_mb: number;
      external_id: string | null;
      guest_os: string;
      disk_gb: number;
      mac_address: string;
      ip_address: string | null;
      tools_status: string;
      is_template: number;
    };
    const readLocal = () => {
      const rows = localStmt.all(hostId) as LocalVmRow[];
      const map = new Map<string, LocalVmRow>();
      for (const v of rows) {
        const key = v.external_id ?? (host.driver === "hostd" ? v.id : null);
        if (key) map.set(key, v);
      }
      return { rows, map };
    };
    const movedFrom = this.db.prepare(
      "SELECT v.id, v.host_id FROM vms v JOIN hosts h ON h.id = v.host_id WHERE (v.id = ? OR v.external_id = ?) AND v.host_id != ? AND h.driver = 'hostd' AND h.cluster_id = (SELECT cluster_id FROM hosts WHERE id = ?)",
    );
    const moveStmt = this.db.prepare("UPDATE vms SET host_id = ?, power_state = ?, external_id = ? WHERE id = ?");
    const moved: string[] = [];
    const { datastoreId, networkId } = this.ensureImportPlacement(host.name);
    const now = new Date().toISOString();
    let imported = 0;
    let updated = 0;
    let removed = 0;
    const seen = new Set<string>();
    const updStmt = this.db.prepare(
      "UPDATE vms SET name = ?, power_state = ?, vcpus = ?, memory_mb = ?, guest_os = ?, disk_gb = ?, mac_address = ?, ip_address = ?, tools_status = ?, is_template = ?, external_id = ? WHERE id = ?",
    );
    const insStmt = this.db.prepare(
      `INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, tools_status, is_template, notes, external_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    let clusterState: ClusterHostdState | null = null;
    if (host.driver === "hostd") {
      const pre = readLocal();
      if (remote.some((r) => r.power_state === "poweredOn" && !pre.map.has(r.external_id) && Boolean(movedFrom.get(r.external_id, r.external_id, hostId, hostId)))) {
        clusterState = await this.clusterHostdState(host, remote);
      }
    }
    let local: LocalVmRow[] = [];
    this.db.exec("BEGIN");
    try {
      // re-read inside BEGIN so an overlapping sync that already moved the VM here is seen in byExternal, never duplicated
      const snap = readLocal();
      local = snap.rows;
      const byExternal = snap.map;
      for (const r of remote) {
        seen.add(r.external_id);
        let cur = byExternal.get(r.external_id);
        if (!cur && host.driver === "kvm-ssh" && libvirtDomainUuid(r.external_id)) {
          const legacy = local.filter((v) => v.name === r.name &&
            (!v.external_id || (!seen.has(v.external_id) && (/^kvm-\d+$/.test(v.external_id) || v.external_id === `kvm-${v.name}`))));
          if (legacy.length === 1) cur = legacy[0];
        }
        if (cur) {
          const externalId = host.driver === "kvm-ssh" ? r.external_id : cur.external_id;
          if (cur.external_id) seen.add(cur.external_id);
          const powerState = r.power_state === "unknown" ? cur.power_state : r.power_state;
          const vcpus = r.vcpus ?? cur.vcpus;
          const mem = r.memory_mb ?? cur.memory_mb;
          const guestOs = r.guest_os ?? cur.guest_os;
          const disk = r.disk_gb ?? cur.disk_gb;
          const mac = r.mac_address ?? cur.mac_address;
          const ip = r.ip_address !== undefined ? r.ip_address : cur.ip_address;
          const tools = r.tools_status ?? cur.tools_status;
          const isTemplate = r.is_template ? 1 : 0;
          if (
            cur.name !== r.name || cur.power_state !== powerState || cur.vcpus !== vcpus || cur.memory_mb !== mem ||
            cur.guest_os !== guestOs || cur.disk_gb !== disk || cur.mac_address !== mac || cur.ip_address !== ip || cur.tools_status !== tools ||
            Number(cur.is_template) !== isTemplate || cur.external_id !== externalId
          ) {
            updStmt.run(r.name, powerState, vcpus, mem, guestOs, disk, mac, ip, tools, isTemplate, externalId, cur.id);
            updated++;
          }
          continue;
        }
        const elsewhere =
          host.driver === "hostd" ? (movedFrom.get(r.external_id, r.external_id, hostId, hostId) as { id: string; host_id: string } | undefined) : undefined;
        if (elsewhere) {
          // only a VM that runs here moves here: a stale powered-off copy on a host that came back must not take the
          // row from the host that runs it, and is not imported as a second VM either
          if (r.power_state !== "poweredOn" || !clusterState) continue;
          // split-brain guard: if two live hosts both run the VM (require_fence off), follow the highest-epoch HA owner,
          // or keep the row on the host already recorded as running it so periodic syncs never ping-pong
          const haOwner = clusterState.haOwners.get(r.external_id) ?? clusterState.haOwners.get(elsewhere.id) ?? null;
          const runners = clusterState.runningByVm.get(r.external_id) ?? new Set([hostId]);
          if (haOwner !== null && (runners.has(haOwner) || !clusterState.answeredHosts.has(haOwner))) {
            if (haOwner !== hostId) continue;
          } else if (runners.has(elsewhere.host_id)) {
            continue;
          }
          moveStmt.run(hostId, r.power_state, r.external_id, elsewhere.id);
          moved.push(elsewhere.id);
          updated++;
          continue;
        }
        if (r.power_state === "unknown") continue;
        const id = `vm-${crypto.randomUUID().slice(0, 8)}`;
        const mac = r.mac_address ?? UNKNOWN_MAC;
        const isTemplate = r.is_template ? 1 : 0;
        insStmt.run(id, hostId, datastoreId, networkId, r.name, r.guest_os ?? "Unknown", r.vcpus ?? 1, r.memory_mb ?? 1024, r.disk_gb ?? 0, r.power_state, r.ip_address ?? null, mac, r.tools_status ?? "toolsNotRunning", isTemplate, `Imported from ${host.name}`, r.external_id, now);
        imported++;
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    if (imported > 0 || updated > 0) {
      this.emit("inventory.changed", { host_id: hostId, imported, updated });
    }
    for (const id of moved) {
      this.sso.recordAudit(actor, "vm.host_changed", id, "success", { host_id: hostId, reason: "running on this host after an HA restart" });
      this.emit("vm.changed", { vm: this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) });
    }
    const templateDiscoverySucceeded = remote.some((r) => r.is_template === true);
    const moveOwnedStmt = this.db.prepare("UPDATE vms SET host_id = ?, power_state = 'poweredOn' WHERE id = ? AND host_id = ?");
    const dropOwnedStmt = this.db.prepare("DELETE FROM vms WHERE id = ? AND host_id = ?");
    if (host.driver === "hostd" && local.some((v) => Boolean(v.external_id && !seen.has(v.external_id)))) {
      clusterState ??= await this.clusterHostdState(host, remote);
    }
    for (const v of local) {
      if (v.external_id && !seen.has(v.external_id)) {
        if (host.driver === "hostd" && clusterState) {
          // gone from this host is not gone: after an HA restart it runs on another host that may not have synced yet
          const peerRunners = Array.from(clusterState.runningByVm.get(v.external_id) ?? []).filter((id) => id !== hostId).sort();
          if (peerRunners.length > 0) {
            const haOwner = clusterState.haOwners.get(v.external_id) ?? clusterState.haOwners.get(v.id) ?? null;
            const peerId = haOwner && peerRunners.includes(haOwner) ? haOwner : peerRunners[0]!;
            // only a row this host still owns moves: another sync may have placed it while the peers were asked
            if (Number(moveOwnedStmt.run(peerId, v.id, hostId).changes) > 0) {
              this.sso.recordAudit(actor, "vm.host_changed", v.id, "success", { host_id: peerId, reason: "running on another host after an HA restart" });
              this.emit("vm.changed", { vm: this.db.prepare("SELECT * FROM vms WHERE id = ?").get(v.id) });
            }
            continue;
          }
          // a peer that did not answer may be the one running it: decide on a later sync
          if (!clusterState.allPeersAnswered) continue;
        }
        if (Number(v.is_template) === 1 && !templateDiscoverySucceeded) {
          const confirmedAbsent =
            host.driver === "esxi-bridge" &&
            (await this.drivers
              .getEsxiAdapter()
              .transport.withSoap(host, async (soap) => {
                const objs = await soap.retrieveProps("VirtualMachine", [v.external_id as string], ["name"]);
                return objs.length === 0;
              })
              .catch((err) => /ManagedObjectNotFound/i.test(err instanceof Error ? err.message : String(err))));
          if (!confirmedAbsent) continue;
        }
        if (Number(dropOwnedStmt.run(v.id, hostId).changes) === 0) continue;
        removed++;
        this.emit("vm.deleted", { id: v.id });
      }
    }
    const owners = this.externalOwners();
    const rows = this.db.prepare("SELECT id, name, external_id, managed_by FROM vms WHERE host_id = ?").all(hostId) as Array<{
      id: string;
      name: string;
      external_id: string | null;
      managed_by: string | null;
    }>;
    for (const r of rows) {
      const owner = r.external_id ? owners.get(`${r.external_id}\u0000${r.name}`) ?? null : null;
      if (owner !== r.managed_by) this.db.prepare("UPDATE vms SET managed_by = ? WHERE id = ?").run(owner, r.id);
    }
    const pctx = buildParityServerContext({
      db: this.db,
      sso: this.sso,
      fleet: this,
      sdn: new SdnAndDataProtection(this.db, this, this.sso),
      drivers: this.drivers,
    });
    await syncHostHardwareStats(pctx, hostId).catch(() => undefined);
    if (host.driver === "esxi-bridge") {
      await syncHostStorageAndNetworks(pctx, hostId, actor).catch(() => undefined);
      await syncHostContentLibraries(pctx, hostId, actor).catch(() => undefined);
    }
    return { host_id: hostId, imported, updated, removed, total: remote.length };
  }

  /** Inventory sync as a tracked background task (MCP and A2A wait for it like other live hypervisor work). */
  startHostInventorySync(hostId: string, actor: string): { task_id: string; host_id: string } {
    const host = this.getHostRow(hostId);
    if (!host) throw new Error(`Host ${hostId} not found`);
    const task = this.recordTask("host.sync", "host", hostId, host.name, actor, "success", `Inventory sync of ${host.name}`);
    if (host.driver === "simulator") return { task_id: String(task.id), host_id: hostId };
    this.dispatchBackgroundDriverOp(host, String(task.id), "host.sync", hostId, actor, async () => {
      const r = await this.syncHostInventory(hostId, actor);
      return {
        ok: true,
        driver: host.driver,
        operation: "syncHostInventory",
        live_executed: true,
        dry_run: false,
        commands: [],
        detail: `Inventory sync of ${host.name}: ${r.total} VMs on the hypervisor; ${r.imported} imported, ${r.updated} updated, ${r.removed} removed`,
        data: r,
      };
    });
    return { task_id: String(task.id), host_id: hostId };
  }

  /** Datastore and network rows that imported VMs point at (OpenSphere does not model the remote placement yet). */
  private ensureImportPlacement(hostName: string): { datastoreId: string; networkId: string } {
    const dc = (this.db.prepare("SELECT id FROM datacenters ORDER BY id LIMIT 1").get() as { id: string }).id;
    const key = hostName.replace(/[^A-Za-z0-9_.-]/g, "-");
    const dsId = `ds-import-${key}`;
    const netId = `net-import-${key}`;
    this.db
      .prepare("INSERT OR IGNORE INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES (?, ?, ?, 'remote', 0, 0, '')")
      .run(dsId, dc, `${hostName} (remote datastores)`);
    this.db
      .prepare("INSERT OR IGNORE INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated) VALUES (?, ?, ?, 'remote', 0, '0.0.0.0/0', 1)")
      .run(netId, dc, `${hostName} (remote networks)`);
    return { datastoreId: dsId, networkId: netId };
  }

  /**
   * A VM row is written before the hypervisor confirms the create. If the hypervisor then fails, the VM does not exist
   * there, so drop the row instead of leaving a phantom (possibly "poweredOn") VM in the inventory.
   */
  private discardFailedCreate(auditAction: string, vmId: string): void {
    if (auditAction !== "vm.create") return;
    const removed = this.db.prepare("DELETE FROM vms WHERE id = ?").run(vmId);
    if (Number(removed.changes ?? 0) > 0) this.emit("vm.deleted", { id: vmId });
  }

  /** A VM's row and snapshot rows, taken before an optimistic change so a refused hypervisor call can be undone. */
  private captureVm(id: string): { id: string; vm: Record<string, unknown> | undefined; snapshots: Array<Record<string, unknown>> } {
    return {
      id,
      vm: this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as Record<string, unknown> | undefined,
      snapshots: this.db.prepare("SELECT * FROM snapshots WHERE vm_id = ?").all(id) as Array<Record<string, unknown>>,
    };
  }

  private restoreVm(cap: ReturnType<FleetEngine["captureVm"]>): void {
    const insert = (table: string, row: Record<string, unknown>) => {
      const cols = Object.keys(row);
      this.db.prepare(`INSERT INTO ${table} (${cols.join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`).run(...(cols.map((c) => row[c]) as never[]));
    };
    this.db.exec("BEGIN");
    try {
      this.db.prepare("DELETE FROM snapshots WHERE vm_id = ?").run(cap.id);
      if (cap.vm) {
        const exists = this.db.prepare("SELECT 1 FROM vms WHERE id = ?").get(cap.id);
        if (exists) {
          const cols = Object.keys(cap.vm).filter((c) => c !== "id");
          if (cols.length > 0) {
            this.db
              .prepare(`UPDATE vms SET ${cols.map((c) => `${c} = ?`).join(", ")} WHERE id = ?`)
              .run(...(cols.map((c) => cap.vm![c]) as never[]), cap.id);
          }
        } else {
          insert("vms", cap.vm);
        }
      }
      for (const s of cap.snapshots) insert("snapshots", s);
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(cap.id);
    if (vm) this.emit("vm.changed", { vm });
  }

  private dispatchBackgroundDriverOp(
    host: HypervisorHost,
    taskId: string,
    auditAction: string,
    resourceId: string,
    actor: string,
    fn: () => Promise<DriverExecutionResult>,
    /** Undo the optimistic DB change when the hypervisor refuses or fails (OpenSphere must not show a state it never reached). */
    rollback?: () => void,
  ): void {
    const undo = () => {
      try {
        rollback?.();
      } catch {
        /* best effort; the next inventory sync corrects the row */
      }
    };
    if (host.driver === "simulator") return;
    // The caller recorded the task optimistically; until the hypervisor answers it is only running.
    this.db.prepare("UPDATE tasks SET status = 'running', progress = 0, completed_at = NULL WHERE id = ? AND status != 'cancelled'").run(taskId);
    this.emitTask(taskId);
    const p = fn()
      .then((res) => {
        const summary = this.formatDriverSummary(res);
        this.db
          .prepare("UPDATE tasks SET status = ?, detail = ?, progress = 100, completed_at = ? WHERE id = ? AND status != 'cancelled'")
          .run(res.ok ? "success" : "error", summary, new Date().toISOString(), taskId);
        if (!res.ok) {
          this.discardFailedCreate(auditAction, resourceId);
          undo();
        }
        const externalId = typeof res.data?.external_id === "string" ? res.data.external_id : null;
        if (res.ok && externalId && (auditAction === "vm.create" || auditAction === "vm.clone" || auditAction === "vm.migrate")) {
          this.db.prepare("UPDATE vms SET external_id = ? WHERE id = ?").run(externalId, resourceId);
        }
        const vncBackend = typeof res.data?.vnc_backend === "string" ? res.data.vnc_backend : null;
        if (res.ok && vncBackend && (auditAction === "vm.create" || auditAction.startsWith("vm.power."))) {
          this.db.prepare("UPDATE vms SET vnc_backend = ? WHERE id = ?").run(vncBackend, resourceId);
          const updatedVm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(resourceId);
          if (updatedVm) this.emit("vm.changed", { vm: updatedVm });
        }
        this.sso.recordAudit(actor, `driver.${auditAction}`, resourceId, res.ok ? "success" : "error", {
          driver: res.driver,
          operation: res.operation,
          live_executed: res.live_executed,
          dry_run: res.dry_run,
          commands: res.commands,
          detail: res.detail,
        });
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        this.db
          .prepare("UPDATE tasks SET status = 'error', detail = ?, progress = 100, completed_at = ? WHERE id = ? AND status != 'cancelled'")
          .run(`[driver=${host.driver} error] ${msg}`, new Date().toISOString(), taskId);
        this.discardFailedCreate(auditAction, resourceId);
        undo();
        this.sso.recordAudit(actor, `driver.${auditAction}`, resourceId, "error", { driver: host.driver, error: msg });
      })
      .finally(() => {
        this.pendingDriverOps.delete(p);
        this.driverOpByTask.delete(taskId);
        this.emitTask(taskId);
      });
    this.pendingDriverOps.add(p);
    this.driverOpByTask.set(taskId, p);
  }

  /** Structured results of startBackgroundTask work, kept briefly so MCP/A2A can return them with the finished task. */
  private readonly taskResults = new Map<string, Record<string, unknown>>();

  taskResult(taskId: string): Record<string, unknown> | undefined {
    const mem = this.taskResults.get(taskId);
    if (mem) return mem;
    const row = this.db.prepare("SELECT result_json FROM tasks WHERE id = ?").get(taskId) as { result_json?: string | null } | undefined;
    if (!row?.result_json) return undefined;
    try {
      return JSON.parse(row.result_json) as Record<string, unknown>;
    } catch {
      return undefined;
    }
  }

  /**
   * Long-running work that is not a hypervisor driver call (e.g. Terraform, reading VM media): recorded as a running
   * task, finished in the background, and awaited by MCP/A2A exactly like live driver work. `fn` returns a one-line
   * detail for the task list and optional structured data for the caller.
   */
  startBackgroundTask(
    action: string,
    targetType: string,
    targetId: string,
    targetName: string,
    actor: string,
    fn: () => Promise<{ ok: boolean; detail: string; data?: Record<string, unknown> }>,
  ): string {
    const task = this.recordTask(action, targetType, targetId, targetName, actor, "running", "started");
    const taskId = String(task.id);
    this.db.prepare("UPDATE tasks SET progress = 0 WHERE id = ? AND status != 'cancelled'").run(taskId);
    const p = fn()
      .then((res) => {
        if (res.data) this.taskResults.set(taskId, res.data);
        this.db
          .prepare("UPDATE tasks SET status = ?, detail = ?, progress = 100, result_json = ?, completed_at = ? WHERE id = ? AND status != 'cancelled'")
          .run(res.ok ? "success" : "error", res.detail.slice(0, 4000), res.data ? JSON.stringify(res.data) : null, new Date().toISOString(), taskId);
        this.sso.recordAudit(actor, action, targetId, res.ok ? "success" : "error", { detail: res.detail.slice(0, 1000) });
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        this.db.prepare("UPDATE tasks SET status = 'error', detail = ?, progress = 100, completed_at = ? WHERE id = ? AND status != 'cancelled'").run(msg.slice(0, 4000), new Date().toISOString(), taskId);
        this.sso.recordAudit(actor, action, targetId, "error", { error: msg.slice(0, 1000) });
      })
      .finally(() => {
        this.pendingDriverOps.delete(p);
        this.driverOpByTask.delete(taskId);
        this.emitTask(taskId);
        // Results are only needed until the waiting caller reads them.
        setTimeout(() => this.taskResults.delete(taskId), 30 * 60_000).unref?.();
      });
    this.pendingDriverOps.add(p);
    this.driverOpByTask.set(taskId, p);
    return taskId;
  }

  /** CD/DVD media (ISO paths) of VMs on one host, as a tracked background task. Only drivers with listVmMedia support it. */
  startVmMediaScan(hostId: string, vmIds: string[] | null, actor: string): { task_id: string; host_id: string; vm_count: number } {
    const host = this.getHostRow(hostId);
    if (!host) throw new Error(`Host ${hostId} not found`);
    const driver = this.drivers.get(host.driver);
    if (!driver.listVmMedia) throw new Error(`The ${host.driver} driver cannot read VM CD/DVD media`);
    const rows = (this.db.prepare("SELECT id, name, external_id FROM vms WHERE host_id = ?").all(hostId) as Array<{ id: string; name: string; external_id: string | null }>).filter(
      (r) => r.external_id && (!vmIds || vmIds.includes(r.id)),
    );
    if (!rows.length) throw new Error("No VMs with a hypervisor id matched on that host (sync its inventory first)");
    const taskId = this.startBackgroundTask("host.media_scan", "host", hostId, host.name, actor, async () => {
      const media = await driver.listVmMedia!(host, rows.map((r) => r.external_id!));
      const byExt = new Map(media.map((m) => [m.external_id, m]));
      const vms = rows.map((r) => ({ vm_id: r.id, name: r.name, external_id: r.external_id, drives: byExt.get(r.external_id!)?.drives ?? [], error: byExt.get(r.external_id!)?.error }));
      const isoMap = new Map<string, string[]>();
      for (const v of vms) for (const d of v.drives) if (d.iso_file) isoMap.set(d.iso_file, [...(isoMap.get(d.iso_file) ?? []), v.name]);
      const isos = [...isoMap.entries()].map(([iso_file, used_by]) => ({ iso_file, datastore: /^\[([^\]]+)\]/.exec(iso_file)?.[1] ?? null, used_by_count: used_by.length, used_by: used_by.slice(0, 50) }));
      const errors = vms.filter((v) => v.error).length;
      return {
        ok: true,
        detail: `Read CD/DVD media of ${vms.length} VMs on ${host.name}: ${isos.length} distinct ISO file(s)${errors ? `, ${errors} VM(s) unreadable` : ""}`,
        data: { host_id: hostId, isos, vms },
      };
    });
    return { task_id: taskId, host_id: hostId, vm_count: rows.length };
  }

  /**
   * Find files (default *.iso) on every datastore of a host, as a tracked task. A file inside a VM's own folder
   * ("[ds] <vm name>/...") is marked with that VM and who manages it: deleting the VM can take its folder with it.
   */
  startDatastoreFileSearch(hostId: string, patterns: string[], actor: string): { task_id: string; host_id: string; patterns: string[] } {
    const host = this.getHostRow(hostId);
    if (!host) throw new Error(`Host ${hostId} not found`);
    const driver = this.drivers.get(host.driver);
    if (!driver.findDatastoreFiles) throw new Error(`The ${host.driver} driver cannot search datastores`);
    const taskId = this.startBackgroundTask("host.datastore_search", "host", hostId, host.name, actor, async () => {
      const found = await driver.findDatastoreFiles!(host, patterns);
      const vms = this.db.prepare("SELECT id, name, external_id, managed_by FROM vms WHERE host_id = ?").all(hostId) as Array<{ id: string; name: string; external_id: string | null; managed_by: string | null }>;
      const byName = new Map(vms.map((v) => [v.name.toLowerCase(), v]));
      const files = found.files.map((f) => {
        const top = f.folder.split("/")[0]!.toLowerCase();
        const vm = top ? byName.get(top) : undefined;
        const owner = vm ? this.externalOwnerOf(vm) : null;
        return { ...f, size_mb: f.size_bytes === null ? null : Math.round(f.size_bytes / 1048576), ...(vm ? { in_vm_folder: vm.name, vm_id: vm.id, vm_managed_by: owner } : {}) };
      });
      const inVm = files.filter((f) => "in_vm_folder" in f);
      const managed = inVm.filter((f) => (f as { vm_managed_by?: string | null }).vm_managed_by);
      return {
        ok: found.errors.length < found.datastores.length || found.datastores.length === 0,
        detail: `Found ${files.length} file(s) matching ${patterns.join(", ")} on ${found.datastores.length} datastore(s) of ${host.name}; ${inVm.length} inside a VM folder (${managed.length} of them in folders of externally managed VMs)${found.errors.length ? `; ${found.errors.length} datastore(s) unreadable` : ""}`,
        data: {
          host_id: hostId,
          patterns,
          files_total: files.length,
          in_vm_folders: inVm.length,
          in_managed_vm_folders: managed.map((f) => ({ path: f.path, vm: (f as { in_vm_folder?: string }).in_vm_folder, managed_by: (f as { vm_managed_by?: string | null }).vm_managed_by })),
          datastores: found.datastores,
          errors: found.errors,
          files: files.slice(0, 300),
        },
      };
    });
    return { task_id: taskId, host_id: hostId, patterns };
  }

  private emitTask(taskId: string): void {
    const row = this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown> | undefined;
    if (row) this.emit("task.updated", { task: row });
  }

  /** Resolves with the task row once its background driver operation (if any) has finished. */
  async waitForTask(taskId: string): Promise<Record<string, unknown> | null> {
    const pending = this.driverOpByTask.get(taskId);
    if (pending) await pending.catch(() => undefined);
    return (this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown> | undefined) ?? null;
  }

  getInventory() {
    const datacenters = this.db.prepare("SELECT * FROM datacenters ORDER BY name").all();
    const clusters = this.db.prepare("SELECT * FROM clusters ORDER BY name").all();
    const hosts = this.db.prepare("SELECT * FROM hosts ORDER BY name").all();
    const datastores = this.db.prepare("SELECT * FROM datastores ORDER BY name").all();
    const networks = this.db.prepare("SELECT * FROM networks ORDER BY name").all();
    const protectedNames = this.protectedVmNames();
    const sortRules = this.compiledSortRules();
    const vms = (this.db.prepare("SELECT * FROM vms ORDER BY name COLLATE NOCASE").all() as Array<Record<string, unknown>>).map((v) => {
      const isProtected = protectedNames.has(String(v.name).toLowerCase());
      return { ...v, protected: isProtected, ...this.effectiveSort(v as { name: string }, isProtected, sortRules) };
    });
    const content_items = this.db.prepare("SELECT * FROM content_items ORDER BY name").all();

    const totalCores = (hosts as Array<{ cpu_cores: number }>).reduce((s, h) => s + h.cpu_cores, 0);
    const totalMemMb = (hosts as Array<{ memory_mb: number }>).reduce((s, h) => s + h.memory_mb, 0);
    const usedMemMb = (hosts as Array<{ memory_used_mb: number }>).reduce((s, h) => s + h.memory_used_mb, 0);
    const poweredOn = (vms as unknown as Array<{ power_state: string }>).filter((v) => v.power_state === "poweredOn").length;

    return {
      summary: {
        datacenters: datacenters.length,
        clusters: clusters.length,
        hosts: hosts.length,
        vms_total: vms.length,
        vms_powered_on: poweredOn,
        total_cpu_cores: totalCores,
        total_memory_gb: Math.round(totalMemMb / 1024),
        used_memory_gb: Math.round(usedMemMb / 1024),
      },
      datacenters,
      clusters,
      hosts,
      datastores,
      networks,
      vms,
      content_items,
    };
  }

  listVms(): VmRow[] {
    return this.db.prepare("SELECT * FROM vms ORDER BY name").all() as unknown as VmRow[];
  }

  getVm(id: string): (VmRow & { snapshots: unknown[] }) | null {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) return null;
    const snapshots = this.db.prepare("SELECT * FROM snapshots WHERE vm_id = ? ORDER BY created_at ASC").all(id);
    return { ...vm, snapshots };
  }

  async probeHost(hostId: string): Promise<HostProbeResult> {
    const host = this.getHostRow(hostId);
    if (!host) throw new Error(`Host ${hostId} not found`);
    const adapter = this.drivers.get(host.driver);
    return adapter.probe(host);
  }

  async getVmConsoleEndpoint(vmId: string): Promise<ConsoleEndpointInfo> {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    const host = this.getHostRow(vm.host_id);
    if (!host) throw new Error(`Host ${vm.host_id} not found`);
    return this.drivers.get(host.driver).getConsoleEndpoint(host, this.toVmSpec(vm));
  }

  /**
   * Where a console session's pixels come from. Simulator-host VMs get the built-in demo framebuffer;
   * every other VM gets its hypervisor's real display or an explicit "unavailable" reason, never a fake shell.
   * A `wss` URL is a single-use hypervisor ticket: do not log or return it.
   */
  async resolveConsoleBackend(vmId: string): Promise<ConsoleBackend> {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as VmRow | undefined;
    if (!vm) return { kind: "unavailable", reason: `VM ${vmId} not found` };
    const host = this.getHostRow(vm.host_id);
    if (!host) return { kind: "unavailable", reason: `Host ${vm.host_id} not found` };
    if (host.driver === "simulator") return { kind: "simulated" };
    if (vm.vnc_backend && vm.vnc_backend.startsWith("tcp://")) return { kind: "tcp", url: vm.vnc_backend, source: "vm vnc_backend" };
    let ep: ConsoleEndpointInfo;
    try {
      ep = await this.drivers.get(host.driver).getConsoleEndpoint(host, this.toVmSpec(vm));
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // Driver errors are our own strings; anything that looks like a TLS/socket internals dump is summarized.
      const reason = /vCenter|virsh|hostd|console ticket/i.test(msg) ? msg.slice(0, 200) : `${host.driver} console request failed`;
      return { kind: "unavailable", reason };
    }
    if (!ep.live_executed || !ep.uri) return { kind: "unavailable", reason: ep.detail };
    if (ep.protocol === "wss") {
      const url = hostUrl(ep.uri);
      const pin = url && this.pinAt(endpointOf(url));
      return { kind: "wss", url: ep.uri, source: `${host.driver} ${ep.host}`, ...(pin && { pin }) };
    }
    if (ep.protocol === "vnc" || ep.protocol === "rfb") {
      if (ep.host === "127.0.0.1" && ep.uri.startsWith("rfb://")) return { kind: "unavailable", reason: ep.detail };
      return { kind: "tcp", url: `tcp://${ep.host}:${ep.port}`, source: `${host.driver} ${ep.host}` };
    }
    return { kind: "unavailable", reason: `${ep.protocol} consoles are not bridged to the web console yet (${ep.detail})` };
  }

  private resolveTenantId(explicitTenantId: string | undefined, actor: string): string | null {
    if (typeof explicitTenantId === "string" && explicitTenantId.trim()) return explicitTenantId.trim();
    try {
      const cleanActor = actor.replace(/^agent:/, "");
      const row = this.db.prepare("SELECT tenant_id FROM users WHERE username = ? OR id = ?").get(cleanActor, cleanActor) as
        | { tenant_id?: string | null }
        | undefined;
      if (row?.tenant_id && row.tenant_id.trim()) return row.tenant_id.trim();
    } catch { /* pre-M0003 */ }
    return null;
  }

  private enforceTenantQuota(tenantId: string | null, add: { vcpus: number; memory_mb: number; disk_gb: number; vms?: number }): void {
    if (!tenantId) return;
    try {
      const rbac = new EnterpriseRbacService(this.db);
      const check = rbac.checkTenantQuota(tenantId, add);
      if (!check.allowed) {
        if (tenantId === "default" && check.reason === "Tenant default not found") return;
        throw Object.assign(new Error(`ERR_TENANT_QUOTA: ${check.reason ?? `Tenant ${tenantId} quota exceeded`}`), { status: 403 });
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("ERR_TENANT_QUOTA:")) throw err;
      // Ignore only when tenants table does not exist yet
      const msg = err instanceof Error ? err.message : String(err);
      if (/no such table/i.test(msg)) return;
      throw err;
    }
  }

  private buildCreateVmSpec(
    base: HypervisorVmSpec,
    input: { image?: string; seed_iso?: string; hostd_datastore?: string; ha_protected?: boolean },
  ): HypervisorVmSpec {
    return {
      ...base,
      ...(input.image ? { base_image: String(input.image) } : {}),
      ...(input.seed_iso ? { seed_iso: String(input.seed_iso) } : {}),
      ...(input.hostd_datastore ? { hostd_datastore: assertSafeIdentifier(String(input.hostd_datastore), "hostd datastore") } : {}),
      ...(input.ha_protected === true ? { ha_protected: true } : {}),
    };
  }

  private assertHostdOnlyCreateFields(host: HypervisorHost, input: { ha_protected?: boolean; hostd_datastore?: string }): void {
    if ((input.ha_protected || input.hostd_datastore) && host.driver !== "hostd") {
      throw new Error(`ha_protected and hostd_datastore apply to opensphere-hostd hosts; ${host.name} is ${host.driver}`);
    }
  }

  createVm(
    input: {
      name: string;
      host_id: string;
      datastore_id: string;
      network_id: string;
      tenant_id?: string;
      guest_os?: string;
      vcpus?: number;
      memory_mb?: number;
      disk_gb?: number;
      power_on?: boolean;
      notes?: string;
      vnc_backend?: string | null;
      /** hostd hosts: image-library file for the disk, and an optional cloud-init ISO. */
      image?: string;
      seed_iso?: string;
      /** hostd hosts: named host datastore for the disk, and whether the HA agents restart the VM after a host failure. */
      hostd_datastore?: string;
      ha_protected?: boolean;
    },
    actor: string,
    /** Internal: clone records the row here and sends its own driver clone instead of a blank create. */
    internal: { skipDriver?: boolean } = {},
  ): VmRow {
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (!name) throw new Error("Missing required field: name");
    const hostId = typeof input.host_id === "string" ? input.host_id.trim() : "";
    if (!hostId) throw new Error("Missing required field: host_id");

    const hostRow = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!hostRow) throw new Error(`Host ${hostId} not found`);
    if (Number(hostRow.maintenance_mode) === 1) throw new Error(`Host ${hostRow.name} is in maintenance mode`);
    const host = this.getHostRow(hostId)!;
    this.assertHostdOnlyCreateFields(host, input);

    const tenantId = this.resolveTenantId(input.tenant_id, actor);
    this.enforceTenantQuota(tenantId, {
      vcpus: input.vcpus ?? 2,
      memory_mb: input.memory_mb ?? 4096,
      disk_gb: input.disk_gb ?? 40,
      vms: 1,
    });

    const datastoreId =
      (typeof input.datastore_id === "string" && input.datastore_id.trim()) ||
      ((this.db.prepare("SELECT id FROM datastores ORDER BY free_gb DESC LIMIT 1").get() as { id: string } | undefined)?.id ?? "");
    if (!datastoreId) throw new Error("Missing required field: datastore_id");
    const dsRow = this.db.prepare("SELECT id FROM datastores WHERE id = ?").get(datastoreId);
    if (!dsRow) throw new Error(`Datastore ${datastoreId} not found`);

    const networkId =
      (typeof input.network_id === "string" && input.network_id.trim()) ||
      ((this.db.prepare("SELECT id FROM networks ORDER BY id ASC LIMIT 1").get() as { id: string } | undefined)?.id ?? "");
    if (!networkId) throw new Error("Missing required field: network_id");
    const net = this.db.prepare("SELECT cidr, isolated FROM networks WHERE id = ?").get(networkId) as { cidr: string; isolated: number } | undefined;
    if (!net) throw new Error(`Network ${networkId} not found`);

    const id = `vm-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const powerState = input.power_on ? "poweredOn" : "poweredOff";
    // Simulator hosts get a plausible demo identity. Real hosts get none until the hypervisor reports it (inventory sync).
    const simulatedHost = host.driver === "simulator";
    const mac = simulatedHost ? randomVmMac() : UNKNOWN_MAC;
    const ip = simulatedHost && powerState === "poweredOn" && !net.isolated ? this.allocateIp(net.cidr) : null;
    this.db
      .prepare(
        `
      INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status, is_template, vnc_backend, notes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '${simulatedHost ? "toolsOk" : "toolsNotRunning"}', 0, ?, ?, ?)
    `,
      )
      .run(
        id,
        hostId,
        datastoreId,
        networkId,
        name,
        input.guest_os || "Ubuntu 24.04 LTS (64-bit)",
        input.vcpus ?? 2,
        input.memory_mb ?? 4096,
        input.disk_gb ?? 40,
        powerState,
        ip,
        mac,
        simulatedHost && powerState === "poweredOn" ? 8.5 : 0,
        simulatedHost && powerState === "poweredOn" ? 22.0 : 0,
        input.vnc_backend ?? null,
        input.notes ?? "",
        now,
      );

    this.db.prepare("UPDATE vms SET owner = ? WHERE id = ?").run(actor.replace(/^agent:/, "") || null, id);
    if (tenantId) {
      try { this.db.prepare("UPDATE vms SET tenant_id = ? WHERE id = ?").run(tenantId, id); } catch { /* pre-M0003 */ }
    }
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    const task = this.recordTask(
      "vm.create",
      "vm",
      vm.id,
      vm.name,
      actor,
      "success",
      `Provisioned ${vm.vcpus} vCPU / ${vm.memory_mb} MiB on ${host.name} (${host.driver})`,
    );
    this.sso.recordAudit(actor, "vm.create", vm.id, "success", { name: vm.name, host_id: vm.host_id, driver: host.driver });
    this.emit("vm.changed", { vm });

    if (host.driver !== "simulator" && !internal.skipDriver) {
      const spec = this.buildCreateVmSpec(this.toVmSpec(vm), input);
      this.dispatchBackgroundDriverOp(host, String(task.id), "vm.create", vm.id, actor, () => this.drivers.get(host.driver).createVm(host, spec));
    }
    return vm;
  }

  async createVmAsync(
    input: Parameters<FleetEngine["createVm"]>[0],
    actor: string,
  ): Promise<VmRow & { driver_execution: DriverExecutionResult }> {
    const hostRow = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(input.host_id) as Record<string, unknown> | undefined;
    if (!hostRow) throw new Error(`Host ${input.host_id} not found`);
    if (Number(hostRow.maintenance_mode) === 1) throw new Error(`Host ${hostRow.name} is in maintenance mode`);
    const host = this.getHostRow(input.host_id)!;
    const tenantId = this.resolveTenantId(input.tenant_id, actor);
    this.enforceTenantQuota(tenantId, {
      vcpus: input.vcpus ?? 2,
      memory_mb: input.memory_mb ?? 4096,
      disk_gb: input.disk_gb ?? 40,
      vms: 1,
    });

    const id = `vm-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const mac = randomVmMac();
    const powerState = input.power_on ? "poweredOn" : "poweredOff";
    const net = this.db.prepare("SELECT cidr, isolated FROM networks WHERE id = ?").get(input.network_id) as { cidr: string; isolated: number } | undefined;
    const ip = powerState === "poweredOn" && net && !net.isolated ? this.allocateIp(net.cidr) : null;

    const vmSpec: HypervisorVmSpec = {
      id,
      name: input.name,
      guest_os: input.guest_os || "Ubuntu 24.04 LTS (64-bit)",
      vcpus: input.vcpus ?? 2,
      memory_mb: input.memory_mb ?? 4096,
      disk_gb: input.disk_gb ?? 40,
      mac_address: mac,
      ...this.placementSpec(input.datastore_id, input.network_id),
      power_state: powerState,
    };

    const driverRes = await this.drivers.get(host.driver).createVm(host, vmSpec);
    if (!driverRes.ok) {
      this.recordTask("vm.create", "vm", id, input.name, actor, "error", this.formatDriverSummary(driverRes));
      this.sso.recordAudit(actor, "vm.create", id, "error", { name: input.name, host_id: input.host_id, driver_execution: driverRes });
      throw new Error(driverRes.detail);
    }

    this.db
      .prepare(
        `
      INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status, is_template, vnc_backend, notes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'toolsOk', 0, ?, ?, ?)
    `,
      )
      .run(
        id,
        input.host_id,
        input.datastore_id,
        input.network_id,
        vmSpec.name,
        vmSpec.guest_os,
        vmSpec.vcpus,
        vmSpec.memory_mb,
        vmSpec.disk_gb,
        powerState,
        ip,
        mac,
        powerState === "poweredOn" ? 8.5 : 0,
        powerState === "poweredOn" ? 22.0 : 0,
        input.vnc_backend ?? null,
        input.notes ?? "",
        now,
      );

    if (tenantId) {
      try { this.db.prepare("UPDATE vms SET tenant_id = ? WHERE id = ?").run(tenantId, id); } catch { /* pre-M0003 */ }
    }
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    this.sso.recordAudit(actor, "vm.create", vm.id, "success", {
      name: vm.name,
      host_id: vm.host_id,
      driver: host.driver,
      driver_execution: { live_executed: driverRes.live_executed, dry_run: driverRes.dry_run, commands: driverRes.commands },
    });
    this.emit("vm.changed", { vm });
    return { ...vm, driver_execution: driverRes };
  }

  powerVm(id: string, action: PowerAction, actor: string): VmRow {
    this.assertNotProtected(id);
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    const host = this.getHostRow(vm.host_id);

    let nextState = vm.power_state;
    let nextIp = vm.ip_address;
    let cpu = vm.cpu_usage_pct;
    let mem = vm.memory_usage_pct;

    const simulatedHost = !host || host.driver === "simulator";
    if (action === "shutdown" || action === "reboot") {
      if (vm.power_state !== "poweredOn") throw new Error(`Guest ${action} needs a powered-on VM (it is ${vm.power_state})`);
      if (!simulatedHost && !this.drivers.get(host!.driver).guestPower) throw new Error(`Guest ${action} is not supported by the ${host!.driver} driver`);
    }
    if (action === "on" || action === "reset" || action === "reboot") {
      nextState = "poweredOn";
      const net = this.db.prepare("SELECT cidr, isolated FROM networks WHERE id = ?").get(vm.network_id) as { cidr: string; isolated: number } | undefined;
      // Real hosts report their own IPs (inventory sync); only simulated guests get one allocated here.
      if (simulatedHost && !nextIp && net && !net.isolated) nextIp = this.allocateIp(net.cidr);
      const simulated = this.isSimulatedTelemetry(host?.driver ?? "simulator");
      if (action !== "reboot") {
        cpu = simulated ? Number((6 + Math.random() * 18).toFixed(1)) : 0;
        mem = simulated ? Number((20 + Math.random() * 35).toFixed(1)) : 0;
      }
    } else if (action === "off" || action === "shutdown") {
      // A guest shutdown is a request; the hypervisor's power state (inventory sync) confirms it.
      nextState = simulatedHost || action === "off" ? "poweredOff" : vm.power_state;
      if (nextState === "poweredOff") {
        cpu = 0;
        mem = 0;
      }
    } else if (action === "suspend") {
      nextState = "suspended";
      cpu = 0;
    }

    const before = this.captureVm(id);
    this.db.prepare("UPDATE vms SET power_state = ?, ip_address = ?, cpu_usage_pct = ?, memory_usage_pct = ? WHERE id = ?").run(nextState, nextIp, cpu, mem, id);
    const updated = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    const task = this.recordTask(`vm.power.${action}`, "vm", id, vm.name, actor, "success", `Transitioned ${vm.power_state} -> ${nextState}`);
    this.sso.recordAudit(actor, `vm.power.${action}`, id, "success", { from: vm.power_state, to: nextState, driver: host?.driver ?? "simulator" });
    this.emit("vm.changed", { vm: updated });

    if (host && host.driver !== "simulator") {
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        `vm.power.${action}`,
        id,
        actor,
        () => {
          const adapter = this.drivers.get(host.driver);
          return action === "shutdown" || action === "reboot" ? adapter.guestPower!(host, this.toVmSpec(vm), action) : adapter.powerVm(host, this.toVmSpec(vm), action);
        },
        () => this.restoreVm(before),
      );
    }
    return updated;
  }

  /**
   * vSphere "Edit Settings" / Rename / Edit Notes: change a VM in place. Real hosts apply it through the driver and the
   * row is restored if the hypervisor refuses.
   */
  reconfigureVm(id: string, change: VmReconfigure, actor: string): VmRow {
    this.assertNotProtected(id);
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    const host = this.getHostRow(vm.host_id);
    if (change.name !== undefined) assertSafeIdentifier(change.name, "VM name");
    if (change.vcpus !== undefined && (!Number.isInteger(change.vcpus) || change.vcpus < 1 || change.vcpus > 768)) throw new Error("vcpus must be 1-768");
    if (change.memory_mb !== undefined && (!Number.isInteger(change.memory_mb) || change.memory_mb < 4 || change.memory_mb > 24 * 1024 * 1024)) throw new Error("memory_mb out of range");
    if (change.add_disk_gb !== undefined && (!Number.isInteger(change.add_disk_gb) || change.add_disk_gb < 1 || change.add_disk_gb > 62 * 1024)) throw new Error("add_disk_gb must be 1-63488");
    if (change.cdrom_iso && !/^\[[^\]\r\n]{1,80}\] [^\r\n<>]{1,400}\.iso$/i.test(change.cdrom_iso)) throw new Error('cdrom_iso must look like "[datastore] path/file.iso"');
    if (change.notes !== undefined && change.notes.length > 4096) throw new Error("notes longer than 4096 characters");
    if (host && host.driver !== "simulator" && !this.drivers.get(host.driver).reconfigureVm) throw new Error(`Editing VM settings is not supported by the ${host.driver} driver`);

    const before = this.captureVm(id);
    const sets: string[] = [];
    const vals: unknown[] = [];
    if (change.name !== undefined) (sets.push("name = ?"), vals.push(change.name));
    if (change.vcpus !== undefined) (sets.push("vcpus = ?"), vals.push(change.vcpus));
    if (change.memory_mb !== undefined) (sets.push("memory_mb = ?"), vals.push(change.memory_mb));
    if (change.add_disk_gb !== undefined) (sets.push("disk_gb = disk_gb + ?"), vals.push(change.add_disk_gb));
    if (change.notes !== undefined) (sets.push("notes = ?"), vals.push(change.notes));
    if (sets.length) this.db.prepare(`UPDATE vms SET ${sets.join(", ")} WHERE id = ?`).run(...(vals as never[]), id);
    const updated = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    const summary = Object.entries(change)
      .map(([k, v]) => `${k}=${v === null ? "eject" : String(v).slice(0, 60)}`)
      .join(", ");
    const task = this.recordTask("vm.reconfigure", "vm", id, vm.name, actor, "success", `Reconfigured: ${summary}`);
    this.sso.recordAudit(actor, "vm.reconfigure", id, "success", { change, driver: host?.driver ?? "simulator" });
    this.emit("vm.changed", { vm: updated });
    if (host && host.driver !== "simulator") {
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        "vm.reconfigure",
        id,
        actor,
        () => this.drivers.get(host.driver).reconfigureVm!(host, this.toVmSpec(vm), change),
        () => this.restoreVm(before),
      );
    }
    return updated;
  }

  /** Copy live CPU/memory figures from hypervisors that report them (vCenter quickStats). */
  async refreshLiveStats(hostId: string): Promise<number> {
    const host = this.getHostRow(hostId);
    if (!host || host.driver === "simulator") return 0;
    const adapter = this.drivers.get(host.driver);
    if (!adapter.vmQuickStats) return 0;
    const stats = await adapter.vmQuickStats(host);
    const upd = this.db.prepare("UPDATE vms SET cpu_usage_pct = ?, memory_usage_pct = ? WHERE host_id = ? AND external_id = ?");
    const selVm = this.db.prepare("SELECT id, vcpus, memory_mb FROM vms WHERE host_id = ? AND external_id = ?");
    const hostMhzRow = this.db.prepare("SELECT cpu_mhz FROM hosts WHERE id = ?").get(hostId) as { cpu_mhz: number } | undefined;
    const cpuMhz = Number(hostMhzRow?.cpu_mhz || 2400);
    let n = 0;
    for (const s of stats) {
      const changes = Number(upd.run(s.cpu_usage_pct, s.memory_usage_pct, hostId, s.external_id).changes ?? 0);
      if (changes > 0) {
        n += changes;
        const vmRow = selVm.get(hostId, s.external_id) as { id: string; vcpus: number; memory_mb: number } | undefined;
        if (vmRow) {
          const maxMhz = Math.max(0, Number(vmRow.vcpus) * cpuMhz);
          recordTelemetrySample(this.db, "vm", vmRow.id, {
            cpu_usage_pct: s.cpu_usage_pct,
            cpu_usagemhz: Number(((maxMhz * s.cpu_usage_pct) / 100).toFixed(1)),
            memory_usage_pct: s.memory_usage_pct,
            memory_active_mb: Number(((Number(vmRow.memory_mb) * s.memory_usage_pct) / 100).toFixed(1)),
          });
        }
      }
    }
    const pctx = buildParityServerContext({
      db: this.db,
      sso: this.sso,
      fleet: this,
      sdn: new SdnAndDataProtection(this.db, this, this.sso),
      drivers: this.drivers,
    });
    await syncHostHardwareStats(pctx, hostId).catch(() => undefined);
    if (n) this.liveStatsHosts.add(hostId);
    return n;
  }

  /** Hosts whose VM CPU/memory figures came from the hypervisor in this process (see refreshLiveStats). */
  private readonly liveStatsHosts = new Set<string>();

  async powerVmAsync(id: string, action: PowerAction, actor: string): Promise<VmRow & { driver_execution: DriverExecutionResult }> {
    this.assertNotProtected(id);
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    const host = this.getHostRow(vm.host_id);
    if (!host) throw new Error(`Host ${vm.host_id} not found`);

    const adapter = this.drivers.get(host.driver);
    if ((action === "shutdown" || action === "reboot") && !adapter.guestPower) throw new Error(`Guest ${action} is not supported by the ${host.driver} driver`);
    const driverRes =
      action === "shutdown" || action === "reboot" ? await adapter.guestPower!(host, this.toVmSpec(vm), action) : await adapter.powerVm(host, this.toVmSpec(vm), action);
    if (!driverRes.ok) {
      this.recordTask(`vm.power.${action}`, "vm", id, vm.name, actor, "error", this.formatDriverSummary(driverRes));
      this.sso.recordAudit(actor, `vm.power.${action}`, id, "error", { driver_execution: driverRes });
      throw new Error(driverRes.detail);
    }

    let nextState = vm.power_state;
    let nextIp = vm.ip_address;
    let cpu = vm.cpu_usage_pct;
    let mem = vm.memory_usage_pct;
    if (action === "on" || action === "reset") {
      nextState = "poweredOn";
      const net = this.db.prepare("SELECT cidr, isolated FROM networks WHERE id = ?").get(vm.network_id) as { cidr: string; isolated: number } | undefined;
      if (!nextIp && net && !net.isolated) nextIp = this.allocateIp(net.cidr);
      // Synthetic utilisation only where the host itself is simulated; live figures are not collected yet.
      const simulated = this.isSimulatedTelemetry(host?.driver ?? "simulator");
      cpu = simulated ? Number((6 + Math.random() * 18).toFixed(1)) : 0;
      mem = simulated ? Number((20 + Math.random() * 35).toFixed(1)) : 0;
    } else if (action === "off") {
      nextState = "poweredOff";
      cpu = 0;
      mem = 0;
    } else if (action === "suspend") {
      nextState = "suspended";
      cpu = 0;
    }

    this.db.prepare("UPDATE vms SET power_state = ?, ip_address = ?, cpu_usage_pct = ?, memory_usage_pct = ? WHERE id = ?").run(nextState, nextIp, cpu, mem, id);
    const updated = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    this.recordTask(`vm.power.${action}`, "vm", id, vm.name, actor, "success", this.formatDriverSummary(driverRes));
    this.sso.recordAudit(actor, `vm.power.${action}`, id, "success", {
      from: vm.power_state,
      to: nextState,
      driver: host.driver,
      driver_execution: { live_executed: driverRes.live_executed, dry_run: driverRes.dry_run, commands: driverRes.commands },
    });
    this.emit("vm.changed", { vm: updated });
    return { ...updated, driver_execution: driverRes };
  }

  cloneVm(id: string, newName: string, targetHostId: string | undefined, actor: string): VmRow {
    const src = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!src) throw new Error(`Source VM ${id} not found`);
    const hostId = targetHostId || src.host_id;
    const host = this.getHostRow(hostId);
    const srcTenant = (src as VmRow & { tenant_id?: string }).tenant_id;
    const cloned = this.createVm(
      {
        name: newName,
        host_id: hostId,
        datastore_id: src.datastore_id,
        network_id: src.network_id,
        ...(srcTenant ? { tenant_id: srcTenant } : {}),
        guest_os: src.guest_os,
        vcpus: src.vcpus,
        memory_mb: src.memory_mb,
        disk_gb: src.disk_gb,
        power_on: false,
        notes: `Cloned from ${src.name} (${src.id})`,
      },
      actor,
      { skipDriver: true },
    );
    const task = this.recordTask("vm.clone", "vm", cloned.id, cloned.name, actor, "success", `Full independent clone from ${src.name}`);
    this.sso.recordAudit(actor, "vm.clone", cloned.id, "success", { source_vm: src.id, target_host: hostId, driver: host?.driver ?? "simulator" });
    if (host && host.driver !== "simulator") {
      // A failed clone must not leave a phantom VM behind.
      const dropClone = () => {
        this.db.prepare("DELETE FROM vms WHERE id = ?").run(cloned.id);
        this.emit("vm.deleted", { id: cloned.id });
      };
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        "vm.clone",
        cloned.id,
        actor,
        () => this.drivers.get(host.driver).cloneVm(host, this.toVmSpec(src), this.toVmSpec(cloned)),
        dropClone,
      );
    }
    return cloned;
  }

  async cloneVmAsync(
    id: string,
    newName: string,
    targetHostId: string | undefined,
    actor: string,
  ): Promise<VmRow & { driver_execution: DriverExecutionResult }> {
    const src = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!src) throw new Error(`Source VM ${id} not found`);
    const hostId = targetHostId || src.host_id;
    const host = this.getHostRow(hostId);
    if (!host) throw new Error(`Target host ${hostId} not found`);
    const tenantId = this.resolveTenantId((src as VmRow & { tenant_id?: string }).tenant_id, actor);
    this.enforceTenantQuota(tenantId, {
      vcpus: src.vcpus,
      memory_mb: src.memory_mb,
      disk_gb: src.disk_gb,
      vms: 1,
    });

    const cloneId = `vm-${crypto.randomUUID().slice(0, 8)}`;
    const mac = randomVmMac();
    const targetSpec: HypervisorVmSpec = {
      ...this.toVmSpec(src),
      id: cloneId,
      name: newName,
      power_state: "poweredOff",
      mac_address: mac,
    };

    const driverRes = await this.drivers.get(host.driver).cloneVm(host, this.toVmSpec(src), targetSpec);
    if (!driverRes.ok) {
      this.recordTask("vm.clone", "vm", cloneId, newName, actor, "error", this.formatDriverSummary(driverRes));
      throw new Error(driverRes.detail);
    }

    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status, is_template, vnc_backend, notes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'poweredOff', NULL, ?, 0, 0, 'toolsOk', 0, NULL, ?, ?)
    `,
      )
      .run(
        cloneId,
        hostId,
        src.datastore_id,
        src.network_id,
        newName,
        src.guest_os,
        src.vcpus,
        src.memory_mb,
        src.disk_gb,
        mac,
        `Cloned from ${src.name} (${src.id})`,
        now,
      );
    if (tenantId) {
      try { this.db.prepare("UPDATE vms SET tenant_id = ? WHERE id = ?").run(tenantId, cloneId); } catch { /* pre-M0003 */ }
    }
    const cloned = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(cloneId) as unknown as VmRow;
    this.sso.recordAudit(actor, "vm.clone", cloned.id, "success", {
      source_vm: src.id,
      target_host: hostId,
      driver: host.driver,
      driver_execution: { live_executed: driverRes.live_executed, dry_run: driverRes.dry_run, commands: driverRes.commands },
    });
    this.emit("vm.changed", { vm: cloned });
    return { ...cloned, driver_execution: driverRes };
  }

  migrateVm(id: string, targetHostId: string, actor: string): VmRow {
    this.assertNotProtected(id);
    this.assertNotExternallyManaged(id, "migrate");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    const targetRow = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(targetHostId) as Record<string, unknown> | undefined;
    if (!targetRow) throw new Error(`Target host ${targetHostId} not found`);
    if (Number(targetRow.maintenance_mode) === 1) throw new Error(`Target host ${targetRow.name} is in maintenance mode`);
    const prevHostId = vm.host_id;
    const sourceHost = this.getHostRow(prevHostId);
    const targetHost = this.getHostRow(targetHostId)!;

    const before = this.captureVm(id);
    this.db.prepare("UPDATE vms SET host_id = ? WHERE id = ?").run(targetHostId, id);
    const updated = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    const kind = vm.power_state === "poweredOn" ? "Live vMotion" : "Cold migration";
    const task = this.recordTask("vm.migrate", "vm", id, vm.name, actor, "success", `${kind} ${prevHostId} -> ${targetHost.name}`);
    this.sso.recordAudit(actor, "vm.migrate", id, "success", {
      from_host: prevHostId,
      to_host: targetHostId,
      live: vm.power_state === "poweredOn",
      driver: sourceHost?.driver ?? targetHost.driver,
    });
    this.emit("vm.changed", { vm: updated });

    if (sourceHost && (sourceHost.driver !== "simulator" || targetHost.driver !== "simulator")) {
      const driverHost = sourceHost.driver !== "simulator" ? sourceHost : targetHost;
      this.dispatchBackgroundDriverOp(
        driverHost,
        String(task.id),
        "vm.migrate",
        id,
        actor,
        () => this.drivers.get(driverHost.driver).migrateVm(sourceHost, targetHost, this.toVmSpec(vm)),
        () => this.restoreVm(before),
      );
    }
    return updated;
  }

  async migrateVmAsync(
    id: string,
    targetHostId: string,
    actor: string,
    opts?: MigrateOptions,
  ): Promise<VmRow & { driver_execution: DriverExecutionResult }> {
    this.assertNotProtected(id);
    this.assertNotExternallyManaged(id, "migrate");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    const targetRow = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(targetHostId) as Record<string, unknown> | undefined;
    if (!targetRow) throw new Error(`Target host ${targetHostId} not found`);
    if (Number(targetRow.maintenance_mode) === 1) throw new Error(`Target host ${targetRow.name} is in maintenance mode`);
    const sourceHost = this.getHostRow(vm.host_id);
    if (!sourceHost) throw new Error(`Source host ${vm.host_id} not found`);
    const targetHost = this.getHostRow(targetHostId)!;

    const adapterKind = sourceHost.driver !== "simulator" ? sourceHost.driver : targetHost.driver;
    const driverRes = await this.drivers.get(adapterKind).migrateVm(sourceHost, targetHost, this.toVmSpec(vm), opts);
    if (!driverRes.ok) {
      this.recordTask("vm.migrate", "vm", id, vm.name, actor, "error", this.formatDriverSummary(driverRes));
      this.sso.recordAudit(actor, "vm.migrate", id, "error", { from_host: vm.host_id, to_host: targetHostId, driver_execution: driverRes });
      throw new Error(driverRes.detail);
    }

    const prevHostId = vm.host_id;
    this.db.prepare("UPDATE vms SET host_id = ? WHERE id = ?").run(targetHostId, id);
    // Drivers whose guests get a new hypervisor id on the target (Proxmox remote_migrate) report it.
    if (typeof driverRes.data?.external_id === "string") this.db.prepare("UPDATE vms SET external_id = ? WHERE id = ?").run(driverRes.data.external_id, id);
    const updated = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as unknown as VmRow;
    this.recordTask("vm.migrate", "vm", id, vm.name, actor, "success", this.formatDriverSummary(driverRes));
    this.sso.recordAudit(actor, "vm.migrate", id, "success", {
      from_host: prevHostId,
      to_host: targetHostId,
      live: vm.power_state === "poweredOn",
      driver: adapterKind,
      driver_execution: { live_executed: driverRes.live_executed, dry_run: driverRes.dry_run, commands: driverRes.commands },
    });
    this.emit("vm.changed", { vm: updated });
    return { ...updated, driver_execution: driverRes };
  }

  deleteVm(id: string, actor: string): void {
    this.assertNotProtected(id);
    this.assertNotExternallyManaged(id, "delete");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    if (vm.power_state === "poweredOn") throw new Error("Power off VM before deleting");
    const host = this.getHostRow(vm.host_id);
    const spec = this.toVmSpec(vm);

    const before = this.captureVm(id);
    this.db.prepare("DELETE FROM vms WHERE id = ?").run(id);
    const task = this.recordTask("vm.delete", "vm", id, vm.name, actor, "success", `Destroyed VM and freed ${vm.disk_gb} GB`);
    this.sso.recordAudit(actor, "vm.delete", id, "success", { name: vm.name, driver: host?.driver ?? "simulator" });
    this.emit("vm.deleted", { id });

    if (host && host.driver !== "simulator") {
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        "vm.delete",
        id,
        actor,
        () => this.drivers.get(host.driver).deleteVm(host, spec),
        () => this.restoreVm(before),
      );
    }
  }

  async deleteVmAsync(id: string, actor: string): Promise<{ deleted: string; driver_execution: DriverExecutionResult }> {
    this.assertNotProtected(id);
    this.assertNotExternallyManaged(id, "delete");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(id) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${id} not found`);
    if (vm.power_state === "poweredOn") throw new Error("Power off VM before deleting");
    const host = this.getHostRow(vm.host_id);
    if (!host) throw new Error(`Host ${vm.host_id} not found`);

    const driverRes = await this.drivers.get(host.driver).deleteVm(host, this.toVmSpec(vm));
    if (!driverRes.ok) {
      this.recordTask("vm.delete", "vm", id, vm.name, actor, "error", this.formatDriverSummary(driverRes));
      throw new Error(driverRes.detail);
    }
    this.db.prepare("DELETE FROM vms WHERE id = ?").run(id);
    this.recordTask("vm.delete", "vm", id, vm.name, actor, "success", this.formatDriverSummary(driverRes));
    this.sso.recordAudit(actor, "vm.delete", id, "success", {
      name: vm.name,
      driver: host.driver,
      driver_execution: { live_executed: driverRes.live_executed, dry_run: driverRes.dry_run, commands: driverRes.commands },
    });
    this.emit("vm.deleted", { id });
    return { deleted: id, driver_execution: driverRes };
  }

  createSnapshot(vmId: string, name: string, description: string, actor: string) {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    const host = this.getHostRow(vm.host_id);
    const before = this.captureVm(vmId);
    const current = this.db.prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1").get(vmId) as { id: string } | undefined;
    this.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
    const snapId = `snap-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO snapshots (id, vm_id, parent_id, name, description, power_state, vcpus, memory_mb, is_current, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
    `,
      )
      .run(snapId, vmId, current?.id ?? null, name, description, vm.power_state, vm.vcpus, vm.memory_mb, now);
    const snap = this.db.prepare("SELECT * FROM snapshots WHERE id = ?").get(snapId);
    const task = this.recordTask("vm.snapshot.create", "vm", vmId, vm.name, actor, "success", `Captured snapshot "${name}"`);
    this.sso.recordAudit(actor, "vm.snapshot.create", vmId, "success", { snapshot_id: snapId, name, driver: host?.driver ?? "simulator" });
    if (host && host.driver !== "simulator") {
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        "vm.snapshot.create",
        vmId,
        actor,
        async () => {
          const result = await this.drivers.get(host.driver).createSnapshot(host, this.toVmSpec(vm), name);
          if (result.ok && result.live_executed) {
            const identity = typeof result.data?.external_id === "string" ? result.data.external_id : null;
            const power = result.data?.restore_power_state === "poweredOff" ? "poweredOff" : vm.power_state;
            this.db.prepare("UPDATE snapshots SET external_id = ?, power_state = ? WHERE id = ?").run(identity, power, snapId);
          }
          return result;
        },
        () => this.restoreVm(before),
      );
    }
    return snap;
  }

  async createSnapshotAsync(vmId: string, name: string, description: string, actor: string) {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    const host = this.getHostRow(vm.host_id);
    if (!host) throw new Error(`Host ${vm.host_id} not found`);

    const driverRes = await this.drivers.get(host.driver).createSnapshot(host, this.toVmSpec(vm), name);
    if (!driverRes.ok || !driverRes.live_executed || driverRes.dry_run) {
      this.recordTask("vm.snapshot.create", "vm", vmId, vm.name, actor, "error", this.formatDriverSummary(driverRes));
      throw new Error(driverRes.detail);
    }
    const identity = typeof driverRes.data?.external_id === "string" ? driverRes.data.external_id : null;
    if ((host.driver === "hostd" || host.driver === "proxmox" || host.driver === "kvm-ssh" || host.driver === "hyperv") && !identity) {
      throw new Error("Created snapshot has no native identity.");
    }
    const power = driverRes.data?.restore_power_state === "poweredOff" ? "poweredOff" : vm.power_state;
    const snapId = `snap-${crypto.randomUUID().slice(0, 8)}`;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const current = this.db.prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1").get(vmId) as { id: string } | undefined;
      this.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
      this.db.prepare(`INSERT INTO snapshots (id, vm_id, parent_id, name, description, power_state, vcpus, memory_mb, is_current, created_at, external_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`).run(snapId, vmId, current?.id ?? null, name, description,
        power, vm.vcpus, vm.memory_mb, new Date().toISOString(), identity);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    const snap = this.db.prepare("SELECT * FROM snapshots WHERE id = ?").get(snapId) as Record<string, unknown>;
    this.recordTask("vm.snapshot.create", "vm", vmId, vm.name, actor, "success", this.formatDriverSummary(driverRes));
    this.sso.recordAudit(actor, "vm.snapshot.create", vmId, "success", { snapshot_id: snapId, name, driver: host.driver, driver_execution: driverRes });
    return { ...snap, driver_execution: driverRes };
  }

  revertSnapshot(vmId: string, snapId: string, actor: string) {
    this.assertNotProtected(vmId);
    const snap = this.db.prepare("SELECT * FROM snapshots WHERE id = ? AND vm_id = ?").get(snapId, vmId) as Record<string, unknown> | undefined;
    if (!snap) throw new Error("Snapshot not found");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow;
    const host = this.getHostRow(vm.host_id);
    const before = this.captureVm(vmId);
    this.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
    this.db.prepare("UPDATE snapshots SET is_current = 1 WHERE id = ?").run(snapId);
    this.db.prepare("UPDATE vms SET power_state = ?, vcpus = ?, memory_mb = ? WHERE id = ?").run(String(snap.power_state), Number(snap.vcpus), Number(snap.memory_mb), vmId);
    const task = this.recordTask("vm.snapshot.revert", "vm", vmId, vm.name, actor, "success", `Reverted to snapshot "${snap.name}"`);
    this.sso.recordAudit(actor, "vm.snapshot.revert", vmId, "success", { snapshot_id: snapId, driver: host?.driver ?? "simulator" });
    if (host && host.driver !== "simulator") {
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        "vm.snapshot.revert",
        vmId,
        actor,
        () => this.drivers.get(host.driver).revertSnapshot(host, this.toVmSpec(vm), String(snap.name),
          typeof snap.external_id === "string" ? snap.external_id : undefined),
        () => this.restoreVm(before),
      );
    }
    return this.getVm(vmId);
  }

  async revertSnapshotAsync(vmId: string, snapId: string, actor: string, expectedIdentity?: string) {
    this.assertNotProtected(vmId);
    const snap = this.db.prepare("SELECT * FROM snapshots WHERE id = ? AND vm_id = ?").get(snapId, vmId) as Record<string, unknown> | undefined;
    if (!snap) throw new Error("Snapshot not found");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow;
    const host = this.getHostRow(vm.host_id);
    if (!host) throw new Error(`Host ${vm.host_id} not found`);

    const identity = typeof snap.external_id === "string" ? snap.external_id : undefined;
    if (expectedIdentity !== undefined && identity !== expectedIdentity) throw new SnapshotIdentityError();
    const driverRes = await this.drivers.get(host.driver).revertSnapshot(host, this.toVmSpec(vm), String(snap.name), identity);
    if (!driverRes.ok || !driverRes.live_executed || driverRes.dry_run) {
      this.recordTask("vm.snapshot.revert", "vm", vmId, vm.name, actor, "error", this.formatDriverSummary(driverRes));
      throw new Error(driverRes.detail);
    }
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
      const changed = this.db.prepare("UPDATE snapshots SET is_current = 1 WHERE id = ? AND vm_id = ?").run(snapId, vmId);
      if (Number(changed.changes) !== 1) throw new Error("Restored snapshot no longer exists in inventory.");
      this.db.prepare("UPDATE vms SET power_state = ?, vcpus = ?, memory_mb = ? WHERE id = ?").run(String(snap.power_state), Number(snap.vcpus), Number(snap.memory_mb), vmId);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    this.recordTask("vm.snapshot.revert", "vm", vmId, vm.name, actor, "success", this.formatDriverSummary(driverRes));
    this.sso.recordAudit(actor, "vm.snapshot.revert", vmId, "success", { snapshot_id: snapId, driver: host.driver, driver_execution: driverRes });
    return { ...this.getVm(vmId)!, driver_execution: driverRes };
  }

  deleteSnapshot(vmId: string, snapId: string, actor: string) {
    this.assertNotProtected(vmId);
    const snap = this.db.prepare("SELECT * FROM snapshots WHERE id = ? AND vm_id = ?").get(snapId, vmId) as Record<string, unknown> | undefined;
    if (!snap) throw new Error("Snapshot not found");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow;
    const host = this.getHostRow(vm.host_id);
    const before = this.captureVm(vmId);
    this.db.prepare("DELETE FROM snapshots WHERE id = ?").run(snapId);
    const task = this.recordTask("vm.snapshot.delete", "vm", vmId, vm.name, actor, "success", `Consolidated snapshot "${snap.name}"`);
    this.sso.recordAudit(actor, "vm.snapshot.delete", vmId, "success", { snapshot_id: snapId, driver: host?.driver ?? "simulator" });
    if (host && host.driver !== "simulator") {
      this.dispatchBackgroundDriverOp(
        host,
        String(task.id),
        "vm.snapshot.delete",
        vmId,
        actor,
        () => this.drivers.get(host.driver).deleteSnapshot(host, this.toVmSpec(vm), String(snap.name)),
        () => this.restoreVm(before),
      );
    }
  }

  async deleteSnapshotAsync(vmId: string, snapId: string, actor: string) {
    this.assertNotProtected(vmId);
    const snap = this.db.prepare("SELECT * FROM snapshots WHERE id = ? AND vm_id = ?").get(snapId, vmId) as Record<string, unknown> | undefined;
    if (!snap) throw new Error("Snapshot not found");
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow;
    const host = this.getHostRow(vm.host_id);
    if (!host) throw new Error(`Host ${vm.host_id} not found`);

    const driverRes = await this.drivers.get(host.driver).deleteSnapshot(host, this.toVmSpec(vm), String(snap.name));
    if (!driverRes.ok) {
      this.recordTask("vm.snapshot.delete", "vm", vmId, vm.name, actor, "error", this.formatDriverSummary(driverRes));
      throw new Error(driverRes.detail);
    }
    this.db.prepare("DELETE FROM snapshots WHERE id = ?").run(snapId);
    this.recordTask("vm.snapshot.delete", "vm", vmId, vm.name, actor, "success", this.formatDriverSummary(driverRes));
    this.sso.recordAudit(actor, "vm.snapshot.delete", vmId, "success", { snapshot_id: snapId, driver: host.driver, driver_execution: driverRes });
    return { deleted: snapId, driver_execution: driverRes };
  }

  toggleHostMaintenance(hostId: string, enabled: boolean, actor: string) {
    const host = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!host) throw new Error(`Host ${hostId} not found`);
    this.db.prepare("UPDATE hosts SET maintenance_mode = ? WHERE id = ?").run(enabled ? 1 : 0, hostId);
    const updated = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId);
    this.recordTask(enabled ? "host.maintenance.enter" : "host.maintenance.exit", "host", hostId, String(host.name), actor, "success");
    this.sso.recordAudit(actor, enabled ? "host.maintenance.enter" : "host.maintenance.exit", hostId, "success");
    return updated;
  }

  registerHost(
    input: {
      cluster_id: string;
      name: string;
      address: string;
      driver: DriverKind;
      cpu_model?: string;
      cpu_cores?: number;
      memory_mb?: number;
      hypervisor_version?: string;
      tls_fingerprint?: string;
    },
    actor: string,
  ) {
    const allowedDrivers: readonly DriverKind[] = ALL_DRIVER_KINDS;
    if (!allowedDrivers.includes(input.driver)) {
      throw new Error(`Unsupported driver "${String(input.driver)}". Must be one of: ${allowedDrivers.join(", ")}`);
    }
    const safeName = assertSafeIdentifier(input.name, "host name");
    const safeAddress = assertSafeHostAddress(input.address, "host address");
    const pin = this.checkHostPin(input.tls_fingerprint, { id: null, driver: input.driver, address: safeAddress });
    const cluster = this.db.prepare("SELECT id FROM clusters WHERE id = ?").get(input.cluster_id ?? null);
    if (!cluster) throw new Error(input.cluster_id ? `Cluster ${input.cluster_id} not found` : "cluster_id is required");

    const id = `host-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, cpu_usage_pct, memory_mb, memory_used_mb, status, maintenance_mode, hypervisor_version, tls_fingerprint, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 5.0, ?, 2048, 'connected', 0, ?, ?, ?)
    `,
      )
      .run(
        id,
        input.cluster_id,
        safeName,
        safeAddress,
        input.driver,
        input.cpu_model || "Generic x86_64/ARM64 Server",
        input.cpu_cores ?? 32,
        input.memory_mb ?? 131072,
        input.hypervisor_version || `${input.driver} managed host`,
        pin,
        now,
      );
    const host = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(id);
    this.recordTask("host.register", "host", id, safeName, actor, "success", `Enrolled ${input.driver} host at ${safeAddress}`);
    this.sso.recordAudit(actor, "host.register", id, "success", { name: safeName, driver: input.driver, address: safeAddress });
    this.emit("host.registered", { host });
    return host;
  }

  private checkHostPin(
    fingerprint: string | null | undefined,
    host: { id: string | null; driver: string; address: string },
  ): string | null {
    if (!fingerprint) return null;
    if (host.driver !== "esxi-bridge") throw new Error(`tls_fingerprint is only used by esxi-bridge hosts, not ${host.driver}`);
    const pin = normalizeFingerprint(fingerprint);
    if (!pin) throw new Error("Invalid tls_fingerprint: expected a SHA-256 fingerprint (AA:BB:... 32 bytes)");
    const url = hostUrl(host.address);
    if (url?.protocol !== "https:") throw new Error(`tls_fingerprint needs an https address, not ${host.address}`);
    const other = this.pinnedHostsAt(endpointOf(url)).find((row) => row.id !== host.id && row.pin !== pin);
    if (other) {
      throw new Error(
        `Host ${other.name} already pins a different tls_fingerprint for ${endpointOf(url)}; clear that one first, then set the new one on both`,
      );
    }
    return pin;
  }

  /** Replaces the pinned certificate fingerprint after a host's certificate changed; null goes back to normal checks. */
  setHostFingerprint(hostId: string, fingerprint: string | null, actor: string) {
    const host = this.db.prepare("SELECT name, driver, address FROM hosts WHERE id = ?").get(hostId);
    if (!host) throw new Error(`Host ${hostId} not found`);
    const pin = this.checkHostPin(fingerprint, { id: hostId, driver: String(host.driver), address: String(host.address) });
    this.db.prepare("UPDATE hosts SET tls_fingerprint = ? WHERE id = ?").run(pin, hostId);
    this.sso.recordAudit(actor, "host.fingerprint", hostId, "success", { name: host.name, tls_fingerprint: pin });
    const updated = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId);
    this.emit("host.updated", { host: updated });
    return updated;
  }

  /** The inventory VM a migration request names: by id, or by exact name on the source host. Undefined: not in inventory. */
  private findMigrationSourceVm(input: { esxi_host_id: string; vm_id?: string; vm_name?: string }): VmRow | undefined {
    if (input.vm_id) {
      const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(input.vm_id) as VmRow | undefined;
      if (!vm) throw new Error(`VM ${input.vm_id} not found`);
      return vm;
    }
    if (!input.vm_name) return undefined;
    const sameName = this.db.prepare("SELECT COUNT(*) AS n FROM vms WHERE host_id = ? AND name = ?").get(input.esxi_host_id, input.vm_name) as { n: number };
    if (sameName.n > 1) throw new Error(`${sameName.n} VMs on the source host are named ${input.vm_name}; pass vm_id`);
    return this.db.prepare("SELECT * FROM vms WHERE host_id = ? AND name = ?").get(input.esxi_host_id, input.vm_name) as VmRow | undefined;
  }

  /**
   * Build a 1-click ESXi -> KVM migration plan without mutating inventory.
   */
  planEsxiToKvmMigration(input: {
    esxi_host_id: string;
    target_kvm_host_id: string;
    vm_id?: string;
    vm_name?: string;
    guest_os?: string;
    vcpus?: number;
    memory_mb?: number;
    disk_gb?: number;
    /** virt-v2v pipeline options (static IPs, virtio-win ISO, Proxmox storage/bridge/VMID); see drivers/esxi-to-kvm.ts. */
    migration?: EsxiMigrationOptions;
  }): EsxiToKvmMigrationPlan {
    const esxiHost = this.getHostRow(input.esxi_host_id);
    if (!esxiHost) throw new Error(`Source ESXi host ${input.esxi_host_id} not found`);
    const targetKvmHost = this.getHostRow(input.target_kvm_host_id);
    if (!targetKvmHost) throw new Error(`Target KVM host ${input.target_kvm_host_id} not found`);

    const sourceVm = this.findMigrationSourceVm(input);
    const vmSpec: HypervisorVmSpec = sourceVm
      ? this.toVmSpec(sourceVm)
      : {
          id: `vm-${crypto.randomUUID().slice(0, 8)}`,
          name: assertSafeIdentifier(input.vm_name || "migrated-esxi-vm", "VM name"),
          guest_os: input.guest_os || "Ubuntu 24.04 LTS (64-bit)",
          vcpus: input.vcpus ?? 4,
          memory_mb: input.memory_mb ?? 8192,
          disk_gb: input.disk_gb ?? 60,
          power_state: "poweredOff",
        };

    return this.drivers.getEsxiAdapter().planEsxiToKvmMigration(esxiHost, targetKvmHost, vmSpec, input.migration);
  }

  /**
   * Execute 1-click ESXi -> KVM workload migration (virt-v2v + qemu-img convert + virsh define + OpenSphere inventory import).
   */
  async migrateFromEsxi(
    input: {
      esxi_host_id: string;
      target_kvm_host_id: string;
      vm_id?: string;
      vm_name?: string;
      datastore_id?: string;
      network_id?: string;
      guest_os?: string;
      vcpus?: number;
      memory_mb?: number;
      disk_gb?: number;
      start_on_target?: boolean;
      dry_run?: boolean;
      migration?: EsxiMigrationOptions;
    },
    actor: string,
  ): Promise<{
    plan: EsxiToKvmMigrationPlan;
    execution?: EsxiToKvmMigrationResult;
    imported_vm?: VmRow;
    task: Record<string, unknown>;
  }> {
    const esxiHost = this.getHostRow(input.esxi_host_id);
    if (!esxiHost) throw new Error(`Source ESXi host ${input.esxi_host_id} not found`);
    const targetRow = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(input.target_kvm_host_id) as Record<string, unknown> | undefined;
    if (!targetRow) throw new Error(`Target KVM host ${input.target_kvm_host_id} not found`);
    if (Number(targetRow.maintenance_mode) === 1) throw new Error(`Target host ${targetRow.name} is in maintenance mode`);
    const targetKvmHost = this.getHostRow(input.target_kvm_host_id)!;

    const existingVm = this.findMigrationSourceVm(input);

    const vmSpec: HypervisorVmSpec = existingVm
      ? this.toVmSpec(existingVm)
      : {
          id: `vm-${crypto.randomUUID().slice(0, 8)}`,
          name: assertSafeIdentifier(input.vm_name || "migrated-esxi-vm", "VM name"),
          guest_os: input.guest_os || "Ubuntu 24.04 LTS (64-bit)",
          vcpus: input.vcpus ?? 4,
          memory_mb: input.memory_mb ?? 8192,
          disk_gb: input.disk_gb ?? 60,
          power_state: input.start_on_target ? "poweredOn" : "poweredOff",
        };

    const esxiAdapter = this.drivers.getEsxiAdapter();
    const plan = esxiAdapter.planEsxiToKvmMigration(esxiHost, targetKvmHost, vmSpec, input.migration);

    if (input.dry_run) {
      const task = this.recordTask(
        "esxi.migrate_to_kvm.plan",
        "host",
        targetKvmHost.id,
        vmSpec.name,
        actor,
        "success",
        `Generated ESXi -> KVM migration plan ${plan.plan_id} (${esxiHost.name} -> ${targetKvmHost.name})`,
      );
      this.sso.recordAudit(actor, "esxi.migrate_to_kvm.plan", plan.plan_id, "success", {
        esxi_host_id: esxiHost.id,
        target_kvm_host_id: targetKvmHost.id,
        vm_name: vmSpec.name,
      });
      return { plan, task };
    }

    const execution = await esxiAdapter.executeEsxiToKvmMigration(esxiHost, targetKvmHost, vmSpec, {
      startOnTarget: input.start_on_target,
      migration: input.migration,
    });
    if (!execution.ok) {
      const task = this.recordTask("esxi.migrate_to_kvm", "vm", vmSpec.id, vmSpec.name, actor, "error", execution.detail);
      this.sso.recordAudit(actor, "esxi.migrate_to_kvm", vmSpec.id, "error", {
        plan_id: plan.plan_id,
        detail: execution.detail,
        commands: execution.executed_commands.map((c) => ({ cmd: c.cmd, args: c.args, code: c.code })),
      });
      throw new Error(execution.detail);
    }

    let importedVm: VmRow;
    if (existingVm) {
      const nextPower = input.start_on_target ? "poweredOn" : existingVm.power_state;
      this.db
        .prepare("UPDATE vms SET host_id = ?, power_state = ?, notes = ? WHERE id = ?")
        .run(
          targetKvmHost.id,
          nextPower,
          `${existingVm.notes ? `${existingVm.notes}\n` : ""}Migrated from ESXi ${esxiHost.name} -> KVM ${targetKvmHost.name} (${plan.target_disk_path})`,
          existingVm.id,
        );
      importedVm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(existingVm.id) as unknown as VmRow;
    } else {
      const fallbackDs = (this.db.prepare("SELECT id FROM datastores ORDER BY free_gb DESC LIMIT 1").get() as { id: string } | undefined)?.id;
      const fallbackNet = (this.db.prepare("SELECT id FROM networks ORDER BY name ASC LIMIT 1").get() as { id: string } | undefined)?.id;
      const datastoreId = input.datastore_id || fallbackDs;
      const networkId = input.network_id || fallbackNet;
      if (!datastoreId || !networkId) {
        throw new Error("Cannot import migrated VM: no datastore or network available in inventory");
      }
      const now = new Date().toISOString();
      // Keep the source MAC when it is known (the pipeline preserved it on the target NIC).
      const mac = plan.vm.mac_address ?? randomVmMac();
      const powerState = input.start_on_target ? "poweredOn" : "poweredOff";
      const net = this.db.prepare("SELECT cidr, isolated FROM networks WHERE id = ?").get(networkId) as { cidr: string; isolated: number } | undefined;
      const ip = powerState === "poweredOn" && net && !net.isolated ? this.allocateIp(net.cidr) : null;

      this.db
        .prepare(
          `
        INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status, is_template, vnc_backend, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'toolsOk', 0, NULL, ?, ?)
      `,
        )
        .run(
          vmSpec.id,
          targetKvmHost.id,
          datastoreId,
          networkId,
          vmSpec.name,
          vmSpec.guest_os,
          vmSpec.vcpus,
          vmSpec.memory_mb,
          vmSpec.disk_gb,
          powerState,
          ip,
          mac,
          powerState === "poweredOn" ? 7.2 : 0,
          powerState === "poweredOn" ? 18.5 : 0,
          `Migrated from ESXi (${esxiHost.address}) -> KVM (${targetKvmHost.name}) via ${plan.plan_id}`,
          now,
        );
      importedVm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmSpec.id) as unknown as VmRow;
    }

    const task = this.recordTask("esxi.migrate_to_kvm", "vm", importedVm.id, importedVm.name, actor, "success", execution.detail);
    this.sso.recordAudit(actor, "esxi.migrate_to_kvm", importedVm.id, "success", {
      plan_id: plan.plan_id,
      esxi_host_id: esxiHost.id,
      target_kvm_host_id: targetKvmHost.id,
      target_disk_path: plan.target_disk_path,
      live_executed: execution.live_executed,
      commands: execution.executed_commands.map((c) => ({ cmd: c.cmd, args: c.args, code: c.code })),
    });
    this.emit("vm.changed", { vm: importedVm });
    return { plan, execution, imported_vm: importedVm, task };
  }

  /**
   * migrateFromEsxi as a tracked background task: validates the hosts and VM now, then returns the task id at once.
   * A virt-v2v conversion takes minutes to hours, longer than an HTTP or MCP client will hold a request open; poll the
   * task (GET /api/v1/tasks/{id}, MCP opensphere_task_status) for the outcome.
   */
  startMigrateFromEsxi(input: Parameters<FleetEngine["migrateFromEsxi"]>[0], actor: string): { task_id: string; status: "running"; vm_id: string | null; next: string } {
    if (!this.getHostRow(input.esxi_host_id)) throw new Error(`Source ESXi host ${input.esxi_host_id} not found`);
    const target = this.db.prepare("SELECT id, name, maintenance_mode FROM hosts WHERE id = ?").get(input.target_kvm_host_id) as { id: string; name: string; maintenance_mode: number } | undefined;
    if (!target) throw new Error(`Target KVM host ${input.target_kvm_host_id} not found`);
    if (Number(target.maintenance_mode) === 1) throw new Error(`Target host ${target.name} is in maintenance mode`);
    const vm = this.findMigrationSourceVm(input);
    const label = vm?.name ?? input.vm_name ?? "migrated-esxi-vm";
    const taskId = this.startBackgroundTask("esxi.migrate_to_kvm.async", "host", target.id, label, actor, async () => {
      const r = await this.migrateFromEsxi({ ...input, dry_run: false }, actor);
      return {
        ok: r.execution?.ok === true,
        detail: r.execution?.detail ?? "migration finished",
        data: { plan_id: r.plan.plan_id, imported_vm_id: r.imported_vm?.id ?? null, imported_vm_name: r.imported_vm?.name ?? null, target_host_id: target.id },
      };
    });
    return { task_id: taskId, status: "running", vm_id: vm?.id ?? null, next: "Poll the task: MCP opensphere_task_status {task_id} or GET /api/v1/tasks/{task_id}." };
  }

  /** One task row plus its structured result while it is still kept (30 min after it finishes). */
  getTaskStatus(taskId: string): Record<string, unknown> {
    const row = this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) as Record<string, unknown> | undefined;
    if (!row) throw new Error(`Task ${taskId} not found`);
    const result = this.taskResults.get(taskId);
    return { task: row, ...(result ? { result } : {}) };
  }

  /**
   * Build a genuine standards-compliant POSIX USTAR .ova archive containing:
   *   1) <vm-name>.ovf (OVF 2.0 XML envelope)
   *   2) <vm-name>-disk1.vmdk (sparse streamOptimized VMDK header + descriptor)
   *   3) <vm-name>.mf (SHA-256 manifest hashes of both .ovf and .vmdk)
   */
  exportVmOva(vmId: string, actor?: string): OvaExportResult {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    this.assertNotRealHost("OVA export", { vmId });

    const baseName = vm.name.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64) || vm.id;
    const ovfName = `${baseName}.ovf`;
    const vmdkName = `${baseName}-disk1.vmdk`;
    const mfName = `${baseName}.mf`;

    const vmdkBuf = buildMinimalStreamOptimizedVmdk(vm, vmdkName);
    const ovfXml = buildOvf2Xml(vm, vmdkName, vmdkBuf.length);
    const ovfBuf = Buffer.from(ovfXml, "utf8");

    const ovfSha256 = crypto.createHash("sha256").update(ovfBuf).digest("hex");
    const vmdkSha256 = crypto.createHash("sha256").update(vmdkBuf).digest("hex");
    const mfContent = `SHA256(${ovfName})= ${ovfSha256}\nSHA256(${vmdkName})= ${vmdkSha256}\n`;
    const mfBuf = Buffer.from(mfContent, "utf8");
    const manifestSha256 = crypto.createHash("sha256").update(mfBuf).digest("hex");

    const buffer = buildUstarTarArchive([
      { name: ovfName, content: ovfBuf },
      { name: vmdkName, content: vmdkBuf },
      { name: mfName, content: mfBuf },
    ]);
    const archiveSha256 = crypto.createHash("sha256").update(buffer).digest("hex");
    const filename = `${baseName}.ova`;

    recordOvaExportMetric();
    if (actor) {
      this.recordTask("vm.export.ova", "vm", vm.id, vm.name, actor, "success", `Exported ${filename} (${buffer.length} bytes, manifest ${manifestSha256.slice(0, 16)})`);
      this.sso.recordAudit(actor, "vm.export.ova", vm.id, "success", {
        filename,
        size_bytes: buffer.length,
        manifest_sha256: manifestSha256,
        archive_sha256: archiveSha256,
        files: [ovfName, vmdkName, mfName],
      });
    }

    return {
      filename,
      buffer,
      manifestSha256,
      archiveSha256,
      sizeBytes: buffer.length,
      files: [ovfName, vmdkName, mfName],
    };
  }

  /**
   * Keep the newest `retentionCount` (default 3) backups per VM and delete older ones
   * with task + audit trail logging.
   */
  pruneBackups(vmId?: string, retentionCount = 3, actor = "system"): BackupPruneResult {
    if (!Number.isFinite(retentionCount) || !Number.isInteger(retentionCount) || retentionCount < 0) {
      throw new Error("retention_count must be a non-negative integer");
    }
    const keep = retentionCount;
    const vmIds: string[] = vmId
      ? [vmId]
      : (this.db.prepare("SELECT DISTINCT vm_id FROM backups ORDER BY vm_id ASC").all() as Array<{ vm_id: string }>).map((r) => r.vm_id);

    const deletedIds: string[] = [];
    let freedMb = 0;
    let keptCount = 0;

    const delStmt = this.db.prepare("DELETE FROM backups WHERE id = ?");
    for (const vid of vmIds) {
      const rows = this.db
        .prepare("SELECT id, size_mb FROM backups WHERE vm_id = ? ORDER BY created_at DESC, rowid DESC")
        .all(vid) as Array<{ id: string; size_mb: number }>;
      const toKeep = rows.slice(0, keep);
      const toDelete = rows.slice(keep);
      keptCount += toKeep.length;
      for (const b of toDelete) {
        delStmt.run(b.id);
        deletedIds.push(b.id);
        freedMb += Number(b.size_mb || 0);
      }
    }

    recordBackupPruneMetric(deletedIds.length);
    const targetId = vmId || "all-vms";
    const targetName = vmId ? `VM ${vmId}` : "All VMs";
    this.recordTask(
      "backup.prune",
      "backup",
      targetId,
      targetName,
      actor,
      "success",
      `Pruned ${deletedIds.length} backup(s) (retention=${keep}, kept=${keptCount}, freed=${freedMb} MiB)`,
    );
    this.sso.recordAudit(actor, "backup.prune", targetId, "success", {
      vm_id: vmId ?? null,
      retention_count: keep,
      deleted_count: deletedIds.length,
      deleted_ids: deletedIds,
      kept_count: keptCount,
      freed_mb: freedMb,
    });

    return {
      vm_id: vmId ?? null,
      retention_count: keep,
      deleted_count: deletedIds.length,
      deleted_ids: deletedIds,
      kept_count: keptCount,
      freed_mb: freedMb,
    };
  }

  /**
   * Refuse a feature that only records metadata (no disk data) when the VM or host is real. Simulator hosts keep it for
   * tests; on real hypervisors OpenSphere must not report a backup, export or deployment that did not happen.
   */
  assertNotRealHost(feature: string, ref: { vmId?: string; hostId?: string }): void {
    const hostId = ref.hostId ?? (this.db.prepare("SELECT host_id FROM vms WHERE id = ?").get(ref.vmId ?? "") as { host_id?: string } | undefined)?.host_id;
    const host = hostId ? this.getHostRow(hostId) : null;
    if (host && host.driver !== "simulator") {
      throw new Error(`${feature} is not available for VMs on ${host.driver} hosts in this release (it would not copy any disk data)`);
    }
  }

  deployFromContentItem(itemId: string, vmName: string, hostId: string, datastoreId: string, networkId: string, actor: string): VmRow {
    const item = this.db.prepare("SELECT * FROM content_items WHERE id = ?").get(itemId) as Record<string, unknown> | undefined;
    if (!item) throw new Error(`Content Library item ${itemId} not found`);
    this.assertNotRealHost("Deploying from the content library", { hostId });
    return this.createVm(
      {
        name: vmName,
        host_id: hostId,
        datastore_id: datastoreId,
        network_id: networkId,
        guest_os: String(item.guest_os),
        vcpus: Number(item.default_vcpus),
        memory_mb: Number(item.default_memory_mb),
        disk_gb: Number(item.default_disk_gb),
        power_on: true,
        notes: `Deployed from Content Library: ${item.name}`,
      },
      actor,
    );
  }

  listTasks(limit = 50) {
    return this.db.prepare("SELECT * FROM tasks ORDER BY started_at DESC LIMIT ?").all(limit);
  }

  tickTelemetry(): void {
    // Random-walk telemetry is a simulation; never apply it to VMs on live hypervisors.
    const vms = (
      this.db
        .prepare("SELECT v.id, v.cpu_usage_pct, v.memory_usage_pct, h.driver FROM vms v JOIN hosts h ON h.id = v.host_id WHERE v.power_state = 'poweredOn'")
        .all() as Array<{ id: string; cpu_usage_pct: number; memory_usage_pct: number; driver: DriverKind }>
    ).filter((v) => this.isSimulatedTelemetry(v.driver));
    if (vms.length > 0) {
      const upd = this.db.prepare("UPDATE vms SET cpu_usage_pct = ?, memory_usage_pct = ? WHERE id = ?");
      this.db.exec("BEGIN");
      try {
        for (const v of vms) {
          const cpu = Math.max(2, Math.min(95, Number((v.cpu_usage_pct + (Math.random() - 0.5) * 4).toFixed(1))));
          const mem = Math.max(10, Math.min(96, Number((v.memory_usage_pct + (Math.random() - 0.5) * 1.5).toFixed(1))));
          upd.run(cpu, mem, v.id);
        }
        this.db.exec("COMMIT");
      } catch (err) {
        this.db.exec("ROLLBACK");
        throw err;
      }
    }
    this.emit("telemetry.tick", { powered_on: vms.length });
  }

  /**
   * True when a host's utilisation figures are synthetic: simulator hosts, or any host while live
   * drivers are disabled (every operation is then a dry run).
   */
  isSimulatedTelemetry(driver: DriverKind): boolean {
    // Only simulator hosts get synthetic figures. Real hosts show measured numbers or nothing, never invented ones.
    return driver === "simulator";
  }

  telemetrySourceForDriver(hostId: string, driver?: DriverKind): "simulated" | "unavailable" | "live" {
    if (this.isSimulatedTelemetry(driver ?? "simulator")) return "simulated";
    return this.liveStatsHosts.has(hostId) ? "live" : "unavailable";
  }

  /** Where a host's VM utilisation numbers come from, for API consumers. */
  telemetrySourceForHost(hostId: string): "simulated" | "unavailable" | "live" {
    const row = this.db.prepare("SELECT driver FROM hosts WHERE id = ?").get(hostId) as { driver?: DriverKind } | undefined;
    if (this.isSimulatedTelemetry(row?.driver ?? "simulator")) return "simulated";
    return this.liveStatsHosts.has(hostId) ? "live" : "unavailable";
  }

  private allocateIp(cidr: string): string {
    const prefix = cidr.split("/")[0].split(".").slice(0, 3).join(".");
    return `${prefix}.${100 + Math.floor(Math.random() * 140)}`;
  }
}
