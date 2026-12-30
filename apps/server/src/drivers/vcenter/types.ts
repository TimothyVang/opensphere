import type { DriverExecutionResult, HypervisorHost, HypervisorVmSpec } from "../index.js";

export type { DriverExecutionResult, HypervisorHost, HypervisorVmSpec };

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export type VcenterRestCall = (method: string, path: string, body?: unknown) => Promise<Response>;

export interface VcenterServiceContent {
  sessionManager: string;
  propertyCollector: string;
  rootFolder: string;
  viewManager: string;
  taskManager: string;
  eventManager: string;
  perfManager: string;
  fileManager: string;
  ovfManager: string;
  customizationSpecManager: string;
  hostProfileManager?: string;
  customFieldsManager?: string;
  diagnosticManager?: string;
  authorizationManager?: string;
  instanceUuid?: string;
  aboutName?: string;
  aboutVersion?: string;
  apiType?: "VirtualCenter" | "HostAgent" | string;
  apiVersion?: string;
}

export interface ParsedSoapObject {
  type: string;
  ref: string;
  props: Map<string, string>;
  text(name: string): string | null;
  num(name: string): number | null;
  bool(name: string): boolean | null;
}

export interface VcenterSoapSession {
  readonly host: HypervisorHost;
  readonly baseUrl: string;
  readonly cookie: string;
  readonly serviceContent: VcenterServiceContent;
  call(bodyXml: string, timeoutMs?: number): Promise<string>;
  waitTask(taskId: string, timeoutMs?: number): Promise<{ taskId: string; resultXml: string }>;
  retrieveProps(type: string, refs: string[], paths: string[]): Promise<ParsedSoapObject[]>;
  createContainerView(
    type: string,
    containerRef?: string,
  ): Promise<{ viewRef: string; refs: string[]; destroy: () => Promise<void> }>;
  fetchWithCookie(pathOrUrl: string, init?: RequestInit & { timeoutMs?: number }): Promise<Response>;
  resolveNfcUrl(rawUrl: string): string;
}

export interface RemoteDatastoreInfo {
  external_id: string;
  name: string;
  ds_type: string;
  capacity_gb: number;
  free_gb: number;
  mount_path: string;
  accessible: boolean;
}

export interface RemoteNetworkInfo {
  external_id: string;
  name: string;
  network_type: "STANDARD_PORTGROUP" | "DISTRIBUTED_PORTGROUP" | "OPAQUE_NETWORK";
  switch_name: string;
  vlan_id: number;
  backing_vm_external_ids?: string[];
}

export interface DatastoreBrowseEntry {
  name: string;
  path: string;
  folder: string;
  is_folder: boolean;
  size_bytes: number | null;
  modified: string | null;
  file_type: string;
}

export interface DatastoreBrowseResult {
  datastore: string;
  folder: string;
  entries: DatastoreBrowseEntry[];
}

export interface DatastoreTransferResult {
  datastore: string;
  path: string;
  size_bytes: number;
  sha256: string;
  content_type: string;
  bytes?: Buffer;
}

export interface VmPlacementBinding {
  vm_external_id: string;
  datastore_external_id: string | null;
  datastore_name: string | null;
  network_external_id: string | null;
  network_name: string | null;
  is_template?: boolean;
  consolidation_needed?: boolean;
}

export interface RemoteSnapshotNode {
  external_id: string;
  parent_external_id: string | null;
  name: string;
  description: string;
  created_at: string;
  power_state: "poweredOn" | "poweredOff" | "suspended";
  quiesced: boolean;
  include_memory: boolean;
  is_current: boolean;
}

export interface RemoteVmSnapshotTree {
  vm_external_id: string;
  current_snapshot_external_id: string | null;
  consolidation_needed: boolean;
  snapshots: RemoteSnapshotNode[];
}

export interface SnapshotCreateOptions {
  description?: string;
  memory?: boolean;
  quiesce?: boolean;
}

export interface SnapshotDeleteOptions {
  remove_children?: boolean;
}

export interface RemoteVcenterTask {
  key: string;
  description_id: string;
  entity_name: string;
  entity_ref: string;
  state: "running" | "queued" | "success" | "error";
  progress: number | null;
  start_time: string | null;
  complete_time: string | null;
  initiator: string | null;
  error_message: string | null;
}

export interface RemoteVcenterEvent {
  key: string;
  event_type: string;
  severity: "info" | "warning" | "error" | "user";
  created_time: string;
  user_name: string;
  vm_name: string | null;
  host_name: string | null;
  message: string;
}

export interface RemoteTriggeredAlarm {
  key: string;
  alarm_ref: string;
  alarm_name: string;
  alarm_description: string;
  entity_type: string;
  entity_ref: string;
  entity_name: string;
  status: "yellow" | "red" | "green" | "gray";
  triggered_time: string;
  acknowledged: boolean;
  acknowledged_by: string | null;
}

export interface PerfMetricSeries {
  metric_id: string;
  group: string;
  name: string;
  unit: string;
  rollup: string;
  timestamps: string[];
  values: number[];
}

export interface EntityPerfResult {
  entity_type: "vm" | "host";
  entity_id: string;
  entity_external_id: string;
  interval_sec: number;
  source: "vcenter_perf_manager" | "vstats" | "live_ring_buffer";
  series: PerfMetricSeries[];
}

export interface RemoteHostHardwareStats {
  external_id: string;
  name: string;
  cpu_model: string;
  cpu_cores: number;
  cpu_mhz: number;
  cpu_usage_pct: number;
  memory_mb: number;
  memory_used_mb: number;
  connection_state: string;
  in_maintenance_mode: boolean;
  version: string;
  vendor: string;
  model: string;
}

export interface TemplateDeploySpec {
  name: string;
  datastore_external_id?: string;
  network_external_id?: string;
  host_external_id?: string;
  power_on?: boolean;
  guest_hostname?: string;
  notes?: string;
}

export interface RemoteLibraryInfo {
  id: string;
  name: string;
  type: string;
  description: string;
}

export interface RemoteLibraryItem {
  external_id: string;
  library_id: string;
  library_name: string;
  name: string;
  item_type: "ovf" | "ova" | "iso" | "template";
  size_mb: number;
  description: string;
  created_at: string;
}

export interface LibraryDeploySpec {
  item_external_id: string;
  item_type: "ovf" | "ova" | "template";
  name: string;
  datastore_external_id?: string;
  network_external_id?: string;
  host_external_id?: string;
  folder_external_id?: string;
  resource_pool_external_id?: string;
  power_on?: boolean;
}

export interface VmNicDetail {
  nic_id: string;
  label: string;
  type: string;
  mac_type: string;
  mac_address: string;
  network_id: string;
  network_name: string;
  start_connected: boolean;
  connected: boolean;
  upt_compatibility_enabled: boolean;
}

export interface VmControllerDetail {
  controller_id: string;
  category: "scsi" | "sata" | "nvme";
  label: string;
  type: string;
  bus_number: number;
  sharing?: string;
}

export interface VmDiskDetail {
  disk_id: string;
  label: string;
  capacity_bytes: number;
  capacity_gb: number;
  vmdk_file: string | null;
  controller_type: string | null;
  bus: number | null;
  unit: number | null;
}

export interface VmBootOptions {
  firmware: "bios" | "efi";
  efi_legacy_boot: boolean;
  secure_boot: boolean;
  delay_ms: number;
  retry: boolean;
  retry_delay_ms: number;
  enter_setup_mode: boolean;
  boot_order: string[];
}

export interface VmToolsOptions {
  tools_status: string;
  tools_version: string | null;
  upgrade_policy: "manual" | "upgradeAtPowerCycle";
  sync_time_with_host: boolean;
  before_guest_shutdown: boolean;
  after_power_on: boolean;
  after_resume: boolean;
  before_guest_standby: boolean;
}

export interface VmHardwareAndOptions {
  vm_external_id: string;
  nics: VmNicDetail[];
  controllers: VmControllerDetail[];
  disks: VmDiskDetail[];
  boot: VmBootOptions;
  tools: VmToolsOptions;
}

export interface EsxiHostNodeInfo {
  external_id: string;
  name: string;
  connection_state: string;
  power_state: string;
  in_maintenance_mode: boolean;
  vendor: string;
  model: string;
  cpu_model: string;
  cpu_cores: number;
  cpu_mhz: number;
  cpu_usage_pct: number;
  memory_mb: number;
  memory_used_mb: number;
  version: string;
}

export interface EsxiHostServiceInfo {
  host_external_id: string;
  key: string;
  label: string;
  running: boolean;
  policy: "on" | "off" | "automatic";
}

export interface EsxiFirewallPortRule {
  port: number;
  end_port: number | null;
  protocol: string;
  direction: string;
}

export interface EsxiFirewallRulesetInfo {
  host_external_id: string;
  key: string;
  label: string;
  enabled: boolean;
  allowed_all: boolean;
  allowed_ips: string[];
  ports: EsxiFirewallPortRule[];
}

export interface NfcExportedDisk {
  file_id: string;
  filename: string;
  vmdk_bytes: Buffer;
  capacity_bytes: number;
}

export interface NfcExportResult {
  vm_external_id: string;
  ovf_xml: string;
  disks: NfcExportedDisk[];
}

export interface NfcImportDiskInput {
  filename: string;
  bytes: Buffer;
}

export interface NfcImportSpec {
  name: string;
  ovf_xml: string;
  disks: NfcImportDiskInput[];
  datastore_external_id?: string;
  network_external_id?: string;
  host_external_id?: string;
  power_on?: boolean;
  allow_empty_disks?: boolean;
}

export interface VcenterRelocateSpec {
  target_host_external_id?: string;
  target_datastore_external_id?: string;
  target_pool_external_id?: string;
  target_folder_external_id?: string;
}
