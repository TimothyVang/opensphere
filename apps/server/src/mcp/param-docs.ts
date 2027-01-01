import type { McpToolDef } from "./mcp-server.js";
import { INFRA_TOOL_PARAMS } from "./param-docs-admin.js";

/** Meaning of a parameter name wherever a tool does not say otherwise. */
export const COMMON_PARAMS: Record<string, string> = {
  vm_id: "OpenSphere VM id, from opensphere_list_vms (not the VM's name).",
  host_id: "OpenSphere host id, from opensphere_inventory (not the host's name or address).",
  cluster_id: "OpenSphere cluster id, from opensphere_inventory.",
  datastore_id: "OpenSphere datastore id, from opensphere_inventory. It must be on the target host.",
  network_id: "OpenSphere network id, from opensphere_inventory. It must be on the target host.",
  snapshot_id: "Snapshot id, from opensphere_list_vm_snapshots.",
  esxi_host_id: "OpenSphere host id of the source ESXi host or vCenter, from opensphere_inventory.",
  target_kvm_host_id: "OpenSphere host id of the destination kvm-ssh, opensphere-hostd or Proxmox VE host.",
  esxi_host_ref: "vCenter reference of one ESXi host, such as 'host-12'. Needed only when the vCenter manages several ESXi hosts.",
  limit: "Maximum number of items to return.",
  vcpus: "Number of virtual CPUs.",
  memory_mb: "Memory in MiB, so 4096 is 4 GiB.",
  disk_gb: "Size of the first disk in GiB.",
  guest_os: "Guest operating system, as a plain name ('Ubuntu 24.04') or a VMware guest id ('ubuntu64Guest').",
  power_on: "Power the VM on once it exists.",
  vcenter_host_id: "OpenSphere host id of the vCenter that holds the scheduled task. Leave out for OpenSphere's own scheduler.",
  vcenter_task_ref: "vCenter's reference for the scheduled task. Supply it together with vcenter_host_id.",
};

/** Parameters whose meaning depends on the tool. */
export const TOOL_PARAMS: Record<string, Record<string, string>> = {
  ...INFRA_TOOL_PARAMS,
  opensphere_inventory: {
    detail: "'summary' (default) for counts and compact rows; 'full' for every column and all VMs, which can be large.",
  },
  opensphere_list_vms: {
    power_state: "Only VMs in this power state.",
    owner: "Only VMs owned by this person.",
    name_contains: "Only VMs whose name contains this text.",
    cursor: "Next-page cursor from the previous response. Leave out for the first page.",
    fields: "Columns to return for each VM. Leave out for a compact set; ['*'] returns all.",
  },
  opensphere_create_vm: { name: "Name of the new VM." },
  opensphere_power_vm: {
    action: "'off' and 'reset' cut power at once and can lose unsaved data. 'shutdown' and 'reboot' ask the guest OS and need its tools running.",
  },
  opensphere_reconfigure_vm: {
    name: "New name for the VM.",
    vcpus: "New number of virtual CPUs.",
    memory_mb: "New memory size in MiB.",
    add_disk_gb: "Add one thin-provisioned disk of this size in GiB.",
    cdrom_iso: "ISO to mount, as '[datastore] path/file.iso'. null ejects the current one.",
    notes: "New notes text, replacing the old.",
  },
  opensphere_clone_vm: { name: "Name of the clone." },
  opensphere_organize_vms: {
    vm_ids: "VMs to change, by id from opensphere_list_vms. Use this or a name pattern.",
    owner: "Person who owns these VMs. null returns them to the automatic rules; leave out to keep the owner.",
    group: "Group these VMs belong to. null returns them to the automatic rules; leave out to keep the group.",
  },
  opensphere_sort_rules: {
    action: "'list' shows the rules, 'add' needs kind, pattern and value, 'remove' needs rule_id.",
    kind: "Whether the rule assigns an owner or a group.",
    pattern: "Case-insensitive regular expression matched against the VM name.",
    value: "Owner or group given to matching VMs.",
    priority: "Order of the rule. The lowest matching number wins.",
    rule_id: "Rule to remove, from action 'list'.",
  },
  opensphere_dfw_evaluate: {
    src_ip: "Source IPv4 address of the packet.",
    dst_ip: "Destination IPv4 address of the packet.",
    protocol: "Protocol of the packet.",
    port: "Destination port. Not used for ICMP.",
    direction: "Direction as seen from the protected VM.",
    network_id: "Evaluate as if the packet were on this network, by id from opensphere_inventory.",
  },
  opensphere_export_nftables: { format: "'nftables' (default) for a Linux ruleset, 'ovs' for Open vSwitch flows." },
  opensphere_create_backup: { policy: "Label stored with the backup to say why it was taken." },
  opensphere_prune_backups: { retention_count: "Newest backups to keep for each VM (default 3). 0 deletes them all." },
  opensphere_plan_esxi_to_kvm_migration: {
    vm_name: "Name of the source VM exactly as the ESXi host or vCenter shows it.",
  },
  opensphere_migrate_from_esxi: {
    vm_name: "Name of the source VM exactly as the ESXi host or vCenter shows it.",
    static_ips: "Fixed addresses to keep, one for each network card, matched by MAC address.",
    hostd_images_dir: "Image folder on an opensphere-hostd target. Default /var/lib/opensphere-hostd/images.",
    staging_dir: "Working folder on the target, which needs room for the whole disk. Default /var/lib/opensphere/v2v-staging.",
    source_type: "'vcenter' (default) when the source is a vCenter, 'esxi' for a standalone ESXi host.",
    mode: "'cold' copies a powered-off VM. 'warm' copies while it runs, then needs it off for a short final sync.",
    vddk_libdir: "Folder of the VMware VDDK library on the target, for a faster copy. Needs vddk_thumbprint.",
    vddk_thumbprint: "SHA-1 certificate thumbprint of the source, colon-separated. Required with vddk_libdir.",
    disks_count: "Number of disks the VM has (default 1).",
    inject_linux_static_ips: "Write static_ips into a Linux guest's own network settings.",
    auto_shutdown: "Power off the source VM before the final sync. Otherwise power it off yourself first.",
  },
  opensphere_task_status: { task_id: "Task id returned by the tool that started the work." },
  opensphere_acquire_console_ticket: { view_only: "Let the holder watch the screen without using keyboard or mouse. The server enforces it." },
  opensphere_list_vm_media: { vm_ids: "Only these VMs, by id from opensphere_list_vms." },
  opensphere_start_replication: { target_host_id: "OpenSphere host id of the opensphere-hostd host that receives the replica." },
  opensphere_stop_replication: { mode: "Kind of replication to stop." },
  opensphere_fleet_status: { mission_id: "Mission to show in detail. Leave out to list recent missions." },
  opensphere_propose_fleet_mission: {
    action: "What the mission does on each VM. 'guest' runs the commands given in assignments.",
    vm_ids: "VMs in the mission, by id from opensphere_list_vms.",
    assignments: "For action 'guest': the command for each VM. Never include secrets.",
  },
  opensphere_list_vcenter_events: { severity: "Only events of this severity." },
  opensphere_acknowledge_alarm: {
    entity_type: "vCenter type of the object that raised the alarm, such as 'VirtualMachine' or 'HostSystem'.",
    entity_ref: "vCenter reference of that object, such as 'vm-42'.",
    alarm_ref: "vCenter reference of the alarm, such as 'alarm-7'.",
  },
  opensphere_query_performance: {
    entity_type: "Whether entity_id names a VM or a host.",
    entity_id: "OpenSphere VM or host id, matching entity_type.",
    range_minutes: "How far back to look, in minutes (default 60).",
  },
  opensphere_manage_vm_nic: {
    action: "'add' needs a network, 'update' needs nic_id and something to change, 'remove' needs nic_id.",
    nic_id: "Network card to update or remove.",
    network_external_id: "The hypervisor's own reference for the network, such as 'network-11'. Use this or network_id.",
    network_id: "OpenSphere network id, from opensphere_inventory. Use this or network_external_id.",
    type: "Model of the new network card. VMXNET3 is faster but needs VMware Tools; E1000E works without.",
    start_connected: "Connect the card whenever the VM powers on.",
    connected: "Connect or disconnect the card now.",
    mac_type: "'GENERATED' lets the hypervisor pick the MAC address, 'MANUAL' uses mac_address.",
    mac_address: "MAC address for mac_type 'MANUAL', such as '00:50:56:00:00:01'.",
  },
  opensphere_manage_vm_controller: {
    action: "'remove' needs controller_id, and no disk may be attached to the controller.",
    category: "Bus family of the controller.",
    controller_id: "Controller to remove.",
    type: "Model of the new controller. It must belong to the chosen category.",
    bus: "Bus number for the new controller, 0 to 3.",
    sharing: "Whether other VMs may share the controller's disks: on the same host (VIRTUAL) or on any host (PHYSICAL).",
  },
  opensphere_manage_vm_disk: {
    action: "'resize' grows the disk and needs capacity_gb. 'remove' detaches it from the VM.",
    disk_id: "Disk to change.",
    capacity_gb: "New size in GB. It must be larger than the current size.",
  },
  opensphere_configure_vm_options: {
    boot: "Firmware, Secure Boot, boot delay and boot order. Fields left out stay as they are.",
    tools: "VMware Tools upgrade, time sync and script settings. Fields left out stay as they are.",
  },
  opensphere_deploy_ovf_ova: {
    name: "Name of the new VM.",
    ovf_xml: "OVF descriptor as XML text. Use this or ova_base64.",
    ova_base64: "Whole .ova file in base64. Use this or ovf_xml.",
    allow_empty_disks: "Accept a descriptor whose disk files are missing and create those disks empty.",
  },
  opensphere_backup_vm_real: { policy: "Label stored with the backup to say why it was taken." },
  opensphere_restore_backup: {
    backup_id: "Backup to restore, as returned when the backup was made.",
    name: "Name of the restored VM.",
  },
  opensphere_manage_vm_device: {
    action: "'add' attaches a new device of this kind; 'remove' also needs device_key.",
    kind: "Type of device.",
    device_key: "Hypervisor's key of the device to remove.",
    bdf: "Host device to attach: the PCI address for kind 'pci', from opensphere_list_host_pci_devices, or the host's USB device name for kind 'usb_device'.",
    profile: "vGPU profile for kind 'vgpu', from opensphere_list_host_pci_devices.",
  },
  opensphere_register_vmx: {
    vmx_datastore_path: "Path of the existing file, as '[datastore] folder/vm.vmx' or '.vmtx'.",
    name: "Name to register the VM under.",
    as_template: "Register it as a template instead of a VM.",
  },
  opensphere_create_scheduled_task: {
    name: "Name of the scheduled task.",
    action: "Operation to run.",
    target_id: "OpenSphere id of the VM for the vm.* actions, or of the host for 'host.sync'. Not used by 'backups.prune'.",
    vcenter_host_id: "Create the task inside this vCenter, by OpenSphere host id. Leave out for OpenSphere's own scheduler.",
    schedule_type: "How often the task runs.",
    schedule_config: "When it runs: 'at' for a one-time task, or the interval, minute, hour and weekday fields that fit schedule_type.",
    action_config: "Settings for the operation, such as the power action or the snapshot name.",
    enabled: "Whether the task starts active.",
  },
  opensphere_run_scheduled_task: {
    task_id: "OpenSphere scheduled task id, from opensphere_list_scheduled_tasks. Leave out for a vCenter task.",
  },
  opensphere_delete_scheduled_task: {
    task_id: "OpenSphere scheduled task id, from opensphere_list_scheduled_tasks. Leave out for a vCenter task.",
  },
  opensphere_manage_vm_lease: {
    action: "'get' shows the lease, 'set' creates or extends it, 'clear' removes it.",
    ttl_minutes: "Minutes from now until the lease runs out. Used by 'set'.",
    on_expire: "What happens to the VM when the lease runs out. 'delete' is permanent.",
    snapshot_id: "Snapshot to go back to when on_expire is 'revert_snapshot', from opensphere_list_vm_snapshots.",
  },
  opensphere_manage_vm_metadata: {
    action: "Operation to run. It decides which of the other fields are needed.",
    name: "Name of the category, tag, custom field, folder or VM being created.",
    description: "Description of the category or tag being created.",
    cardinality: "Whether a VM may carry one tag of the new category (SINGLE) or several (MULTIPLE).",
    category_id: "Tag category id.",
    tag_id: "Tag id.",
    key: "Numeric key of the custom field.",
    value: "Value to store in the custom field.",
    parent_ref: "vCenter reference of the folder that will hold the new folder.",
    folder_ref: "vCenter reference of the VM folder to use.",
    hardware_version: "Virtual hardware version of the new VM.",
    version: "Virtual hardware version to upgrade to. An upgrade cannot be undone.",
    iso_datastore_path: "ISO to mount in the new VM, as '[datastore] path/file.iso'.",
    storage_policy_id: "vCenter storage policy id for the new VM.",
  },
  opensphere_proxmox_sync: { endpoint_id: "Enrolled Proxmox endpoint id. Use this or host_id." },
  opensphere_guest_exec_status: { exec_id: "Execution id returned when the guest command was started." },
  opensphere_hygiene_findings: {
    kind: "Only findings of this kind.",
    severity: "Only findings of this severity.",
  },
  opensphere_restore_backup_chain: { point_id: "Backup point to restore to. The full backup and every incremental before it are applied." },
  opensphere_isolate_vm: {
    reason: "Why the VM is being isolated. Kept in the audit log.",
    emergency_override: "Isolate a VM that is otherwise refused, such as a protected one or a domain controller. Needs a reason.",
    management_controller: "One address range and port that stay reachable. Network cards then stay connected and only the firewall isolates the VM.",
  },
  opensphere_release_vm: { reason: "Why the VM is being released. Kept in the audit log." },
  opensphere_manage_alerts: {
    action: "Operation to run. It decides which of the other fields are needed.",
    id: "Rule id for 'delete_rule'; alert id for 'acknowledge' and 'silence'.",
    name: "Name of the new rule or channel.",
    metric: "Metric the new rule watches (default 'cpu_pct').",
    entity_type: "Kind of object the rule or query is about (default 'host').",
    entity_id: "OpenSphere id of the object for 'query_tsdb'.",
    comparator: "How the metric is compared with threshold (default 'gt').",
    threshold: "Value that triggers the rule (default 90).",
    for_seconds: "How long the condition must hold before the alert fires (default 0, at once).",
    severity: "Severity of alerts from the new rule (default 'warning').",
    channel_ids: "Channels the new rule notifies, from 'list_channels'.",
    kind: "Type of the new channel (default 'webhook').",
    endpoint: "Address the new channel sends to.",
    secret: "Signing secret or key for the new channel.",
    duration_minutes: "How long 'silence' lasts, in minutes (default 60).",
    range: "Time span for 'query_tsdb' (default '1h').",
  },
  opensphere_instant_recover_vm: {
    repo_id: "Backup repository that holds the point.",
    point_id: "Backup point to recover.",
    vm_name: "Name for the recovered VM.",
  },
  opensphere_proxmox_pbs_manage: {
    operation: "Operation to run. Everything except 'enroll' and 'list_endpoints' needs endpoint_id.",
    endpoint_id: "Enrolled backup server, from 'list_endpoints'.",
    name: "Name for the server being enrolled.",
    api_url: "Address of the server being enrolled, such as 'https://pbs.example:8007'.",
    token_id: "Proxmox Backup Server API token id, such as 'user@pbs!token'.",
    secret_ref: "Environment variable on the OpenSphere server that holds the token's secret, written as 'env:PVE_NAME' or 'env:OPENSPHERE_PVE_NAME'. Never the secret itself.",
    tls_fingerprint: "SHA-256 certificate fingerprint to trust when the certificate is self-signed.",
    datastore: "Datastore on the backup server. Defaults to the one given when enrolling.",
    namespace: "Namespace in the datastore. Defaults to the one given when enrolling.",
    ns: "Short form of namespace. Wins when both are given.",
    backup_type: "What was backed up (default 'vm').",
    backup_id: "Backup group id, normally the Proxmox VMID.",
    backup_time: "Time of the snapshot in Unix seconds, from 'list_snapshots'.",
    protected: "For 'protect': true (default) keeps the snapshot from being deleted, false lifts that.",
    keep_last: "For 'prune': newest snapshots to keep (default 7).",
    keep_hourly: "For 'prune': hourly snapshots to keep.",
    keep_daily: "For 'prune': daily snapshots to keep.",
    keep_weekly: "For 'prune': weekly snapshots to keep.",
    keep_monthly: "For 'prune': monthly snapshots to keep.",
    keep_yearly: "For 'prune': yearly snapshots to keep.",
    path: "For 'catalog': folder inside the backup to list (default '/').",
    filepath: "For 'download_file': file inside the backup to download.",
  },
  opensphere_backup_gateway_session: {
    operation: "'open' needs vm_id; the others need the session_id it returned.",
    session_id: "Session returned by 'open'.",
    vendor_client: "Name of the backup product, kept in the audit log.",
    base_change_id: "Change id or backup point id of the last backup, for an incremental one. Leave out for a full backup.",
    transport: "How the disk data will be read.",
  },
};

const isSchema = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** Fill in the description of every parameter that does not carry its own. Shared schema objects are not modified. */
export function withParamDocs(tools: McpToolDef[]): McpToolDef[] {
  return tools.map((tool) => {
    const { properties } = tool.inputSchema;
    if (!isSchema(properties)) return tool;
    const own = TOOL_PARAMS[tool.name];
    return {
      ...tool,
      inputSchema: {
        ...tool.inputSchema,
        properties: Object.fromEntries(
          Object.entries(properties).map(([name, schema]) => {
            if (!isSchema(schema) || schema.description) return [name, schema];
            const description = own?.[name] ?? COMMON_PARAMS[name];
            return [name, description ? { ...schema, description } : schema];
          }),
        ),
      },
    };
  });
}
