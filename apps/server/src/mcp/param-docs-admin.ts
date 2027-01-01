/** Parameter meanings for the infrastructure tools, whose parameters are mostly specific to one tool. */
export const INFRA_TOOL_PARAMS: Record<string, Record<string, string>> = {
  opensphere_register_host: {
    name: "Display name for the host in OpenSphere.",
    address: "DNS name or IP address of the host or vCenter, as reachable from the OpenSphere server.",
    driver:
      "How OpenSphere talks to the host: hostd = OpenSphere agent on bare-metal Linux, kvm-ssh = KVM over SSH, hyperv = Hyper-V, esxi-bridge = ESXi or vCenter, proxmox = Proxmox VE, simulator = no real host.",
    cpu_model: "CPU model shown in inventory.",
    cpu_cores: "Number of CPU cores counted as capacity for placement.",
    hypervisor_version: "Hypervisor version string shown in inventory."
  },
  opensphere_terraform_plan: { workspace: "Name of the Terraform workspace to plan." },
  opensphere_terraform_apply: { plan_id: "ID returned by opensphere_terraform_plan. Only that reviewed plan is applied." },
  opensphere_browser_open: {
    url: "Page to open.",
    mode: "user = the user's own browser, separate = an isolated browser, auto = let OpenSphere choose."
  },
  opensphere_browser_observe: {
    tab_id: "Tab to read, from opensphere_browser_open.",
    text: "true also returns the visible text of the page."
  },
  opensphere_browser_act: {
    tab_id: "Tab to act in, from opensphere_browser_open.",
    action: "What to do in the page.",
    element_id: "Number of the element from the latest opensphere_browser_observe of this tab. Numbers change after navigation.",
    value: "Text for fill, or the option for select.",
    key: "Key to send for press, for example Enter.",
    observe: "true returns a fresh observation after the action."
  },
  opensphere_browser_tab: {
    tab_id: "Tab to control, from opensphere_browser_open.",
    action: "Navigate, go back or forward, reload or close the tab.",
    url: "Destination for action=navigate."
  },
  opensphere_browser_evaluate: {
    tab_id: "Tab to run the expression in, from opensphere_browser_open.",
    expression: "JavaScript expression evaluated in the page; its result is returned."
  },
  opensphere_deploy_overlay: {
    id: "Name of the overlay segment. Reusing a name updates that segment.",
    vni: "Virtual network identifier; must be unique per segment.",
    type: "Encapsulation: geneve or vxlan.",
    mtu: "MTU of the overlay in bytes. Leave room for encapsulation on the physical network.",
    underlay_dev: "Linux interface on each host that carries the tunnel traffic, for example eth0."
  },
  opensphere_remove_overlay: { id: "Name of the overlay segment to delete." },
  opensphere_apply_host_firewall: {
    action: "apply loads the current ruleset on the host, remove takes it off.",
    family: "nftables family: bridge filters traffic between VMs on a bridge, inet filters routed traffic."
  },
  opensphere_configure_ha: {
    interval_ms: "Milliseconds between heartbeats.",
    failure_timeout_ms: "Milliseconds without a heartbeat before a host counts as failed. Keep it several times interval_ms.",
    isolation_response: "What a host that lost contact with the cluster does with its VMs: poweroff stops them, leave keeps them running."
  },
  opensphere_create_zfs_pool: {
    name: "Name of the new ZFS pool.",
    devices: "Whole disks to use, for example /dev/disk/by-id/…. Their contents are destroyed.",
    layout: "stripe = full capacity without redundancy, mirror = survives a disk failure.",
    datastore: "Name of the OpenSphere datastore created on the pool.",
    force: "true creates the pool even if the disks carry an old signature. Check the disks first."
  },
  opensphere_deploy_ceph: {
    mon_host_id: "ID of the host that runs the first Ceph monitor.",
    mon_ip: "IPv4 address the monitor listens on; it must belong to that host.",
    pool: "Ceph pool to create for VM disks.",
    datastore: "Name of the OpenSphere datastore created on the pool.",
    force: "true continues past safety checks on used disks. Check the disks first."
  },
  opensphere_fence_host: {
    confirm_host_name: "Exact name of the host, typed again as confirmation. The call is refused if it does not match.",
    fence: "How to cut power: redfish or ipmi through the host's management controller, or none."
  },
  opensphere_fleet_health: { cursor: "next_cursor from the previous page. Omit for the first page." },
  opensphere_host_power: { action: "reboot restarts the physical host, shutdown powers it off." },
  opensphere_manage_esxi_service: { action: "Start, stop or restart the service, or policy to change whether it starts with the host." },
  opensphere_configure_vm_security: {
    extra_config: "Advanced VM settings as key/value pairs. Keys are validated before they are sent.",
    storage_policy_id: "ID of the vCenter storage policy to attach to the VM."
  },
  opensphere_configure_esxi_ntp_syslog: {
    ntp_servers: "NTP server names or addresses. Replaces the current list.",
    log_host: "Remote syslog target, for example tcp://logs.example.com:514.",
    log_dir: "Datastore folder for local logs, for example [datastore1] logs.",
    default_rotate: "How many rotated log files to keep."
  },
  opensphere_configure_esxi_lockdown: {
    mode: "lockdownDisabled allows direct logins, lockdownNormal leaves the console for exception users, lockdownStrict also stops the console service.",
    exception_users: "Accounts that keep direct access in lockdown mode. Replaces the current list."
  },
  opensphere_replace_esxi_certificate: {
    mode: "openca = issue the certificate from OpenSphere's own authority, custom = install the PEM you supply.",
    common_name: "Common name for an openca certificate, normally the host's DNS name.",
    sans: "Extra DNS names or IP addresses for an openca certificate.",
    certificate_pem: "PEM certificate for mode=custom.",
    ca_pem: "PEM certificate chain of the authority that signed a custom certificate."
  },
  opensphere_manage_esxi_lifecycle: {
    action: "vlcm_scan checks a cluster against its image, profile_check checks a host against its profile, profile_apply changes the host to match."
  },
  opensphere_configure_console_policy: {
    max_concurrent_per_vm: "How many console sessions may be open on one VM at once.",
    lock_guest_on_disconnect: "true locks the guest's screen when the last console session ends."
  },
  opensphere_get_host_health_and_logs: {
    key: "Log to read, from the log list returned when key is omitted.",
    start: "First line to return.",
    lines: "Number of lines to return."
  },
  opensphere_export_diagnostic_bundle: {
    include_default: "For a vCenter host bundle: true also includes vCenter's own logs.",
    tail_bytes: "How many bytes to return from the end of the VM's vmware.log."
  },
  opensphere_manage_vcenter_pools_and_rules: {
    kind: "pool = resource pool, rule = DRS affinity rule.",
    action: "create, update and delete work on both kinds; move_vm moves a VM into a pool.",
    pool_ref: "vCenter reference of the resource pool, from opensphere_list_vcenter_pools_and_rules.",
    cluster_ref: "vCenter reference of the cluster that owns the rule.",
    vm_ids: "VMs the affinity rule applies to.",
    key: "Key of the existing rule to update or delete.",
    name: "Name of the pool or rule.",
    rule_type: "affinity keeps the VMs on one host, anti-affinity keeps them on different hosts.",
    enabled: "false keeps the rule but stops enforcing it.",
    mandatory: "true makes the rule a requirement, false a preference.",
    cpu_shares: "Relative CPU priority when CPU is short.",
    cpu_reservation_mhz: "CPU guaranteed to the pool, in MHz.",
    cpu_limit_mhz: "Most CPU the pool may use, in MHz. -1 means no limit.",
    cpu_expandable: "true lets the pool borrow CPU reservation from its parent.",
    memory_shares: "Relative memory priority when memory is short.",
    memory_reservation_mb: "Memory guaranteed to the pool, in MB.",
    memory_limit_mb: "Most memory the pool may use, in MB. -1 means no limit.",
    memory_expandable: "true lets the pool borrow memory reservation from its parent."
  },
  opensphere_manage_esxi_networking: {
    action: "What to add, update or remove: a virtual switch, a port group or a VMkernel adapter.",
    name: "Name of the virtual switch or port group.",
    num_ports: "Number of ports on the virtual switch.",
    mtu: "MTU in bytes for the switch or VMkernel adapter.",
    bridge_nic_device: "Physical NIC to connect as uplink, for example vmnic1.",
    vlan_id: "VLAN of the port group: 0 = untagged, 4095 = pass all VLANs to the guest.",
    vswitch_name: "Virtual switch the port group belongs to.",
    portgroup: "Port group the VMkernel adapter connects to.",
    device: "Existing VMkernel adapter, for example vmk1.",
    dhcp: "true takes the VMkernel address from DHCP; otherwise give ip_address and subnet_mask.",
    ip_address: "Static IPv4 address for the VMkernel adapter.",
    subnet_mask: "Subnet mask for ip_address, for example 255.255.255.0.",
    distributed_virtual_port: "Distributed switch port for the VMkernel adapter, instead of a standard port group.",
    allow_promiscuous: "true lets a VM see all traffic on the switch or port group.",
    mac_changes: "true lets a guest change its effective MAC address.",
    forged_transmits: "true lets a guest send frames with a different source MAC address.",
    allow_management_disruption: "Must be true for a change that could cut the host's own management connection."
  },
  opensphere_manage_xvc_and_ft: {
    action: "relocate moves the VM inside its vCenter, cross_vcenter_relocate moves it to another one, enable and turn_off control fault tolerance.",
    target_host_id: "OpenSphere ID of the registered destination vCenter.",
    target_datastore_ref: "vCenter reference of the destination datastore.",
    target_pool_ref: "vCenter reference of the destination resource pool.",
    target_esxi_host_ref: "vCenter reference of the destination ESXi host.",
    target_folder_ref: "vCenter reference of the destination VM folder.",
    target_username: "Username for the destination vCenter.",
    target_password: "Password for the destination vCenter. Treat as secret.",
    ssl_thumbprint: "Certificate thumbprint of the destination vCenter.",
    secondary_host_ref: "vCenter reference of the ESXi host for the fault-tolerance secondary VM.",
    datastore_ref: "vCenter reference of the datastore for the secondary VM's files."
  },
  opensphere_manage_vcenter_dvs: {
    action: "What to do with the distributed switch, its port groups or its member hosts.",
    name: "Name of the distributed switch or port group.",
    dvs_ref: "vCenter reference of the distributed switch.",
    portgroup_ref: "vCenter reference of the distributed port group.",
    host_ref: "vCenter reference of the ESXi host to add, change or remove.",
    datacenter_ref: "vCenter reference of the datacenter for a new switch.",
    max_mtu: "Largest MTU the switch carries, in bytes.",
    num_ports: "Number of ports in the port group.",
    type: "earlyBinding assigns a port when a VM is connected, ephemeral when it powers on.",
    vlan_id: "VLAN of the port group. 0 or null means untagged.",
    vlan_trunk_ranges: "VLAN ranges to trunk instead of a single vlan_id.",
    uplink_names: "Names for the switch's uplink ports.",
    pnic_devices: "Physical NICs of the host to use as uplinks, for example vmnic1.",
    force: "true continues although VMs or adapters are still connected."
  },
  opensphere_manage_vcenter_rbac: {
    action: "Create, change or delete a vCenter role, or set, remove or check a permission.",
    name: "Name of the vCenter role.",
    new_name: "New name when updating a role.",
    role_id: "Numeric ID of the vCenter role.",
    privileges: "vCenter privilege IDs, for example VirtualMachine.Interact.PowerOn.",
    fail_if_used: "true refuses to delete a role that is still assigned.",
    entity_ref: "vCenter reference of the object the permission applies to.",
    entity_type: "vCenter type of that object, for example VirtualMachine or Folder.",
    principal: "User or group the permission is for, for example DOMAIN\\name.",
    is_group: "true if principal is a group.",
    propagate: "true applies the permission to child objects too.",
    opensphere_role: "OpenSphere role to map to a vCenter role.",
    vcenter_role_id: "Numeric ID of the vCenter role to map to."
  },
  opensphere_manage_linked_mode: {
    action: "Search all linked vCenters, sync their inventory, or manage replication between them.",
    partner_hostname: "DNS name of the vCenter to replicate with.",
    query: "Text to search for in object names.",
    kinds: "Object types to search. Omit for all."
  },
  opensphere_proxmox_remote_migrate: {
    target_endpoint_id: "ID of the registered remote Proxmox VE endpoint.",
    target_storage: "Storage on the target, or a source:target mapping.",
    target_bridge: "Network bridge on the target, or a source:target mapping."
  },
  opensphere_manage_rbac: {
    action: "What to list, create, delete or check: tenants, roles, role bindings, quotas or identity-provider mappings.",
    id: "ID of the record to create or change.",
    name: "Display name of the tenant or role.",
    description: "Free-text description.",
    permissions: "Permissions the role grants.",
    principal_type: "Whether principal_id is a user, a group or an API token.",
    principal_id: "ID of the user, group or token.",
    role_id: "ID of the OpenSphere role.",
    scope_type: "Level the role applies at.",
    scope_id: "ID of the object at that level. Not needed for global.",
    idp_id: "ID of the identity provider whose group is mapped.",
    external_group: "Group name as the identity provider sends it.",
    vcenter_role_id: "Numeric ID of the vCenter role to map to.",
    tenant_id: "ID of the tenant.",
    max_vcpus: "Tenant quota: total vCPUs.",
    max_memory_mb: "Tenant quota: total memory in MB.",
    max_storage_gb: "Tenant quota: total storage in GB.",
    max_vms: "Tenant quota: number of VMs."
  },
  opensphere_configure_drs: {
    action: "get_policy and history only read, set_policy changes the settings, tick runs one balancing pass now.",
    mode: "off = do nothing, recommend = only suggest moves, automated = move VMs.",
    interval_sec: "Seconds between balancing passes.",
    min_imbalance_pct: "Load difference between hosts, in percent, below which nothing is done.",
    min_improvement_pct: "Smallest improvement, in percent, that justifies a move.",
    vm_cooldown_sec: "Seconds before the same VM may be moved again.",
    max_moves_per_interval: "Most VMs moved in one pass.",
    stable_ticks: "How many passes in a row must show the imbalance before a move.",
    smoothing_alpha: "Weight of the newest load sample, 0.05 to 1. Lower reacts more slowly to spikes."
  },
  opensphere_pki_manage: {
    action: "What to do in the built-in certificate authority or its ACME configuration.",
    id: "ID of the certificate or ACME account.",
    csr_pem: "PEM certificate signing request for action=sign_csr.",
    common_name: "Common name of the certificate to issue.",
    cert_type: "Purpose of the certificate.",
    sans: "Extra DNS names or IP addresses for the certificate.",
    validity_days: "Days until the certificate expires.",
    serial_or_fingerprint: "Serial number or fingerprint of the certificate to revoke or check.",
    directory_url: "ACME directory URL of the external certificate authority.",
    email: "Contact address for the ACME account.",
    challenge_type: "How the ACME authority checks the domain: http-01 over port 80, dns-01 through a DNS record.",
    auto_renew_days: "Renew this many days before expiry."
  },
  opensphere_cluster_upgrade: {
    action: "plan prepares an upgrade without changing hosts, run executes a plan, status and list only read.",
    plan_id: "ID returned by action=plan.",
    target_version: "Version to upgrade the hosts to.",
    max_unavailable: "Most hosts allowed out of service at once. Saved with the plan; the run itself upgrades one host at a time.",
    skip_evacuate: "true leaves VMs on a host while it is upgraded instead of moving them off first. They may be interrupted."
  },
  opensphere_manage_host_profiles: {
    action: "list and check_drift only read, create stores a new profile.",
    profile_id: "ID of the host profile.",
    name: "Name for a new profile.",
    driver_scope: "Host driver the profile is meant for. Default all.",
    spec: "Desired host settings for a new profile.",
    observed: "Actual host settings to compare with the profile."
  },
  opensphere_manage_host_san: {
    operation: "Storage operation to run on the host. Parameters that do not belong to it are ignored.",
    portal: "iSCSI portal as address or address:port.",
    addr: "NVMe-oF target address.",
    port: "NVMe-oF target port.",
    transport: "NVMe-oF transport.",
    iqn: "iSCSI qualified name of the target.",
    nqn: "NVMe qualified name of the subsystem.",
    chap_username: "CHAP username the host logs in with.",
    chap_password: "CHAP password. Treat as secret.",
    mutual_chap_username: "CHAP username the target answers with.",
    mutual_chap_password: "CHAP password the target answers with. Treat as secret.",
    multipath_alias: "Readable name for the multipath device.",
    vg_name: "Name of the shared LVM volume group.",
    lock_type: "Lock manager that protects the shared volume group.",
    devices: "Block devices to put in the volume group. Existing data on them is at risk.",
    datastore: "Name of the OpenSphere datastore on the volume group."
  },
  opensphere_manage_host_network_enterprise: {
    operation: "Network operation to run on the host. Parameters that do not belong to it are ignored.",
    bridge: "Linux bridge to work on.",
    name: "Name of the bond.",
    mode: "Mode of the bond or port, depending on operation.",
    slaves: "Physical interfaces that form the bond.",
    lacp_rate: "How often LACP packets are requested from the switch.",
    xmit_hash_policy: "What decides which bond member carries a flow.",
    mtu: "MTU in bytes.",
    datapath: "linux uses the kernel bridge, ovs uses Open vSwitch.",
    ovs_bridge: "Open vSwitch bridge to work on.",
    port: "Bridge port to configure.",
    access_vlan: "VLAN for untagged traffic on the port.",
    trunks: "VLANs the port carries tagged.",
    qinq_outer_vlan: "Outer service VLAN for QinQ.",
    asn: "BGP autonomous system number of this host.",
    router_id: "BGP router ID, normally an IPv4 address of this host.",
    neighbors: "BGP peers.",
    vnis: "Overlay segments to announce through EVPN.",
    ifname: "Interface to limit, for example a VM's tap device.",
    egress_mbps: "Outgoing limit in Mbit/s.",
    ingress_mbps: "Incoming limit in Mbit/s.",
    burst_kb: "Allowed burst in KB.",
    pci_address: "PCI address of the network card, for example 0000:3b:00.0.",
    num_vfs: "Number of SR-IOV virtual functions. 0 removes them."
  },
  opensphere_manage_backup_repository: {
    operation: "list only reads, create adds a repository, verify re-checks stored data, gc deletes unreferenced data.",
    repo_id: "ID of the repository for verify and gc.",
    name: "Name for a new repository.",
    kind: "Where backups are stored.",
    endpoint: "Address of the S3 service, file server or remote host.",
    bucket_or_path: "S3 bucket, share or directory for the backups.",
    worm_mode: "S3 Object Lock mode: GOVERNANCE can be lifted with special rights, COMPLIANCE by nobody until it expires.",
    worm_retention_days: "Days a backup stays locked against deletion."
  }
};
