import type { DatabaseSync } from "node:sqlite";

export interface RuntimeMetricsSnapshot {
  driverOps: Record<string, number>;
  ovaExports: number;
  firewallCompiles: Record<"nftables" | "ovs", number>;
  backupPrunes: number;
  backupsDeleted: number;
}

const runtimeCounters: RuntimeMetricsSnapshot = {
  driverOps: {},
  ovaExports: 0,
  firewallCompiles: { nftables: 0, ovs: 0 },
  backupPrunes: 0,
  backupsDeleted: 0,
};

export function recordDriverOpMetric(
  driver: string,
  operation: string,
  outcome: "success" | "error" | "dry_run",
): void {
  const key = `${driver}|${operation}|${outcome}`;
  runtimeCounters.driverOps[key] = (runtimeCounters.driverOps[key] ?? 0) + 1;
}

export function recordOvaExportMetric(): void {
  runtimeCounters.ovaExports += 1;
}

export function recordFirewallCompileMetric(format: "nftables" | "ovs"): void {
  runtimeCounters.firewallCompiles[format] = (runtimeCounters.firewallCompiles[format] ?? 0) + 1;
}

export function recordBackupPruneMetric(deletedCount: number): void {
  runtimeCounters.backupPrunes += 1;
  runtimeCounters.backupsDeleted += Math.max(0, deletedCount);
}

export function getRuntimeMetricsSnapshot(): RuntimeMetricsSnapshot {
  return {
    driverOps: { ...runtimeCounters.driverOps },
    ovaExports: runtimeCounters.ovaExports,
    firewallCompiles: { ...runtimeCounters.firewallCompiles },
    backupPrunes: runtimeCounters.backupPrunes,
    backupsDeleted: runtimeCounters.backupsDeleted,
  };
}

export function renderPrometheusMetrics(db: DatabaseSync): string {
  const hosts = db
    .prepare("SELECT id, name, driver, status, cpu_cores, cpu_usage_pct, memory_mb, memory_used_mb, maintenance_mode FROM hosts")
    .all() as Array<Record<string, unknown>>;
  const vms = db
    .prepare("SELECT id, name, host_id, power_state, vcpus, memory_mb, cpu_usage_pct, memory_usage_pct FROM vms")
    .all() as Array<Record<string, unknown>>;
  const tasks = db.prepare("SELECT status, COUNT(*) as c FROM tasks GROUP BY status").all() as Array<{ status: string; c: number }>;
  const rules = db.prepare("SELECT id, name, action, hits FROM firewall_rules").all() as Array<Record<string, unknown>>;
  const auditCount = (db.prepare("SELECT COUNT(*) as c FROM audit_events").get() as { c: number }).c;
  const backupCount = (db.prepare("SELECT COUNT(*) as c FROM backups").get() as { c: number }).c;
  const hostsByDriver = db
    .prepare("SELECT driver, COUNT(*) as c FROM hosts GROUP BY driver")
    .all() as Array<{ driver: string; c: number }>;

  const esc = (s: unknown) => String(s ?? "").replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
  const lines: string[] = [
    "# HELP opensphere_up OpenSphere control plane health",
    "# TYPE opensphere_up gauge",
    "opensphere_up 1",
    "# HELP opensphere_host_cpu_usage_percent Hypervisor host CPU utilization percent",
    "# TYPE opensphere_host_cpu_usage_percent gauge",
  ];
  for (const h of hosts) {
    lines.push(
      `opensphere_host_cpu_usage_percent{host="${esc(h.name)}",driver="${esc(h.driver)}",status="${esc(h.status)}"} ${Number(h.cpu_usage_pct)}`,
    );
  }
  lines.push("# HELP opensphere_hosts_by_driver Registered hypervisor hosts grouped by driver");
  lines.push("# TYPE opensphere_hosts_by_driver gauge");
  for (const d of hostsByDriver) {
    lines.push(`opensphere_hosts_by_driver{driver="${esc(d.driver)}"} ${d.c}`);
  }
  lines.push("# HELP opensphere_vm_power_state Virtual machine power state (1=poweredOn, 0=off/suspended)");
  lines.push("# TYPE opensphere_vm_power_state gauge");
  for (const v of vms) {
    lines.push(`opensphere_vm_power_state{vm="${esc(v.name)}",host_id="${esc(v.host_id)}"} ${v.power_state === "poweredOn" ? 1 : 0}`);
  }
  lines.push("# HELP opensphere_vm_cpu_usage_percent Virtual machine CPU utilization percent");
  lines.push("# TYPE opensphere_vm_cpu_usage_percent gauge");
  for (const v of vms) {
    lines.push(`opensphere_vm_cpu_usage_percent{vm="${esc(v.name)}"} ${Number(v.cpu_usage_pct)}`);
  }
  lines.push("# HELP opensphere_tasks_total Control plane tasks by status");
  lines.push("# TYPE opensphere_tasks_total counter");
  for (const t of tasks) {
    lines.push(`opensphere_tasks_total{status="${esc(t.status)}"} ${t.c}`);
  }
  lines.push("# HELP opensphere_dfw_rule_hits_total Distributed Firewall rule matches");
  lines.push("# TYPE opensphere_dfw_rule_hits_total counter");
  for (const r of rules) {
    lines.push(`opensphere_dfw_rule_hits_total{rule="${esc(r.name)}",action="${esc(r.action)}"} ${Number(r.hits)}`);
  }
  lines.push("# HELP opensphere_audit_events_total Total hash-chained audit events");
  lines.push("# TYPE opensphere_audit_events_total counter");
  lines.push(`opensphere_audit_events_total ${auditCount}`);

  lines.push("# HELP opensphere_hypervisor_driver_ops_total Multi-hypervisor driver operations by driver, operation, and outcome");
  lines.push("# TYPE opensphere_hypervisor_driver_ops_total counter");
  const driverEntries = Object.entries(runtimeCounters.driverOps);
  if (driverEntries.length === 0) {
    lines.push('opensphere_hypervisor_driver_ops_total{driver="simulator",operation="idle",outcome="success"} 0');
  } else {
    for (const [key, count] of driverEntries) {
      const [driver, operation, outcome] = key.split("|");
      lines.push(
        `opensphere_hypervisor_driver_ops_total{driver="${esc(driver)}",operation="${esc(operation)}",outcome="${esc(outcome)}"} ${count}`,
      );
    }
  }

  lines.push("# HELP opensphere_ova_exports_total Total POSIX USTAR OVA archives exported");
  lines.push("# TYPE opensphere_ova_exports_total counter");
  lines.push(`opensphere_ova_exports_total ${runtimeCounters.ovaExports}`);

  lines.push("# HELP opensphere_firewall_compiles_total Total SDN firewall data-plane compilations by format");
  lines.push("# TYPE opensphere_firewall_compiles_total counter");
  lines.push(`opensphere_firewall_compiles_total{format="nftables"} ${runtimeCounters.firewallCompiles.nftables}`);
  lines.push(`opensphere_firewall_compiles_total{format="ovs"} ${runtimeCounters.firewallCompiles.ovs}`);

  lines.push("# HELP opensphere_backup_prunes_total Total backup retention prune runs");
  lines.push("# TYPE opensphere_backup_prunes_total counter");
  lines.push(`opensphere_backup_prunes_total ${runtimeCounters.backupPrunes}`);

  lines.push("# HELP opensphere_backups_pruned_deleted_total Total backups removed by retention pruning");
  lines.push("# TYPE opensphere_backups_pruned_deleted_total counter");
  lines.push(`opensphere_backups_pruned_deleted_total ${runtimeCounters.backupsDeleted}`);

  lines.push("# HELP opensphere_backups_stored Current stored VM backup points");
  lines.push("# TYPE opensphere_backups_stored gauge");
  lines.push(`opensphere_backups_stored ${backupCount}`);

  // Expanded SPEC-14 enterprise Prometheus gauges (RAM, disk/net I/O, datastores, alerts, hygiene, cert expiry)
  const hostIo = db.prepare("SELECT name, driver, memory_mb, memory_used_mb, COALESCE(disk_kbps, 0) AS disk_kbps, COALESCE(net_kbps, 0) AS net_kbps FROM hosts").all() as Array<Record<string, unknown>>;
  lines.push("# HELP opensphere_host_memory_usage_percent Host memory usage percent");
  lines.push("# TYPE opensphere_host_memory_usage_percent gauge");
  for (const h of hostIo) {
    const pct = Number(h.memory_mb) > 0 ? Number(((Number(h.memory_used_mb) / Number(h.memory_mb)) * 100).toFixed(2)) : 0;
    lines.push(`opensphere_host_memory_usage_percent{host="${esc(String(h.name))}",driver="${esc(String(h.driver))}"} ${pct}`);
  }
  lines.push("# HELP opensphere_host_disk_kbps Host storage throughput KB/s");
  lines.push("# TYPE opensphere_host_disk_kbps gauge");
  for (const h of hostIo) lines.push(`opensphere_host_disk_kbps{host="${esc(String(h.name))}"} ${Number(h.disk_kbps)}`);
  lines.push("# HELP opensphere_host_net_kbps Host network throughput KB/s");
  lines.push("# TYPE opensphere_host_net_kbps gauge");
  for (const h of hostIo) lines.push(`opensphere_host_net_kbps{host="${esc(String(h.name))}"} ${Number(h.net_kbps)}`);

  const dss = db.prepare("SELECT name, capacity_gb, free_gb FROM datastores").all() as Array<{ name: string; capacity_gb: number; free_gb: number }>;
  lines.push("# HELP opensphere_datastore_free_gb Free capacity per datastore in GiB");
  lines.push("# TYPE opensphere_datastore_free_gb gauge");
  for (const d of dss) lines.push(`opensphere_datastore_free_gb{datastore="${esc(d.name)}"} ${Number(d.free_gb)}`);

  try {
    const firingAlerts = Number((db.prepare("SELECT COUNT(*) AS n FROM alert_instances WHERE state = 'firing'").get() as { n: number }).n);
    lines.push("# HELP opensphere_alerts_firing Active firing native alerts");
    lines.push("# TYPE opensphere_alerts_firing gauge");
    lines.push(`opensphere_alerts_firing ${firingAlerts}`);
  } catch { /* pre-M0003 */ }
  try {
    const openHygiene = Number((db.prepare("SELECT COUNT(*) AS n FROM hygiene_findings WHERE resolved_at IS NULL").get() as { n: number }).n);
    lines.push("# HELP opensphere_hygiene_findings_open Unresolved day-2 hygiene findings");
    lines.push("# TYPE opensphere_hygiene_findings_open gauge");
    lines.push(`opensphere_hygiene_findings_open ${openHygiene}`);
  } catch { /* pre-M0001 */ }
  const earliestCert = db.prepare("SELECT MIN(not_after) AS earliest FROM certificates WHERE revoked = 0").get() as { earliest: string | null } | undefined;
  const certDays = earliestCert?.earliest ? Number(((Date.parse(earliestCert.earliest) - Date.now()) / 86400_000).toFixed(1)) : -1;
  lines.push("# HELP opensphere_cert_earliest_expiry_days Days until earliest active OpenCA certificate expires");
  lines.push("# TYPE opensphere_cert_earliest_expiry_days gauge");
  lines.push(`opensphere_cert_earliest_expiry_days ${certDays}`);

  return lines.join("\n") + "\n";
}

export function buildOpenApiSpec(issuer: string): Record<string, unknown> {
  return {
    // OpenAPI 3.2 (3.2.1 is a no-change patch); $self pins the document's base URI.
    openapi: "3.2.0",
    $self: `${issuer}/api/v1/openapi.json`,
    info: {
      title: "OpenSphere Virtualization, SDN, Console & SSO API",
      version: "3.0.0",
      license: { name: "MIT" },
      description:
        "Clean-room open-source multi-hypervisor control plane with OpenCA PKI, WebAuthn Passkeys, External OIDC Federation, KVM/Hyper-V/ESXi migration drivers, OpenSDN nftables/OVS compiler, POSIX USTAR OVA exports, and compressed RFB 3.8 HTML5 console.",
    },
    servers: [{ url: issuer }],
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
      },
    },
    security: [{ bearerAuth: [] }],
    paths: {
      "/.well-known/openid-configuration": { get: { summary: "OIDC 1.0 Discovery Document", security: [] } },
      "/.well-known/jwks.json": { get: { summary: "RS256 JSON Web Key Set (supports key rotation)", security: [] } },
      "/.well-known/agent.json": { get: { summary: "AI-Native MCP Agent Card", security: [] } },
      "/oauth2/authorize": { post: { summary: "OAuth 2.0 Authorization Code + PKCE S256", security: [] } },
      "/oauth2/token": { post: { summary: "OAuth 2.0 Token Exchange (authorization_code / client_credentials)", security: [] } },
      "/oauth2/revoke": { post: { summary: "RFC 7009 Token Revocation" } },
      "/oauth2/userinfo": { get: { summary: "OIDC UserInfo Endpoint" } },
      "/oauth2/federation/{idpId}/start": { get: { summary: "Start outbound External OIDC Federation flow", security: [] } },
      "/oauth2/federation/{idpId}/callback": { get: { summary: "Complete External OIDC Federation callback and JIT provision user", security: [] } },
      "/mcp": { post: { summary: "AI-Native MCP JSON-RPC 2.0 Server endpoint" } },
      "/metrics": { get: { summary: "Prometheus metrics exposition endpoint", security: [] } },
      "/api/v1/inventory": { get: { summary: "Complete Datacenter/Cluster/Host/VM/Storage/Network inventory" } },
      "/api/v1/datastores": { get: { summary: "List datastores with optional host, type, and accessibility filters" } },
      "/api/v1/networks": { get: { summary: "List virtual networks and portgroups with optional host and type filters" } },
      "/api/v1/hosts": { post: { summary: "Register new multi-hypervisor host (simulator, hostd, kvm-ssh, hyperv, esxi-bridge, proxmox)" } },
      "/api/v1/hosts/{id}/probe": { post: { summary: "Live probe hypervisor host connectivity via adapter" } },
      "/api/v1/hosts/{id}/sync": { post: { summary: "Sync host inventory, datastores, networks, and templates from hypervisor" } },
      "/api/v1/hosts/{id}/storage-network/sync": { post: { summary: "Sync real datastores and networks from vCenter host" } },
      "/api/v1/hosts/{id}/datastores/{datastore}/files": {
        get: { summary: "Browse files and folders in a vCenter datastore" },
        delete: { summary: "Delete a file from a vCenter datastore" },
      },
      "/api/v1/hosts/{id}/datastores/{datastore}/download": { get: { summary: "Download binary file from a vCenter datastore" } },
      "/api/v1/hosts/{id}/datastores/{datastore}/upload": { put: { summary: "Upload binary file to a vCenter datastore" } },
      "/api/v1/hosts/{id}/maintenance": { post: { summary: "Enter or exit host maintenance mode" } },
      "/api/v1/hosts/{id}/esxi/nodes": { get: { summary: "List ESXi HostSystem nodes managed under vCenter host" } },
      "/api/v1/hosts/{id}/esxi/power": { post: { summary: "Reboot or shut down ESXi HostSystem node with host-name confirmation" } },
      "/api/v1/hosts/{id}/esxi/services": { get: { summary: "List ESXi HostServiceSystem daemons and startup policies" } },
      "/api/v1/hosts/{id}/esxi/services/{serviceKey}": { post: { summary: "Start, stop, restart, or set startup policy on an ESXi service" } },
      "/api/v1/hosts/{id}/esxi/firewall": { get: { summary: "List ESXi HostFirewallSystem rulesets and IP allowlists" } },
      "/api/v1/hosts/{id}/esxi/firewall/{rulesetKey}": { patch: { summary: "Enable, disable, or update IP allowlist on an ESXi firewall ruleset" } },
      "/api/v1/hosts/{id}/relocate-targets": { get: { summary: "List candidate ESXi hosts and datastores for vCenter relocate" } },
      "/api/v1/hosts/{id}/failover-ha": { post: { summary: "Trigger OpenHA automatic failover for failed host" } },
      "/api/v1/hosts/{id}/recover": { post: { summary: "Recover host back into cluster" } },
      "/api/v1/hosts/{id}/migrate-from-esxi": { post: { summary: "Plan or execute 1-click ESXi to KVM workload migration" } },
      "/api/v1/clusters/{id}/drs": { get: { summary: "Analyze cluster imbalance & OpenDRS recommendations" } },
      "/api/v1/clusters/{id}/drs/rebalance": { post: { summary: "Execute OpenDRS live vMotion rebalance" } },
      "/api/v1/resource-pools": { get: { summary: "List resource pools" }, post: { summary: "Create resource pool" } },
      "/api/v1/affinity-rules": { get: { summary: "List VM affinity / anti-affinity rules" }, post: { summary: "Create affinity rule" } },
      "/api/v1/vms": { get: { summary: "List VMs" }, post: { summary: "Provision VM (executes configured hypervisor driver)" } },
      "/api/v1/vms/{id}": {
        get: { summary: "Get VM details" },
        patch: { summary: "Reconfigure VM settings, disks, ISO mount, or notes" },
        delete: { summary: "Delete powered-off VM" },
      },
      "/api/v1/vms/{id}/power": { post: { summary: "Power on, off, reset, suspend, shutdown, or reboot VM" } },
      "/api/v1/vms/{id}/clone": { post: { summary: "Full independent VM clone (works on standalone hosts too)" } },
      "/api/v1/vms/{id}/migrate": { post: { summary: "Live vMotion / virsh / Hyper-V compute migration" } },
      "/api/v1/vms/{id}/storage-migrate": { post: { summary: "Storage vMotion datastore migration" } },
      "/api/v1/vms/{id}/relocate": { post: { summary: "Relocate VM across vCenter ESXi hosts, datastores, or resource pools" } },
      "/api/v1/vms/{id}/mark-template": { post: { summary: "Mark powered-off VM as a template" } },
      "/api/v1/vms/{id}/mark-vm": { post: { summary: "Convert VM template back into a regular VM" } },
      "/api/v1/vms/{id}/clone-template": { post: { summary: "Clone VM into a new VM template" } },
      "/api/v1/vms/{id}/deploy-template": { post: { summary: "Deploy a new VM from a VM template" } },
      "/api/v1/vms/{id}/hardware": { get: { summary: "Inspect VM NICs, storage controllers, disks, boot firmware, and VMware Tools options" } },
      "/api/v1/vms/{id}/hardware/nics": { post: { summary: "Add Ethernet NIC to VM" } },
      "/api/v1/vms/{id}/hardware/nics/{nicId}": {
        patch: { summary: "Update VM Ethernet NIC network or connection state" },
        delete: { summary: "Remove Ethernet NIC from VM" },
      },
      "/api/v1/vms/{id}/hardware/controllers": { post: { summary: "Add SCSI, SATA, or NVMe controller to VM" } },
      "/api/v1/vms/{id}/hardware/controllers/{category}/{controllerId}": { delete: { summary: "Remove storage controller from VM" } },
      "/api/v1/vms/{id}/hardware/disks/{diskId}": {
        patch: { summary: "Grow VM virtual disk capacity" },
        delete: { summary: "Remove virtual disk from VM" },
      },
      "/api/v1/vms/{id}/options": { patch: { summary: "Configure VM boot firmware, Secure Boot, boot order, and VMware Tools options" } },
      "/api/v1/vms/{id}/snapshots": {
        get: { summary: "List VM snapshot tree and consolidation status" },
        post: { summary: "Create VM snapshot with optional memory and quiesce flags" },
        delete: { summary: "Delete all snapshots on a VM with optional disk consolidation" },
      },
      "/api/v1/vms/{id}/snapshots/consolidate": { post: { summary: "Consolidate redundant redo-log virtual disks on a VM" } },
      "/api/v1/vms/{id}/snapshots/{snapshotId}": { delete: { summary: "Delete a VM snapshot or snapshot subtree" } },
      "/api/v1/vms/{id}/snapshots/{snapshotId}/revert": { post: { summary: "Revert VM to a snapshot" } },
      "/api/v1/vms/{id}/ovf": { get: { summary: "Export DMTF OVF XML descriptor" } },
      "/api/v1/vms/{id}/ova": { get: { summary: "Download genuine POSIX USTAR .ova archive (.ovf + .vmdk + .mf)" } },
      "/api/v1/ovf/import": { post: { summary: "Import DMTF OVF XML into Content Library" } },
      "/api/v1/ova/deploy": { post: { summary: "Deploy OVF descriptor or POSIX USTAR OVA archive onto target host" } },
      "/api/v1/content-library/sync": { post: { summary: "Sync vCenter Content Libraries and items" } },
      "/api/v1/content-library/deploy": { post: { summary: "Deploy OVF or VM-template item from Content Library" } },
      "/api/v1/monitoring/events": { get: { summary: "Query vCenter EventManager and control-plane events" } },
      "/api/v1/monitoring/vcenter-tasks": { get: { summary: "List recent vCenter TaskManager tasks" } },
      "/api/v1/monitoring/alarms": { get: { summary: "List triggered vCenter alarms across hosts, clusters, and VMs" } },
      "/api/v1/monitoring/alarms/acknowledge": { post: { summary: "Acknowledge a triggered vCenter alarm" } },
      "/api/v1/monitoring/performance": { get: { summary: "Query VM or host CPU, memory, disk, and network time-series counters" } },
      "/api/v1/monitoring/hosts/{id}/sync-stats": { post: { summary: "Sync ESXi HostSystem hardware profile and quickStats utilization" } },
      "/api/v1/vms/{id}/console-ticket": { post: { summary: "Acquire single-use RFB 3.8 HTML5 console ticket (ZRLE/Zlib/Raw)" } },
      "/api/v1/backups": { get: { summary: "List VM backups" }, post: { summary: "Create SHA-256 verified VM backup" } },
      "/api/v1/backups/prune": { post: { summary: "Prune older VM backups beyond retention count" } },
      "/api/v1/backups/{id}/restore": { post: { summary: "Restore VM from backup point" } },
      "/api/v1/firewall/rules": { get: { summary: "List OpenSDN Distributed Firewall rules" }, post: { summary: "Create DFW microsegmentation rule" } },
      "/api/v1/firewall/evaluate": { post: { summary: "Evaluate L3/L4 packet against DFW policy" } },
      "/api/v1/firewall/export/nftables": { get: { summary: "Compile atomic Linux nftables Distributed Firewall ruleset" } },
      "/api/v1/firewall/export/ovs": { get: { summary: "Compile Open vSwitch ovs-ofctl flow ruleset" } },
      "/api/v1/drivers": { get: { summary: "List pluggable hypervisor driver capabilities" } },
      "/api/v1/pki/ca.pem": { get: { summary: "Download OpenCA X.509v3 Root CA certificate PEM", security: [] } },
      "/api/v1/pki/crl": { get: { summary: "Fetch OpenCA Certificate Revocation List (JSON)" } },
      "/api/v1/pki/verify": { post: { summary: "Verify a leaf certificate against the OpenCA Root CA" } },
      "/api/v1/vms/{id}/devices": { get: { summary: "List VM virtual hardware devices" }, post: { summary: "Add a VM virtual hardware device" } },
      "/api/v1/vms/{id}/devices/{kind}/{deviceKey}": {
        delete: { summary: "Remove a VM virtual hardware device" },
      },
      "/api/v1/hosts/{id}/pci-devices": { get: { summary: "List host PCI passthrough devices" } },
      "/api/v1/hosts/{id}/storage-policies": { get: { summary: "List vCenter storage policies" } },
      "/api/v1/vms/{id}/security-config": { patch: { summary: "Configure VM security metadata" } },
      "/api/v1/vms/{id}/unregister": { post: { summary: "Unregister a VM while keeping its datastore files" } },
      "/api/v1/hosts/{id}/register-vmx": { post: { summary: "Register a VM or template from its VMX or VMTX file" } },
      "/api/v1/hosts/{id}/esxi/config": { get: { summary: "Inspect ESXi host configuration" } },
      "/api/v1/hosts/{id}/esxi/ntp": { patch: { summary: "Configure ESXi NTP servers" } },
      "/api/v1/hosts/{id}/esxi/syslog": { patch: { summary: "Configure ESXi remote syslog" } },
      "/api/v1/hosts/{id}/esxi/lockdown": { post: { summary: "Configure ESXi lockdown mode and exception users" } },
      "/api/v1/hosts/{id}/esxi/certificate": { post: { summary: "Generate a CSR or install an ESXi TLS certificate" } },
      "/api/v1/hosts/{id}/esxi/lifecycle": { post: { summary: "Check or apply ESXi host profile and lifecycle state" } },
      "/api/v1/scheduled-tasks": { get: { summary: "List scheduled tasks" }, post: { summary: "Create a scheduled task" } },
      "/api/v1/scheduled-tasks/{id}": { patch: { summary: "Update a scheduled task" }, delete: { summary: "Delete a scheduled task" } },
      "/api/v1/scheduled-tasks/{id}/run": { post: { summary: "Run a scheduled task immediately" } },
      "/api/v1/scheduled-tasks/sync-vcenter": { post: { summary: "Synchronize scheduled tasks from vCenter" } },
      "/api/v1/vms/{id}/vmrc-link": { get: { summary: "Generate a VMRC connection URI and ticket" } },
      "/api/v1/console/policy": { get: { summary: "Get console access policy" }, patch: { summary: "Update console access policy" } },
      "/api/v1/pki/certificates": { get: { summary: "List OpenCA X.509 certificates" }, post: { summary: "Issue Root-CA signed X.509v3 certificate" } },
      "/api/v1/pki/certificates/{id}/chain.pem": { get: { summary: "Download leaf + OpenCA Root CA certificate chain PEM" } },
      "/api/v1/sso/keys/rotate": { post: { summary: "Rotate OIDC RS256 signing keypair while keeping prior public key in JWKS" } },
      "/api/v1/auth/webauthn/challenge": { post: { summary: "Create single-use WebAuthn registration or authentication challenge" } },
      "/api/v1/auth/webauthn/register": { post: { summary: "Register FIDO2 / WebAuthn Passkey credential" } },
      "/api/v1/auth/webauthn/authenticate": { post: { summary: "Verify WebAuthn ECDSA/RS256 assertion and issue OIDC tokens", security: [] } },
      "/api/v1/audit": { get: { summary: "Query hash-chained audit trail & integrity status" } },
      "/api/vcenter/vm": { get: { summary: "vSphere vAPI REST compatibility shim" } },
      "/api/v1/hosts/{id}/metadata-catalog": {
        get: { summary: "List host metadata categories, tags, custom fields, and folders" },
        post: { summary: "Manage host metadata catalog and folders" },
      },
      "/api/v1/vms/{id}/metadata": {
        get: { summary: "Get VM tags, custom attributes, folder, and hardware version" },
        post: { summary: "Manage VM tags, custom attributes, and folder placement" },
      },
      "/api/v1/vms/wizard": { post: { summary: "Provision a VM through the New VM Wizard" } },
      "/api/v1/vms/{id}/upgrade-hardware": { post: { summary: "Upgrade VM virtual hardware version" } },
      "/api/v1/hosts/{id}/esxi/health": { get: { summary: "Read ESXi hardware sensor and health status" } },
      "/api/v1/hosts/{id}/esxi/logs": { get: { summary: "List or read ESXi host log files" } },
      "/api/v1/hosts/{id}/esxi/support-bundle": { post: { summary: "Generate an ESXi support bundle" } },
      "/api/v1/vms/{id}/logs/vmware": { get: { summary: "Read the bounded tail of a VM vmware.log" } },
      "/api/v1/hosts/{id}/vcenter-resource-pools": {
        get: { summary: "List vCenter resource pools" },
        post: { summary: "Manage vCenter resource pools" },
      },
      "/api/v1/hosts/{id}/vcenter-drs-rules": {
        get: { summary: "List vCenter DRS affinity rules" },
        post: { summary: "Manage vCenter DRS affinity rules" },
      },
      "/api/v1/hosts/{id}/esxi/networking": {
        get: { summary: "List ESXi virtual switches, portgroups, and adapters" },
        post: { summary: "Manage ESXi virtual switches, portgroups, and VMkernel adapters" },
      },
      "/api/v1/vms/{id}/cross-vcenter-relocate": { post: { summary: "Relocate a VM across vCenter instances" } },
      "/api/v1/vms/{id}/fault-tolerance": {
        get: { summary: "Read VM Fault Tolerance state and compatibility" },
        post: { summary: "Enable or turn off VM Fault Tolerance" },
      },
      "/api/v1/hosts/{id}/vcenter-dvs": {
        get: { summary: "List vCenter Distributed Virtual Switches and DVPortgroups" },
        post: { summary: "Manage vCenter Distributed Virtual Switches, DVPortgroups, and host membership" },
      },
      "/api/v1/hosts/{id}/vcenter-rbac": {
        get: { summary: "List vCenter AuthorizationManager roles, permissions, and OpenSphere role mappings" },
        post: { summary: "Manage vCenter roles, entity permissions, privilege checks, and OpenSphere role mappings" },
      },
      "/api/v1/vcenter/linked-mode/topology": {
        get: { summary: "Inspect Enhanced Linked Mode multi-vCenter topology and SSO replication status" },
      },
      "/api/v1/vcenter/linked-mode/actions": {
        post: { summary: "Run federated cross-vCenter search, sync all linked nodes, or manage replication agreements" },
      },
      "/api/v1/ha/leader": { get: { summary: "Inspect control-plane active-passive HA leader election lease" } },
      "/api/v1/admin/db/backup": { post: { summary: "Create hot SQLite control-plane backup file" } },
      "/api/v1/tasks/{id}/cancel": { post: { summary: "Cancel a running or queued background task" } },
      "/api/v1/tasks/{id}/retry": { post: { summary: "Retry a failed or cancelled background task" } },
      "/api/v1/tenants": { get: { summary: "List multi-tenant isolation boundaries & quotas" }, post: { summary: "Create tenant" } },
      "/api/v1/rbac/roles": { get: { summary: "List built-in and custom RBAC roles" }, post: { summary: "Create custom RBAC role" } },
      "/api/v1/rbac/bindings": { get: { summary: "List object-scoped RBAC bindings" }, post: { summary: "Assign object-scoped RBAC binding" } },
      "/scim/v2/Users": { get: { summary: "SCIM 2.0 user listing" }, post: { summary: "SCIM 2.0 user provisioning" } },
      "/api/v1/metrics/query": { get: { summary: "Query embedded TSDB historical metrics & rollups" } },
      "/api/v1/alerts/rules": { get: { summary: "List native alert rules" }, post: { summary: "Create native alert rule" } },
      "/api/v1/alerts/instances": { get: { summary: "List active and historical alerts" } },
      "/api/v1/alerts/channels": { get: { summary: "List notification webhook channels" }, post: { summary: "Create webhook channel" } },
      "/api/v1/pki/crl.pem": { get: { summary: "Download RFC 5280 PEM Certificate Revocation List" } },
      "/api/v1/pki/crl.der": { get: { summary: "Download RFC 5280 DER Certificate Revocation List" } },
      "/api/v1/pki/ocsp": { get: { summary: "Check certificate revocation status via OCSP responder" } },
      "/api/v1/pki/trust-bundle.pem": { get: { summary: "Download multi-CA trust bundle PEM" } },
      "/api/v1/pki/tls/reload": { post: { summary: "Zero-downtime TLS certificate hot-reload" } },
      "/api/v1/clusters/{id}/upgrades": { get: { summary: "List rolling cluster upgrade plans" }, post: { summary: "Run rolling cluster upgrade with canary auto-halt" } },
      "/api/v1/host-profiles": { get: { summary: "List declarative cross-hypervisor Host Profiles" }, post: { summary: "Create Host Profile" } },
      "/api/v1/hosts/{id}/storage/multipath": { get: { summary: "Inspect DM-Multipath ALUA block SAN paths" } },
      "/api/v1/clusters/{id}/dfw/ovs": { post: { summary: "Push atomic OVS OpenFlow Distributed Firewall bundle" } },
      "/api/v1/backup-repositories": { get: { summary: "List off-host WORM/deduplicated backup repositories" }, post: { summary: "Create backup repository" } },
      "/api/v1/backup-policies": { get: { summary: "List GFS backup policies" }, post: { summary: "Create backup policy" } },
      "/api/v1/backup-gateway/sessions": { post: { summary: "Open third-party backup vendor gateway CBT session" } },
      "/api/v1/proxmox/pbs/endpoints": { get: { summary: "List enrolled Proxmox Backup Server endpoints" }, post: { summary: "Enroll PBS :8007 endpoint" } },
      "/api/v1/support/fleet-bundle": { post: { summary: "Export secret-redacted full-fleet diagnostic support bundle" } },
      "/api/v1/hosts/{id}/certify-hcl": { post: { summary: "Run host HCL conformance certification harness" } },
    },
  };
}
