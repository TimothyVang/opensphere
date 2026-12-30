#!/usr/bin/env node
/**
 * OpenSphere CLI v3.0 (govc-inspired clean-room CLI, MIT License).
 * Usage:
 *   OPENSPHERE_URL=http://127.0.0.1:8443 OPENSPHERE_TOKEN=... tsx packages/cli/src/opensphere.ts <command>
 */
import fs from "node:fs";

const baseUrl = (process.env.OPENSPHERE_URL || "http://127.0.0.1:8443").replace(/\/$/, "");
const token = process.env.OPENSPHERE_TOKEN || "";

async function api(method: string, path: string, body?: unknown) {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const txt = await res.text();
  if (!res.ok) {
    console.error(`HTTP ${res.status}: ${txt}`);
    process.exit(1);
  }
  try {
    return JSON.parse(txt);
  } catch {
    return txt;
  }
}

async function apiBytes(path: string): Promise<Buffer> {
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}${path}`, { headers });
  if (!res.ok) {
    console.error(`HTTP ${res.status}: ${await res.text()}`);
    process.exit(1);
  }
  return Buffer.from(await res.arrayBuffer());
}

const [, , cmd, ...args] = process.argv;

if (!cmd || cmd === "--help" || cmd === "-h") {
  console.log(`OpenSphere CLI v3.0 (MIT)
Commands:
  login <user> <pass>                                 Authenticate and print Bearer JWT
  agent-token <client_id> <secret>                    Mint OAuth 2.0 client_credentials token for AI agents
  inventory                                           Show Datacenter / Cluster / Host / VM summary
  vms                                                 List virtual machines
  power <vm_id> <on|off|reset|suspend|shutdown|reboot> Change VM power state
  clone <vm_id> <new_name> [host_id]                  Full clone VM
  migrate <vm_id> <target_host_id>                    Live vMotion migrate VM
  storage-migrate <vm_id> <datastore_id>              Storage vMotion datastore migration
  enroll-host <cluster_id> <name> <address> <driver>  Register simulator|hostd|kvm-ssh|hyperv|esxi-bridge|proxmox host
  migrate-esxi <esxi_host_id> <kvm_host_id> [vm_name] Plan/execute ESXi -> KVM workload migration
  drs <cluster_id> [--apply]                          Analyze or rebalance cluster via OpenDRS
  ha-failover <host_id>                               Trigger OpenHA automatic failover
  ovf-export <vm_id>                                  Export DMTF OVF XML
  ova-export <vm_id> [out.ova]                        Download POSIX USTAR .ova archive (.ovf + .vmdk + .mf)
  export-nftables                                     Compile atomic Linux nftables Distributed Firewall ruleset
  export-ovs                                          Compile Open vSwitch ovs-ofctl flow ruleset
  backup <vm_id>                                      Create SHA-256 verified VM backup
  prune-backups [retention_count] [vm_id]             Prune older VM backups beyond retention count
  datastores [host_id]                                List datastores
  networks [host_id]                                  List virtual networks and portgroups
  ds-ls <host_id> <datastore> [folder]                Browse files in a vCenter datastore
  snapshots <vm_id>                                   List VM snapshot tree and consolidation status
  consolidate <vm_id>                                 Consolidate VM redo-log disks
  events [host_id]                                    List vCenter and control-plane monitoring events
  alarms [host_id]                                    List triggered vCenter alarms
  perf <vm|host> <id>                                 Query VM or host performance metrics
  sync-library [host_id]                              Sync vCenter Content Libraries
  vm-hardware <vm_id>                                 Inspect VM NICs, controllers, disks, boot, and Tools
  vm-devices <vm_id>                                 List VM virtual hardware devices
  unregister-vm <vm_id>                              Unregister VM and keep its datastore files
  register-vmx <host_id> <vmx_path>                  Register VM or template from datastore file
  esxi-config <host_id>                              Inspect ESXi host configuration
  schedules                                          List scheduled tasks
  vmrc <vm_id>                                       Generate VMRC connection URI and ticket
  esxi-services <host_id>                             List ESXi HostServiceSystem daemons
  esxi-firewall <host_id>                             List ESXi HostFirewallSystem rulesets
  ca-pem                                              Print OpenCA X.509v3 Root CA certificate PEM
  crl                                                 Fetch OpenCA Certificate Revocation List (JSON)
  rotate-keys                                         Rotate OIDC RS256 signing keypair
  metadata-catalog <host_id> [action-json]             Read or manage vCenter metadata catalog
  esxi-support-bundle <host_id> [payload-json]         Generate an ESXi support bundle
  vm-metadata <vm_id> [action-json]                  Read or update VM tags, attributes, and folder
  vm-wizard <payload-json>                           Provision a VM through the New VM Wizard
  vm-upgrade-hw <vm_id> [vmx-19|vmx-20|vmx-21]       Upgrade virtual hardware version
  esxi-health <host_id> [esxi_host_ref]               Read ESXi hardware health
  esxi-logs <host_id> [key] [start] [lines]            List or read ESXi host logs
  vm-log <vm_id> [tail_bytes]                          Read bounded VM vmware.log tail
  vc-pools <host_id> [action-json]                     List or manage vCenter resource pools
  vc-drs-rules <host_id> [action-json]                 List or manage vCenter DRS rules
  esxi-net <host_id> [action-json] [esxi_host_ref]     List or manage ESXi networking
  vm-xvc-relocate <vm_id> <payload-json>               Relocate VM across vCenters
  vm-ft <vm_id> [action-json]                          Read or manage VM Fault Tolerance
  audit                                               Verify SHA-256 audit hash chain
  certify-host <host_id>                              Run bare-metal HCL conformance certification harness
  fleet-bundle [out.json]                             Export secret-redacted full-fleet support bundle
  mcp-tools                                           List AI-native MCP tools available to your role`);
  process.exit(0);
}

switch (cmd) {
  case "login": {
    const r = await api("POST", "/api/v1/auth/login", { username: args[0], password: args[1] });
    console.log(JSON.stringify(r, null, 2));
    break;
  }
  case "agent-token": {
    const r = await api("POST", "/oauth2/token", {
      grant_type: "client_credentials",
      client_id: args[0],
      client_secret: args[1],
      scope: "opensphere:api",
    });
    console.log(JSON.stringify(r, null, 2));
    break;
  }
  case "inventory":
    console.log(JSON.stringify(await api("GET", "/api/v1/inventory"), null, 2));
    break;
  case "vms":
    console.log(JSON.stringify(await api("GET", "/api/v1/vms"), null, 2));
    break;
  case "power":
    console.log(JSON.stringify(await api("POST", `/api/v1/vms/${args[0]}/power`, { action: args[1] }), null, 2));
    break;
  case "clone":
    console.log(JSON.stringify(await api("POST", `/api/v1/vms/${args[0]}/clone`, { name: args[1], host_id: args[2] }), null, 2));
    break;
  case "migrate":
    console.log(JSON.stringify(await api("POST", `/api/v1/vms/${args[0]}/migrate`, { host_id: args[1] }), null, 2));
    break;
  case "enroll-host":
    console.log(
      JSON.stringify(
        await api("POST", "/api/v1/hosts", {
          cluster_id: args[0],
          name: args[1],
          address: args[2],
          driver: args[3] || "simulator",
        }),
        null,
        2,
      ),
    );
    break;
  case "migrate-esxi":
    console.log(
      JSON.stringify(
        await api("POST", `/api/v1/hosts/${args[0]}/migrate-from-esxi`, {
          esxi_host_id: args[0],
          target_kvm_host_id: args[1],
          vm_name: args[2],
          dry_run: args.includes("--dry-run"),
        }),
        null,
        2,
      ),
    );
    break;
  case "drs":
    if (args.includes("--apply")) {
      console.log(JSON.stringify(await api("POST", `/api/v1/clusters/${args[0]}/drs/rebalance`, {}), null, 2));
    } else {
      console.log(JSON.stringify(await api("GET", `/api/v1/clusters/${args[0]}/drs`), null, 2));
    }
    break;
  case "ha-failover":
    console.log(JSON.stringify(await api("POST", `/api/v1/hosts/${args[0]}/failover-ha`, {}), null, 2));
    break;
  case "ovf-export":
    console.log(await api("GET", `/api/v1/vms/${args[0]}/ovf`));
    break;
  case "ova-export": {
    const buf = await apiBytes(`/api/v1/vms/${args[0]}/ova`);
    const out = args[1] || `${args[0]}.ova`;
    fs.writeFileSync(out, buf);
    console.log(JSON.stringify({ saved: out, bytes: buf.length }, null, 2));
    break;
  }
  case "export-nftables": {
    const res = (await api("GET", "/api/v1/firewall/export/nftables")) as { ruleset?: string };
    console.log(res.ruleset ?? JSON.stringify(res, null, 2));
    break;
  }
  case "export-ovs": {
    const res = (await api("GET", "/api/v1/firewall/export/ovs")) as { script?: string };
    console.log(res.script ?? JSON.stringify(res, null, 2));
    break;
  }
  case "prune-backups":
    console.log(
      JSON.stringify(
        await api("POST", "/api/v1/backups/prune", {
          retention_count: Number(args[0] || 3),
          vm_id: args[1],
        }),
        null,
        2,
      ),
    );
    break;
  case "ca-pem":
    console.log(await api("GET", "/api/v1/pki/ca.pem"));
    break;
  case "crl":
    console.log(JSON.stringify(await api("GET", "/api/v1/pki/crl"), null, 2));
    break;
  case "rotate-keys":
    console.log(JSON.stringify(await api("POST", "/api/v1/sso/keys/rotate", {}), null, 2));
    break;
  case "audit":
    console.log(JSON.stringify(await api("GET", "/api/v1/audit"), null, 2));
    break;
  case "mcp-tools":
    console.log(JSON.stringify(await api("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }), null, 2));
    break;
  case "datastores": {
    const q = args[0] ? `?host_id=${encodeURIComponent(args[0])}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/datastores${q}`), null, 2));
    break;
  }
  case "networks": {
    const q = args[0] ? `?host_id=${encodeURIComponent(args[0])}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/networks${q}`), null, 2));
    break;
  }
  case "ds-ls": {
    const q = args[2] ? `?folder=${encodeURIComponent(args[2])}` : "";
    console.log(
      JSON.stringify(
        await api("GET", `/api/v1/hosts/${encodeURIComponent(args[0])}/datastores/${encodeURIComponent(args[1])}/files${q}`),
        null,
        2,
      ),
    );
    break;
  }
  case "snapshots": {
    const q = args.includes("--sync") ? "?sync=true" : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/vms/${encodeURIComponent(args[0])}/snapshots${q}`), null, 2));
    break;
  }
  case "consolidate":
    console.log(JSON.stringify(await api("POST", `/api/v1/vms/${encodeURIComponent(args[0])}/snapshots/consolidate`, {}), null, 2));
    break;
  case "events": {
    const q = args[0] ? `?host_id=${encodeURIComponent(args[0])}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/monitoring/events${q}`), null, 2));
    break;
  }
  case "alarms": {
    const q = args[0] ? `?host_id=${encodeURIComponent(args[0])}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/monitoring/alarms${q}`), null, 2));
    break;
  }
  case "perf":
    console.log(
      JSON.stringify(
        await api(
          "GET",
          `/api/v1/monitoring/performance?entity_type=${encodeURIComponent(args[0])}&entity_id=${encodeURIComponent(args[1])}`,
        ),
        null,
        2,
      ),
    );
    break;
  case "sync-library":
    console.log(JSON.stringify(await api("POST", "/api/v1/content-library/sync", args[0] ? { host_id: args[0] } : {}), null, 2));
    break;
  case "vm-hardware":
    console.log(JSON.stringify(await api("GET", `/api/v1/vms/${encodeURIComponent(args[0])}/hardware`), null, 2));
    break;
  case "vm-devices":
    console.log(JSON.stringify(await api("GET", `/api/v1/vms/${encodeURIComponent(args[0])}/devices`), null, 2));
    break;
  case "unregister-vm":
    console.log(JSON.stringify(await api("POST", `/api/v1/vms/${encodeURIComponent(args[0])}/unregister`, {}), null, 2));
    break;
  case "register-vmx":
    console.log(
      JSON.stringify(
        await api("POST", `/api/v1/hosts/${encodeURIComponent(args[0])}/register-vmx`, { vmx_datastore_path: args[1] }),
        null,
        2,
      ),
    );
    break;
  case "esxi-config":
    console.log(JSON.stringify(await api("GET", `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/config`), null, 2));
    break;
  case "schedules":
    console.log(JSON.stringify(await api("GET", "/api/v1/scheduled-tasks"), null, 2));
    break;
  case "vmrc":
    console.log(JSON.stringify(await api("GET", `/api/v1/vms/${encodeURIComponent(args[0])}/vmrc-link`), null, 2));
    break;
  case "esxi-services":
    console.log(JSON.stringify(await api("GET", `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/services`), null, 2));
    break;
  case "esxi-firewall":
    console.log(JSON.stringify(await api("GET", `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/firewall`), null, 2));
    break;
  case "storage-migrate":
    console.log(
      JSON.stringify(await api("POST", `/api/v1/vms/${encodeURIComponent(args[0])}/storage-migrate`, { datastore_id: args[1] }), null, 2),
    );
    break;
  case "backup":
    console.log(JSON.stringify(await api("POST", "/api/v1/backups", { vm_id: args[0], policy: args[1] || "on-demand" }), null, 2));
    break;
  case "metadata-catalog": {
    const path = `/api/v1/hosts/${encodeURIComponent(args[0])}/metadata-catalog`;
    const result = args[1] ? await api("POST", path, JSON.parse(args[1])) : await api("GET", path);
    console.log(JSON.stringify(result, null, 2));
    break;
  }
  case "esxi-support-bundle":
    console.log(JSON.stringify(await api("POST", `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/support-bundle`, args[1] ? JSON.parse(args[1]) : {}), null, 2));
    break;
  case "vm-metadata": {
    const path = `/api/v1/vms/${encodeURIComponent(args[0])}/metadata`;
    const result = args[1] ? await api("POST", path, JSON.parse(args[1])) : await api("GET", path);
    console.log(JSON.stringify(result, null, 2));
    break;
  }
  case "vm-wizard":
    console.log(JSON.stringify(await api("POST", "/api/v1/vms/wizard", JSON.parse(args[0])), null, 2));
    break;
  case "vm-upgrade-hw":
    console.log(
      JSON.stringify(
        await api("POST", `/api/v1/vms/${encodeURIComponent(args[0])}/upgrade-hardware`, args[1] ? { version: args[1] } : {}),
        null,
        2,
      ),
    );
    break;
  case "esxi-health": {
    const query = args[1] ? `?esxi_host_ref=${encodeURIComponent(args[1])}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/health${query}`), null, 2));
    break;
  }
  case "esxi-logs": {
    const query = new URLSearchParams();
    if (args[1]) query.set("key", args[1]);
    if (args[2]) query.set("start", args[2]);
    if (args[3]) query.set("lines", args[3]);
    if (args[4]) query.set("esxi_host_ref", args[4]);
    const suffix = query.size ? `?${query}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/logs${suffix}`), null, 2));
    break;
  }
  case "vm-log": {
    const query = args[1] ? `?tail_bytes=${encodeURIComponent(args[1])}` : "";
    console.log(JSON.stringify(await api("GET", `/api/v1/vms/${encodeURIComponent(args[0])}/logs/vmware${query}`), null, 2));
    break;
  }
  case "vc-pools": {
    const path = `/api/v1/hosts/${encodeURIComponent(args[0])}/vcenter-resource-pools`;
    const result = args[1] ? await api("POST", path, JSON.parse(args[1])) : await api("GET", path);
    console.log(JSON.stringify(result, null, 2));
    break;
  }
  case "vc-drs-rules": {
    const path = `/api/v1/hosts/${encodeURIComponent(args[0])}/vcenter-drs-rules`;
    const result = args[1] ? await api("POST", path, JSON.parse(args[1])) : await api("GET", path);
    console.log(JSON.stringify(result, null, 2));
    break;
  }
  case "esxi-net": {
    const path = `/api/v1/hosts/${encodeURIComponent(args[0])}/esxi/networking`;
    const query = !args[1] && args[2] ? `?esxi_host_ref=${encodeURIComponent(args[2])}` : "";
    const target = `${path}${query}`;
    const result = args[1]
      ? await api("POST", path, JSON.parse(args[1]))
      : await api("GET", target);
    console.log(JSON.stringify(result, null, 2));
    break;
  }
  case "vm-xvc-relocate":
    console.log(
      JSON.stringify(
        await api("POST", `/api/v1/vms/${encodeURIComponent(args[0])}/cross-vcenter-relocate`, JSON.parse(args[1])),
        null,
        2,
      ),
    );
    break;
  case "vm-ft": {
    const path = `/api/v1/vms/${encodeURIComponent(args[0])}/fault-tolerance`;
    const result = args[1] ? await api("POST", path, JSON.parse(args[1])) : await api("GET", path);
    console.log(JSON.stringify(result, null, 2));
    break;
  }
  case "certify-host":
    console.log(JSON.stringify(await api("POST", `/api/v1/hosts/${encodeURIComponent(args[0])}/certify-hcl`, {}), null, 2));
    break;
  case "fleet-bundle": {
    const bundle = await api("POST", "/api/v1/support/fleet-bundle", {});
    if (args[0]) {
      fs.writeFileSync(args[0], JSON.stringify(bundle, null, 2));
      console.log(`Wrote redacted fleet support bundle to ${args[0]}`);
    } else {
      console.log(JSON.stringify(bundle, null, 2));
    }
    break;
  }
  default:
    console.error(`Unknown command: ${cmd}`);
    process.exit(1);
}
