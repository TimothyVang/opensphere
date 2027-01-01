import crypto from "node:crypto";
/**
 * AI-Native MCP (Model Context Protocol) JSON-RPC 2.0 Server + Agent Card (MIT).
 * Allows AI agents (Claude, Antigravity, omp, Codex, LangGraph, Hermes) to
 * automate OpenSphere safely using OAuth 2.0 client_credentials or scoped API tokens,
 * RBAC enforcement, validated dry_run plans, and hash-chained audit logging.
 *
 * Transport concerns (HTTP status codes, Origin checks, MCP-Protocol-Version header)
 * live in index.ts; this module is the transport-independent JSON-RPC dispatcher.
 * The A2A endpoint (a2a/a2a-server.ts) reuses callTool so both protocols share
 * RBAC, argument validation, and dry_run behaviour.
 */
import type { AuthPrincipal, Role, SsoService } from "../sso/oidc.js";
import { hasRole } from "../sso/oidc.js";
import { CONSOLE_PERMISSIONS, CONSOLE_VIEW_PERMISSIONS, vmAccess } from "../sso/rbac.js";
import { visibleTaskStatus } from "../virtualization/guest-exec.js";
import type { FleetEngine, PowerAction, VmRow } from "../virtualization/engine.js";
import type { ClusterScheduler } from "../virtualization/scheduler.js";
import type { SdnAndDataProtection } from "../virtualization/sdn.js";
import type { ConsoleTicketBroker } from "../console/ticket-broker.js";
import type { PkiService } from "../sso/pki.js";
import type { ServiceSupervisor } from "../supervisor/vmon.js";
import type { HostServices } from "../virtualization/host-services.js";
import { ALL_DRIVER_KINDS, listDriverCapabilities, type DriverKind } from "../drivers/index.js";
import { ROOT_CONTEXT, SpanKind, SpanStatusCode, metrics, propagation, trace } from "@opentelemetry/api";
import { MCP_APP_MIME_TYPE, VM_DASHBOARD_HTML, VM_DASHBOARD_URI } from "./apps/vm-dashboard.js";
import { TerraformService } from "../iac/terraform.js";
import { BrowserBridge } from "../browser/browser-bridge.js";
import { buildParityServerContext, type ParityServerContext } from "../virtualization/parity-context.js";
import { parseEsxiMigrationOptions } from "../drivers/esxi-to-kvm.js";
import { PARITY_MCP_MODULES } from "../virtualization/parity-registry.js";
import { withParamDocs } from "./param-docs.js";
import { agentTargetIds, checkAgentWrite } from "../virtualization/fleet-operator.js";
import { createRealOrSimBackup, exportVmOvaRealOrSim, pruneBackupsWithArchives } from "../virtualization/vcenter-ovf-backup.js";
import { migrateEsxiToEsxiVm } from "../virtualization/vcenter-relocate.js";

/**
 * Handshake-era revisions, newest first: initialize echoes the client's version when
 * supported, else offers the newest. The stateless 2026-07-28 revision has no initialize;
 * clients call server/discover and tag each request with _meta protocolVersion.
 */
export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"] as const;
export const LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0];
export const STATELESS_PROTOCOL_VERSION = "2026-07-28";
export const ALL_PROTOCOL_VERSIONS: readonly string[] = [STATELESS_PROTOCOL_VERSION, ...SUPPORTED_PROTOCOL_VERSIONS];
/** The tool set only changes on deploy; the list is filtered by role, so caches must be per-identity. */
const LIST_TTL_MS = 3_600_000;
const SERVER_INFO = { name: "opensphere-mcp", title: "OpenSphere Control Plane", version: "3.1.0" };
const PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion";
const SERVER_INFO_META = "io.modelcontextprotocol/serverInfo";
/** MCP Apps extension id (SEP-1865); hosts render ui:// resources of MCP_APP_MIME_TYPE. */
export const MCP_APPS_EXTENSION = "io.modelcontextprotocol/ui";
const SERVER_CAPABILITIES = {
  tools: { listChanged: false },
  resources: { listChanged: false, subscribe: false },
  extensions: { [MCP_APPS_EXTENSION]: { mimeTypes: [MCP_APP_MIME_TYPE] } },
};

/** Transport facts the dispatcher cannot see in the JSON-RPC message itself. */
export interface McpRequestContext {
  clientAddress?: string;
  protocolVersionHeader?: string;
  /** Defaults to Streamable HTTP. */
  transport?: "stdio";
}

const KNOWN_METHODS = new Set(["initialize", "server/discover", "ping", "tools/list", "tools/call", "resources/list", "resources/read", "resources/templates/list"]);

/** Resolved per call so a TracerProvider registered after import (or none at all) is honoured. */
const tracer = () => trace.getTracer("opensphere-mcp", SERVER_INFO.version);

/**
 * error.type per the OpenTelemetry MCP conventions: the JSON-RPC code as a string, or "tool_error"
 * for isError results. Client-caused protocol errors are not server errors and are left unset.
 */
function classifyError(response: Record<string, unknown>): string | undefined {
  const err = response.error as { code?: number } | undefined;
  if (err) return [-32700, -32600, -32601, -32602, -32002].includes(Number(err.code)) ? undefined : String(err.code);
  const result = response.result as { isError?: boolean } | undefined;
  return result?.isError ? "tool_error" : undefined;
}

type JsonSchema = Record<string, unknown>;

export interface McpToolDef {
  name: string;
  title: string;
  description: string;
  minRole: Role;
  mutating: boolean;
  /** Only meaningful when mutating: may discard state or disrupt running workloads. */
  destructive?: boolean;
  idempotent?: boolean;
  /** Reaches systems outside OpenSphere's own database (live hypervisor hosts). */
  openWorld?: boolean;
  tags: string[];
  inputSchema: JsonSchema;
  outputSchema?: JsonSchema;
  /** MCP Apps: ui:// resource hosts render for this tool's results. */
  uiResource?: string;
}

/** Tools whose task runs far longer than a client holds a call open: they return task_id instead of awaiting it. */
const DETACHED_TOOLS = new Set(["opensphere_migrate_from_esxi"]);

const TOOL_ALIASES: Record<string, string> = {
  export_nftables: "opensphere_export_nftables",
  prune_backups: "opensphere_prune_backups",
  register_host: "opensphere_register_host",
  plan_esxi_to_kvm_migration: "opensphere_plan_esxi_to_kvm_migration",
  export_vm_ova_info: "opensphere_export_vm_ova_info",
};

export function resolveToolName(raw: string): string {
  return Object.hasOwn(TOOL_ALIASES, raw) ? TOOL_ALIASES[raw]! : raw;
}

const NO_ARGS: JsonSchema = { type: "object", properties: {}, additionalProperties: false };
const DRY_RUN = { type: "boolean", description: "Validate and return the execution plan without changing anything." };
const ANY_OBJECT: JsonSchema = { type: "object" };
const ID: JsonSchema = { type: "string", minLength: 1, maxLength: 64, pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$" };
/** Out-of-band fence device (Redfish BMC such as iDRAC/iLO, or IPMI). */
const FENCE: JsonSchema = {
  type: "object",
  required: ["type"],
  properties: {
    type: { type: "string", enum: ["redfish", "ipmi", "none"] },
    url: { type: "string", maxLength: 512, description: "Redfish: BMC base URL, e.g. https://10.0.0.5" },
    host: { type: "string", maxLength: 255, pattern: "^[A-Za-z0-9][A-Za-z0-9._:\\[\\]-]{0,254}$", description: "IPMI: BMC address" },
    username: { type: "string", maxLength: 128, pattern: "^[A-Za-z0-9_][A-Za-z0-9._@-]{0,127}$" },
    password: { type: "string", maxLength: 256 },
    system_id: { type: "string", maxLength: 128, description: "Redfish ComputerSystem id (discovered when omitted)" },
    insecure: { type: "boolean", description: "Accept a self-signed BMC certificate" },
    interface: { type: "string", enum: ["lanplus", "lan"] },
    preserve_password: { type: "boolean", description: "configure_ha: keep the peer's existing BMC password when type, endpoint and username are unchanged." },
  },
  additionalProperties: false,
};

const DEFAULT_VM_FIELDS = [
  "id",
  "name",
  "power_state",
  "host_id",
  "guest_os",
  "vcpus",
  "memory_mb",
  "disk_gb",
  "ip_address",
  "cpu_usage_pct",
  "memory_usage_pct",
  "telemetry_source",
  "group",
  "owner",
  "managed_by",
  "protected",
  "lease_expires_at",
  "lease_action",
];

export const MCP_TOOLS: McpToolDef[] = withParamDocs([
  {
    name: "opensphere_inventory",
    title: "Datacenter inventory",
    description:
      "Datacenter, cluster, host, datastore and network inventory. detail='summary' (default) returns counts plus compact host/datastore/network rows; detail='full' returns every column and all VMs. Use opensphere_list_vms to page through VMs.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["inventory", "read"],
    inputSchema: {
      type: "object",
      properties: { detail: { type: "string", enum: ["summary", "full"] } },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["summary"],
      properties: {
        summary: { type: "object" },
        clusters: { type: "array" },
        hosts: { type: "array" },
        datastores: { type: "array" },
        networks: { type: "array" },
      },
    },
  },
  {
    name: "opensphere_list_vms",
    title: "List virtual machines",
    description:
      "List VMs with filters and paging. Returns {items,total,next_cursor}; pass next_cursor back as cursor for the next page. fields picks columns (default: a compact set; ['*'] for all). cpu_usage_pct/memory_usage_pct are synthetic when telemetry_source is 'simulated', measured by the hypervisor when 'live' (vCenter quickStats, refreshed with the inventory sync), and 0 when 'unavailable'.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["vm", "read"],
    uiResource: VM_DASHBOARD_URI,
    inputSchema: {
      type: "object",
      properties: {
        power_state: { type: "string", enum: ["poweredOn", "poweredOff", "suspended"] },
        host_id: { type: "string" },
        group: { type: "string", description: "Effective group, e.g. Demo lab, Range (Terraform)" },
        owner: { type: "string" },
        count_by: { type: "string", enum: ["group", "owner", "power_state", "host"], description: "Return totals per value ({value, total, powered_on, powered_off, suspended, vcpus, memory_gb}) in one call instead of rows" },
        name_contains: { type: "string" },
        fields: { type: "array", items: { type: "string" } },
        limit: { type: "integer", minimum: 1, maximum: 200 },
        cursor: { type: "string" },
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["items", "total", "next_cursor"],
      properties: {
        items: { type: "array", items: { type: "object" } },
        total: { type: "integer" },
        next_cursor: { type: ["string", "null"] },
      },
    },
  },
  {
    name: "opensphere_create_vm",
    title: "Create VM",
    description: "Create a new VM on a host you choose, or let OpenSphere place it. dry_run=true checks capacity and returns the plan without creating anything. To copy an existing VM use opensphere_clone_vm.",
    minRole: "Operator",
    mutating: true,
    tags: ["vm", "provisioning"],
    inputSchema: {
      type: "object",
      required: ["name", "host_id", "datastore_id", "network_id"],
      properties: {
        name: { type: "string", minLength: 1 },
        host_id: { type: "string" },
        datastore_id: { type: "string" },
        network_id: { type: "string" },
        guest_os: { type: "string" },
        vcpus: { type: "integer", minimum: 1, maximum: 256 },
        memory_mb: { type: "integer", minimum: 1, maximum: 16777216 },
        disk_gb: { type: "integer", minimum: 1, maximum: 1048576 },
        power_on: { type: "boolean" },
        hostd_datastore: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", description: "hostd hosts: named host datastore for the disk (a shared one for HA); default is the host state directory" },
        ha_protected: { type: "boolean", description: "hostd hosts: the HA agents restart this VM on another host after a host failure (needs opensphere_configure_ha and a shared hostd_datastore)" },
        image: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", description: "hostd hosts: base image file from the host image library (e.g. a cloud image)" }, seed_iso: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", description: "hostd hosts: cloud-init/config ISO from the host image library" }, dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_power_vm",
    title: "Power VM on/off/reset/suspend",
    description:
      "Power a virtual machine: on, off (hard stop), reset (hard reset), suspend, or ask the guest OS to shutdown/reboot through VMware Tools or the guest agent (needs a powered-on VM with tools running; the guest decides). dry_run=true shows the state transition.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    tags: ["vm", "power"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "action"],
      properties: {
        vm_id: { type: "string" },
        action: { type: "string", enum: ["on", "off", "reset", "suspend", "shutdown", "reboot"] },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_reconfigure_vm",
    title: "Edit VM settings",
    description:
      "Change a VM in place (vSphere Edit Settings / Rename / Edit Notes): name, vCPUs, memory, add a thin disk, mount an ISO ('[datastore] path/file.iso') or eject (cdrom_iso null), notes. Omitted fields stay as they are. CPU/memory changes on a running VM need hot-add enabled in the guest's hardware. dry_run=true shows the before/after.",
    minRole: "Operator",
    mutating: true,
    tags: ["vm", "hardware"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: { type: "string" },
        name: { type: "string", minLength: 1, maxLength: 128 },
        vcpus: { type: "integer", minimum: 1, maximum: 768 },
        memory_mb: { type: "integer", minimum: 4, maximum: 25165824 },
        add_disk_gb: { type: "integer", minimum: 1, maximum: 63488 },
        cdrom_iso: { type: ["string", "null"], maxLength: 500 },
        notes: { type: "string", maxLength: 4096 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_clone_vm",
    title: "Clone VM",
    description: "Create a full, independent copy of a VM under a new name, on the same host or another one. The original is not changed. To make a reusable template use opensphere_clone_to_template. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    tags: ["vm", "provisioning"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "name"],
      properties: { vm_id: { type: "string" }, name: { type: "string", minLength: 1 }, host_id: { type: "string" }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_organize_vms",
    title: "Organize VMs (owner / group)",
    description:
      "Set which person owns VMs and which group they belong to, for VMs given by id or by a case-insensitive name pattern. Pass owner/group as text to set it, or null to hand it back to the automatic rules. Changes OpenSphere's organization only, never the VMs. Use dry_run=true to see which VMs match first.",
    minRole: "Operator",
    mutating: true,
    idempotent: true,
    tags: ["vm", "organize"],
    inputSchema: {
      type: "object",
      properties: {
        vm_ids: { type: "array", items: { type: "string" }, maxItems: 500 },
        name_pattern: { type: "string", maxLength: 200, description: "Regular expression on VM names (case-insensitive), e.g. ^demo-win" },
        owner: { type: ["string", "null"], maxLength: 64 },
        group: { type: ["string", "null"], maxLength: 64 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_sort_rules",
    title: "Auto-sort rules",
    description:
      "List, add or remove the rules that auto-sort VMs: kind 'owner' assigns a person, kind 'group' assigns a group, matched by a case-insensitive regular expression on the VM name (lowest priority number wins). A VM's own owner/group (opensphere_organize_vms) overrides rules; Protected and Terraform-managed VMs are grouped before group rules.",
    minRole: "Operator",
    mutating: true,
    tags: ["vm", "organize"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["list", "add", "remove"] },
        kind: { type: "string", enum: ["owner", "group"] },
        pattern: { type: "string", maxLength: 200 },
        value: { type: "string", maxLength: 64 },
        priority: { type: "integer", minimum: 0, maximum: 10000 },
        rule_id: { type: "string", maxLength: 64 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_delete_vm",
    title: "Delete VM",
    description:
      "Permanently delete a powered-off VM from its hypervisor. Two steps: call with dry_run=true to get the plan and a plan_id (valid 10 minutes, single use), then call again with that plan_id. Protected VMs and VMs managed by another tool (e.g. Terraform) are refused.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    tags: ["vm", "lifecycle"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: { vm_id: { type: "string" }, plan_id: { type: "string", maxLength: 64, description: "plan_id from the dry_run call" }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_migrate_vm",
    title: "Live-migrate VM",
    description: "Move a running VM to another host without shutting it down (vMotion or live migration). To move only its disks use opensphere_storage_migrate_vm; to balance a whole cluster use opensphere_drs_rebalance. Supports dry_run=true, which checks the move first.",
    minRole: "Operator",
    mutating: true,
    tags: ["vm", "migration"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "host_id"],
      properties: { vm_id: { type: "string" }, host_id: { type: "string" }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_drs_analyze",
    title: "Analyze cluster balance",
    description: "Measure how unevenly load is spread over a cluster's hosts and return the migrations that would even it out, without doing them. Run them with opensphere_drs_rebalance. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["cluster", "drs", "read"],
    inputSchema: { type: "object", required: ["cluster_id"], properties: { cluster_id: { type: "string" } }, additionalProperties: false },
  },
  {
    name: "opensphere_drs_rebalance",
    title: "Execute DRS rebalance",
    description: "Live-migrate VMs to even out the load on a cluster's hosts. Preview the moves with dry_run=true or opensphere_drs_analyze. To move one VM use opensphere_migrate_vm.",
    minRole: "Operator",
    mutating: true,
    tags: ["cluster", "drs"],
    inputSchema: { type: "object", required: ["cluster_id"], properties: { cluster_id: { type: "string" }, dry_run: DRY_RUN }, additionalProperties: false },
  },
  {
    name: "opensphere_ha_failover",
    title: "Trigger HA failover",
    description:
      "Mark a host as failed and restart its powered-on VMs on healthy cluster hosts. This changes real state; use dry_run=true to preview affected VMs and targets.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    tags: ["cluster", "ha"],
    inputSchema: { type: "object", required: ["host_id"], properties: { host_id: { type: "string" }, dry_run: DRY_RUN }, additionalProperties: false },
  },
  {
    name: "opensphere_dfw_evaluate",
    title: "Evaluate firewall packet",
    description: "Ask whether the distributed firewall would allow or block one packet, given its addresses, protocol and port. Sends no traffic and changes no rule. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["network", "firewall", "read"],
    inputSchema: {
      type: "object",
      required: ["src_ip", "dst_ip", "protocol", "port", "direction"],
      properties: {
        src_ip: { type: "string" },
        dst_ip: { type: "string" },
        protocol: { type: "string", enum: ["TCP", "UDP", "ICMP"] },
        port: { type: "integer", minimum: 0, maximum: 65535 },
        direction: { type: "string", enum: ["INGRESS", "EGRESS"] },
        network_id: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_export_nftables",
    title: "Compile firewall ruleset",
    description: "Return the distributed firewall rules as an nftables ruleset, or as Open vSwitch flows with format='ovs'. Only generates text; opensphere_apply_host_firewall loads the rules on a host. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["network", "firewall", "read"],
    inputSchema: {
      type: "object",
      properties: { format: { type: "string", enum: ["nftables", "ovs"] } },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_create_backup",
    title: "Back up VM",
    description: "Take a backup of a VM now and record its SHA-256 checksum. A backup is a separate copy to restore with opensphere_restore_backup; for a quick undo point before a change use opensphere_create_vm_snapshot. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    tags: ["backup"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: { vm_id: { type: "string" }, policy: { type: "string" }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_prune_backups",
    title: "Prune old backups",
    description: "Delete older VM backups, keeping the newest retention_count (default 3) per VM. Deletion is permanent; dry_run=true lists what would be deleted.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    idempotent: true,
    tags: ["backup"],
    inputSchema: {
      type: "object",
      properties: {
        vm_id: { type: "string" },
        retention_count: { type: "integer", minimum: 0, maximum: 1000 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_register_host",
    title: "Register hypervisor host",
    description: "Add a hypervisor or vCenter to a cluster so OpenSphere can manage it. See the possible drivers with opensphere_list_drivers. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["host", "provisioning"],
    inputSchema: {
      type: "object",
      required: ["cluster_id", "name", "address", "driver"],
      properties: {
        cluster_id: { type: "string" },
        name: { type: "string", minLength: 1 },
        address: { type: "string", minLength: 1 },
        driver: { type: "string", enum: [...ALL_DRIVER_KINDS] },
        cpu_model: { type: "string" },
        cpu_cores: { type: "integer", minimum: 1, maximum: 4096 },
        memory_mb: { type: "integer", minimum: 1, maximum: 16777216 },
        hypervisor_version: { type: "string" },
        tls_fingerprint: {
          type: "string",
          minLength: 64,
          maxLength: 95,
          pattern: "^[0-9A-Fa-f:]+$",
          description: "SHA-256 certificate fingerprint (AA:BB:...) of an ESXi host or vCenter whose certificate is self-signed. Only for driver esxi-bridge. Omit when the certificate is trusted by this computer.",
        },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_plan_esxi_to_kvm_migration",
    title: "Plan ESXi to KVM migration",
    description:
      "Generate an ESXi/vCenter migration plan to a kvm-ssh, opensphere-hostd or Proxmox VE host without mutating anything: virt-v2v (vCenter password via a 0600 -ip file, source MACs kept, --mac static IPs, VIRTIO_WIN for Windows) run on the target over ssh, then qemu-img + virsh define, hostd VM create, or qm create import.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["migration", "read"],
    inputSchema: {
      type: "object",
      required: ["esxi_host_id", "target_kvm_host_id"],
      properties: {
        esxi_host_id: { type: "string" },
        target_kvm_host_id: { type: "string" },
        vm_id: { type: "string" },
        vm_name: { type: "string" },
        guest_os: { type: "string" },
        vcpus: { type: "integer", minimum: 1, maximum: 256 },
        memory_mb: { type: "integer", minimum: 1, maximum: 16777216 },
        disk_gb: { type: "integer", minimum: 1, maximum: 1048576 },
        mac_address: { type: "string", pattern: "^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", description: "Source MAC when vm_id is not given." },
        static_ips: {
          type: "array",
          maxItems: 16,
          description: "Static IPv4 config to re-apply per source MAC (virt-v2v --mac; Windows guests).",
          items: {
            type: "object",
            required: ["mac", "address", "prefix", "gateway"],
            properties: {
              mac: { type: "string", pattern: "^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$" },
              address: { type: "string", maxLength: 15 },
              prefix: { type: "integer", minimum: 1, maximum: 32 },
              gateway: { type: "string", maxLength: 15 },
              dns: { type: "array", maxItems: 4, items: { type: "string", maxLength: 15 } },
            },
            additionalProperties: false,
          },
        },
        virtio_win_iso: { type: "string", maxLength: 256, description: "virtio-win ISO path on the target (Windows guests)." },
        target_storage: { type: "string", maxLength: 64, description: "Proxmox target: storage for the imported disk (default local-lvm)." },
        target_bridge: { type: "string", maxLength: 16, description: "Proxmox target: bridge for net0 (default vmbr0)." },
        target_vmid: { type: "integer", minimum: 100, maximum: 999999999, description: "Proxmox target: VMID (required for proxmox)." },
        vcenter_path: { type: "string", maxLength: 256, pattern: "^[A-Za-z0-9._%-]+(/[A-Za-z0-9._%-]+){0,7}$", description: "virt-v2v vpx:// path to the VM's compute resource: Datacenter/Cluster/Host or Datacenter/Host (URL-encode spaces). Default: looked up in vCenter when the migration runs." },
        vcenter_no_verify: { type: "boolean", description: "Skip TLS verification of vCenter in virt-v2v (self-signed lab vCenters)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_migrate_from_esxi",
    title: "Migrate VM from ESXi to KVM / hostd / Proxmox",
    description:
      "Run the ESXi -> KVM migration (virt-v2v on the target over ssh, then libvirt define, hostd create or qm import) as a tracked task. Returns task_id at once without waiting: a conversion takes minutes to hours. Poll opensphere_task_status for the outcome. The source VM should be powered off. dry_run=true returns the plan.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["migration", "esxi", "kvm", "proxmox"],
    inputSchema: {
      type: "object",
      required: ["esxi_host_id", "target_kvm_host_id"],
      properties: {
        esxi_host_id: { type: "string" },
        target_kvm_host_id: { type: "string" },
        vm_id: { type: "string", description: "VM in the inventory (its name, size and MAC are used)." },
        vm_name: { type: "string" },
        start_on_target: { type: "boolean", description: "Power the VM on on the target after import." },
        target_storage: { type: "string", maxLength: 64, description: "Proxmox target: storage for the imported disk (default local-lvm)." },
        target_bridge: { type: "string", maxLength: 16, description: "Proxmox target: bridge for net0 (default vmbr0)." },
        target_vmid: { type: "integer", minimum: 100, maximum: 999999999, description: "Proxmox target: VMID (required for proxmox)." },
        vcenter_path: { type: "string", maxLength: 256, pattern: "^[A-Za-z0-9._%-]+(/[A-Za-z0-9._%-]+){0,7}$", description: "Datacenter/Cluster/Host or Datacenter/Host. Default: looked up in vCenter." },
        vcenter_no_verify: { type: "boolean", description: "Skip TLS verification of vCenter in virt-v2v (self-signed lab vCenters)." },
        virtio_win_iso: { type: "string", maxLength: 256, description: "virtio-win ISO path on the target (Windows guests)." },
        virtio_win_volid: { type: "string", maxLength: 192, description: "Proxmox ISO volume id for virtio-win CD-ROM." },
        mac_address: { type: "string", maxLength: 17, pattern: "^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", description: "Source MAC address to preserve." },
        static_ips: { type: "array", maxItems: 8, items: { type: "object", additionalProperties: false, required: ["mac", "address", "prefix", "gateway"], properties: { mac: { type: "string", maxLength: 17 }, address: { type: "string", maxLength: 15 }, prefix: { type: "integer", minimum: 1, maximum: 32 }, gateway: { type: "string", maxLength: 15 }, dns: { type: "array", maxItems: 4, items: { type: "string", maxLength: 15 } } } } },
        hostd_images_dir: { type: "string", maxLength: 256 },
        staging_dir: { type: "string", maxLength: 256 },
        source_type: { type: "string", enum: ["vcenter", "esxi"] },
        mode: { type: "string", enum: ["cold", "warm"] },
        vddk_libdir: { type: "string", maxLength: 256 },
        vddk_thumbprint: { type: "string", maxLength: 64 },
        disks_count: { type: "integer", minimum: 1, maximum: 26 },
        inject_linux_static_ips: { type: "boolean" },
        auto_shutdown: { type: "boolean" },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_task_status",
    title: "Task status",
    description: "One OpenSphere task (status running/success/error, detail, progress) and its structured result while kept (30 minutes after it finishes). Use it to follow tasks that tools return without waiting, such as opensphere_migrate_from_esxi.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["task", "read"],
    inputSchema: {
      type: "object",
      required: ["task_id"],
      properties: { task_id: { type: "string", pattern: "^[A-Za-z0-9._-]{1,64}$" } },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_export_vm_ova_info",
    title: "Build VM OVA",
    description: "Build an .ova archive of a VM and return its file name, size, contents and SHA-256 checksums. Returns the details, not the archive itself.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["vm", "export"],
    inputSchema: { type: "object", required: ["vm_id"], properties: { vm_id: { type: "string" } }, additionalProperties: false },
  },
  {
    name: "opensphere_acquire_console_ticket",
    title: "Acquire console ticket",
    description: "Get a single-use, short-lived ticket for opening a VM's console in the browser. view_only=true is enforced by the server, so the holder can watch but not type. Treat the ticket as secret.",
    minRole: "ConsoleOnly",
    mutating: true,
    tags: ["vm", "console"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: { vm_id: { type: "string" }, view_only: { type: "boolean" } },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_verify_audit",
    title: "Verify audit chain",
    description: "Check that OpenSphere's audit trail has not been altered, by recomputing its SHA-256 hash chain from the first entry. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["audit", "read"],
    inputSchema: NO_ARGS,
  },
  {
    name: "opensphere_list_drivers",
    title: "List hypervisor drivers",
    description: "List the hypervisor drivers this server supports and what each one can do. Use it to choose the driver for opensphere_register_host. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["host", "read"],
    inputSchema: NO_ARGS,
  },
  {
    name: "opensphere_sync_host_inventory",
    title: "Sync host inventory",
    description:
      "Re-read a host's VMs from its hypervisor (vCenter for esxi-bridge hosts): import VMs created outside OpenSphere, refresh power state and size, and drop VMs that no longer exist. Reads the hypervisor only; changes nothing there. Runs automatically every minute for esxi-bridge hosts.",
    minRole: "Operator",
    mutating: false,
    idempotent: true,
    tags: ["host", "vm", "read"],
    inputSchema: { type: "object", required: ["host_id"], properties: { host_id: { type: "string", minLength: 1, maxLength: 64 } }, additionalProperties: false },
  },
  {
    name: "opensphere_list_services",
    title: "List internal services",
    description: "Show the health of OpenSphere's own internal services and how they depend on each other. For services on an ESXi host use opensphere_list_esxi_services. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["health", "read"],
    inputSchema: NO_ARGS,
  },
  {
    name: "opensphere_list_vm_media",
    title: "List VM CD/DVD media (ISOs)",
    description:
      "Read every CD/DVD drive of VMs and templates on a host straight from the hypervisor (vCenter today): backing type, ISO path such as '[datastore2] ISO/win11.iso', its datastore, and whether it is connected. Also returns the distinct ISO files and which VMs use them. Narrow it with vm_ids and/or name_pattern.",
    minRole: "ReadOnly",
    mutating: false,
    idempotent: true,
    openWorld: true,
    tags: ["vm", "storage", "read"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: {
        host_id: { type: "string", minLength: 1, maxLength: 64 },
        vm_ids: { type: "array", items: { type: "string", maxLength: 64 } },
        name_pattern: { type: "string", maxLength: 200, description: "Case-insensitive regular expression on VM names, e.g. ^lab_win1[01]" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_find_datastore_files",
    title: "Find files on datastores (ISOs)",
    description:
      "Search every datastore of a host for files by name pattern (default *.iso) with the hypervisor's datastore browser (vCenter today), including ISOs no VM has mounted. Returns each file's datastore path, folder, size and date. A file inside a VM's own folder is marked in_vm_folder (with vm_managed_by, e.g. terraform:...): deleting that VM can delete the file, so check in_managed_vm_folders before a Terraform destroy.",
    minRole: "ReadOnly",
    mutating: false,
    idempotent: true,
    openWorld: true,
    tags: ["storage", "read"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: {
        host_id: { type: "string", minLength: 1, maxLength: 64 },
        patterns: { type: "array", items: { type: "string", maxLength: 64 }, description: 'File name patterns, default ["*.iso"]' },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_terraform_plan",
    title: "Terraform plan (saved)",
    description:
      "Run terraform plan (set destroy=true for a destroy plan) in a configured workspace and save it. Changes nothing; returns a plan_id plus a summary: counts, every resource address with its actions, and storage_changes (files, ISOs, datastores, content libraries that would be destroyed). Optional targets limit it to resource addresses. Apply it with opensphere_terraform_apply.",
    minRole: "Administrator",
    mutating: false,
    openWorld: true,
    tags: ["terraform", "iac", "read"],
    inputSchema: {
      type: "object",
      required: ["workspace"],
      properties: {
        workspace: { type: "string", minLength: 1, maxLength: 64 },
        destroy: { type: "boolean", description: "Plan destroying the workspace's resources (terraform plan -destroy)" },
        targets: { type: "array", items: { type: "string", maxLength: 300 }, description: "Resource addresses for -target" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_terraform_apply",
    title: "Terraform apply (saved plan)",
    description:
      "Apply a saved plan from opensphere_terraform_plan by its plan_id (single use, 60 minutes; Terraform refuses it if the state changed since). dry_run=true shows that plan again without applying. A destroy plan permanently deletes everything it lists.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["terraform", "iac"],
    inputSchema: {
      type: "object",
      required: ["plan_id"],
      properties: { plan_id: { type: "string", minLength: 1, maxLength: 64 }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_browser_status",
    title: "Browser: status and tabs",
    description:
      "Whether OpenSphere is connected to a browser (the user's own Chrome with their sign-ins, or a separate Chrome), the tabs it is driving, every open tab when connected, and how to set up the user's Chrome if it is not allowed yet. Never connects or starts anything.",
    minRole: "Administrator",
    mutating: false,
    idempotent: true,
    tags: ["browser", "read"],
    inputSchema: NO_ARGS,
  },
  {
    name: "opensphere_browser_open",
    title: "Browser: open a tab",
    description:
      "Open a page in a new background tab of a real browser (the user's focus stays put), or take over an open tab with attach_to (text from its URL or title). Connects first: mode auto (default) uses the user's Chrome when it allows remote debugging, else starts a separate Chrome; user/separate force one. Returns tab_id and the page: numbered interactive elements plus its text. Use the element ids with opensphere_browser_act.",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["browser"],
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", maxLength: 4000 },
        attach_to: { type: "string", maxLength: 300, description: "Borrow an open tab whose URL or title contains this text (or its exact target id)" },
        mode: { type: "string", enum: ["auto", "user", "separate"] },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_browser_observe",
    title: "Browser: read a tab",
    description: "Read a tab again: URL, title, its visible interactive elements with ids (role, name, value, checked, disabled, link), and the page text (text=false to skip it). Ids are valid until the next observe of that tab.",
    minRole: "Administrator",
    mutating: false,
    openWorld: true,
    tags: ["browser", "read"],
    inputSchema: {
      type: "object",
      required: ["tab_id"],
      properties: { tab_id: { type: "string", maxLength: 16 }, text: { type: "boolean" } },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_browser_act",
    title: "Browser: click, type, choose",
    description:
      "Do one thing in a tab with real mouse and keyboard input: click, fill (replace a field's text with value), select (an option by value or label), check, uncheck, hover, press (key such as Enter, Tab, Escape, Control+a; focuses element_id first if given), scroll (element_id into view, or value up/down/top/bottom). Waits for the page to settle and returns the new observation (observe=false to skip).",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["browser"],
    inputSchema: {
      type: "object",
      required: ["tab_id", "action"],
      properties: {
        tab_id: { type: "string", maxLength: 16 },
        action: { type: "string", enum: ["click", "fill", "select", "check", "uncheck", "hover", "press", "scroll"] },
        element_id: { type: "integer", minimum: 1, maximum: 10000 },
        value: { type: "string", maxLength: 20000 },
        key: { type: "string", maxLength: 40 },
        observe: { type: "boolean" },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_browser_tab",
    title: "Browser: navigate or close",
    description: "Navigate a tab to url, go back or forward, reload, or close it (tabs OpenSphere opened are closed; borrowed tabs are only released and stay open).",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["browser"],
    inputSchema: {
      type: "object",
      required: ["tab_id", "action"],
      properties: {
        tab_id: { type: "string", maxLength: 16 },
        action: { type: "string", enum: ["navigate", "back", "forward", "reload", "close"] },
        url: { type: "string", maxLength: 4000 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_browser_evaluate",
    title: "Browser: run JavaScript",
    description: "Run a JavaScript expression in a tab's page (promises are awaited) and return its JSON value. It runs with the page's full access, including the user's signed-in session on that site.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["browser"],
    inputSchema: {
      type: "object",
      required: ["tab_id", "expression"],
      properties: { tab_id: { type: "string", maxLength: 16 }, expression: { type: "string", minLength: 1, maxLength: 50000 }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  // ---- opensphere-hostd host services: overlays, DFW, HA, replication, fencing (all hosts of a cluster) ----
  {
    name: "opensphere_host_services_status",
    title: "Host services status",
    description:
      "Live state of opensphere-hostd hosts: health (KVM, Secure Boot, host profile restore after a reboot), overlay segments and HA agent. Give host_id for one host or cluster_id for all hostd hosts in a cluster. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["host", "hostd", "network", "ha", "read"],
    inputSchema: { type: "object", properties: { host_id: ID, cluster_id: ID }, additionalProperties: false },
  },
  {
    name: "opensphere_deploy_overlay",
    title: "Deploy overlay network",
    description:
      "Create (or reconcile) one Geneve/VXLAN overlay segment on every opensphere-hostd host of a cluster, with the full VTEP peer list. Idempotent; dry_run=true returns the per-host calls.",
    minRole: "Administrator",
    mutating: true,
    idempotent: true,
    openWorld: true,
    tags: ["network", "overlay", "hostd"],
    inputSchema: {
      type: "object",
      required: ["cluster_id", "id", "vni"],
      properties: {
        cluster_id: ID,
        id: ID,
        vni: { type: "integer", minimum: 1, maximum: 16777215 },
        type: { type: "string", enum: ["geneve", "vxlan"] },
        mtu: { type: "integer", minimum: 576, maximum: 9000 },
        learning: { type: "boolean", description: "VXLAN MAC learning (false for controller-programmed / NATed peers)." },
        datapath: { type: "string", enum: ["linux", "ovs"], description: "linux = kernel bridge (default; the host firewall filters it); ovs = Open vSwitch bridge with protected tunnel ports." },
        underlay_dev: { type: "string", pattern: "^[A-Za-z0-9._-]{1,15}$" },
        vtep_ips: { type: "object", description: "Per-host VTEP overrides: {host_id: ipv4}.", additionalProperties: { type: "string", maxLength: 15 }, maxProperties: 256 },
        host_cidrs: { type: "object", description: "Per-host bridge address on the segment: {host_id: ipv4/prefix}.", additionalProperties: { type: "string", maxLength: 18 }, maxProperties: 256 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_remove_overlay",
    title: "Remove overlay network",
    description: "Delete an overlay network from every OpenSphere bare-metal host of a cluster. VMs attached to it lose that network. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["network", "overlay", "hostd"],
    inputSchema: { type: "object", required: ["cluster_id", "id"], properties: { cluster_id: ID, id: ID, dry_run: DRY_RUN }, additionalProperties: false },
  },
  {
    name: "opensphere_apply_host_firewall",
    title: "Apply firewall to hosts",
    description:
      "Push the compiled distributed-firewall ruleset (nftables table opensphere_dfw) to every opensphere-hostd host of a cluster, or remove it (action=remove). family=bridge filters overlay traffic between VMs.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["network", "firewall", "dfw", "hostd"],
    inputSchema: {
      type: "object",
      required: ["cluster_id"],
      properties: { cluster_id: ID, action: { type: "string", enum: ["apply", "remove"] }, family: { type: "string", enum: ["bridge", "inet"] }, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_configure_ha",
    title: "Configure host HA",
    description:
      "Enable vSphere-HA-class protection on every opensphere-hostd host of a cluster: network + datastore heartbeats, fence-before-restart through each host's BMC, restart from the shared datastore or a synchronous replica. Fence credentials go to the hosts and are never stored in the control plane.",
    minRole: "Administrator",
    mutating: true,
    idempotent: true,
    openWorld: true,
    tags: ["cluster", "ha", "hostd"],
    inputSchema: {
      type: "object",
      required: ["cluster_id"],
      properties: {
        cluster_id: ID,
        datastore_dir: { type: "string", maxLength: 512, description: "Shared datastore mount for the HA registry and heartbeats." },
        isolation_address: { type: "string", maxLength: 253, pattern: "^[A-Za-z0-9][A-Za-z0-9._:\\[\\]-]{0,252}$", description: "Address reachable only over the management/storage network (for example the NFS server)." },
        interval_ms: { type: "integer", minimum: 200, maximum: 60000 },
        failure_timeout_ms: { type: "integer", minimum: 600, maximum: 600000 },
        isolation_response: { type: "string", enum: ["poweroff", "leave"] },
        require_fence: { type: "boolean", description: "Default true: never restart a VM without a confirmed fence (split-brain protection)." },
        admission_control: {
          type: "object",
          description: "Refuse protected power-ons that host_failures_to_tolerate failed hosts could not absorb.",
          properties: { host_failures_to_tolerate: { type: "integer", minimum: 0, maximum: 8 } },
          additionalProperties: false,
        },
        fence: { type: "object", description: "Per-host fence devices: {host_id: fence}.", additionalProperties: FENCE, maxProperties: 256 },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_disable_ha",
    title: "Disable host HA",
    description: "Turn off high availability for a cluster of OpenSphere bare-metal hosts. VMs keep running but are no longer restarted when a host fails. Turn it on with opensphere_configure_ha. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["cluster", "ha", "hostd"],
    inputSchema: { type: "object", required: ["cluster_id"], properties: { cluster_id: ID, dry_run: DRY_RUN }, additionalProperties: false },
  },
  {
    name: "opensphere_ha_status",
    title: "Host HA status",
    description: "HA agent state on every opensphere-hostd host of a cluster: leader, peers and their heartbeat state, isolation, ownership registry and recent fence/restart events. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["cluster", "ha", "hostd", "read"],
    inputSchema: { type: "object", required: ["cluster_id"], properties: { cluster_id: ID }, additionalProperties: false },
  },
  {
    name: "opensphere_start_replication",
    title: "Start VM replication",
    description:
      "Replicate a VM's disk from its opensphere-hostd host to another hostd host so HA can restart it there: mode=sync (write-blocking mirror, no acknowledged write lost) or mode=zfs (zfs send/recv snapshots every interval_sec for VMs on a ZFS datastore).",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vm", "replication", "ha", "hostd"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "target_host_id"],
      properties: {
        vm_id: ID,
        target_host_id: ID,
        mode: { type: "string", enum: ["sync", "zfs"], description: "sync (default): write-blocking mirror, RPO 0. zfs: snapshot send/recv every interval_sec for VMs on a ZFS datastore, RPO = interval." },
        interval_sec: { type: "integer", minimum: 5, maximum: 86400, description: "zfs mode: seconds between snapshots (default 60)." },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_stop_replication",
    title: "Stop VM replication",
    description: "Stop replicating a VM and release its replica. The VM keeps its current host's copy but is no longer protected. Check the state first with opensphere_replication_status. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vm", "replication", "hostd"],
    inputSchema: { type: "object", required: ["vm_id"], properties: { vm_id: ID, mode: { type: "string", enum: ["sync", "zfs"] }, dry_run: DRY_RUN }, additionalProperties: false },
  },
  {
    name: "opensphere_replication_status",
    title: "VM replication status",
    description: "Show whether a VM on an OpenSphere bare-metal host is replicated, where to, and whether the copy is in sync. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vm", "replication", "hostd", "read"],
    inputSchema: { type: "object", required: ["vm_id"], properties: { vm_id: ID }, additionalProperties: false },
  },
  {
    name: "opensphere_create_zfs_pool",
    title: "Create ZFS pool",
    description:
      "Create a ZFS pool (lz4, ashift 12) on whole, unused disks of one opensphere-hostd host and register it as a ZFS datastore there (VM disks become zvols; replicate them with opensphere_start_replication mode=zfs). Disks with partitions, mounts or signatures are refused unless force=true.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["storage", "zfs", "hostd"],
    inputSchema: {
      type: "object",
      required: ["host_id", "name", "devices"],
      properties: {
        host_id: ID,
        name: { type: "string", pattern: "^[A-Za-z][A-Za-z0-9_.-]{0,63}$" },
        devices: { type: "array", minItems: 1, maxItems: 16, items: { type: "string", pattern: "^/dev/[A-Za-z0-9/_.:-]{1,64}$" } },
        layout: { type: "string", enum: ["stripe", "mirror"] },
        datastore: ID,
        force: { type: "boolean" },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_deploy_ceph",
    title: "Deploy Ceph",
    description:
      "Deploy Ceph on a cluster's opensphere-hostd hosts with the packaged daemons: mon+mgr on mon_host_id, the other hosts join, one BlueStore OSD per listed whole disk, then a replicated RBD pool every host registers as datastore (VM disks on it live-migrate as shared storage and survive host loss). Listed disks are wiped.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["storage", "ceph", "hostd"],
    inputSchema: {
      type: "object",
      required: ["cluster_id", "mon_host_id", "public_network", "osds"],
      properties: {
        cluster_id: ID,
        mon_host_id: ID,
        mon_ip: { type: "string", maxLength: 15 },
        public_network: { type: "string", maxLength: 18, description: "Storage network CIDR, e.g. 10.0.0.0/24" },
        osds: { type: "object", description: "{host_id: [/dev/sdX, ...]}", additionalProperties: { type: "array", minItems: 1, maxItems: 24, items: { type: "string", pattern: "^/dev/[A-Za-z0-9/_.:-]{1,64}$" } }, maxProperties: 64 },
        pool: { type: "object", properties: { name: ID, size: { type: "integer", minimum: 1, maximum: 3 }, min_size: { type: "integer", minimum: 1, maximum: 3 } }, additionalProperties: false },
        datastore: ID,
        force: { type: "boolean" },
        dry_run: DRY_RUN,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_fence_host",
    title: "Fence host",
    description:
      "Power an opensphere-hostd host off through its out-of-band BMC (Redfish ForceOff or IPMI) and confirm it is off. Every VM on that host stops at once. confirm_host_name must repeat the host's name; the BMC credentials are used once and never stored.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["host", "ha", "fencing", "hostd"],
    inputSchema: {
      type: "object",
      required: ["host_id", "confirm_host_name", "fence"],
      properties: { host_id: ID, confirm_host_name: { type: "string", minLength: 1, maxLength: 128 }, fence: FENCE, dry_run: DRY_RUN },
      additionalProperties: false,
    },
  },
  ...PARITY_MCP_MODULES.flatMap((m) => m.tools),
]);

const SERVER_INSTRUCTIONS =
  "OpenSphere virtualization control plane. Read tools are safe. Every mutating tool except opensphere_acquire_console_ticket accepts dry_run=true, which validates the request and returns the exact plan; prefer it before destructive calls (destructiveHint=true). Page VMs with opensphere_list_vms (limit/cursor) instead of fetching full inventory.";
const CORE_LIST_INSTRUCTIONS =
  " tools/list advertises core VM tools. See /llms.txt or the OpenSphere operator skill for other tools you can call by name with the same role permissions.";

export function toolAnnotations(t: McpToolDef): Record<string, unknown> {
  return {
    title: t.title,
    readOnlyHint: !t.mutating,
    destructiveHint: t.mutating ? Boolean(t.destructive) : false,
    idempotentHint: !t.mutating || Boolean(t.idempotent),
    openWorldHint: Boolean(t.openWorld),
  };
}

// ---- Minimal JSON Schema validator for the subset used by MCP_TOOLS ----
function typeMatches(type: string, v: unknown): boolean {
  switch (type) {
    case "string":
      return typeof v === "string";
    case "integer":
      return typeof v === "number" && Number.isInteger(v);
    case "number":
      return typeof v === "number" && Number.isFinite(v);
    case "boolean":
      return typeof v === "boolean";
    case "array":
      return Array.isArray(v);
    case "object":
      return typeof v === "object" && v !== null && !Array.isArray(v);
    case "null":
      return v === null;
    default:
      return true;
  }
}

export function validateArgs(schema: JsonSchema, value: unknown, at = "arguments"): string[] {
  const errors: string[] = [];
  const types = schema.type === undefined ? [] : Array.isArray(schema.type) ? (schema.type as string[]) : [String(schema.type)];
  if (types.length && !types.some((t) => typeMatches(t, value))) {
    return [`${at} must be ${types.join(" or ")}`];
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value as never)) {
    errors.push(`${at} must be one of ${(schema.enum as unknown[]).map((e) => JSON.stringify(e)).join(", ")}`);
  }
  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) errors.push(`${at} must be >= ${schema.minimum}`);
    if (typeof schema.maximum === "number" && value > schema.maximum) errors.push(`${at} must be <= ${schema.maximum}`);
  }
  if (typeof value === "string" && typeof schema.minLength === "number" && value.trim().length < schema.minLength) {
    errors.push(`${at} must not be empty`);
  }
  if (typeof value === "string" && typeof schema.maxLength === "number" && value.length > schema.maxLength) {
    errors.push(`${at} must be at most ${schema.maxLength} characters`);
  }
  if (typeof value === "string" && typeof schema.pattern === "string" && !new RegExp(schema.pattern, "u").test(value)) {
    errors.push(`${at} has an invalid format`);
  }
  if (Array.isArray(value) && schema.items && typeof schema.items === "object") {
    value.forEach((item, i) => errors.push(...validateArgs(schema.items as JsonSchema, item, `${at}[${i}]`)));
  }
  const extra = schema.additionalProperties;
  if (typeMatches("object", value) && (schema.properties || schema.required || (extra && typeof extra === "object") || typeof schema.maxProperties === "number")) {
    const obj = value as Record<string, unknown>;
    const props = (schema.properties || {}) as Record<string, JsonSchema>;
    for (const key of (schema.required as string[] | undefined) ?? []) {
      if (obj[key] === undefined) errors.push(`${at}.${key} is required`);
    }
    if (typeof schema.maxProperties === "number" && Object.keys(obj).length > schema.maxProperties) errors.push(`${at} has more than ${schema.maxProperties} entries`);
    for (const [key, v] of Object.entries(obj)) {
      // Own-property lookup: keys like "constructor" or "__proto__" must not match Object.prototype.
      if (key !== "__proto__" && Object.hasOwn(props, key)) errors.push(...validateArgs(props[key], v, `${at}.${key}`));
      else if (schema.additionalProperties === false || key === "__proto__") errors.push(`${at}.${key} is not a recognized argument`);
      else if (extra && typeof extra === "object") errors.push(...validateArgs(extra as JsonSchema, v, `${at}.${key}`));
    }
  }
  return errors;
}

// ---- Result helpers ----
type RpcId = string | number | null;
export type JsonRpcResponse = Record<string, unknown>;

/** Outcome of one tool invocation, shared by the MCP and A2A front ends. */
export type ToolOutcome =
  /** driverTasks: engine task ids still running on a live hypervisor when the call returned.
   *  pending: the result of host-services work (HTTP to opensphere-hostd) that is still in flight; settle() it. */
  | { kind: "ok"; structured: Record<string, unknown>; driverTasks?: string[]; pending?: Promise<Record<string, unknown>> }
  | { kind: "tool_error"; message: string }
  | { kind: "unknown_tool"; message: string }
  | { kind: "forbidden"; message: string };

/**
 * A tool that starts one driver task returns its state as of the start (guest_exec: exec.status "running",
 * exit_code null). Once that task has finished, replace those same top-level fields with the task's final values,
 * so callers reading the documented fields see the result instead of a stale snapshot.
 */
function settledFields(structured: Record<string, unknown>, tasks: Array<Record<string, unknown>>): Record<string, unknown> {
  if (tasks.length !== 1) return {};
  const result = tasks[0]!.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) return {};
  return Object.fromEntries(Object.entries(result as Record<string, unknown>).filter(([k]) => k in structured));
}

function rpcResult(id: RpcId, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(id: RpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: data === undefined ? { code, message } : { code, message, data } };
}

/** Same rule as the REST error handler in index.ts: never leak SQLite/OpenSSL internals. */
export function safeErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  // OpenSphere's own policy refusals are meant for the caller; internal SQLite/OpenSSL/Node codes are not.
  if (/^ERR_(PROTECTED_VM|MANAGED_VM|PLAN_REQUIRED):/.test(raw)) return raw;
  return /SQLite|error:[0-9a-f]{8}:|(?<![A-Za-z_])ERR_[A-Z]/i.test(raw) ? "Invalid request parameters." : raw;
}

function asStructured(out: unknown): Record<string, unknown> {
  return typeof out === "object" && out !== null && !Array.isArray(out) ? (out as Record<string, unknown>) : { result: out };
}

function encodeCursor(offset: number): string {
  return Buffer.from(JSON.stringify({ o: offset }), "utf-8").toString("base64url");
}

function decodeCursor(cursor: string): number | null {
  try {
    const o = (JSON.parse(Buffer.from(cursor, "base64url").toString("utf-8")) as { o?: unknown }).o;
    return typeof o === "number" && Number.isInteger(o) && o >= 0 ? o : null;
  } catch {
    return null;
  }
}

function pick(row: Record<string, unknown>, fields: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) if (f in row) out[f] = row[f];
  return out;
}

const TARGET_POWER_STATE: Record<PowerAction, string> = {
  on: "poweredOn",
  off: "poweredOff",
  reset: "poweredOn",
  suspend: "suspended",
  shutdown: "poweredOff",
  reboot: "poweredOn",
};

export function buildAgentCard(issuer: string): Record<string, unknown> {
  return {
    name: "OpenSphere Control Plane Agent Interface",
    version: "3.1.0",
    description:
      "AI-native multi-hypervisor virtualization, OpenSDN nftables/OVS microsegmentation, compressed HTML5 RFB console, and OIDC/PKI control plane.",
    protocol: `mcp-${LATEST_PROTOCOL_VERSION}`,
    supported_protocol_versions: [...SUPPORTED_PROTOCOL_VERSIONS],
    endpoints: {
      mcp_http: `${issuer}/mcp`,
      a2a_jsonrpc: `${issuer}/a2a`,
      a2a_agent_card: `${issuer}/.well-known/agent-card.json`,
      oauth_protected_resource: `${issuer}/.well-known/oauth-protected-resource/mcp`,
      openapi: `${issuer}/api/v1/openapi.json`,
      oidc_discovery: `${issuer}/.well-known/openid-configuration`,
      oauth2_token: `${issuer}/oauth2/token`,
      prometheus_metrics: `${issuer}/metrics`,
    },
    authentication: {
      schemes: [
        "oauth2_client_credentials",
        "oidc_pkce_s256",
        "webauthn_passkey",
        "personal_api_token",
      ],
      rbac_roles: ["ReadOnly", "ConsoleOnly", "Operator", "Administrator"],
      supports_dry_run: true,
      audit_hash_chained: true,
    },
    tools_count: MCP_TOOLS.length,
  };
}

const MCP_TOOLS_BY_NAME = new Map(MCP_TOOLS.map((t) => [t.name, t]));
const PARITY_MOD_BY_TOOL = new Map(
  PARITY_MCP_MODULES.flatMap((mod) => mod.tools.map((t) => [t.name, mod] as const)),
);
export type McpToolProfile = "core" | "full";

const CORE_TOOL_NAMES = new Set([
  "opensphere_inventory",
  "opensphere_list_vms",
  "opensphere_list_datastores",
  "opensphere_list_networks",
  "opensphere_create_vm",
  "opensphere_reconfigure_vm",
  "opensphere_power_vm",
  "opensphere_clone_vm",
  "opensphere_delete_vm",
  "opensphere_task_status",
  "opensphere_acquire_console_ticket",
  "opensphere_list_vm_snapshots",
  "opensphere_create_vm_snapshot",
  "opensphere_revert_vm_snapshot",
  "opensphere_delete_vm_snapshot",
]);
const CORE_MCP_TOOLS = MCP_TOOLS.filter((t) => CORE_TOOL_NAMES.has(t.name));

export class OpenSphereMcpHandler {
  private readonly toolsListByRole = new Map<string, Array<Record<string, unknown>>>();
  private readonly advertisedTools: readonly McpToolDef[];
  private readonly instructions: string;
  /** Single-use delete plans issued by dry_run (plan_id -> target), valid 10 minutes. */
  private readonly deletePlans = new Map<string, { vmId: string; sub: string; expires: number }>();
  constructor(
    private sso: SsoService,
    private pki: PkiService,
    private fleet: FleetEngine,
    private scheduler: ClusterScheduler,
    private sdn: SdnAndDataProtection,
    private tickets: ConsoleTicketBroker,
    private supervisor: ServiceSupervisor,
    private terraform: TerraformService = new TerraformService(),
    readonly browser: BrowserBridge = new BrowserBridge(),
    private hostServices?: HostServices,
    private parityCtx?: ParityServerContext,
    private prefetchConsoleBackend?: (ticket: string, vmId: string) => void,
    toolProfile: McpToolProfile = "core",
  ) {
    this.advertisedTools = toolProfile === "full" ? MCP_TOOLS : CORE_MCP_TOOLS;
    this.instructions = toolProfile === "full" ? SERVER_INSTRUCTIONS : SERVER_INSTRUCTIONS + CORE_LIST_INSTRUCTIONS;
  }

  private pctx(): ParityServerContext {
    if (!this.parityCtx) {
      this.parityCtx = buildParityServerContext({
        db: this.fleet.getDb(),
        sso: this.sso,
        fleet: this.fleet,
        sdn: this.sdn,
        drivers: this.fleet.getDriverRegistry(),
      });
    }
    return this.parityCtx;
  }
  private vmHostDriver(vmId: string): string | undefined {
    const row = this.fleet
      .getDb()
      .prepare("SELECT h.driver FROM vms v JOIN hosts h ON h.id = v.host_id WHERE v.id = ?")
      .get(vmId) as { driver: string } | undefined;
    return row?.driver;
  }
  private hs(): HostServices {
    if (!this.hostServices) throw new Error("host services are not available on this server");
    return this.hostServices;
  }

  /** Resolve an outcome's in-flight host-services work into a plain ok / tool_error outcome. */
  async settle(outcome: ToolOutcome): Promise<ToolOutcome> {
    if (outcome.kind !== "ok" || !outcome.pending) return outcome;
    try {
      const structured = await outcome.pending;
      return { kind: "ok", structured, ...(outcome.driverTasks ? { driverTasks: outcome.driverTasks } : {}) };
    } catch (err) {
      return { kind: "tool_error", message: safeErrorMessage(err) };
    }
  }

  /** Browser work runs as a tracked task (MCP/A2A wait for it); the result rides in driver_tasks[0].result. */
  private browserTask(action: string, target: string, actor: string, fn: () => Promise<Record<string, unknown>>, detail: (r: Record<string, unknown>) => string): Record<string, unknown> {
    const taskId = this.fleet.startBackgroundTask(`browser.${action}`, "browser", target, target, actor, async () => {
      const data = await fn();
      return { ok: true, detail: detail(data), data };
    });
    return { task_id: taskId, status: "running", next: "The result is in driver_tasks[0].result." };
  }

  /**
   * Handle one JSON-RPC message or a batch. Returns null when nothing must be sent back
   * (notifications and client responses), which the HTTP layer maps to 202 Accepted.
   */
  async handle(message: unknown, principal: AuthPrincipal, ctx: McpRequestContext = {}): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
    if (Array.isArray(message)) {
      if (message.length === 0) return rpcError(null, -32600, "Invalid Request: empty batch");
      const replies = (await Promise.all(message.map((m) => this.handleOne(m, principal, ctx)))).filter((r): r is JsonRpcResponse => r !== null);
      return replies.length ? replies : null;
    }
    return this.handleOne(message, principal, ctx);
  }

  private async handleOne(message: unknown, principal: AuthPrincipal, ctx: McpRequestContext): Promise<JsonRpcResponse | null> {
    if (typeof message !== "object" || message === null) return rpcError(null, -32600, "Invalid Request: expected a JSON-RPC object");
    const rpc = message as Record<string, unknown>;
    const hasId = "id" in rpc && rpc.id !== undefined;
    const id: RpcId = typeof rpc.id === "string" || typeof rpc.id === "number" ? rpc.id : null;
    if (rpc.jsonrpc !== "2.0") return hasId ? rpcError(id, -32600, 'Invalid Request: jsonrpc must be "2.0"') : null;

    // A response to a server-initiated request: accept silently.
    if (rpc.method === undefined && ("result" in rpc || "error" in rpc)) return null;
    if (typeof rpc.method !== "string" || !rpc.method) return rpcError(id, -32600, "Invalid Request: method must be a non-empty string");
    const method = rpc.method;
    const params = (rpc.params && typeof rpc.params === "object" ? rpc.params : {}) as Record<string, unknown>;

    // Notifications never get a response, even when unknown.
    if (!hasId) return null;

    const meta = (params._meta && typeof params._meta === "object" ? params._meta : {}) as Record<string, unknown>;
    const metaVersion = typeof meta[PROTOCOL_VERSION_META] === "string" ? (meta[PROTOCOL_VERSION_META] as string) : undefined;
    const requestedVersion = metaVersion ?? ctx.protocolVersionHeader;
    const toolName = method === "tools/call" && typeof params.name === "string" ? params.name : undefined;

    // OpenTelemetry MCP semantic conventions: one SERVER span per request, named "{method} {target}",
    // parented on the caller's trace context carried in params._meta (traceparent/tracestate).
    const attributes: Record<string, string> = {
      "mcp.method.name": method,
      ...(ctx.transport === "stdio" ? { "network.transport": "pipe" } : { "network.transport": "tcp", "network.protocol.name": "http" }),
    };
    if (id !== null) attributes["jsonrpc.request.id"] = String(id);
    if (requestedVersion) attributes["mcp.protocol.version"] = requestedVersion;
    if (ctx.clientAddress) attributes["client.address"] = ctx.clientAddress;
    if (toolName) {
      attributes["gen_ai.tool.name"] = toolName;
      attributes["gen_ai.operation.name"] = "execute_tool";
    }
    if (method === "resources/read" && typeof params.uri === "string") attributes["mcp.resource.uri"] = params.uri;
    const started = performance.now();
    const parent = propagation.extract(ROOT_CONTEXT, meta);
    return tracer().startActiveSpan(toolName ? `${method} ${toolName}` : method, { kind: SpanKind.SERVER, attributes }, parent, async (span) => {
      let response: JsonRpcResponse;
      if (metaVersion !== undefined && !ALL_PROTOCOL_VERSIONS.includes(metaVersion)) {
        response = rpcError(id, -32022, `Unsupported protocol version ${metaVersion}`, { supported: [...ALL_PROTOCOL_VERSIONS] });
      } else {
        try {
          response = await this.dispatch(id, method, params, principal);
        } catch (err) {
          response = rpcError(id, -32603, safeErrorMessage(err));
        }
      }
      // Stateless (2026-07-28) results identify the server in _meta.
      if (requestedVersion === STATELESS_PROTOCOL_VERSION && response.result && typeof response.result === "object") {
        const r = response.result as Record<string, unknown>;
        r._meta = { ...((r._meta as Record<string, unknown>) ?? {}), [SERVER_INFO_META]: SERVER_INFO };
      }
      const errorType = classifyError(response);
      if (errorType) {
        span.setAttribute("error.type", errorType);
        span.setStatus({ code: SpanStatusCode.ERROR });
      }
      span.end();
      metrics
        .getMeter("opensphere-mcp", SERVER_INFO.version)
        .createHistogram("mcp.server.operation.duration", { unit: "s", description: "Duration of MCP requests handled by the server" })
        .record((performance.now() - started) / 1000, {
          // Bounded label values: caller-supplied method/tool names must not create unbounded series.
          "mcp.method.name": KNOWN_METHODS.has(method) ? method : "other",
          ...(toolName ? { "gen_ai.tool.name": MCP_TOOLS_BY_NAME.has(resolveToolName(toolName)) ? resolveToolName(toolName) : "other" } : {}),
          ...(errorType ? { "error.type": errorType } : {}),
        });
      return response;
    });
  }

  private async dispatch(id: RpcId, method: string, params: Record<string, unknown>, principal: AuthPrincipal): Promise<JsonRpcResponse> {
    switch (method) {
      case "initialize": {
        const requested = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
        const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested) ? requested : LATEST_PROTOCOL_VERSION;
        return rpcResult(id, {
          protocolVersion,
          capabilities: SERVER_CAPABILITIES,
          serverInfo: SERVER_INFO,
          instructions: this.instructions,
        });
      }
      case "server/discover":
        return rpcResult(id, {
          resultType: "complete",
          capabilities: SERVER_CAPABILITIES,
          instructions: this.instructions,
          ttlMs: LIST_TTL_MS,
          cacheScope: "private",
          _meta: { [SERVER_INFO_META]: SERVER_INFO },
        });
      case "ping":
        return rpcResult(id, {});
      case "tools/list": {
        let tools = this.toolsListByRole.get(principal.role);
        if (!tools) {
          tools = this.advertisedTools.filter((t) => hasRole(principal, t.minRole)).map((t) => ({
            name: t.name,
            title: t.title,
            description: t.description,
            inputSchema: t.inputSchema,
            outputSchema: t.outputSchema ?? ANY_OBJECT,
            annotations: toolAnnotations(t),
            ...(t.uiResource ? { _meta: { ui: { resourceUri: t.uiResource, visibility: ["model", "app"] } } } : {}),
          }));
          this.toolsListByRole.set(principal.role, tools);
        }
        return rpcResult(id, { resultType: "complete", tools, ttlMs: LIST_TTL_MS, cacheScope: "private" });
      }
      // The only resources are static MCP App UIs, identical for every caller.
      case "resources/list":
        return rpcResult(id, {
          resultType: "complete",
          resources: [
            {
              uri: VM_DASHBOARD_URI,
              name: "vm-dashboard",
              title: "OpenSphere VM dashboard",
              description: "Interactive VM table rendered for opensphere_list_vms results (MCP Apps).",
              mimeType: MCP_APP_MIME_TYPE,
            },
          ],
          ttlMs: LIST_TTL_MS,
          cacheScope: "public",
        });
      case "resources/templates/list":
        return rpcResult(id, { resultType: "complete", resourceTemplates: [], ttlMs: LIST_TTL_MS, cacheScope: "public" });
      case "resources/read": {
        if (params.uri !== VM_DASHBOARD_URI) return rpcError(id, -32602, `Resource not found: ${String(params.uri)}`);
        return rpcResult(id, {
          resultType: "complete",
          contents: [{ uri: VM_DASHBOARD_URI, mimeType: MCP_APP_MIME_TYPE, text: VM_DASHBOARD_HTML, _meta: { ui: { prefersBorder: true } } }],
          ttlMs: LIST_TTL_MS,
          cacheScope: "public",
        });
      }
      case "tools/call": {
        const outcome = await this.callToolAndWait(String(params.name || ""), params.arguments === undefined ? {} : params.arguments, principal);
        switch (outcome.kind) {
          case "ok":
            // Compact JSON text for older clients plus the same object as structuredContent.
            return rpcResult(id, {
              resultType: "complete",
              content: [{ type: "text", text: JSON.stringify(outcome.structured) }],
              structuredContent: outcome.structured,
            });
          case "tool_error":
            return rpcResult(id, { resultType: "complete", content: [{ type: "text", text: outcome.message }], isError: true });
          case "unknown_tool":
            return rpcError(id, -32602, outcome.message);
          case "forbidden":
            return rpcError(id, -32003, outcome.message);
        }
      }
      // falls through only if the switch above is not exhaustive
      default:
        return rpcError(id, -32601, `Method not found: ${method}`);
    }
  }

  /**
   * Validate, authorize, and run one tool (or its dry_run plan). Never throws. Shared by MCP and A2A,
   * so both get an OpenTelemetry GenAI "execute_tool {name}" span.
   */
  callTool(rawName: string, args: unknown, principal: AuthPrincipal): ToolOutcome {
    const name = resolveToolName(rawName);
    const dryRun = typeof args === "object" && args !== null && (args as Record<string, unknown>).dry_run === true;
    return tracer().startActiveSpan(
      `execute_tool ${name}`,
      { kind: SpanKind.INTERNAL, attributes: { "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": name, "opensphere.dry_run": dryRun } },
      (span) => {
        try {
          const outcome = this.callToolInner(name, rawName, args, principal);
          if (outcome.kind !== "ok") {
            span.setAttribute("error.type", outcome.kind === "tool_error" ? "tool_error" : outcome.kind);
            span.setStatus({ code: SpanStatusCode.ERROR });
          }
          return outcome;
        } finally {
          span.end();
        }
      },
    );
  }

  private callToolInner(name: string, rawName: string, args: unknown, principal: AuthPrincipal): ToolOutcome {
    const def = MCP_TOOLS.find((t) => t.name === name);
    if (!def) return { kind: "unknown_tool", message: `Unknown MCP tool: ${rawName}` };
    if (!hasRole(principal, def.minRole)) {
      this.sso.recordAudit(`agent:${principal.username}`, `mcp.${name}`, "mcp", "denied", { required: def.minRole, actual: principal.role });
      return { kind: "forbidden", message: `RBAC denied: role '${principal.role}' requires '${def.minRole}' for ${name}` };
    }
    const problems = validateArgs(def.inputSchema, args);
    if (problems.length) return { kind: "tool_error", message: `Invalid arguments for ${name}: ${problems.join("; ")}` };
    const a = args as Record<string, unknown>;
    // Engine methods record tasks synchronously; capture the ones a live driver is still running.
    const running: string[] = [];
    const unsubscribe = this.fleet.onEvent((ev) => {
      const task = ev.task as { id?: unknown; status?: unknown } | undefined;
      if (ev.type === "task.updated" && task?.status === "running" && typeof task.id === "string" && !running.includes(task.id)) running.push(task.id);
    });
    try {
      if (def.mutating && a.dry_run !== true && name !== "opensphere_propose_fleet_mission") {
        const ctx = this.pctx();
        checkAgentWrite(ctx, agentTargetIds(ctx, a.name_pattern ? { ...a, vm_ids: this.resolveVmSelection(a) } : a));
      }
      const out = def.mutating && a.dry_run === true ? this.planDryRun(name, a, principal) : this.execute(name, a, principal);
      // detached tools return their task id and are followed with opensphere_task_status, not awaited here
      const wait = running.length && !DETACHED_TOOLS.has(name) ? { driverTasks: running } : {};
      if (out instanceof Promise) return { kind: "ok", structured: {}, pending: out.then(asStructured), ...wait };
      return { kind: "ok", structured: asStructured(out), ...wait };
    } catch (err) {
      return { kind: "tool_error", message: safeErrorMessage(err) };
    } finally {
      unsubscribe();
    }
  }

  /** opensphere-hostd host services (async: HTTP fan-out to the hosts). */
  private hostServiceCall(name: string, args: Record<string, unknown>, actor: string): Promise<unknown> {
    const hs = this.hs();
    const cid = String(args.cluster_id ?? "");
    const { dry_run: _d, cluster_id: _c, ...body } = args;
    switch (name) {
      case "opensphere_host_services_status":
        if (args.host_id) return Promise.all([hs.hostStatus(String(args.host_id)), hs.storageStatus(String(args.host_id))]).then(([h, st]) => ({ ...h, storage: st.storage, ceph: st.ceph }));
        if (args.cluster_id) return hs.clusterStatus(cid);
        return Promise.reject(new Error("give host_id or cluster_id"));
      case "opensphere_deploy_overlay":
        return hs.deployOverlay(cid, body, actor);
      case "opensphere_remove_overlay":
        return hs.removeOverlay(cid, String(args.id), actor);
      case "opensphere_apply_host_firewall":
        return args.action === "remove" ? hs.removeDfw(cid, String(args.family || "bridge"), actor) : hs.applyDfw(cid, { family: args.family }, actor);
      case "opensphere_configure_ha":
        return hs.configureHa(cid, body, actor);
      case "opensphere_disable_ha":
        return hs.disableHa(cid, actor);
      case "opensphere_ha_status":
        return hs.haStatus(cid);
      case "opensphere_start_replication":
        return hs.startReplication(String(args.vm_id), String(args.target_host_id), actor, { mode: args.mode, interval_sec: args.interval_sec });
      case "opensphere_stop_replication":
        return hs.stopReplication(String(args.vm_id), actor, { mode: args.mode });
      case "opensphere_create_zfs_pool":
        return hs.createZfsPool(String(args.host_id), args, actor);
      case "opensphere_deploy_ceph":
        return hs.deployCeph(cid, body, actor);
      case "opensphere_replication_status":
        return hs.replicationStatus(String(args.vm_id));
      case "opensphere_fence_host":
        return hs.fenceHost(String(args.host_id), { confirm_host_name: args.confirm_host_name, fence: args.fence }, actor);
      default:
        return Promise.reject(new Error(`not a host-services tool: ${name}`));
    }
  }

  /** dry_run for host-services tools: the same validation and per-host call construction, run in plan mode. */
  private async planHostService(name: string, args: Record<string, unknown>, principal: AuthPrincipal) {
    const envelope = { dry_run: true, tool: name, actor: principal.username };
    try {
      const plan = (await this.hs().plan(() => this.hostServiceCall(name, args, `agent:${principal.username}`))) as Record<string, unknown>;
      const warnings = Array.isArray(plan.warnings) ? (plan.warnings as string[]) : [];
      return { ...envelope, valid: true, errors: [], warnings, plan };
    } catch (err) {
      return { ...envelope, valid: false, errors: [safeErrorMessage(err)], warnings: [], plan: {} };
    }
  }

  /** Engine task rows for driver work a tool call started, after it finishes. */
  async settleDriverTasks(taskIds: string[]): Promise<Array<Record<string, unknown>>> {
    const rows = await Promise.all(taskIds.map((id) => this.fleet.waitForTask(id)));
    return rows.filter((r): r is Record<string, unknown> => r !== null).map((r) => {
      const result = this.fleet.taskResult(String(r.id));
      return { id: r.id, action: r.action, status: r.status, detail: r.detail, ...(result ? { result } : {}) };
    });
  }

  /**
   * callTool, then wait for any live hypervisor work it started. A driver failure turns the call into a
   * tool error: the control-plane record changed, but the host did not do what was asked.
   */
  async callToolAndWait(rawName: string, args: unknown, principal: AuthPrincipal): Promise<ToolOutcome> {
    const outcome = await this.settle(this.callTool(rawName, args, principal));
    if (outcome.kind !== "ok" || !outcome.driverTasks?.length) return outcome;
    const tasks = await this.settleDriverTasks(outcome.driverTasks);
    const failed = tasks.filter((t) => t.status !== "success");
    if (failed.length) {
      const prefix = failed.every((t) => /^(browser|terraform)\./.test(String(t.action))) ? "Failed" : "Hypervisor operation failed";
      return { kind: "tool_error", message: `${prefix}: ${failed.map((t) => `${t.action}: ${String(t.detail)}`).join("; ")}` };
    }
    return { kind: "ok", structured: { ...outcome.structured, ...settledFields(outcome.structured, tasks), driver_tasks: tasks } };
  }

  private execute(name: string, args: Record<string, unknown>, principal: AuthPrincipal): unknown {
    const actor = `agent:${principal.username}`;
    switch (name) {
      case "opensphere_inventory":
        return this.inventory(args.detail === "full");
      case "opensphere_list_vms":
        return this.listVms(args);
      case "opensphere_create_vm":
        return this.fleet.createVm(args as Parameters<FleetEngine["createVm"]>[0], actor);
      case "opensphere_power_vm":
        return this.fleet.powerVm(String(args.vm_id), String(args.action) as PowerAction, actor);
      case "opensphere_reconfigure_vm": {
        const change: Record<string, unknown> = {};
        for (const k of ["name", "vcpus", "memory_mb", "add_disk_gb", "cdrom_iso", "notes"]) if (k in args) change[k] = args[k];
        if (Object.keys(change).length === 0) throw new Error("Nothing to change: pass at least one of name, vcpus, memory_mb, add_disk_gb, cdrom_iso, notes");
        return this.fleet.reconfigureVm(String(args.vm_id), change, actor);
      }
      case "opensphere_clone_vm":
        return this.fleet.cloneVm(String(args.vm_id), String(args.name), args.host_id ? String(args.host_id) : undefined, actor);
      case "opensphere_migrate_vm": {
        const vmId = String(args.vm_id);
        const targetHostId = String(args.host_id);
        const dstRow = this.fleet
          .getDb()
          .prepare("SELECT driver FROM hosts WHERE id = ?")
          .get(targetHostId) as { driver: string } | undefined;
        if (this.vmHostDriver(vmId) === "esxi-bridge" && dstRow?.driver === "esxi-bridge") {
          return migrateEsxiToEsxiVm(this.pctx(), vmId, { host_id: targetHostId }, actor);
        }
        return this.fleet.migrateVm(vmId, targetHostId, actor);
      }
      case "opensphere_organize_vms": {
        const ids = this.resolveVmSelection(args);
        const change: { owner?: string | null; group?: string | null } = {};
        if ("owner" in args) change.owner = args.owner as string | null;
        if ("group" in args) change.group = args.group as string | null;
        return this.fleet.organizeVms(ids, change, actor);
      }
      case "opensphere_sort_rules": {
        if (args.action === "list") return { rules: this.fleet.listSortRules() };
        if (args.action === "add") return this.fleet.addSortRule({ kind: String(args.kind ?? ""), pattern: String(args.pattern ?? ""), value: String(args.value ?? ""), priority: args.priority as number | undefined }, actor);
        if (args.action === "remove") return this.fleet.removeSortRule(String(args.rule_id ?? ""), actor);
        throw new Error("action must be list, add or remove");
      }
      case "opensphere_delete_vm": {
        const vmId = String(args.vm_id);
        const plan = this.deletePlans.get(String(args.plan_id ?? ""));
        if (!plan || plan.vmId !== vmId || plan.sub !== principal.sub || plan.expires < Date.now()) {
          throw new Error("ERR_PLAN_REQUIRED: call opensphere_delete_vm with dry_run=true first and pass its plan_id (valid 10 minutes, single use)");
        }
        this.deletePlans.delete(String(args.plan_id));
        const vm = this.fleet.getVm(vmId);
        this.fleet.deleteVm(vmId, actor);
        return { deleted: vmId, name: vm?.name ?? null };
      }
      case "opensphere_host_services_status":
      case "opensphere_deploy_overlay":
      case "opensphere_remove_overlay":
      case "opensphere_apply_host_firewall":
      case "opensphere_configure_ha":
      case "opensphere_disable_ha":
      case "opensphere_ha_status":
      case "opensphere_start_replication":
      case "opensphere_stop_replication":
      case "opensphere_replication_status":
      case "opensphere_fence_host":
      case "opensphere_create_zfs_pool":
      case "opensphere_deploy_ceph":
        return this.hostServiceCall(name, args, actor);
      case "opensphere_drs_analyze":
        return this.scheduler.analyzeCluster(String(args.cluster_id));
      case "opensphere_drs_rebalance":
        return this.scheduler.executeDrsRebalance(String(args.cluster_id), actor);
      case "opensphere_ha_failover":
        return this.scheduler.simulateHostFailureHa(String(args.host_id), actor);
      case "opensphere_dfw_evaluate":
        return this.sdn.evaluatePacket({
          src_ip: String(args.src_ip),
          dst_ip: String(args.dst_ip),
          protocol: String(args.protocol) as "TCP" | "UDP" | "ICMP",
          port: Number(args.port),
          direction: String(args.direction) as "INGRESS" | "EGRESS",
          network_id: args.network_id ? String(args.network_id) : undefined,
        });
      case "opensphere_export_nftables":
        return String(args.format || "nftables") === "ovs" ? this.sdn.compileOvsFlows() : this.sdn.compileNftablesRuleset();
      case "opensphere_create_backup": {
        const vmId = String(args.vm_id);
        const policy = String(args.policy || "agent-triggered");
        if (this.vmHostDriver(vmId) === "esxi-bridge") {
          return createRealOrSimBackup(this.pctx(), vmId, policy, actor);
        }
        return this.sdn.createBackup(vmId, policy, actor);
      }
      case "opensphere_prune_backups":
        return pruneBackupsWithArchives(
          this.pctx(),
          args.vm_id ? String(args.vm_id) : undefined,
          args.retention_count !== undefined ? Number(args.retention_count) : 3,
          actor,
        );
      case "opensphere_register_host":
        return this.fleet.registerHost(
          {
            cluster_id: String(args.cluster_id),
            name: String(args.name),
            address: String(args.address),
            driver: String(args.driver) as DriverKind,
            cpu_model: args.cpu_model ? String(args.cpu_model) : undefined,
            cpu_cores: args.cpu_cores !== undefined ? Number(args.cpu_cores) : undefined,
            memory_mb: args.memory_mb !== undefined ? Number(args.memory_mb) : undefined,
            hypervisor_version: args.hypervisor_version ? String(args.hypervisor_version) : undefined,
            tls_fingerprint: args.tls_fingerprint ? String(args.tls_fingerprint) : undefined,
          },
          actor,
        );
      case "opensphere_plan_esxi_to_kvm_migration":
        return this.fleet.planEsxiToKvmMigration({
          esxi_host_id: String(args.esxi_host_id),
          target_kvm_host_id: String(args.target_kvm_host_id),
          vm_id: args.vm_id ? String(args.vm_id) : undefined,
          vm_name: args.vm_name ? String(args.vm_name) : undefined,
          guest_os: args.guest_os ? String(args.guest_os) : undefined,
          vcpus: args.vcpus !== undefined ? Number(args.vcpus) : undefined,
          memory_mb: args.memory_mb !== undefined ? Number(args.memory_mb) : undefined,
          disk_gb: args.disk_gb !== undefined ? Number(args.disk_gb) : undefined,
          migration: parseEsxiMigrationOptions(args),
        });
      case "opensphere_migrate_from_esxi":
        return this.fleet.startMigrateFromEsxi(
          {
            esxi_host_id: String(args.esxi_host_id),
            target_kvm_host_id: String(args.target_kvm_host_id),
            vm_id: args.vm_id ? String(args.vm_id) : undefined,
            vm_name: args.vm_name ? String(args.vm_name) : undefined,
            start_on_target: typeof args.start_on_target === "boolean" ? args.start_on_target : undefined,
            migration: parseEsxiMigrationOptions(args),
          },
          actor,
        );
      case "opensphere_task_status":
        return visibleTaskStatus(this.pctx(), String(args.task_id), principal);
      case "opensphere_export_vm_ova_info": {
        const vmId = String(args.vm_id);
        if (this.vmHostDriver(vmId) === "esxi-bridge") {
          return exportVmOvaRealOrSim(this.pctx(), vmId, actor).then((ova) => ({
            filename: ova.filename,
            size_bytes: ova.sizeBytes,
            manifest_sha256: ova.manifestSha256,
            archive_sha256: ova.archiveSha256,
            files: ova.files,
          }));
        }
        const ova = this.fleet.exportVmOva(vmId, actor);
        return {
          filename: ova.filename,
          size_bytes: ova.sizeBytes,
          manifest_sha256: ova.manifestSha256,
          archive_sha256: ova.archiveSha256,
          files: ova.files,
        };
      }
      case "opensphere_acquire_console_ticket": {
        const vmId = String(args.vm_id);
        const viewOnly = args.view_only === true || principal.role === "ReadOnly";
        if (!this.fleet.getVm(vmId)) throw new Error("VM not found");
        if (!vmAccess(this.pctx(), principal)(vmId, viewOnly ? CONSOLE_VIEW_PERMISSIONS : CONSOLE_PERMISSIONS)) throw new Error("VM access denied");
        const issued = this.tickets.issue(vmId, principal.sub, actor, 60, { viewOnly });
        this.prefetchConsoleBackend?.(issued.ticket, vmId);
        return issued;
      }
      case "opensphere_verify_audit":
        return { chain: this.sso.verifyAuditChain(true), pki_certs: this.pki.listCertificates().length };
      case "opensphere_list_drivers":
        return { drivers: listDriverCapabilities() };
      case "opensphere_sync_host_inventory":
        return this.fleet.startHostInventorySync(String(args.host_id), actor);
      case "opensphere_list_services":
        return { services: this.supervisor.list() };
      case "opensphere_list_vm_media": {
        const narrowed = args.vm_ids !== undefined || args.name_pattern !== undefined;
        return this.fleet.startVmMediaScan(String(args.host_id), narrowed ? this.resolveVmSelection(args) : null, actor);
      }
      case "opensphere_find_datastore_files": {
        const patterns = Array.isArray(args.patterns) && args.patterns.length ? (args.patterns as unknown[]).map(String).slice(0, 10) : ["*.iso"];
        return this.fleet.startDatastoreFileSearch(String(args.host_id), patterns, actor);
      }
      case "opensphere_terraform_plan": {
        const workspace = String(args.workspace);
        const targets = Array.isArray(args.targets) ? (args.targets as unknown[]).map(String) : [];
        const { record, done } = this.terraform.startPlan(principal.sub, workspace, args.destroy === true, targets);
        const taskId = this.fleet.startBackgroundTask("terraform.plan", "terraform", record.plan_id, workspace, actor, () => done);
        return { plan_id: record.plan_id, workspace, destroy: record.destroy, status: "planning", task_id: taskId, next: "The finished plan is in driver_tasks[0].result; apply it with opensphere_terraform_apply and this plan_id." };
      }
      case "opensphere_terraform_apply": {
        const { record, done } = this.terraform.startApply(String(args.plan_id), principal.sub);
        const taskId = this.fleet.startBackgroundTask("terraform.apply", "terraform", record.plan_id, record.workspace, actor, () => done);
        return { plan_id: record.plan_id, workspace: record.workspace, destroy: record.destroy, status: "applying", task_id: taskId };
      }
      case "opensphere_browser_status":
        return this.browserTask(
          "status",
          "browser",
          actor,
          async () => {
            const status = (await this.browser.status()) as unknown as Record<string, unknown>;
            return status.connected ? { ...status, open_tabs: await this.browser.listPages() } : status;
          },
          (r) => (r.connected ? `Connected to ${(r.connection as { label: string }).label}` : "Not connected"),
        );
      case "opensphere_browser_open": {
        const label = String(args.url ?? args.attach_to ?? "new tab").slice(0, 120);
        return this.browserTask(
          "open",
          label,
          actor,
          async () => (await this.browser.open({ url: args.url as string | undefined, attach_to: args.attach_to as string | undefined, mode: args.mode as never })) as unknown as Record<string, unknown>,
          (r) => `Opened ${String(r.tab_id)}: ${String(r.title || r.url)} (${String(r.browser)})`,
        );
      }
      case "opensphere_browser_observe": {
        const tabId = String(args.tab_id);
        this.browser.tab(tabId);
        return this.browserTask("observe", tabId, actor, async () => (await this.browser.observe(tabId, { text: args.text !== false })) as unknown as Record<string, unknown>, (r) => `Read ${tabId}: ${String(r.title || r.url)}`);
      }
      case "opensphere_browser_act": {
        const tabId = String(args.tab_id);
        this.browser.tab(tabId);
        const what = `${String(args.action)}${args.element_id ? ` #${String(args.element_id)}` : ""}`;
        return this.browserTask(
          "act",
          tabId,
          actor,
          async () => this.browser.act(tabId, { action: String(args.action), element_id: args.element_id as number | undefined, value: args.value as string | undefined, key: args.key as string | undefined, observe: args.observe as boolean | undefined }),
          (r) => `${tabId} ${what}: ${String(r.result)}`,
        );
      }
      case "opensphere_browser_tab": {
        const tabId = String(args.tab_id);
        this.browser.tab(tabId);
        return this.browserTask("tab", tabId, actor, async () => this.browser.tabAction(tabId, { action: String(args.action), url: args.url as string | undefined }), (r) => `${tabId}: ${String(r.result)}`);
      }
      case "opensphere_browser_evaluate": {
        const tabId = String(args.tab_id);
        this.browser.tab(tabId);
        return this.browserTask("evaluate", tabId, actor, async () => this.browser.evaluate(tabId, String(args.expression)), () => `${tabId}: ran a script`);
      }
      default: {
        const mod = PARITY_MOD_BY_TOOL.get(name);
        if (mod) {
          const res = mod.execute(name, args, this.pctx(), principal);
          if (res !== undefined) return res;
        }
        throw new Error(`Unimplemented tool ${name}`);
      }
    }
  }

  private inventory(full: boolean): Record<string, unknown> {
    const inv = this.fleet.getInventory();
    if (full) return inv as unknown as Record<string, unknown>;
    const rows = (list: unknown[], fields: string[]) => (list as Array<Record<string, unknown>>).map((r) => pick(r, fields));
    return {
      summary: inv.summary,
      clusters: rows(inv.clusters, ["id", "name", "datacenter_id", "ha_enabled", "drs_mode"]),
      hosts: rows(inv.hosts, ["id", "name", "cluster_id", "driver", "status", "maintenance_mode", "cpu_cores", "memory_mb", "memory_used_mb"]),
      datastores: rows(inv.datastores, ["id", "name", "ds_type", "capacity_gb", "free_gb"]),
      networks: rows(inv.networks, ["id", "name"]),
    };
  }

  private listVms(args: Record<string, unknown>): Record<string, unknown> {
    const inv = this.fleet.getInventory();
    const hosts = inv.hosts as Array<{ id?: unknown; name?: unknown; driver?: unknown }>;
    const hostDriver = new Map(hosts.map((h) => [String(h.id), h.driver as Parameters<FleetEngine["isSimulatedTelemetry"]>[0]]));
    let vms: Array<Record<string, unknown>> = (inv.vms as unknown as Array<Record<string, unknown>>).map((v) => {
      const hid = String(v.host_id);
      return {
        ...v,
        telemetry_source: this.fleet.telemetrySourceForDriver(hid, hostDriver.get(hid)),
      };
    });
    if (args.power_state) vms = vms.filter((v) => v.power_state === args.power_state);
    if (args.host_id) vms = vms.filter((v) => v.host_id === args.host_id);
    if (args.group) vms = vms.filter((v) => String(v.group ?? "").toLowerCase() === String(args.group).toLowerCase());
    if (args.owner) vms = vms.filter((v) => String(v.owner ?? "").toLowerCase() === String(args.owner).toLowerCase());
    if (args.count_by) {
      const key = String(args.count_by);
      const hostName = new Map(hosts.map((h) => [h.id, String(h.name)]));
      const counts = new Map<string, { total: number; on: number; off: number; suspended: number; vcpus: number; memMb: number }>();
      for (const v of vms) {
        const k = key === "host" ? hostName.get(v.host_id) ?? String(v.host_id) : String(v[key] ?? (key === "owner" ? "Unassigned" : "none"));
        const c = counts.get(k) ?? { total: 0, on: 0, off: 0, suspended: 0, vcpus: 0, memMb: 0 };
        c.total++;
        if (v.power_state === "poweredOn") c.on++;
        else if (v.power_state === "suspended") c.suspended++;
        else c.off++;
        c.vcpus += Number(v.vcpus ?? 0);
        c.memMb += Number(v.memory_mb ?? 0);
        counts.set(k, c);
      }
      return {
        count_by: key,
        total: vms.length,
        counts: [...counts.entries()]
          .sort((a, b) => b[1].total - a[1].total)
          .map(([value, c]) => ({
            value,
            total: c.total,
            powered_on: c.on,
            powered_off: c.off,
            suspended: c.suspended,
            vcpus: c.vcpus,
            memory_gb: Math.round((c.memMb / 1024) * 10) / 10,
          })),
      };
    }
    if (args.name_contains) {
      const needle = String(args.name_contains).toLowerCase();
      vms = vms.filter((v) => String(v.name).toLowerCase().includes(needle));
    }
    const offset = args.cursor === undefined ? 0 : decodeCursor(String(args.cursor));
    if (offset === null) throw new Error("Invalid cursor; pass next_cursor from a previous response");
    const limit = args.limit === undefined ? 50 : Number(args.limit);
    const fields = Array.isArray(args.fields) && args.fields.length ? (args.fields as string[]) : DEFAULT_VM_FIELDS;
    const page = vms.slice(offset, offset + limit);
    return {
      items: fields.includes("*") ? page : page.map((v) => pick(v, fields)),
      total: vms.length,
      next_cursor: offset + limit < vms.length ? encodeCursor(offset + limit) : null,
    };
  }

  /** Read-only validation of a mutating call; returns what would happen without side effects. */
  /** VM ids from vm_ids and/or a case-insensitive name pattern (both may be given; the union is used). */
  private resolveVmSelection(args: Record<string, unknown>): string[] {
    const ids = new Set<string>(Array.isArray(args.vm_ids) ? (args.vm_ids as unknown[]).map(String) : []);
    if (typeof args.name_pattern === "string" && args.name_pattern) {
      let re: RegExp;
      try {
        re = new RegExp(args.name_pattern, "i");
      } catch {
        throw new Error("name_pattern is not a valid regular expression");
      }
      for (const v of this.fleet.listVms()) if (re.test(v.name)) ids.add(v.id);
    }
    if (!ids.size) throw new Error("No VMs selected: give vm_ids and/or a name_pattern that matches");
    return [...ids];
  }

  private planDryRun(name: string, args: Record<string, unknown>, principal: AuthPrincipal): Record<string, unknown> | Promise<Record<string, unknown>> {
    // hostd tools that live in a parity module plan through that module, not the host-services switch
    const ownedByModule = PARITY_MCP_MODULES.some((mod) => mod.planDryRun !== undefined && mod.tools.some((t) => t.name === name));
    if (MCP_TOOLS_BY_NAME.get(name)?.tags.includes("hostd") && !ownedByModule) return this.planHostService(name, args, principal);
    const inv = this.fleet.getInventory();
    const hosts = inv.hosts as Array<Record<string, unknown>>;
    const clusters = inv.clusters as Array<Record<string, unknown>>;
    const vms = inv.vms as unknown as VmRow[];
    const errors: string[] = [];
    const warnings: string[] = [];
    let plan: Record<string, unknown> = {};

    const findVm = (vmId: unknown) => {
      const vm = vms.find((v) => v.id === vmId);
      if (!vm) errors.push(`VM ${String(vmId)} not found`);
      return vm;
    };
    const findHost = (hostId: unknown, forPlacement: boolean) => {
      const host = hosts.find((h) => h.id === hostId);
      if (!host) {
        errors.push(`Host ${String(hostId)} not found`);
        return undefined;
      }
      if (forPlacement && Number(host.maintenance_mode) === 1) errors.push(`Host ${String(host.name)} is in maintenance mode`);
      if (forPlacement && host.status !== "connected") errors.push(`Host ${String(host.name)} is ${String(host.status)}, not connected`);
      return host;
    };

    switch (name) {
      case "opensphere_create_vm": {
        const host = findHost(args.host_id, true);
        const ds = (inv.datastores as Array<Record<string, unknown>>).find((d) => d.id === args.datastore_id);
        if (!ds) errors.push(`Datastore ${String(args.datastore_id)} not found`);
        if (!(inv.networks as Array<Record<string, unknown>>).some((n) => n.id === args.network_id)) {
          errors.push(`Network ${String(args.network_id)} not found`);
        }
        if (vms.some((v) => v.name === String(args.name).trim())) warnings.push(`A VM named ${String(args.name)} already exists`);
        if (ds && Number(ds.capacity_gb) === 0) {
          warnings.push(`Free space on datastore ${String(ds.name)} is not known to OpenSphere; check it on the host`);
        } else if (ds && args.disk_gb !== undefined && Number(args.disk_gb) > Number(ds.free_gb)) {
          errors.push(`Datastore ${String(ds.name)} has ${String(ds.free_gb)} GB free, request needs ${String(args.disk_gb)} GB`);
        }
        plan = {
          would_create: {
            name: args.name,
            host: host ? { id: host.id, name: host.name, driver: host.driver } : null,
            datastore_id: args.datastore_id,
            network_id: args.network_id,
            vcpus: args.vcpus ?? null,
            memory_mb: args.memory_mb ?? null,
            disk_gb: args.disk_gb ?? null,
            power_on: Boolean(args.power_on),
          },
        };
        break;
      }
      case "opensphere_organize_vms": {
        let ids: string[] = [];
        try {
          ids = this.resolveVmSelection(args);
        } catch (err) {
          errors.push(err instanceof Error ? err.message : String(err));
        }
        if (!("owner" in args) && !("group" in args)) errors.push("Give owner and/or group (null hands it back to the rules)");
        plan = {
          would_update: ids.map((id) => { const v = vms.find((x) => x.id === id); return { id, name: v?.name ?? null }; }),
          owner: "owner" in args ? (args.owner ?? "auto") : "unchanged",
          group: "group" in args ? (args.group ?? "auto") : "unchanged",
        };
        break;
      }
      case "opensphere_sort_rules": {
        if (args.action === "list") plan = { rules: this.fleet.listSortRules() };
        else if (args.action === "add") {
          if (!args.kind || !args.pattern || !args.value) errors.push("add needs kind, pattern and value");
          else {
            let re: RegExp | null = null;
            try {
              re = new RegExp(String(args.pattern), "i");
            } catch {
              errors.push("pattern is not a valid regular expression");
            }
            plan = { would_add: { kind: args.kind, pattern: args.pattern, value: args.value, priority: args.priority ?? 100 }, matches_now: re ? vms.filter((v) => re!.test(v.name)).map((v) => v.name) : [] };
          }
        } else if (args.action === "remove") {
          const r = this.fleet.listSortRules().find((x) => x.id === args.rule_id);
          if (!r) errors.push(`Sort rule ${String(args.rule_id)} not found`);
          plan = { would_remove: r ?? null };
        }
        break;
      }
      case "opensphere_delete_vm": {
        const vm = findVm(args.vm_id);
        if (vm) {
          const reason = this.fleet.vmGuardReason(vm.id, "delete");
          if (reason) errors.push(reason);
          const owner = this.fleet.externalOwnerOf(vm as VmRow & { external_id?: string | null; managed_by?: string | null });
          if (!reason && owner) warnings.push(`${vm.name} is managed by ${owner}; deleting it here leaves that tool's state out of date (prefer opensphere_terraform_plan with destroy)`);
          if (vm.power_state !== "poweredOff") errors.push(`VM ${vm.name} is ${vm.power_state}; power it off first`);
          const host = hosts.find((h) => h.id === vm.host_id);
          plan = {
            would_delete: { id: vm.id, name: vm.name, host: host ? { id: host.id, name: host.name, driver: host.driver } : null, external_id: (vm as VmRow & { external_id?: string | null }).external_id ?? null },
            irreversible: true,
          };
          if (errors.length === 0) {
            const planId = crypto.randomUUID();
            this.deletePlans.set(planId, { vmId: vm.id, sub: principal.sub, expires: Date.now() + 10 * 60_000 });
            for (const [k, v] of this.deletePlans) if (v.expires < Date.now()) this.deletePlans.delete(k);
            plan.plan_id = planId;
            plan.next = `Call opensphere_delete_vm with vm_id=${vm.id} and plan_id=${planId} within 10 minutes to delete it.`;
          }
        }
        break;
      }
      case "opensphere_power_vm": {
        const vm = findVm(args.vm_id);
        const action = String(args.action) as PowerAction;
        if (vm) {
          const reason = this.fleet.vmGuardReason(vm.id, "power");
          if (reason) errors.push(reason);
          const to = TARGET_POWER_STATE[action];
          if (action !== "reset" && vm.power_state === to) warnings.push(`VM ${vm.name} is already ${to}; no change`);
          if (action === "reset" && vm.power_state !== "poweredOn") warnings.push(`VM ${vm.name} is ${vm.power_state}; reset will power it on`);
          if ((action === "shutdown" || action === "reboot") && vm.power_state !== "poweredOn") errors.push(`Guest ${action} needs a powered-on VM; ${vm.name} is ${vm.power_state}`);
          plan = { vm: { id: vm.id, name: vm.name }, action, from: vm.power_state, to, interrupts_guest: action === "off" || action === "reset", via_guest_tools: action === "shutdown" || action === "reboot" };
        }
        break;
      }
      case "opensphere_reconfigure_vm": {
        const vm = findVm(args.vm_id);
        if (vm) {
          const reason = this.fleet.vmGuardReason(vm.id, "reconfigure");
          if (reason) errors.push(reason);
          const keys = ["name", "vcpus", "memory_mb", "add_disk_gb", "cdrom_iso", "notes"].filter((k) => k in args);
          if (keys.length === 0) errors.push("Nothing to change");
          if (typeof args.name === "string" && vms.some((v) => v.name === args.name && v.id !== vm.id)) warnings.push(`A VM named ${args.name} already exists`);
          if (vm.power_state === "poweredOn" && ("vcpus" in args || "memory_mb" in args)) warnings.push("CPU/memory changes on a running VM need hot-add enabled; otherwise the hypervisor refuses and nothing changes");
          const before: Record<string, unknown> = {};
          const after: Record<string, unknown> = {};
          for (const k of keys) {
            before[k] = k === "add_disk_gb" ? vm.disk_gb : k === "cdrom_iso" ? "(current media)" : (vm as unknown as Record<string, unknown>)[k];
            after[k] = k === "add_disk_gb" ? Number(vm.disk_gb) + Number(args.add_disk_gb) : args[k] === null ? "eject" : args[k];
          }
          plan = { vm: { id: vm.id, name: vm.name }, before, after };
        }
        break;
      }
      case "opensphere_clone_vm": {
        const vm = findVm(args.vm_id);
        const targetHostId = args.host_id ?? vm?.host_id;
        const host = targetHostId !== undefined ? findHost(targetHostId, true) : undefined;
        if (vms.some((v) => v.name === String(args.name).trim())) warnings.push(`A VM named ${String(args.name)} already exists`);
        plan = { source_vm: vm ? { id: vm.id, name: vm.name } : null, clone_name: args.name, target_host: host ? { id: host.id, name: host.name } : null };
        break;
      }
      case "opensphere_migrate_from_esxi": {
        try {
          plan = {
            ...this.fleet.planEsxiToKvmMigration({
              esxi_host_id: String(args.esxi_host_id),
              target_kvm_host_id: String(args.target_kvm_host_id),
              vm_id: args.vm_id ? String(args.vm_id) : undefined,
              vm_name: args.vm_name ? String(args.vm_name) : undefined,
              migration: parseEsxiMigrationOptions(args),
            }),
          };
        } catch (e) {
          errors.push(e instanceof Error ? e.message : String(e));
        }
        if (!args.vcenter_path) warnings.push("vcenter_path not given: it is looked up in vCenter when the migration runs (the plan shows the default).");
        warnings.push("Runs as a task: the call returns task_id at once; follow it with opensphere_task_status.");
        break;
      }
      case "opensphere_migrate_vm": {
        const vm = findVm(args.vm_id);
        const host = findHost(args.host_id, true);
        const reason = vm ? this.fleet.vmGuardReason(vm.id, "migrate") : null;
        if (reason) errors.push(reason);
        if (vm && host && vm.host_id === host.id) errors.push(`VM ${vm.name} is already on host ${String(host.name)}`);
        plan = { vm: vm ? { id: vm.id, name: vm.name } : null, from_host_id: vm?.host_id ?? null, to_host_id: host?.id ?? null };
        break;
      }
      case "opensphere_drs_rebalance": {
        if (!clusters.some((c) => c.id === args.cluster_id)) errors.push(`Cluster ${String(args.cluster_id)} not found`);
        else plan = { analysis: this.scheduler.analyzeCluster(String(args.cluster_id)) };
        break;
      }
      case "opensphere_ha_failover": {
        const host = findHost(args.host_id, false);
        if (host) {
          const cluster = clusters.find((c) => c.id === host.cluster_id);
          const affected = vms.filter((v) => v.host_id === host.id && v.power_state === "poweredOn");
          const targets = hosts.filter(
            (h) => h.cluster_id === host.cluster_id && h.id !== host.id && h.status === "connected" && Number(h.maintenance_mode) === 0,
          );
          if (Number(cluster?.ha_enabled) !== 1) warnings.push(`HA is disabled on cluster ${String(cluster?.name ?? host.cluster_id)}; VMs would not restart`);
          if (!targets.length) warnings.push("No healthy target hosts; affected VMs would stay down");
          plan = {
            host_marked_failed: { id: host.id, name: host.name },
            affected_vms: affected.map((v) => ({ id: v.id, name: v.name, memory_mb: v.memory_mb })),
            candidate_target_hosts: targets.map((h) => ({ id: h.id, name: h.name, memory_used_mb: h.memory_used_mb, memory_mb: h.memory_mb })),
          };
        }
        break;
      }
      case "opensphere_create_backup": {
        const vm = findVm(args.vm_id);
        plan = { vm: vm ? { id: vm.id, name: vm.name, disk_gb: vm.disk_gb } : null, policy: args.policy ?? "agent-triggered" };
        break;
      }
      case "opensphere_prune_backups": {
        const keep = args.retention_count === undefined ? 3 : Number(args.retention_count);
        const vmIds = args.vm_id ? [String(args.vm_id)] : vms.map((v) => v.id);
        const wouldDelete: Array<Record<string, unknown>> = [];
        let kept = 0;
        for (const vid of vmIds) {
          const rows = this.sdn.listBackups(vid) as Array<Record<string, unknown>>;
          kept += Math.min(keep, rows.length);
          for (const b of rows.slice(keep)) wouldDelete.push({ id: b.id, vm_id: vid, created_at: b.created_at, size_mb: b.size_mb });
        }
        plan = {
          retention_count: keep,
          would_delete: wouldDelete,
          would_keep_count: kept,
          would_free_mb: wouldDelete.reduce((s, b) => s + Number(b.size_mb || 0), 0),
        };
        break;
      }
      case "opensphere_register_host": {
        if (!clusters.some((c) => c.id === args.cluster_id)) errors.push(`Cluster ${String(args.cluster_id)} not found`);
        if (hosts.some((h) => h.name === args.name)) errors.push(`A host named ${String(args.name)} already exists`);
        if (args.driver !== "simulator") warnings.push(`Driver ${String(args.driver)} contacts a live host at ${String(args.address)} when live drivers are enabled`);
        plan = { would_register: { cluster_id: args.cluster_id, name: args.name, address: args.address, driver: args.driver } };
        break;
      }
      case "opensphere_browser_open":
        if (!args.url && !args.attach_to) warnings.push("No url or attach_to: would open a blank tab");
        plan = { would_open: args.attach_to ? { attach_to: args.attach_to } : { url: args.url ?? "about:blank" }, mode: args.mode ?? "auto", browser: this.browser.enabled() ? "enabled" : "off (OPENSPHERE_BROWSER=off)" };
        if (!this.browser.enabled()) errors.push("Browser automation is off (OPENSPHERE_BROWSER=off)");
        break;
      case "opensphere_browser_act":
      case "opensphere_browser_tab":
      case "opensphere_browser_evaluate": {
        const d = this.browser.describe(String(args.tab_id), typeof args.element_id === "number" ? args.element_id : undefined);
        if (!d.tab) errors.push(`Unknown tab ${String(args.tab_id)}`);
        if (name === "opensphere_browser_act" && args.element_id && d.tab && !d.element) warnings.push(`Element ${String(args.element_id)} was not in the last observation of ${String(args.tab_id)}`);
        if (name === "opensphere_browser_tab" && args.action === "navigate" && !args.url) errors.push("navigate needs url");
        plan = {
          tab: d.tab,
          ...(name === "opensphere_browser_evaluate" ? { would_run: String(args.expression).slice(0, 2000) } : { would_do: { action: args.action, url: args.url, value: args.value, key: args.key } }),
          ...(d.element ? { element: d.element } : {}),
        };
        break;
      }
      case "opensphere_terraform_apply": {
        try {
          const record = this.terraform.requireReady(String(args.plan_id), principal.sub);
          plan = this.terraform.view(record);
          if (record.destroy) warnings.push(`Destroy plan: permanently deletes ${record.summary?.destroy ?? 0} resource(s) in workspace ${record.workspace}`);
          if (record.storage_changes?.length) warnings.push(`Would destroy storage/media resources: ${record.storage_changes.map((c) => c.address).join(", ")}`);
        } catch (err) {
          errors.push(err instanceof Error ? err.message : String(err));
        }
        break;
      }
      default: {
        const ctx = this.pctx();
        for (const mod of PARITY_MCP_MODULES) {
          if (mod.planDryRun && mod.tools.some((t) => t.name === name)) {
            const planned = mod.planDryRun(name, args, ctx, principal);
            if (planned instanceof Promise) {
              return planned.then((env) => ({ dry_run: true, tool: name, actor: principal.username, ...env }));
            }
            if (planned !== undefined) {
              return { dry_run: true, tool: name, actor: principal.username, ...planned };
            }
          }
        }
        throw new Error(`dry_run is not supported for ${name}`);
      }
    }

    return { dry_run: true, tool: name, actor: principal.username, valid: errors.length === 0, errors, warnings, plan };
  }
}
