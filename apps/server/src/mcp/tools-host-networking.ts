import { assertHostNetworkingSafety, listEsxiNetworking, manageEsxiNetworking, type HostNetworkingAction, type HostNetworkingSpec } from "../drivers/vcenter/host-networking.js";
import type { McpToolDef } from "./mcp-server.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type DryRunEnvelope, type JsonSchema, type ParityMcpModule } from "../virtualization/parity-context.js";
import { requireEsxiBridgeHost } from "../virtualization/vcenter-host-system.js";

const ESXI_REF: JsonSchema = { type: "string", minLength: 1, maxLength: 192, pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,191}$" };
const ACTIONS: HostNetworkingAction[] = ["add_vswitch", "update_vswitch", "remove_vswitch", "add_portgroup", "update_portgroup", "remove_portgroup", "add_vnic", "update_vnic", "remove_vnic"];
const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_get_esxi_networking", title: "Get ESXi networking", description: "List an ESXi host's virtual switches, port groups, physical network cards and VMkernel adapters. Call it before opensphere_manage_esxi_networking. Read-only.", minRole: "ReadOnly", mutating: false, openWorld: true, tags: ["vcenter", "esxi", "network", "read"],
    inputSchema: { type: "object", required: ["host_id"], properties: { host_id: SAFE_ID_PROP, esxi_host_ref: ESXI_REF }, additionalProperties: false },
    outputSchema: { type: "object", properties: { host_external_id: { type: "string" }, vswitches: { type: "array" }, portgroups: { type: "array" }, pnics: { type: "array" }, vnics: { type: "array" } }, additionalProperties: false },
  },
  {
    name: "opensphere_manage_esxi_networking", title: "Manage ESXi networking", description: "Create, update, or remove standard switches, port groups, and VMkernel NICs. Management vmk0 and vSwitch0 are protected unless allow_management_disruption is explicitly true. Use dry_run=true to validate without changing ESXi.", minRole: "Administrator", mutating: true, destructive: true, openWorld: true, tags: ["vcenter", "esxi", "network", "admin"],
    inputSchema: { type: "object", required: ["host_id", "action"], properties: {
      host_id: SAFE_ID_PROP, action: { type: "string", enum: ACTIONS }, esxi_host_ref: ESXI_REF,
      name: { type: "string", minLength: 1, maxLength: 128 }, num_ports: { type: "integer", minimum: 1, maximum: 4096 }, bridge_nic_device: { type: "string", maxLength: 128 }, mtu: { type: "integer", minimum: 576, maximum: 9000 },
      vlan_id: { type: "integer", minimum: 0, maximum: 4095 }, vswitch_name: { type: "string", minLength: 1, maxLength: 128 }, portgroup: { type: "string", maxLength: 128 },
      device: { type: "string", maxLength: 128 }, dhcp: { type: "boolean" }, ip_address: { type: "string", maxLength: 64 }, subnet_mask: { type: "string", maxLength: 64 },
      distributed_virtual_port: { type: "object", properties: { switch_uuid: { type: "string", maxLength: 128 }, portgroup_key: { type: "string", maxLength: 128 }, port_key: { type: "string", maxLength: 128 } }, additionalProperties: false },
      allow_promiscuous: { type: "boolean" }, mac_changes: { type: "boolean" }, forged_transmits: { type: "boolean" }, allow_management_disruption: { type: "boolean" }, dry_run: DRY_RUN_PROP,
    }, additionalProperties: false },
  },
];

function managementSpec(args: Record<string, unknown>): HostNetworkingSpec {
  return {
    action: args.action as HostNetworkingAction,
    esxi_host_ref: typeof args.esxi_host_ref === "string" ? args.esxi_host_ref : undefined,
    name: typeof args.name === "string" ? args.name : undefined,
    bridge_nic_device: typeof args.bridge_nic_device === "string" ? args.bridge_nic_device : undefined,
    num_ports: typeof args.num_ports === "number" ? args.num_ports : undefined,
    mtu: typeof args.mtu === "number" ? args.mtu : undefined,
    vlan_id: typeof args.vlan_id === "number" ? args.vlan_id : undefined,
    vswitch_name: typeof args.vswitch_name === "string" ? args.vswitch_name : undefined,
    portgroup: typeof args.portgroup === "string" ? args.portgroup : undefined,
    device: typeof args.device === "string" ? args.device : undefined,
    dhcp: typeof args.dhcp === "boolean" ? args.dhcp : undefined,
    ip_address: typeof args.ip_address === "string" ? args.ip_address : undefined,
    subnet_mask: typeof args.subnet_mask === "string" ? args.subnet_mask : undefined,
    allow_promiscuous: typeof args.allow_promiscuous === "boolean" ? args.allow_promiscuous : undefined,
    mac_changes: typeof args.mac_changes === "boolean" ? args.mac_changes : undefined,
    forged_transmits: typeof args.forged_transmits === "boolean" ? args.forged_transmits : undefined,
    distributed_virtual_port: args.distributed_virtual_port !== null && typeof args.distributed_virtual_port === "object" && !Array.isArray(args.distributed_virtual_port)
      ? args.distributed_virtual_port as HostNetworkingSpec["distributed_virtual_port"]
      : undefined,
    allow_management_disruption: args.allow_management_disruption === true,
  };
}

export const hostNetworkingMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(toolName, args, ctx): DryRunEnvelope | undefined {
    if (toolName !== "opensphere_manage_esxi_networking") return undefined;
    const errors: string[] = [];
    const warnings: string[] = [];
    const spec = managementSpec(args);
    try { assertHostNetworkingSafety(spec); } catch (error: unknown) { errors.push(error instanceof Error ? error.message : String(error)); }
    const hostId = String(args.host_id ?? "");
    try {
      const { host } = requireEsxiBridgeHost(ctx, hostId);
      if ((spec.action === "remove_vnic" || spec.action === "update_vnic") && spec.device === "vmk0" && spec.allow_management_disruption) warnings.push("This operation may sever ESXi management connectivity");
      if (spec.action === "remove_vswitch" && spec.name === "vSwitch0" && spec.allow_management_disruption) warnings.push("Removing vSwitch0 may sever ESXi management connectivity and disconnect VMs");
      return { valid: errors.length === 0, errors, warnings, plan: { host: { id: host.id, name: host.name }, action: spec.action, target: spec.device ?? spec.name ?? spec.portgroup ?? null, esxi_host_ref: spec.esxi_host_ref ?? null, management_disruption: spec.allow_management_disruption === true } };
    } catch (error: unknown) {
      errors.push(error instanceof Error ? error.message : String(error));
      return { valid: false, errors, warnings, plan: { host_id: hostId, action: spec.action } };
    }
  },
  async execute(toolName, args, ctx): Promise<unknown> {
    const hostId = String(args.host_id ?? "");
    const { host } = requireEsxiBridgeHost(ctx, hostId);
    if (toolName === "opensphere_get_esxi_networking") return listEsxiNetworking(ctx.vcenterFor(host), host, typeof args.esxi_host_ref === "string" ? args.esxi_host_ref : undefined);
    if (toolName === "opensphere_manage_esxi_networking") {
      const spec = managementSpec(args);
      assertHostNetworkingSafety(spec);
      const result = await manageEsxiNetworking(ctx.vcenterFor(host), host, spec);
      if (!result.ok) throw new Error(result.detail);
      return result;
    }
    return undefined;
  },
};
