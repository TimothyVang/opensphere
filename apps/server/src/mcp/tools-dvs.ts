import type { HypervisorHost } from "../drivers/index.js";
import {
  DVS_ACTIONS,
  parseDvsCommand,
  type DvsCommand,
} from "../drivers/vcenter/dvs.js";
import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type JsonSchema,
  type ParityMcpModule,
} from "../virtualization/parity-context.js";
import { listHostDvs, manageHostDvs, peekSimulatorDvs } from "../virtualization/vcenter-dvs.js";

const VCENTER_REF_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 192,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:_-]{0,191}$",
};

const VLAN_TRUNK_RANGE_PROP: JsonSchema = {
  type: "object",
  required: ["start", "end"],
  properties: {
    start: { type: "integer", minimum: 0, maximum: 4094 },
    end: { type: "integer", minimum: 0, maximum: 4094 },
  },
  additionalProperties: false,
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_vcenter_dvs",
    title: "List vCenter Distributed Switches",
    description:
      "List vSphere Distributed Switches (VmwareDistributedVirtualSwitch), their DVPortgroups, VLAN allocations, and attached ESXi host members for a host or vCenter.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "dvs", "network", "read"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: {
        host_id: SAFE_ID_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        host_id: { type: "string" },
        driver: { type: "string" },
        switches: { type: "array" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_vcenter_dvs",
    title: "Manage vCenter Distributed Switches",
    description:
      "Create, reconfigure, or delete vSphere Distributed Switches, manage DVPortgroups (single VLAN or trunk VLAN ranges), and attach or detach ESXi host members. Deleting a DVS with attached host members is refused unless force=true. Use dry_run=true to validate without mutating state.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "dvs", "network", "admin"],
    inputSchema: {
      type: "object",
      required: ["host_id", "action"],
      properties: {
        host_id: SAFE_ID_PROP,
        action: { type: "string", enum: [...DVS_ACTIONS] },
        name: { type: "string", minLength: 1, maxLength: 128 },
        dvs_ref: VCENTER_REF_PROP,
        portgroup_ref: VCENTER_REF_PROP,
        host_ref: VCENTER_REF_PROP,
        datacenter_ref: VCENTER_REF_PROP,
        max_mtu: { type: "integer", minimum: 1500, maximum: 9000 },
        num_ports: { type: "integer", minimum: 1, maximum: 60000 },
        type: { type: "string", enum: ["earlyBinding", "ephemeral"] },
        vlan_id: { type: ["integer", "null"], minimum: 0, maximum: 4094 },
        vlan_trunk_ranges: {
          type: "array",
          minItems: 1,
          items: VLAN_TRUNK_RANGE_PROP,
        },
        uplink_names: {
          type: "array",
          minItems: 1,
          items: { type: "string", minLength: 1, maxLength: 128 },
        },
        pnic_devices: {
          type: "array",
          items: VCENTER_REF_PROP,
        },
        force: { type: "boolean" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function summarizeTarget(command: DvsCommand): string | null {
  switch (command.action) {
    case "create_dvs":
      return command.name;
    case "reconfigure_dvs":
    case "delete_dvs":
    case "add_portgroup":
    case "add_host":
    case "remove_host":
      return command.dvs_ref;
    case "reconfigure_portgroup":
    case "delete_portgroup":
      return command.portgroup_ref;
  }
}

export const dvsMcpModule: ParityMcpModule = {
  tools: TOOLS,

  planDryRun(toolName, args, ctx): DryRunEnvelope | undefined {
    if (toolName !== "opensphere_manage_vcenter_dvs") return undefined;
    const errors: string[] = [];
    const warnings: string[] = [];
    const hostId = String(args.host_id ?? "");

    let host: HypervisorHost | undefined;
    try {
      host = ctx.getHost(hostId);
    } catch (err: unknown) {
      errors.push(err instanceof Error ? err.message : String(err));
    }

    let command: DvsCommand | undefined;
    try {
      command = parseDvsCommand(args);
    } catch (err: unknown) {
      errors.push(err instanceof Error ? err.message : String(err));
    }

    if (command?.action === "delete_dvs") {
      if (host && host.driver !== "esxi-bridge") {
        const simDvs = peekSimulatorDvs(ctx.db, command.dvs_ref);
        if (!simDvs) {
          errors.push(`Distributed switch ${command.dvs_ref} not found`);
        } else if (simDvs.host_member_refs.length > 0 && !command.force) {
          errors.push(
            `Refusing to delete DVS ${command.dvs_ref} while ${simDvs.host_member_refs.length} host member(s) are attached; remove hosts first or pass force=true`,
          );
        } else if (simDvs.host_member_refs.length > 0 && command.force) {
          warnings.push(`Deleting DVS ${command.dvs_ref} with force=true while host members are attached`);
        }
      } else if (command.force) {
        warnings.push("Deleting a Distributed Switch with force=true may disconnect attached ESXi hosts and VMs");
      }
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      plan: {
        host: host ? { id: host.id, name: host.name, driver: host.driver } : { id: hostId },
        action: command?.action ?? (typeof args.action === "string" ? args.action : null),
        target: command ? summarizeTarget(command) : null,
        command: command ?? null,
      },
    };
  },

  async execute(toolName, args, ctx): Promise<unknown> {
    const hostId = String(args.host_id ?? "");
    if (toolName === "opensphere_list_vcenter_dvs") {
      return listHostDvs(ctx, hostId);
    }
    if (toolName === "opensphere_manage_vcenter_dvs") {
      const result = await manageHostDvs(ctx, hostId, args);
      if (!result.ok) throw new Error(result.detail);
      return result;
    }
    return undefined;
  },
};
