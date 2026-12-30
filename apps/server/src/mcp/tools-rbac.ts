import {
  OPENSPHERE_ROLES,
  RBAC_ACTIONS,
  parseRbacOperation,
} from "../drivers/vcenter/rbac.js";
import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type JsonSchema,
  type ParityMcpModule,
} from "../virtualization/parity-context.js";
import { listHostRbac, manageHostRbac } from "../virtualization/vcenter-rbac.js";

const ENTITY_REF_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 192,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:\\[\\]-]{0,191}$",
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_vcenter_rbac",
    title: "List vCenter RBAC",
    description:
      "Inspect vCenter AuthorizationManager roles, entity permissions, privilege catalog summary, and OpenSphere-to-vCenter role mappings for a host.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "rbac", "security", "read"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: { host_id: SAFE_ID_PROP },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_vcenter_rbac",
    title: "Manage vCenter RBAC",
    description:
      "Create, update, or delete custom vCenter roles, set or remove entity permissions, check entity privileges, or update OpenSphere-to-vCenter role mappings. System roles (role_id < 0) are protected. Use dry_run=true to validate without mutating vCenter.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "rbac", "security", "admin"],
    inputSchema: {
      type: "object",
      required: ["host_id", "action"],
      properties: {
        host_id: SAFE_ID_PROP,
        action: { type: "string", enum: [...RBAC_ACTIONS] },
        name: { type: "string", minLength: 1, maxLength: 128 },
        new_name: { type: "string", minLength: 1, maxLength: 128 },
        role_id: { type: "integer" },
        privileges: {
          type: "array",
          items: { type: "string", minLength: 1, maxLength: 128 },
          maxItems: 512,
        },
        fail_if_used: { type: "boolean" },
        entity_ref: ENTITY_REF_PROP,
        entity_type: { type: "string", minLength: 1, maxLength: 128 },
        principal: { type: "string", minLength: 1, maxLength: 256 },
        is_group: { type: "boolean" },
        propagate: { type: "boolean" },
        opensphere_role: { type: "string", enum: [...OPENSPHERE_ROLES] },
        vcenter_role_id: { type: "integer" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const rbacMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(toolName, args, ctx): DryRunEnvelope | undefined {
    if (toolName !== "opensphere_manage_vcenter_rbac") return undefined;
    const errors: string[] = [];
    const warnings: string[] = [];
    const hostId = String(args.host_id ?? "");

    let hostInfo: { id: string; name: string; driver: string } | null = null;
    try {
      const host = ctx.getHost(hostId);
      hostInfo = { id: host.id, name: host.name, driver: host.driver };
    } catch (err: unknown) {
      errors.push(err instanceof Error ? err.message : String(err));
    }

    let operationPlan: Record<string, unknown> = { action: args.action ?? null };
    try {
      const op = parseRbacOperation(args);
      operationPlan = { ...op };
      if (op.action === "delete_role") {
        warnings.push("Deleting a vCenter role is irreversible and may remove dependent permissions.");
      } else if (op.action === "remove_permission") {
        warnings.push("Removing an entity permission immediately revokes access for the target principal.");
      }
    } catch (err: unknown) {
      errors.push(err instanceof Error ? err.message : String(err));
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      plan: {
        host: hostInfo ?? { id: hostId },
        ...operationPlan,
      },
    };
  },
  async execute(toolName, args, ctx, principal): Promise<unknown> {
    const hostId = String(args.host_id ?? "");
    if (toolName === "opensphere_list_vcenter_rbac") {
      return listHostRbac(ctx, hostId);
    }
    if (toolName === "opensphere_manage_vcenter_rbac") {
      return manageHostRbac(ctx, hostId, args, principal.username, "mcp");
    }
    return undefined;
  },
};
