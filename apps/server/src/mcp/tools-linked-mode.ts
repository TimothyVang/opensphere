import type { LinkedModeAction } from "../drivers/vcenter/linked-mode.js";
import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
} from "../virtualization/parity-context.js";
import {
  getLinkedModeTopology,
  manageLinkedMode,
  parseLinkedModeActionInput,
  selectFederatedHostRows,
  type FederatedSearchKind,
} from "../virtualization/vcenter-linked-mode.js";

const ACTIONS: LinkedModeAction[] = [
  "federated_search",
  "sync_all_nodes",
  "create_replication_agreement",
  "delete_replication_agreement",
];

const SEARCH_KINDS: FederatedSearchKind[] = ["vm", "host", "datastore", "network"];

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_get_linked_mode_topology",
    title: "Get Linked Mode topology",
    description:
      "Show the vCenters joined by Enhanced Linked Mode, their SSO domains, inventory counts and replication status. Search or sync them with opensphere_manage_linked_mode. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "linked-mode", "topology", "read"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: SAFE_ID_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        federated_count: { type: "integer" },
        linked_mode_active: { type: "boolean" },
        sso_domains: { type: "array" },
        nodes: { type: "array" },
        replication_status: { type: "array" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_linked_mode",
    title: "Manage Linked Mode federation",
    description:
      "Run federated inventory search, synchronize inventory across all linked vCenter nodes, or create/delete vCenter topology replication agreements. Use dry_run=true to validate without mutating state.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "linked-mode", "federation", "admin"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ACTIONS },
        host_id: SAFE_ID_PROP,
        partner_hostname: { type: "string", minLength: 1, maxLength: 256 },
        query: { type: "string", minLength: 1, maxLength: 256 },
        kinds: {
          type: "array",
          items: { type: "string", enum: SEARCH_KINDS },
          maxItems: 4,
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const linkedModeMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(toolName, args, ctx): DryRunEnvelope | undefined {
    if (toolName !== "opensphere_manage_linked_mode") return undefined;
    const errors: string[] = [];
    const warnings: string[] = [];

    let input;
    try {
      input = parseLinkedModeActionInput(args);
    } catch (err: unknown) {
      errors.push(err instanceof Error ? err.message : String(err));
      return {
        valid: false,
        errors,
        warnings,
        plan: { action: typeof args.action === "string" ? args.action : null },
      };
    }

    switch (input.action) {
      case "federated_search":
        return {
          valid: true,
          errors,
          warnings,
          plan: {
            action: input.action,
            query: input.query,
            kinds: input.kinds ?? SEARCH_KINDS,
          },
        };
      case "sync_all_nodes": {
        const targets = selectFederatedHostRows(ctx);
        if (targets.length === 0) {
          warnings.push("No federated vCenter or simulator hosts are currently enrolled");
        }
        return {
          valid: true,
          errors,
          warnings,
          plan: {
            action: input.action,
            target_count: targets.length,
            target_host_ids: targets.map((t) => t.id),
          },
        };
      }
      case "create_replication_agreement":
      case "delete_replication_agreement": {
        try {
          const host = ctx.getHost(input.host_id);
          if (host.driver !== "esxi-bridge") {
            errors.push(`Host ${host.name} must use driver esxi-bridge for replication agreements`);
          }
          if (input.action === "delete_replication_agreement") {
            warnings.push(
              "Deleting a replication agreement may isolate SSO directory replication if no alternate partner exists",
            );
          }
          return {
            valid: errors.length === 0,
            errors,
            warnings,
            plan: {
              action: input.action,
              host: { id: host.id, name: host.name },
              partner_hostname: input.partner_hostname,
            },
          };
        } catch (err: unknown) {
          errors.push(err instanceof Error ? err.message : String(err));
          return {
            valid: false,
            errors,
            warnings,
            plan: {
              action: input.action,
              host_id: input.host_id,
              partner_hostname: input.partner_hostname,
            },
          };
        }
      }
    }
  },
  async execute(toolName, args, ctx, principal): Promise<unknown> {
    if (toolName === "opensphere_get_linked_mode_topology") {
      const hostId = typeof args.host_id === "string" ? args.host_id : undefined;
      return getLinkedModeTopology(ctx, hostId);
    }
    if (toolName === "opensphere_manage_linked_mode") {
      const input = parseLinkedModeActionInput(args);
      return manageLinkedMode(ctx, input, principal.username);
    }
    return undefined;
  },
};
