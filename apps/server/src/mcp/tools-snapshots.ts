import type { AuthPrincipal } from "../sso/oidc.js";
import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  collectSnapshotSubtreeIds,
  consolidateVmSnapshotsForVm,
  createVmSnapshotTreeItem,
  deleteAllVmSnapshotsForVm,
  deleteVmSnapshotTreeItem,
  listVmSnapshotsTree,
  protectedSnapshotGuardReason,
  revertVmSnapshotTreeItem,
  syncVmSnapshots,
} from "../virtualization/vcenter-snapshots.js";

const SNAPSHOT_MCP_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_vm_snapshots",
    title: "List VM snapshot tree",
    description:
      "List a VM's snapshots as a flat list and hierarchical parent-child tree, including current snapshot marker, memory and quiesced flags, and disk consolidation status. Set sync=true to refresh from vCenter first.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "snapshot", "read"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        sync: {
          type: "boolean",
          description: "Sync the snapshot tree from vCenter before returning.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_create_vm_snapshot",
    title: "Create VM snapshot",
    description:
      "Save a VM's current state so you can return to it with opensphere_revert_vm_snapshot. Can include memory or pause guest file systems through VMware Tools. A snapshot depends on the VM's disks; for a separate copy use opensphere_create_backup. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: false,
    openWorld: true,
    tags: ["vcenter", "snapshot"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "name"],
      properties: {
        vm_id: SAFE_ID_PROP,
        name: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description: "Display name for the snapshot.",
        },
        description: {
          type: "string",
          maxLength: 1024,
          description: "Optional human-readable snapshot notes.",
        },
        memory: {
          type: "boolean",
          description: "Include live VM memory state in the snapshot.",
        },
        quiesce: {
          type: "boolean",
          description: "Quiesce the guest file system via VMware Tools.",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_revert_vm_snapshot",
    title: "Revert VM to snapshot",
    description:
      "Return a VM to an earlier snapshot. Everything written since that snapshot is lost, so take a new one first if you may need it. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "snapshot"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "snapshot_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        snapshot_id: SAFE_ID_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_delete_vm_snapshot",
    title: "Delete VM snapshot",
    description:
      "Delete one snapshot and merge its changes into the disk, or its whole branch with remove_children=true. The VM's current state stays. To go back to a snapshot use opensphere_revert_vm_snapshot instead. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "snapshot"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "snapshot_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        snapshot_id: SAFE_ID_PROP,
        remove_children: {
          type: "boolean",
          description: "Delete all descendant snapshots beneath this snapshot as well.",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_delete_all_snapshots",
    title: "Delete all VM snapshots",
    description:
      "Delete every snapshot of a VM. Their changes are merged into its base disks unless consolidate is false. The VM keeps its current state, but you can no longer go back to an earlier one. To delete one snapshot use opensphere_delete_vm_snapshot. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "snapshot"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        consolidate: {
          type: "boolean",
          description: "Consolidate virtual disks during removal (default true).",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_consolidate_vm_disks",
    title: "Consolidate VM disks",
    description:
      "Merge leftover snapshot delta disks into a VM's base disks when vCenter reports that consolidation is needed. Deletes no snapshot you can still see. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: false,
    openWorld: true,
    tags: ["vcenter", "snapshot"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function lookupVmAndHostLocal(
  ctx: ParityServerContext,
  vmId: string,
): {
  vm: Record<string, unknown> | undefined;
  host: Record<string, unknown> | undefined;
} {
  const vm = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as
    | Record<string, unknown>
    | undefined;
  if (!vm) return { vm: undefined, host: undefined };
  const host = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(String(vm.host_id)) as
    | Record<string, unknown>
    | undefined;
  return { vm, host };
}

function addManagedVmWarningIfAny(
  ctx: ParityServerContext,
  vm: Record<string, unknown>,
  warnings: string[],
): void {
  const owner = ctx.fleet.externalOwnerOf({
    name: String(vm.name),
    external_id: typeof vm.external_id === "string" ? vm.external_id : null,
    managed_by: typeof vm.managed_by === "string" ? vm.managed_by : null,
  });
  if (owner) {
    warnings.push(`${String(vm.name)} is externally managed by ${owner}; mutating snapshots may cause state drift`);
  }
}

export const snapshotsMcpModule: ParityMcpModule = {
  tools: SNAPSHOT_MCP_TOOLS,

  planDryRun(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    _principal: AuthPrincipal,
  ): DryRunEnvelope | undefined {
    if (!SNAPSHOT_MCP_TOOLS.some((t) => t.name === toolName)) return undefined;

    const errors: string[] = [];
    const warnings: string[] = [];
    let plan: Record<string, unknown> = {};
    const vmId = String(args.vm_id ?? "");
    const { vm, host } = lookupVmAndHostLocal(ctx, vmId);

    if (!vm) {
      errors.push(`VM ${vmId} not found`);
      return { valid: false, errors, warnings, plan };
    }
    if (!host) {
      errors.push(`Host ${String(vm.host_id)} not found`);
    }

    const vmSummary = {
      id: String(vm.id),
      name: String(vm.name),
      external_id: typeof vm.external_id === "string" ? vm.external_id : null,
      power_state: String(vm.power_state),
      host: host
        ? { id: String(host.id), name: String(host.name), driver: String(host.driver) }
        : null,
    };

    switch (toolName) {
      case "opensphere_create_vm_snapshot": {
        const snapName = String(args.name ?? "").trim();
        const includeMemory = Boolean(args.memory);
        const quiesce = Boolean(args.quiesce);
        if (!snapName || /[\r\n\0]/.test(snapName)) {
          errors.push("Snapshot name must contain printable characters");
        }
        if (includeMemory && String(vm.power_state) !== "poweredOn") {
          warnings.push(`VM ${String(vm.name)} is ${String(vm.power_state)}; memory capture only applies to running VMs`);
        }
        if (quiesce && String(vm.power_state) !== "poweredOn") {
          warnings.push(`VM ${String(vm.name)} is ${String(vm.power_state)}; guest filesystem quiescing requires a running VM`);
        } else if (quiesce && String(vm.tools_status) !== "toolsOk") {
          warnings.push(`VMware Tools status is ${String(vm.tools_status)}; guest quiescing may fail on the hypervisor`);
        }
        const treeInfo = listVmSnapshotsTree(ctx, vmId);
        if (treeInfo.items.some((s) => s.name === snapName)) {
          warnings.push(`A snapshot named "${snapName}" already exists on ${String(vm.name)}`);
        }
        const current = treeInfo.items.find((s) => s.is_current) ?? null;
        plan = {
          would_create: {
            vm: vmSummary,
            name: snapName,
            description: String(args.description ?? ""),
            memory: includeMemory,
            quiesce,
            parent_snapshot_id: current?.id ?? null,
            soap_operation: host?.driver === "esxi-bridge" ? "CreateSnapshot_Task" : null,
          },
        };
        break;
      }

      case "opensphere_revert_vm_snapshot": {
        const protReason = protectedSnapshotGuardReason(ctx, vmId);
        if (protReason) errors.push(protReason);
        addManagedVmWarningIfAny(ctx, vm, warnings);

        const snapId = String(args.snapshot_id ?? "");
        const treeInfo = listVmSnapshotsTree(ctx, vmId);
        const target = treeInfo.items.find((s) => s.id === snapId);
        if (!target) {
          errors.push(`Snapshot ${snapId} not found on VM ${vmId}`);
        } else {
          warnings.push(
            `Reverting ${String(vm.name)} to "${target.name}" discards unsaved disk and memory changes since ${target.created_at}`,
          );
        }
        plan = {
          would_revert: {
            vm: vmSummary,
            snapshot: target
              ? {
                  id: target.id,
                  name: target.name,
                  external_id: target.external_id,
                  target_power_state: target.power_state,
                }
              : null,
            soap_operation: host?.driver === "esxi-bridge" ? "RevertToSnapshot_Task" : null,
          },
        };
        break;
      }

      case "opensphere_delete_vm_snapshot": {
        const protReason = protectedSnapshotGuardReason(ctx, vmId);
        if (protReason) errors.push(protReason);
        addManagedVmWarningIfAny(ctx, vm, warnings);

        const snapId = String(args.snapshot_id ?? "");
        const removeChildren = Boolean(args.remove_children);
        const treeInfo = listVmSnapshotsTree(ctx, vmId);
        const target = treeInfo.items.find((s) => s.id === snapId);
        let affectedIds: string[] = [];
        if (!target) {
          errors.push(`Snapshot ${snapId} not found on VM ${vmId}`);
        } else {
          affectedIds = removeChildren
            ? collectSnapshotSubtreeIds(treeInfo.items, snapId)
            : [snapId];
          if (removeChildren && affectedIds.length > 1) {
            warnings.push(`remove_children=true will delete ${affectedIds.length} snapshots in the subtree`);
          }
        }
        plan = {
          would_delete: {
            vm: vmSummary,
            snapshot_id: snapId,
            snapshot_name: target?.name ?? null,
            external_id: target?.external_id ?? null,
            remove_children: removeChildren,
            affected_snapshot_ids: affectedIds,
            soap_operation: host?.driver === "esxi-bridge" ? "RemoveSnapshot_Task" : null,
          },
        };
        break;
      }

      case "opensphere_delete_all_snapshots": {
        const protReason = protectedSnapshotGuardReason(ctx, vmId);
        if (protReason) errors.push(protReason);
        addManagedVmWarningIfAny(ctx, vm, warnings);

        const consolidate = args.consolidate !== undefined ? Boolean(args.consolidate) : true;
        const treeInfo = listVmSnapshotsTree(ctx, vmId);
        if (treeInfo.items.length === 0) {
          warnings.push(`VM ${String(vm.name)} currently has 0 snapshots recorded in local inventory`);
        }
        plan = {
          would_delete_all: {
            vm: vmSummary,
            snapshot_count: treeInfo.items.length,
            consolidate,
            soap_operation: host?.driver === "esxi-bridge" ? "RemoveAllSnapshots_Task" : null,
          },
        };
        break;
      }

      case "opensphere_consolidate_vm_disks": {
        const consolidationNeeded = Boolean(Number(vm.consolidation_needed ?? 0));
        if (!consolidationNeeded) {
          warnings.push(`VM ${String(vm.name)} does not currently report consolidation_needed=true`);
        }
        plan = {
          would_consolidate: {
            vm: vmSummary,
            consolidation_needed_before: consolidationNeeded,
            soap_operation: host?.driver === "esxi-bridge" ? "ConsolidateVMDisks_Task" : null,
          },
        };
        break;
      }

      default:
        return undefined;
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      plan,
    };
  },

  execute(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): Promise<unknown> | unknown | undefined {
    const actor = `agent:${principal.username}`;
    const vmId = String(args.vm_id ?? "");

    switch (toolName) {
      case "opensphere_list_vm_snapshots":
        return args.sync === true
          ? syncVmSnapshots(ctx, vmId)
          : listVmSnapshotsTree(ctx, vmId);

      case "opensphere_create_vm_snapshot":
        return createVmSnapshotTreeItem(
          ctx,
          vmId,
          {
            name: String(args.name),
            description: args.description !== undefined ? String(args.description) : "",
            memory: Boolean(args.memory),
            quiesce: Boolean(args.quiesce),
          },
          actor,
        );

      case "opensphere_revert_vm_snapshot":
        return revertVmSnapshotTreeItem(ctx, vmId, String(args.snapshot_id), actor);

      case "opensphere_delete_vm_snapshot":
        return deleteVmSnapshotTreeItem(
          ctx,
          vmId,
          String(args.snapshot_id),
          { remove_children: Boolean(args.remove_children) },
          actor,
        );

      case "opensphere_delete_all_snapshots":
        return deleteAllVmSnapshotsForVm(
          ctx,
          vmId,
          args.consolidate !== undefined ? Boolean(args.consolidate) : true,
          actor,
        );

      case "opensphere_consolidate_vm_disks":
        return consolidateVmSnapshotsForVm(ctx, vmId, actor);

      default:
        return undefined;
    }
  },
};
