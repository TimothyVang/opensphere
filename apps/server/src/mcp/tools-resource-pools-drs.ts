import { DRY_RUN_PROP, SAFE_ID_PROP, type ParityMcpModule } from "../virtualization/parity-context.js";
import { managePoolsDrs, preparePoolsDrsMutation, syncVcenterPools, syncVcenterRules } from "../virtualization/vcenter-resource-pools-drs.js";

const properties = {
  host_id: SAFE_ID_PROP, kind: { type: "string", enum: ["pool", "rule"] }, action: { type: "string", enum: ["create", "update", "move_vm", "delete"] },
  pool_ref: SAFE_ID_PROP, cluster_ref: SAFE_ID_PROP, vm_id: SAFE_ID_PROP, vm_ids: { type: "array", items: SAFE_ID_PROP }, key: { type: "integer", minimum: 0 }, name: { type: "string", minLength: 1, maxLength: 128 }, rule_type: { type: "string", enum: ["affinity", "anti-affinity"] }, enabled: { type: "boolean" }, mandatory: { type: "boolean" },
  cpu_shares: { type: "integer", minimum: 0 }, cpu_reservation_mhz: { type: "integer", minimum: 0 }, cpu_limit_mhz: { type: "integer", minimum: -1 }, cpu_expandable: { type: "boolean" }, memory_shares: { type: "integer", minimum: 0 }, memory_reservation_mb: { type: "integer", minimum: 0 }, memory_limit_mb: { type: "integer", minimum: -1 }, memory_expandable: { type: "boolean" }, dry_run: DRY_RUN_PROP,
};
export const resourcePoolsDrsMcpModule: ParityMcpModule = {
  tools: [
    { name: "opensphere_list_vcenter_pools_and_rules", title: "List vCenter Pools and Rules", description: "List the resource pools and DRS affinity rules of a registered vCenter. Use it to find the pool_ref or rule key that opensphere_manage_vcenter_pools_and_rules needs. Read-only.", minRole: "ReadOnly", mutating: false, tags: ["vcenter", "drs", "read"], inputSchema: { type: "object", properties: { host_id: SAFE_ID_PROP }, required: ["host_id"], additionalProperties: false } },
    { name: "opensphere_manage_vcenter_pools_and_rules", title: "Manage vCenter Pools and Rules", description: "Create, change or delete a vCenter resource pool or DRS affinity rule, or move a VM into a pool. List what exists with opensphere_list_vcenter_pools_and_rules. Supports dry_run=true.", minRole: "Administrator", mutating: true, tags: ["vcenter", "drs"], inputSchema: { type: "object", properties, required: ["host_id", "kind", "action"], additionalProperties: false } },
  ],
  planDryRun(name, args, ctx) {
    if (name !== "opensphere_manage_vcenter_pools_and_rules") return undefined;
    const errors: string[] = []; try { if (args.kind !== "pool" && args.kind !== "rule") throw new Error("Invalid kind"); preparePoolsDrsMutation(ctx, String(args.host_id ?? ""), args.kind, args); } catch (error: unknown) { errors.push(error instanceof Error ? error.message : String(error)); }
    return { valid: errors.length === 0, errors, warnings: [], plan: { operation: `vcenter.${String(args.kind)}.${String(args.action)}`, ...args } };
  },
  async execute(name, args, ctx) {
    if (name === "opensphere_list_vcenter_pools_and_rules") { const host = String(args.host_id); return { pools: await syncVcenterPools(ctx, host), rules: await syncVcenterRules(ctx, host) }; }
    if (name === "opensphere_manage_vcenter_pools_and_rules") { if (args.kind !== "pool" && args.kind !== "rule") throw new Error("Invalid kind"); return managePoolsDrs(ctx, String(args.host_id), args.kind, args); }
    return undefined;
  },
};
