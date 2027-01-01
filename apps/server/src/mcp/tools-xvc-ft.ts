import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type ParityMcpModule } from "../virtualization/parity-context.js";
import { getVmFaultTolerance, relocateVmCrossVcenter, setVmFaultTolerance } from "../virtualization/vcenter-xvc-ft.js";

export const xvcFtMcpModule: ParityMcpModule = {
  tools: [
    { name: "opensphere_get_vm_fault_tolerance", title: "Get VM fault tolerance", description: "Show whether vCenter fault tolerance is on for a VM and which hosts could run its secondary. Use it before changing fault tolerance with opensphere_manage_xvc_and_ft. Read-only.", minRole: "ReadOnly", mutating: false, openWorld: true, tags: ["vcenter", "fault-tolerance", "read"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP }, required: ["vm_id"], additionalProperties: false } },
    { name: "opensphere_manage_xvc_and_ft", title: "Manage cross-vCenter migration and fault tolerance", description: "Relocate a VM inside or between vCenters, or turn its fault tolerance on or off. For an ordinary move to another host use opensphere_migrate_vm. Supports dry_run=true.", minRole: "Administrator", mutating: true, destructive: true, openWorld: true, tags: ["vcenter", "migration", "fault-tolerance"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP, action: { type: "string", enum: ["relocate", "cross_vcenter_relocate", "enable", "turn_off"] }, target_host_id: SAFE_ID_PROP, target_datastore_ref: SAFE_ID_PROP, target_pool_ref: SAFE_ID_PROP, target_esxi_host_ref: SAFE_ID_PROP, target_folder_ref: SAFE_ID_PROP, target_username: { type: "string" }, target_password: { type: "string" }, ssl_thumbprint: { type: "string" }, secondary_host_ref: SAFE_ID_PROP, datastore_ref: SAFE_ID_PROP, dry_run: DRY_RUN_PROP }, required: ["vm_id", "action"], additionalProperties: false } },
  ],
  planDryRun(toolName, args, ctx) {
    if (toolName !== "opensphere_manage_xvc_and_ft") return undefined;
    const vmId = String(args.vm_id ?? "");
    const action = String(args.action ?? "");
    const errors: string[] = [];
    const row = ctx.db.prepare("SELECT host_id FROM vms WHERE id = ?").get(vmId) as { host_id: string } | undefined;
    if (!row) errors.push("VM not found");
    else {
      const reason = ctx.fleet.vmGuardReason(vmId, "reconfigure");
      if (reason) errors.push(reason);
      const source = ctx.db.prepare("SELECT driver FROM hosts WHERE id = ?").get(row.host_id) as { driver: string } | undefined;
      if (source?.driver !== "esxi-bridge") errors.push("Source must use esxi-bridge");
    }
    if (!["relocate", "cross_vcenter_relocate", "enable", "turn_off"].includes(action)) errors.push("Invalid action");
    if (action === "relocate" || action === "cross_vcenter_relocate") {
      const targetId = String(args.target_host_id ?? "");
      const target = ctx.db.prepare("SELECT driver FROM hosts WHERE id = ?").get(targetId) as { driver: string } | undefined;
      if (!target || target.driver !== "esxi-bridge" || targetId === row?.host_id) errors.push("A distinct target esxi-bridge host is required");
      if (!args.target_datastore_ref) errors.push("Target datastore ref is required");
    }
    for (const key of ["target_datastore_ref", "target_pool_ref", "target_esxi_host_ref", "target_folder_ref", "secondary_host_ref", "datastore_ref"]) {
      if (typeof args[key] === "string" && args[key]) {
        try { assertVcenterSafeId(args[key], key); } catch { errors.push(`Invalid ${key}`); }
      }
    }
    return { valid: errors.length === 0, errors, warnings: [], plan: { vm_id: vmId, action, ...(action === "relocate" || action === "cross_vcenter_relocate" ? { target_host_id: args.target_host_id, target_datastore_ref: args.target_datastore_ref } : {}) } };
  },
  async execute(toolName, args, ctx, principal) {
    const vmId = String(args.vm_id ?? "");
    if (toolName === "opensphere_get_vm_fault_tolerance") return getVmFaultTolerance(ctx, vmId);
    if (toolName !== "opensphere_manage_xvc_and_ft") return undefined;
    const actor = `agent:${principal.username}`;
    if (args.action === "enable" || args.action === "turn_off") return setVmFaultTolerance(ctx, vmId, args.action, actor, typeof args.secondary_host_ref === "string" ? args.secondary_host_ref : undefined, typeof args.datastore_ref === "string" ? args.datastore_ref : undefined);
    if (args.action !== "relocate" && args.action !== "cross_vcenter_relocate") throw new Error("Invalid action");
    return relocateVmCrossVcenter(ctx, vmId, { target_host_id: String(args.target_host_id ?? ""), target_datastore_ref: String(args.target_datastore_ref ?? ""), target_pool_ref: typeof args.target_pool_ref === "string" ? args.target_pool_ref : undefined, target_esxi_host_ref: typeof args.target_esxi_host_ref === "string" ? args.target_esxi_host_ref : undefined, target_folder_ref: typeof args.target_folder_ref === "string" ? args.target_folder_ref : undefined, ssl_thumbprint: typeof args.ssl_thumbprint === "string" ? args.ssl_thumbprint : undefined, target_username: typeof args.target_username === "string" ? args.target_username : undefined, target_password: typeof args.target_password === "string" ? args.target_password : undefined }, actor);
  },
};
