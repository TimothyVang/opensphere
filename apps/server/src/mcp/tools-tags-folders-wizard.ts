import type { McpToolDef } from "./mcp-server.js";
import { hasRole } from "../sso/oidc.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type ParityMcpModule } from "../virtualization/parity-context.js";
import { inspectCatalog, inspectMetadata, manageCatalog, manageMetadata, wizardCreate, upgradeVm, guardMetadataVm, validateMetadata, parseWizard, wizardPlacement } from "../virtualization/vcenter-tags-folders-wizard.js";

const hostActions = ["create_category", "delete_category", "create_tag", "delete_tag", "define_custom_field", "remove_custom_field", "create_folder", "delete_folder"];
const vmActions = ["attach_tag", "detach_tag", "set_custom_attribute", "move_folder"];
const text = { type: "string", minLength: 1, maxLength: 255 };
const tools: McpToolDef[] = [
  { name: "opensphere_get_vm_metadata", title: "Get VM metadata", description: "Read the tags, custom attributes and folder of one VM, or the whole metadata catalog of a host when only host_id is given. Use it to find IDs for opensphere_manage_vm_metadata. Needs a vCenter host, not a standalone ESXi host. Read-only.", minRole: "ReadOnly", mutating: false, openWorld: true, tags: ["vcenter", "vm", "metadata"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP, host_id: SAFE_ID_PROP }, additionalProperties: false } },
  { name: "opensphere_manage_vm_metadata", title: "Manage VM metadata", description: "Change one piece of vCenter metadata, picked by action: create, delete or assign tags, tag categories, custom attributes and folders. Two actions change VMs instead: wizard_create builds a VM with a chosen hardware version, and upgrade_hardware raises the hardware version of a powered-off VM. Deleting a tag, category, field or folder affects every VM that uses it. Needs a vCenter host; on a standalone ESXi host only upgrade_hardware works. Look up IDs with opensphere_get_vm_metadata; for an ordinary new VM use opensphere_create_vm. Supports dry_run=true.", minRole: "Operator", mutating: true, openWorld: true, tags: ["vcenter", "vm", "metadata"], inputSchema: { type: "object", properties: { action: { type: "string", enum: [...hostActions, ...vmActions, "wizard_create", "upgrade_hardware"] }, host_id: SAFE_ID_PROP, vm_id: SAFE_ID_PROP, name: text, description: { type: "string", maxLength: 1024 }, cardinality: { type: "string", enum: ["SINGLE", "MULTIPLE"] }, category_id: text, tag_id: text, key: { type: "integer", minimum: 0 }, value: { type: "string", maxLength: 4096 }, parent_ref: text, folder_ref: text, datastore_id: SAFE_ID_PROP, network_id: SAFE_ID_PROP, guest_os: text, vcpus: { type: "integer", minimum: 1 }, memory_mb: { type: "integer", minimum: 1 }, disk_gb: { type: "integer", minimum: 1 }, hardware_version: { type: "string", enum: ["vmx-19", "vmx-20", "vmx-21"] }, version: { type: "string", enum: ["vmx-19", "vmx-20", "vmx-21"] }, iso_datastore_path: text, storage_policy_id: text, power_on: { type: "boolean" }, dry_run: DRY_RUN_PROP }, required: ["action"], additionalProperties: false } },
];
export const tagsFoldersWizardMcpModule: ParityMcpModule = {
  tools,
  planDryRun(toolName, args, ctx, principal) {
    if (toolName !== "opensphere_manage_vm_metadata") return undefined;
    const errors: string[] = []; const plan: Record<string, unknown> = { action: args.action };
    try {
      if (!hasRole(principal, "Operator")) throw new Error("Insufficient role");
      const action = String(args.action);
      if (action === "wizard_create") { const spec = parseWizard(args); wizardPlacement(ctx, spec); Object.assign(plan, spec); delete plan.dry_run; }
      else if (hostActions.includes(action)) { validateMetadata(args, "host"); const host = ctx.getHost(String(args.host_id)); if (host.driver !== "simulator" && host.driver !== "esxi-bridge") throw new Error("Unsupported driver"); if (["delete_folder", "delete_category", "delete_tag", "remove_custom_field"].includes(action)) { const rows = ctx.db.prepare("SELECT id FROM vms WHERE host_id = ?").all(host.id) as Array<{ id: string }>; for (const row of rows) guardMetadataVm(ctx, row.id); } plan.host_id = host.id; }
      else { const id = String(args.vm_id ?? ""); const { vm, host } = ctx.getVmAndHost(id); if (host.driver !== "simulator" && host.driver !== "esxi-bridge") throw new Error("Unsupported driver"); guardMetadataVm(ctx, id); if (action === "upgrade_hardware") { if (vm.power_state !== "poweredOff") throw new Error("VM must be powered off before upgrading hardware"); if (args.version !== undefined && !["vmx-19", "vmx-20", "vmx-21"].includes(String(args.version))) throw new Error("Invalid hardware version"); } else validateMetadata(args, "vm"); plan.vm_id = id; plan.host_id = host.id; }
    } catch (error) { errors.push(error instanceof Error ? error.message : String(error)); }
    return { valid: errors.length === 0, errors, warnings: [], plan };
  },
  execute(toolName, args, ctx, principal) {
    if (toolName === "opensphere_get_vm_metadata") { if (!hasRole(principal, "ReadOnly")) throw new Error("Insufficient role"); if (args.vm_id) return inspectMetadata(ctx, String(args.vm_id)); if (args.host_id) return inspectCatalog(ctx, String(args.host_id)); throw new Error("vm_id or host_id is required"); }
    if (toolName !== "opensphere_manage_vm_metadata") return undefined;
    if (!hasRole(principal, "Operator")) throw new Error("Insufficient role");
    const action = String(args.action); const actor = `agent:${principal.username}`;
    if (action === "wizard_create") return wizardCreate(ctx, parseWizard(args), actor);
    if (hostActions.includes(action)) return manageCatalog(ctx, String(args.host_id), args, actor);
    if (action === "upgrade_hardware") return upgradeVm(ctx, String(args.vm_id), args.version, actor);
    return manageMetadata(ctx, String(args.vm_id), args, actor);
  },
};
