import type { McpToolDef } from "./mcp-server.js";
import { hasRole } from "../sso/oidc.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type ParityMcpModule } from "../virtualization/parity-context.js";
import { inspectDevices, inspectHostPci, manageDevice, configureSecurity, unregisterVm, registerVmx, guardVm, parseDevice, parseSecurity, parseRegister } from "../virtualization/vcenter-devices-security.js";

const kinds = ["vtpm", "serial", "watchdog", "usb_xhci", "usb_controller", "usb_device", "pci", "vgpu"];
const boundedString = { type: "string", minLength: 1, maxLength: 128 };
const tools: McpToolDef[] = [
  { name: "opensphere_get_vm_devices", title: "Get VM devices and security", description: "Inspect specialized devices, encryption metadata, storage policy and redacted VM settings.", minRole: "ReadOnly", mutating: false, openWorld: true, tags: ["vcenter", "vm", "hardware"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP }, required: ["vm_id"], additionalProperties: false } },
  { name: "opensphere_list_host_pci_devices", title: "List host PCI devices", description: "List host PCI passthrough devices and vGPU profiles.", minRole: "ReadOnly", mutating: false, openWorld: true, tags: ["vcenter", "hardware"], inputSchema: { type: "object", properties: { host_id: SAFE_ID_PROP }, required: ["host_id"], additionalProperties: false } },
  { name: "opensphere_manage_vm_device", title: "Manage VM device", description: "Add or remove a specialized VM device.", minRole: "Operator", mutating: true, openWorld: true, tags: ["vcenter", "vm", "hardware"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP, action: { type: "string", enum: ["add", "remove"] }, kind: { type: "string", enum: kinds }, device_key: { type: "string", minLength: 1, maxLength: 13, pattern: "^-?[0-9]+$" }, bdf: boundedString, profile: boundedString, dry_run: DRY_RUN_PROP }, required: ["vm_id", "action", "kind"], additionalProperties: false } },
  { name: "opensphere_configure_vm_security", title: "Configure VM security", description: "Configure validated VM extraConfig and storage policy.", minRole: "Administrator", mutating: true, openWorld: true, tags: ["vcenter", "vm", "security"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP, extra_config: { type: "object", maxProperties: 256, propertyNames: { pattern: "^[A-Za-z0-9._-]{1,128}$" }, additionalProperties: { type: "string", maxLength: 4096 } }, storage_policy_id: boundedString, dry_run: DRY_RUN_PROP }, required: ["vm_id"], additionalProperties: false } },
  { name: "opensphere_unregister_vm", title: "Remove VM from inventory", description: "Unregister a powered-off VM while preserving its datastore files.", minRole: "Operator", mutating: true, destructive: true, openWorld: true, tags: ["vcenter", "vm"], inputSchema: { type: "object", properties: { vm_id: SAFE_ID_PROP, dry_run: DRY_RUN_PROP }, required: ["vm_id"], additionalProperties: false } },
  { name: "opensphere_register_vmx", title: "Register VMX", description: "Register an existing VMX or VMTX datastore file.", minRole: "Operator", mutating: true, openWorld: true, tags: ["vcenter", "vm"], inputSchema: { type: "object", properties: { host_id: SAFE_ID_PROP, vmx_datastore_path: { type: "string", minLength: 8, maxLength: 1024 }, name: boundedString, as_template: { type: "boolean" }, esxi_host_ref: { ...SAFE_ID_PROP, description: "Optional ESXi HostSystem managed object reference." }, dry_run: DRY_RUN_PROP }, required: ["host_id", "vmx_datastore_path"], additionalProperties: false } },
];
export const devicesSecurityMcpModule: ParityMcpModule = {
  tools,
  planDryRun(toolName, args, ctx) {
    if (!tools.some((t) => t.name === toolName && t.mutating)) return undefined;
    const errors: string[] = []; const plan: Record<string, unknown> = { tool: toolName };
    try {
      if (toolName === "opensphere_register_vmx") {
        const host = ctx.getHost(String(args.host_id));
        if (host.driver !== "simulator" && host.driver !== "esxi-bridge") throw new Error(`Unsupported driver: ${host.driver}`);
        Object.assign(plan, { host_id: args.host_id, ...parseRegister(args) });
      } else {
        const id = String(args.vm_id); const { vm, host } = ctx.getVmAndHost(id);
        if (host.driver !== "simulator" && host.driver !== "esxi-bridge") throw new Error(`Unsupported driver: ${host.driver}`);
        guardVm(ctx, id, toolName === "opensphere_unregister_vm");
        plan.vm_id = id; plan.host_id = host.id;
        if (toolName === "opensphere_unregister_vm" && vm.power_state !== "poweredOff") throw new Error("VM must be powered off before unregistering");
        if (toolName === "opensphere_manage_vm_device") Object.assign(plan, parseDevice(args));
        if (toolName === "opensphere_configure_vm_security") { const s = parseSecurity(args); plan.extra_config_keys = Object.keys(s.extra_config ?? {}); if (s.storage_policy_id) plan.storage_policy_id = s.storage_policy_id; }
      }
    } catch (err) { errors.push(err instanceof Error ? err.message : String(err)); }
    return { valid: errors.length === 0, errors, warnings: [], plan };
  },
  execute(toolName, args, ctx, principal) {
    const actor = `agent:${principal.username}`; const vm = String(args.vm_id ?? "");
    switch (toolName) {
      case "opensphere_get_vm_devices": return inspectDevices(ctx, vm, hasRole(principal, "Administrator"));
      case "opensphere_list_host_pci_devices": return inspectHostPci(ctx, String(args.host_id));
      case "opensphere_manage_vm_device": return manageDevice(ctx, vm, parseDevice(args), actor);
      case "opensphere_configure_vm_security": return configureSecurity(ctx, vm, parseSecurity(args), actor);
      case "opensphere_unregister_vm": return unregisterVm(ctx, vm, actor);
      case "opensphere_register_vmx": return registerVmx(ctx, String(args.host_id), parseRegister(args), actor);
      default: return undefined;
    }
  },
};
