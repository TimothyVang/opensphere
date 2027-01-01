import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type JsonSchema,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  addVmControllerService,
  addVmNicService,
  configureVmOptionsService,
  deleteVmControllerService,
  deleteVmDiskService,
  deleteVmNicService,
  inspectVmHardwareService,
  resizeVmDiskService,
  updateVmNicService,
  vmHardwareGuardReason,
} from "../virtualization/vcenter-vm-hardware.js";
import type { VmBootOptions } from "../drivers/vcenter/types.js";
import type { VmToolsMutableOptions } from "../drivers/vcenter/vm-hardware.js";

const DEVICE_ID_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 64,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$",
};

const NETWORK_EXT_ID_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 128,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
};

const BOOT_OPTIONS_SCHEMA: JsonSchema = {
  type: "object",
  properties: {
    firmware: { type: "string", enum: ["bios", "efi"] },
    efi_legacy_boot: { type: "boolean" },
    secure_boot: { type: "boolean" },
    delay_ms: { type: "integer", minimum: 0, maximum: 10000 },
    retry: { type: "boolean" },
    retry_delay_ms: { type: "integer", minimum: 1000, maximum: 600000 },
    enter_setup_mode: { type: "boolean" },
    boot_order: {
      type: "array",
      items: { type: "string", enum: ["DISK", "CDROM", "ETHERNET", "FLOPPY"] },
    },
  },
  additionalProperties: false,
};

const TOOLS_OPTIONS_SCHEMA: JsonSchema = {
  type: "object",
  properties: {
    upgrade_policy: { type: "string", enum: ["manual", "upgradeAtPowerCycle"] },
    sync_time_with_host: { type: "boolean" },
    before_guest_shutdown: { type: "boolean" },
    after_power_on: { type: "boolean" },
    after_resume: { type: "boolean" },
    before_guest_standby: { type: "boolean" },
  },
  additionalProperties: false,
};

const VM_HARDWARE_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_get_vm_hardware",
    title: "Get VM hardware and options",
    description:
      "Inspect a VM's Ethernet NICs, storage controllers (SCSI/SATA/NVMe), virtual disks, firmware/Secure Boot/boot order, and VMware Tools configuration.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "vm", "hardware"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_vm_nic",
    title: "Manage VM network adapter",
    description:
      "Add, change or remove a VM's network card: switch its network, connect or disconnect it, or set its MAC address. Removing or disconnecting it cuts the guest's network. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "vm", "hardware", "network"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "action"],
      properties: {
        vm_id: SAFE_ID_PROP,
        action: { type: "string", enum: ["add", "update", "remove"] },
        nic_id: DEVICE_ID_PROP,
        network_external_id: NETWORK_EXT_ID_PROP,
        network_id: SAFE_ID_PROP,
        type: { type: "string", enum: ["VMXNET3", "E1000E"] },
        start_connected: { type: "boolean" },
        connected: { type: "boolean" },
        mac_type: { type: "string", enum: ["GENERATED", "MANUAL"] },
        mac_address: {
          type: "string",
          minLength: 17,
          maxLength: 17,
          pattern: "^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_vm_controller",
    title: "Manage VM storage controller",
    description: "Add or remove a storage controller on a VM: SCSI (PVSCSI or LSI Logic), SATA (AHCI) or NVMe. For the disks themselves use opensphere_manage_vm_disk. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "vm", "hardware", "storage"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "action", "category"],
      properties: {
        vm_id: SAFE_ID_PROP,
        action: { type: "string", enum: ["add", "remove"] },
        category: { type: "string", enum: ["scsi", "sata", "nvme"] },
        controller_id: DEVICE_ID_PROP,
        type: {
          type: "string",
          enum: ["PVSCSI", "LSILOGIC_SAS", "LSILOGIC", "BUSLOGIC", "AHCI", "NVME"],
        },
        bus: { type: "integer", minimum: 0, maximum: 3 },
        sharing: { type: "string", enum: ["NONE", "VIRTUAL", "PHYSICAL"] },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_vm_disk",
    title: "Resize or remove VM disk",
    description:
      "Make a VM's virtual disk larger or remove one. Shrinking is refused. The guest must extend its own file system afterwards. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "vm", "hardware", "storage"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "action", "disk_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        action: { type: "string", enum: ["resize", "remove"] },
        disk_id: DEVICE_ID_PROP,
        capacity_gb: { type: "number", minimum: 1, maximum: 65536 },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_configure_vm_options",
    title: "Configure VM boot and VMware Tools options",
    description:
      "Change how a VM starts: BIOS or EFI firmware, Secure Boot, boot delay, boot device order, or entering firmware setup on the next start. Also sets the VMware Tools upgrade and time-sync policy. Only the fields you pass change. Switching firmware can leave an installed guest unable to boot. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "vm", "options"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        boot: BOOT_OPTIONS_SCHEMA,
        tools: TOOLS_OPTIONS_SCHEMA,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function lookupLocalVmAndHost(
  ctx: ParityServerContext,
  vmId: string,
): { vm: Record<string, unknown>; host: Record<string, unknown> } | { error: string } {
  const vm = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as Record<string, unknown> | undefined;
  if (!vm) return { error: `VM ${vmId} not found` };
  const host = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(String(vm.host_id)) as
    | Record<string, unknown>
    | undefined;
  if (!host) return { error: `Host ${String(vm.host_id)} not found` };
  return { vm, host };
}

function planVmHardwareDryRun(
  toolName: string,
  args: Record<string, unknown>,
  ctx: ParityServerContext,
): DryRunEnvelope {
  const errors: string[] = [];
  const warnings: string[] = [];
  const vmId = String(args.vm_id ?? "");
  const found = lookupLocalVmAndHost(ctx, vmId);

  if ("error" in found) {
    errors.push(found.error);
    return { valid: false, errors, warnings, plan: { vm_id: vmId, tool: toolName } };
  }

  const { vm, host } = found;
  const driver = String(host.driver ?? "");
  if (driver !== "simulator" && driver !== "esxi-bridge") {
    errors.push(`VM hardware editing is not supported on ${driver} hosts`);
  }

  const isDestructive = toolName === "opensphere_manage_vm_disk" && args.action === "remove";
  const guardReason = vmHardwareGuardReason(ctx, vm, isDestructive);
  if (guardReason) {
    errors.push(guardReason);
  }

  let plan: Record<string, unknown> = {
    vm_id: vmId,
    vm_name: String(vm.name),
    host_id: String(host.id),
    driver,
  };

  if (toolName === "opensphere_manage_vm_nic") {
    const action = String(args.action);
    if (action === "add") {
      if (!args.network_external_id && !args.network_id) {
        errors.push("network_external_id or network_id is required when action is 'add'");
      }
      if (args.mac_type === "MANUAL" && !args.mac_address) {
        errors.push("mac_address is required when mac_type is 'MANUAL'");
      }
      const netRef = String(args.network_external_id ?? args.network_id ?? "");
      const backingType = netRef.startsWith("dvportgroup-") ? "DISTRIBUTED_PORTGROUP" : "STANDARD_PORTGROUP";
      plan = {
        ...plan,
        action: "add_nic",
        type: String(args.type ?? "VMXNET3"),
        network: netRef,
        backing_type: backingType,
        start_connected: args.start_connected ?? true,
      };
    } else if (action === "update") {
      if (!args.nic_id) errors.push("nic_id is required when action is 'update'");
      if (
        args.network_external_id === undefined &&
        args.network_id === undefined &&
        args.start_connected === undefined &&
        args.connected === undefined
      ) {
        errors.push("Provide network_external_id, network_id, start_connected, or connected for NIC update");
      }
      plan = {
        ...plan,
        action: "update_nic",
        nic_id: args.nic_id ?? null,
        network: args.network_external_id ?? args.network_id ?? null,
        start_connected: args.start_connected,
        connected: args.connected,
      };
    } else if (action === "remove") {
      if (!args.nic_id) errors.push("nic_id is required when action is 'remove'");
      warnings.push(`Removing NIC ${String(args.nic_id ?? "")} disconnects its guest network interface.`);
      plan = { ...plan, action: "remove_nic", nic_id: args.nic_id ?? null };
    }
  } else if (toolName === "opensphere_manage_vm_controller") {
    const action = String(args.action);
    const category = String(args.category);
    if (action === "remove" && !args.controller_id) {
      errors.push("controller_id is required when action is 'remove'");
    }
    if (action === "remove") {
      warnings.push(`Controller ${category}/${String(args.controller_id ?? "")} must have no attached disks.`);
    }
    plan = {
      ...plan,
      action: `${action}_controller`,
      category,
      controller_id: args.controller_id ?? null,
      type: args.type ?? (category === "scsi" ? "PVSCSI" : category === "sata" ? "AHCI" : "NVME"),
    };
  } else if (toolName === "opensphere_manage_vm_disk") {
    const action = String(args.action);
    const diskId = String(args.disk_id ?? "");
    if (action === "resize") {
      if (typeof args.capacity_gb !== "number") {
        errors.push("capacity_gb is required when action is 'resize'");
      } else if (driver === "simulator" && diskId === "2000" && args.capacity_gb < Number(vm.disk_gb ?? 0)) {
        errors.push(
          `Cannot shrink virtual disk ${diskId} from ${Number(vm.disk_gb)} GB to ${args.capacity_gb} GB; vSphere only supports growing virtual disks`,
        );
      }
      warnings.push("Growing a virtual disk is irreversible in vSphere.");
      plan = {
        ...plan,
        action: "resize_disk",
        disk_id: diskId,
        target_capacity_gb: args.capacity_gb ?? null,
      };
    } else if (action === "remove") {
      warnings.push(`Removing disk ${diskId} detaches and deletes the virtual disk from ${String(vm.name)}.`);
      plan = {
        ...plan,
        action: "remove_disk",
        disk_id: diskId,
      };
    }
  } else if (toolName === "opensphere_configure_vm_options") {
    const boot = (args.boot as Record<string, unknown> | undefined) ?? undefined;
    const tools = (args.tools as Record<string, unknown> | undefined) ?? undefined;
    const bootKeys = boot ? Object.keys(boot) : [];
    const toolsKeys = tools ? Object.keys(tools) : [];
    if (bootKeys.length === 0 && toolsKeys.length === 0) {
      errors.push("Provide at least one property in boot or tools");
    }
    const effectiveFirmware = String(boot?.firmware ?? vm.boot_firmware ?? "bios").toLowerCase();
    if (boot?.secure_boot === true && effectiveFirmware === "bios") {
      errors.push("EFI Secure Boot requires firmware='efi'");
    }
    if (Array.isArray(boot?.boot_order) && boot.boot_order.length > 8) {
      errors.push("boot.boot_order may contain at most 8 entries");
    }
    plan = {
      ...plan,
      action: "configure_vm_options",
      boot: boot ?? null,
      tools: tools ?? null,
    };
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    plan,
  };
}

export const vmHardwareMcpModule: ParityMcpModule = {
  tools: VM_HARDWARE_TOOLS,

  planDryRun(toolName, args, ctx) {
    if (!VM_HARDWARE_TOOLS.some((t) => t.name === toolName && t.mutating)) {
      return undefined;
    }
    return planVmHardwareDryRun(toolName, args, ctx);
  },

  execute(toolName, args, ctx, principal) {
    const actor = `agent:${principal.username}`;
    const vmId = String(args.vm_id);

    switch (toolName) {
      case "opensphere_get_vm_hardware":
        return inspectVmHardwareService(ctx, vmId);

      case "opensphere_manage_vm_nic": {
        const action = String(args.action);
        if (action === "add") {
          return addVmNicService(
            ctx,
            vmId,
            {
              ...(typeof args.network_external_id === "string"
                ? { network_external_id: args.network_external_id }
                : {}),
              ...(typeof args.network_id === "string" ? { network_id: args.network_id } : {}),
              ...(args.type === "VMXNET3" || args.type === "E1000E" ? { type: args.type } : {}),
              ...(typeof args.start_connected === "boolean" ? { start_connected: args.start_connected } : {}),
              ...(args.mac_type === "GENERATED" || args.mac_type === "MANUAL"
                ? { mac_type: args.mac_type }
                : {}),
              ...(typeof args.mac_address === "string" ? { mac_address: args.mac_address } : {}),
            },
            actor,
          );
        }
        if (!args.nic_id || typeof args.nic_id !== "string") {
          throw new Error(`nic_id is required when action is '${action}'`);
        }
        if (action === "update") {
          return updateVmNicService(
            ctx,
            vmId,
            args.nic_id,
            {
              ...(typeof args.network_external_id === "string"
                ? { network_external_id: args.network_external_id }
                : {}),
              ...(typeof args.network_id === "string" ? { network_id: args.network_id } : {}),
              ...(typeof args.start_connected === "boolean" ? { start_connected: args.start_connected } : {}),
              ...(typeof args.connected === "boolean" ? { connected: args.connected } : {}),
            },
            actor,
          );
        }
        return deleteVmNicService(ctx, vmId, args.nic_id, actor);
      }

      case "opensphere_manage_vm_controller": {
        const action = String(args.action);
        const category = args.category as "scsi" | "sata" | "nvme";
        if (action === "add") {
          return addVmControllerService(
            ctx,
            vmId,
            {
              category,
              ...(typeof args.type === "string" ? { type: args.type } : {}),
              ...(typeof args.bus === "number" ? { bus: args.bus } : {}),
              ...(args.sharing === "NONE" || args.sharing === "VIRTUAL" || args.sharing === "PHYSICAL"
                ? { sharing: args.sharing }
                : {}),
            },
            actor,
          );
        }
        if (!args.controller_id || typeof args.controller_id !== "string") {
          throw new Error("controller_id is required when action is 'remove'");
        }
        return deleteVmControllerService(ctx, vmId, category, args.controller_id, actor);
      }

      case "opensphere_manage_vm_disk": {
        const action = String(args.action);
        const diskId = String(args.disk_id);
        if (action === "resize") {
          if (typeof args.capacity_gb !== "number") {
            throw new Error("capacity_gb is required when action is 'resize'");
          }
          return resizeVmDiskService(ctx, vmId, diskId, args.capacity_gb, actor);
        }
        return deleteVmDiskService(ctx, vmId, diskId, actor);
      }

      case "opensphere_configure_vm_options": {
        const boot = args.boot as Partial<VmBootOptions> | undefined;
        const tools = args.tools as Partial<VmToolsMutableOptions> | undefined;
        if (Array.isArray(boot?.boot_order) && boot.boot_order.length > 8) {
          throw new Error("boot.boot_order may contain at most 8 entries");
        }
        return configureVmOptionsService(
          ctx,
          vmId,
          {
            ...(boot ? { boot } : {}),
            ...(tools ? { tools } : {}),
          },
          actor,
        );
      }

      default:
        return undefined;
    }
  },
};
