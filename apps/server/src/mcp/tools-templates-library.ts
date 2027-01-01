import type { AuthPrincipal } from "../sso/oidc.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  cloneVmAsTemplate,
  convertVmTemplateState,
  deployRemoteContentLibraryItem,
  deployVmFromTemplateRow,
  syncAllContentLibraries,
} from "../virtualization/vcenter-templates-library.js";
import type { McpToolDef } from "./mcp-server.js";

const NAME_PROP = {
  type: "string",
  minLength: 1,
  maxLength: 128,
  description: "Target VM or template display name.",
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_mark_vm_template",
    title: "Mark VM or Template",
    description:
      "Convert a powered-off VM in place into a VM template (as_template=true via MarkAsTemplate) or convert a template back into a regular VM (as_template=false via MarkAsVirtualMachine).",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "template"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "as_template"],
      properties: {
        vm_id: { ...SAFE_ID_PROP, description: "Target VM or template ID." },
        as_template: {
          type: "boolean",
          description: "True to convert VM to template; false to convert template back to VM.",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_clone_to_template",
    title: "Clone VM to Template",
    description:
      "Copy a VM into a new template that other VMs can be deployed from. The original VM is not changed. For an ordinary running copy use opensphere_clone_vm. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "template"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "name"],
      properties: {
        vm_id: { ...SAFE_ID_PROP, description: "Source VM ID to clone." },
        name: { ...NAME_PROP, description: "Name for the newly cloned VM template." },
        datastore_id: { ...SAFE_ID_PROP, description: "Optional target datastore ID." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_deploy_from_template",
    title: "Deploy VM from Template",
    description:
      "Deploy a new VM from an existing VM template (CloneVM_Task with template=false, optional guest hostname customization and annotation notes).",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "template"],
    inputSchema: {
      type: "object",
      required: ["template_vm_id", "name"],
      properties: {
        template_vm_id: { ...SAFE_ID_PROP, description: "Source template VM ID (is_template=1)." },
        name: { ...NAME_PROP, description: "Name for the deployed VM." },
        host_id: { ...SAFE_ID_PROP, description: "Optional target compute host ID." },
        datastore_id: { ...SAFE_ID_PROP, description: "Optional target datastore ID." },
        network_id: { ...SAFE_ID_PROP, description: "Optional target network ID." },
        power_on: { type: "boolean", description: "Power on the VM after deployment." },
        guest_hostname: {
          type: "string",
          minLength: 1,
          maxLength: 63,
          pattern: "^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$",
          description: "Optional guest OS hostname applied via CustomizationLinuxPrep.",
        },
        notes: { type: "string", maxLength: 2048, description: "Optional VM annotation notes." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_sync_content_library",
    title: "Sync vCenter Content Library",
    description:
      "Synchronize vCenter Content Libraries and items (OVF, VM templates, ISOs) into OpenSphere's content_items catalog while preserving locally imported OVF descriptors.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "content-library"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "Optional esxi-bridge host ID; omit to sync all registered esxi-bridge hosts.",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_deploy_library_item",
    title: "Deploy Content Library Item",
    description:
      "Create a VM from an OVF or VM template in the Content Library, on a simulator or vCenter (esxi-bridge) host. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "content-library"],
    inputSchema: {
      type: "object",
      required: ["item_id", "name", "host_id"],
      properties: {
        item_id: { ...SAFE_ID_PROP, description: "Content Library item ID." },
        name: { ...NAME_PROP, description: "Name for the deployed VM." },
        host_id: { ...SAFE_ID_PROP, description: "Target compute host ID." },
        datastore_id: { ...SAFE_ID_PROP, description: "Optional target datastore ID." },
        network_id: { ...SAFE_ID_PROP, description: "Optional target network ID." },
        power_on: { type: "boolean", description: "Power on the VM after deployment." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function planTemplatesLibraryDryRun(
  toolName: string,
  args: Record<string, unknown>,
  ctx: ParityServerContext,
): DryRunEnvelope | undefined {
  const errors: string[] = [];
  const warnings: string[] = [];
  let plan: Record<string, unknown> = {};

  switch (toolName) {
    case "opensphere_mark_vm_template": {
      const vmId = String(args.vm_id ?? "");
      const asTemplate = Boolean(args.as_template);
      const vm = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as Record<string, unknown> | undefined;
      if (!vm) {
        errors.push(`VM ${vmId} not found`);
        break;
      }
      const host = ctx.db.prepare("SELECT id, name, driver FROM hosts WHERE id = ?").get(String(vm.host_id)) as
        | { id: string; name: string; driver: string }
        | undefined;
      const guardReason = ctx.fleet.vmGuardReason(vmId, asTemplate ? "delete" : "power");
      if (guardReason) {
        errors.push(guardReason);
      } else if (asTemplate) {
        const owner = ctx.fleet.externalOwnerOf({
          name: String(vm.name ?? ""),
          external_id: typeof vm.external_id === "string" ? vm.external_id : null,
          managed_by: typeof vm.managed_by === "string" ? vm.managed_by : null,
        });
        if (owner && ctx.fleet.allowManagedVmChanges()) {
          warnings.push(
            `VM ${String(vm.name)} is managed by ${owner}; converting it to a template may cause external state drift.`,
          );
        }
      }
      if (asTemplate) {
        if (String(vm.power_state) !== "poweredOff") {
          errors.push(
            `VM ${String(vm.name)} must be poweredOff before converting to a template (current: ${String(vm.power_state)})`,
          );
        }
        if (Number(vm.is_template) === 1) {
          errors.push(`VM ${String(vm.name)} is already a template`);
        }
      } else if (Number(vm.is_template) !== 1) {
        errors.push(`VM ${String(vm.name)} is not a template`);
      }
      if (host && host.driver !== "simulator" && host.driver !== "esxi-bridge") {
        errors.push(`Template conversion is not supported on ${host.driver} hosts`);
      }
      plan = {
        vm_id: vmId,
        vm_name: vm.name,
        host_id: vm.host_id,
        driver: host?.driver ?? "unknown",
        as_template: asTemplate,
        soap_operation: asTemplate ? "MarkAsTemplate" : "MarkAsVirtualMachine",
      };
      break;
    }

    case "opensphere_clone_to_template": {
      const vmId = String(args.vm_id ?? "");
      const name = String(args.name ?? "").trim();
      const vm = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as Record<string, unknown> | undefined;
      if (!vm) {
        errors.push(`VM ${vmId} not found`);
        break;
      }
      const host = ctx.db.prepare("SELECT id, name, driver FROM hosts WHERE id = ?").get(String(vm.host_id)) as
        | { id: string; name: string; driver: string }
        | undefined;
      if (host && host.driver !== "simulator" && host.driver !== "esxi-bridge") {
        errors.push(`Cloning to template is not supported on ${host.driver} hosts`);
      }
      const datastoreId = typeof args.datastore_id === "string" && args.datastore_id.trim()
        ? args.datastore_id.trim()
        : String(vm.datastore_id);
      const ds = ctx.db.prepare("SELECT id, name FROM datastores WHERE id = ?").get(datastoreId) as
        | { id: string; name: string }
        | undefined;
      if (!ds) {
        errors.push(`Datastore ${datastoreId} not found`);
      }
      if (String(vm.power_state) === "poweredOn") {
        warnings.push(`Source VM ${String(vm.name)} is poweredOn; hot clone to template may take longer.`);
      }
      plan = {
        source_vm_id: vmId,
        source_vm_name: vm.name,
        template_name: name,
        host_id: vm.host_id,
        driver: host?.driver ?? "unknown",
        datastore_id: datastoreId,
      };
      break;
    }

    case "opensphere_deploy_from_template": {
      const templateVmId = String(args.template_vm_id ?? "");
      const name = String(args.name ?? "").trim();
      const tpl = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(templateVmId) as
        | Record<string, unknown>
        | undefined;
      if (!tpl) {
        errors.push(`VM ${templateVmId} not found`);
        break;
      }
      if (Number(tpl.is_template) !== 1) {
        errors.push(`VM ${String(tpl.name)} is not a template`);
      }
      const hostId = typeof args.host_id === "string" && args.host_id.trim() ? args.host_id.trim() : String(tpl.host_id);
      const host = ctx.db
        .prepare("SELECT id, name, driver, maintenance_mode FROM hosts WHERE id = ?")
        .get(hostId) as { id: string; name: string; driver: string; maintenance_mode: number } | undefined;
      if (!host) {
        errors.push(`Host ${hostId} not found`);
      } else {
        if (Number(host.maintenance_mode) === 1) {
          errors.push(`Host ${host.name} is in maintenance mode`);
        }
        if (host.driver !== "simulator" && host.driver !== "esxi-bridge") {
          errors.push(`Deploying from VM template is not supported on ${host.driver} hosts`);
        }
      }
      const datastoreId =
        typeof args.datastore_id === "string" && args.datastore_id.trim()
          ? args.datastore_id.trim()
          : String(tpl.datastore_id);
      if (!ctx.db.prepare("SELECT id FROM datastores WHERE id = ?").get(datastoreId)) {
        errors.push(`Datastore ${datastoreId} not found`);
      }
      const networkId =
        typeof args.network_id === "string" && args.network_id.trim() ? args.network_id.trim() : String(tpl.network_id);
      if (!ctx.db.prepare("SELECT id FROM networks WHERE id = ?").get(networkId)) {
        errors.push(`Network ${networkId} not found`);
      }
      plan = {
        template_vm_id: templateVmId,
        template_name: tpl.name,
        vm_name: name,
        host_id: hostId,
        driver: host?.driver ?? "unknown",
        datastore_id: datastoreId,
        network_id: networkId,
        power_on: Boolean(args.power_on),
        guest_hostname: typeof args.guest_hostname === "string" ? args.guest_hostname : null,
      };
      break;
    }

    case "opensphere_sync_content_library": {
      const hostId = typeof args.host_id === "string" && args.host_id.trim() ? args.host_id.trim() : undefined;
      if (hostId) {
        const host = ctx.db.prepare("SELECT id, name, address, driver FROM hosts WHERE id = ?").get(hostId) as
          | { id: string; name: string; address: string; driver: string }
          | undefined;
        if (!host) {
          errors.push(`Host ${hostId} not found`);
        } else if (host.driver !== "esxi-bridge") {
          errors.push(`Host ${host.name} (${host.driver}) does not support vCenter Content Library sync`);
        } else {
          plan = { target_hosts: [{ id: host.id, name: host.name, address: host.address }] };
        }
      } else {
        const bridgeHosts = ctx.db
          .prepare("SELECT id, name, address FROM hosts WHERE driver = 'esxi-bridge' ORDER BY id ASC")
          .all() as Array<{ id: string; name: string; address: string }>;
        if (bridgeHosts.length === 0) {
          warnings.push("No esxi-bridge hosts are registered; Content Library sync will be a no-op.");
        }
        plan = { target_hosts: bridgeHosts };
      }
      break;
    }

    case "opensphere_deploy_library_item": {
      const itemId = String(args.item_id ?? "");
      const name = String(args.name ?? "").trim();
      const hostId = String(args.host_id ?? "");
      const item = ctx.db.prepare("SELECT * FROM content_items WHERE id = ?").get(itemId) as
        | Record<string, unknown>
        | undefined;
      if (!item) {
        errors.push(`Content Library item ${itemId} not found`);
      } else if (String(item.item_type) === "iso") {
        errors.push(`Content Library item ${String(item.name)} is an ISO image and cannot be deployed as a VM`);
      }
      const host = ctx.db
        .prepare("SELECT id, name, driver, maintenance_mode FROM hosts WHERE id = ?")
        .get(hostId) as { id: string; name: string; driver: string; maintenance_mode: number } | undefined;
      if (!host) {
        errors.push(`Host ${hostId} not found`);
      } else {
        if (Number(host.maintenance_mode) === 1) {
          errors.push(`Host ${host.name} is in maintenance mode`);
        }
        if (host.driver === "esxi-bridge" && item && !item.external_id) {
          errors.push(`Content Library item ${String(item.name)} does not have a vCenter external_id`);
        } else if (host.driver !== "simulator" && host.driver !== "esxi-bridge") {
          errors.push(`Deploying from Content Library is not supported on ${host.driver} hosts`);
        }
      }
      if (typeof args.datastore_id === "string" && args.datastore_id.trim()) {
        if (!ctx.db.prepare("SELECT id FROM datastores WHERE id = ?").get(args.datastore_id.trim())) {
          errors.push(`Datastore ${args.datastore_id.trim()} not found`);
        }
      }
      if (typeof args.network_id === "string" && args.network_id.trim()) {
        if (!ctx.db.prepare("SELECT id FROM networks WHERE id = ?").get(args.network_id.trim())) {
          errors.push(`Network ${args.network_id.trim()} not found`);
        }
      }
      plan = {
        item_id: itemId,
        item_name: item?.name ?? null,
        item_type: item?.item_type ?? null,
        vm_name: name,
        host_id: hostId,
        driver: host?.driver ?? "unknown",
        datastore_id: typeof args.datastore_id === "string" ? args.datastore_id : null,
        network_id: typeof args.network_id === "string" ? args.network_id : null,
        power_on: Boolean(args.power_on),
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
}

export const templatesLibraryMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(toolName, args, ctx) {
    return planTemplatesLibraryDryRun(toolName, args, ctx);
  },
  async execute(toolName, args, ctx, principal: AuthPrincipal) {
    const actor = `agent:${principal.username}`;
    switch (toolName) {
      case "opensphere_mark_vm_template":
        return convertVmTemplateState(ctx, String(args.vm_id), Boolean(args.as_template), actor);

      case "opensphere_clone_to_template":
        return cloneVmAsTemplate(ctx, String(args.vm_id), String(args.name), actor, {
          datastore_id: typeof args.datastore_id === "string" ? args.datastore_id : undefined,
        });

      case "opensphere_deploy_from_template":
        return deployVmFromTemplateRow(
          ctx,
          String(args.template_vm_id),
          {
            name: String(args.name),
            host_id: typeof args.host_id === "string" ? args.host_id : undefined,
            datastore_id: typeof args.datastore_id === "string" ? args.datastore_id : undefined,
            network_id: typeof args.network_id === "string" ? args.network_id : undefined,
            power_on: args.power_on !== undefined ? Boolean(args.power_on) : undefined,
            guest_hostname: typeof args.guest_hostname === "string" ? args.guest_hostname : undefined,
            notes: typeof args.notes === "string" ? args.notes : undefined,
          },
          actor,
        );

      case "opensphere_sync_content_library":
        return syncAllContentLibraries(
          ctx,
          typeof args.host_id === "string" ? args.host_id : undefined,
          actor,
        );

      case "opensphere_deploy_library_item":
        return deployRemoteContentLibraryItem(
          ctx,
          {
            item_id: String(args.item_id),
            name: String(args.name),
            host_id: String(args.host_id),
            datastore_id: typeof args.datastore_id === "string" ? args.datastore_id : undefined,
            network_id: typeof args.network_id === "string" ? args.network_id : undefined,
            power_on: args.power_on !== undefined ? Boolean(args.power_on) : undefined,
          },
          actor,
        );

      default:
        return undefined;
    }
  },
};
