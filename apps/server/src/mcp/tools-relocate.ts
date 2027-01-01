import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import type { AuthPrincipal } from "../sso/oidc.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  getHostRelocateTargets,
  relocateVcenterVmInCluster,
  storageMigrateVcenterVm,
  type DbDatastoreRecord,
  type DbHostRecord,
  type DbVmRecord,
} from "../virtualization/vcenter-relocate.js";

function readOptString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function validateSafeMoRef(value: string | undefined, label: string, errors: string[]): void {
  if (!value) return;
  try {
    assertVcenterSafeId(value, label);
  } catch (err: unknown) {
    errors.push(err instanceof Error ? err.message : String(err));
  }
}

function checkVmGuardForPlan(
  ctx: ParityServerContext,
  vm: DbVmRecord,
  errors: string[],
  warnings: string[],
): void {
  const guardReason = ctx.fleet.vmGuardReason(vm.id, "migrate");
  if (guardReason) {
    errors.push(guardReason);
    return;
  }
  const owner = ctx.fleet.externalOwnerOf(vm);
  if (owner && ctx.fleet.allowManagedVmChanges()) {
    warnings.push(
      `VM ${vm.name} is managed by ${owner}; relocating it in OpenSphere may cause external state drift`,
    );
  }
}

export const relocateMcpModule: ParityMcpModule = {
  tools: [
    {
      name: "opensphere_list_relocate_targets",
      title: "List vCenter relocate targets",
      description:
        "List the hosts, datastores and resource pools a VM could be moved to. Use it before opensphere_migrate_vm or opensphere_storage_migrate_vm. Read-only.",
      minRole: "ReadOnly",
      mutating: false,
      openWorld: true,
      tags: ["vcenter", "migration", "read"],
      inputSchema: {
        type: "object",
        required: ["host_id"],
        properties: {
          host_id: {
            ...SAFE_ID_PROP,
            description: "OpenSphere host ID to query relocate targets for.",
          },
        },
        additionalProperties: false,
      },
    },
    {
      name: "opensphere_storage_migrate_vm",
      title: "Storage vMotion VM",
      description:
        "Move a running VM's disks and configuration to another datastore (Storage vMotion) while it stays on its host. To change the host use opensphere_migrate_vm. Supports dry_run=true.",
      minRole: "Operator",
      mutating: true,
      destructive: false,
      openWorld: true,
      tags: ["vcenter", "storage", "migration"],
      inputSchema: {
        type: "object",
        required: ["vm_id", "datastore_id"],
        properties: {
          vm_id: {
            ...SAFE_ID_PROP,
            description: "OpenSphere VM ID to migrate across datastores.",
          },
          datastore_id: {
            type: "string",
            minLength: 1,
            maxLength: 128,
            description: "Target OpenSphere datastore ID or vCenter datastore MoRef/name.",
          },
          target_datastore_external_id: {
            type: "string",
            minLength: 1,
            maxLength: 128,
            description: "Optional explicit vCenter datastore MoRef (for example datastore-12).",
          },
          dry_run: DRY_RUN_PROP,
        },
        additionalProperties: false,
      },
    },
    {
      name: "opensphere_relocate_vm",
      title: "Relocate VM (vMotion / XvMotion)",
      description:
        "Live relocate a VM across ESXi HostSystems, datastores, and/or resource pools via vCenter relocate (Compute vMotion, Storage vMotion, or combined XvMotion).",
      minRole: "Operator",
      mutating: true,
      destructive: false,
      openWorld: true,
      tags: ["vcenter", "migration"],
      inputSchema: {
        type: "object",
        required: ["vm_id"],
        properties: {
          vm_id: {
            ...SAFE_ID_PROP,
            description: "OpenSphere VM ID to relocate.",
          },
          target_host_id: {
            ...SAFE_ID_PROP,
            description: "Optional target OpenSphere esxi-bridge host ID.",
          },
          target_esxi_host_ref: {
            type: "string",
            minLength: 1,
            maxLength: 128,
            description: "Optional target vCenter ESXi HostSystem MoRef (for example host-20).",
          },
          datastore_id: {
            type: "string",
            minLength: 1,
            maxLength: 128,
            description: "Optional target OpenSphere datastore ID or vCenter datastore name.",
          },
          target_datastore_external_id: {
            type: "string",
            minLength: 1,
            maxLength: 128,
            description: "Optional explicit vCenter datastore MoRef (for example datastore-12).",
          },
          target_pool_ref: {
            type: "string",
            minLength: 1,
            maxLength: 128,
            description: "Optional target vCenter ResourcePool MoRef (for example resgroup-1).",
          },
          dry_run: DRY_RUN_PROP,
        },
        additionalProperties: false,
      },
    },
  ],

  planDryRun(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
  ): DryRunEnvelope | undefined {
    const errors: string[] = [];
    const warnings: string[] = [];

    if (toolName === "opensphere_storage_migrate_vm") {
      const vmId = String(args.vm_id ?? "");
      const datastoreId = String(args.datastore_id ?? "").trim();
      const targetDsExt = readOptString(args.target_datastore_external_id);

      validateSafeMoRef(targetDsExt, "target datastore MoRef", errors);

      const vm = ctx.db
        .prepare("SELECT * FROM vms WHERE id = ?")
        .get(vmId) as DbVmRecord | undefined;
      if (!vm) {
        errors.push(`VM ${vmId} not found`);
        return { valid: false, errors, warnings, plan: { vm_id: vmId, datastore_id: datastoreId } };
      }

      checkVmGuardForPlan(ctx, vm, errors, warnings);

      const sourceHost = ctx.db
        .prepare("SELECT * FROM hosts WHERE id = ?")
        .get(vm.host_id) as DbHostRecord | undefined;
      const ds = ctx.db
        .prepare("SELECT * FROM datastores WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
        .get(datastoreId, targetDsExt ?? datastoreId, datastoreId) as DbDatastoreRecord | undefined;

      if (ds) {
        const sameLocalDs = ds.id === vm.datastore_id;
        const sameExtDs = !targetDsExt || targetDsExt === ds.external_id;
        if (sameLocalDs && sameExtDs) {
          errors.push(`VM ${vm.name} is already on datastore ${ds.name}`);
        }
        if (ds.accessible === 0) {
          errors.push(`Target datastore ${ds.name} is not accessible`);
        }
        if (ds.free_gb < vm.disk_gb) {
          errors.push(
            `Insufficient free space on datastore ${ds.name} (${ds.free_gb} GB free, ${vm.disk_gb} GB required)`,
          );
        }
      } else if (sourceHost?.driver !== "esxi-bridge") {
        errors.push(`Datastore ${datastoreId} not found`);
      } else {
        validateSafeMoRef(datastoreId, "datastore_id", errors);
        warnings.push(
          `Datastore ${datastoreId} is not cached locally; vCenter will verify datastore capacity during execution`,
        );
      }

      return {
        valid: errors.length === 0,
        errors,
        warnings,
        plan: {
          mode: "storage_vmotion",
          vm: { id: vm.id, name: vm.name, disk_gb: vm.disk_gb, power_state: vm.power_state },
          host: sourceHost ? { id: sourceHost.id, name: sourceHost.name, driver: sourceHost.driver } : null,
          from_datastore_id: vm.datastore_id,
          to_datastore: ds
            ? { id: ds.id, name: ds.name, external_id: ds.external_id, free_gb: ds.free_gb }
            : { id: null, requested: datastoreId, external_id: targetDsExt ?? datastoreId },
        },
      };
    }

    if (toolName === "opensphere_relocate_vm") {
      const vmId = String(args.vm_id ?? "");
      const targetHostId = readOptString(args.target_host_id);
      const targetEsxiRef = readOptString(args.target_esxi_host_ref);
      const datastoreId = readOptString(args.datastore_id);
      const targetDsExt = readOptString(args.target_datastore_external_id);
      const targetPoolRef = readOptString(args.target_pool_ref);

      if (!targetHostId && !targetEsxiRef && !datastoreId && !targetDsExt && !targetPoolRef) {
        errors.push(
          "At least one relocate target (target_host_id, target_esxi_host_ref, datastore_id, target_datastore_external_id, or target_pool_ref) is required",
        );
      }

      validateSafeMoRef(targetEsxiRef, "target host MoRef", errors);
      validateSafeMoRef(targetDsExt, "target datastore MoRef", errors);
      validateSafeMoRef(targetPoolRef, "target resource pool MoRef", errors);

      const vm = ctx.db
        .prepare("SELECT * FROM vms WHERE id = ?")
        .get(vmId) as DbVmRecord | undefined;
      if (!vm) {
        errors.push(`VM ${vmId} not found`);
        return { valid: false, errors, warnings, plan: { vm_id: vmId } };
      }

      checkVmGuardForPlan(ctx, vm, errors, warnings);

      const sourceHost = ctx.db
        .prepare("SELECT * FROM hosts WHERE id = ?")
        .get(vm.host_id) as DbHostRecord | undefined;
      if (!sourceHost) {
        errors.push(`Source host ${vm.host_id} not found`);
      } else if (sourceHost.driver !== "esxi-bridge") {
        errors.push(
          `VM ${vm.name} is on ${sourceHost.driver} host ${sourceHost.name}; opensphere_relocate_vm requires an esxi-bridge host`,
        );
      }

      let targetHost: DbHostRecord | undefined;
      if (targetHostId) {
        targetHost = ctx.db
          .prepare("SELECT * FROM hosts WHERE id = ?")
          .get(targetHostId) as DbHostRecord | undefined;
        if (!targetHost) {
          errors.push(`Target host ${targetHostId} not found`);
        } else {
          if (targetHost.driver !== "esxi-bridge") {
            errors.push(
              `Target host ${targetHost.name} uses driver ${targetHost.driver}; use opensphere_migrate_vm for cross-hypervisor migration`,
            );
          }
          if (targetHost.maintenance_mode === 1) {
            errors.push(`Target host ${targetHost.name} is in maintenance mode`);
          }
          if (
            targetHost.id === vm.host_id &&
            !targetEsxiRef &&
            !datastoreId &&
            !targetDsExt &&
            !targetPoolRef
          ) {
            errors.push(`VM ${vm.name} is already on host ${targetHost.name}`);
          }
        }
      }

      let targetDs: DbDatastoreRecord | undefined;
      if (datastoreId || targetDsExt) {
        const lookup = datastoreId ?? targetDsExt ?? "";
        targetDs = ctx.db
          .prepare("SELECT * FROM datastores WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
          .get(lookup, targetDsExt ?? lookup, lookup) as DbDatastoreRecord | undefined;
        if (targetDs) {
          if (targetDs.accessible === 0) {
            errors.push(`Target datastore ${targetDs.name} is not accessible`);
          }
          if (targetDs.free_gb < vm.disk_gb) {
            errors.push(
              `Insufficient free space on datastore ${targetDs.name} (${targetDs.free_gb} GB free, ${vm.disk_gb} GB required)`,
            );
          }
        }
      }

      const hasComputeTarget = Boolean(targetHostId || targetEsxiRef || targetPoolRef);
      const hasStorageTarget = Boolean(datastoreId || targetDsExt);
      const relocateType =
        hasComputeTarget && hasStorageTarget
          ? "xvmotion"
          : hasStorageTarget
            ? "storage_vmotion"
            : "compute_vmotion";

      return {
        valid: errors.length === 0,
        errors,
        warnings,
        plan: {
          relocate_type: relocateType,
          live: vm.power_state === "poweredOn",
          vm: {
            id: vm.id,
            name: vm.name,
            external_id: vm.external_id,
            disk_gb: vm.disk_gb,
            power_state: vm.power_state,
          },
          from_host: sourceHost ? { id: sourceHost.id, name: sourceHost.name } : null,
          to_host: targetHost ? { id: targetHost.id, name: targetHost.name, external_id: targetHost.external_id } : null,
          target_esxi_host_ref: targetEsxiRef ?? targetHost?.external_id ?? null,
          from_datastore_id: vm.datastore_id,
          to_datastore: targetDs
            ? { id: targetDs.id, name: targetDs.name, external_id: targetDs.external_id, free_gb: targetDs.free_gb }
            : hasStorageTarget
              ? { id: null, requested: datastoreId ?? null, external_id: targetDsExt ?? null }
              : null,
          target_pool_ref: targetPoolRef ?? null,
        },
      };
    }

    return undefined;
  },

  async execute(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): Promise<unknown> {
    const actor = `agent:${principal.username}`;

    if (toolName === "opensphere_list_relocate_targets") {
      return getHostRelocateTargets(ctx, String(args.host_id ?? ""));
    }

    if (toolName === "opensphere_storage_migrate_vm") {
      return storageMigrateVcenterVm(
        ctx,
        String(args.vm_id ?? ""),
        {
          datastore_id: readOptString(args.datastore_id),
          target_datastore_external_id: readOptString(args.target_datastore_external_id),
        },
        actor,
      );
    }

    if (toolName === "opensphere_relocate_vm") {
      return relocateVcenterVmInCluster(
        ctx,
        String(args.vm_id ?? ""),
        {
          target_host_id: readOptString(args.target_host_id),
          target_esxi_host_ref: readOptString(args.target_esxi_host_ref),
          datastore_id: readOptString(args.datastore_id),
          target_datastore_external_id: readOptString(args.target_datastore_external_id),
          target_pool_ref: readOptString(args.target_pool_ref),
        },
        actor,
      );
    }

    return undefined;
  },
};
