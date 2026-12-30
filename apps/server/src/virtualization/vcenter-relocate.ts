import crypto from "node:crypto";
import {
  listVcenterRelocateTargets,
  relocateVcenterVm,
  type VcenterRelocateTargets,
} from "../drivers/vcenter/relocate.js";
import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import type { DriverExecutionResult, HypervisorHost } from "../drivers/index.js";
import type { ParityHttpHelpers, ParityRestHandler, ParityServerContext } from "./parity-context.js";

export interface DbHostRecord {
  id: string;
  cluster_id: string;
  name: string;
  address: string;
  driver: string;
  external_id: string | null;
  maintenance_mode: number;
  status: string;
}

export interface DbDatastoreRecord {
  id: string;
  datacenter_id: string;
  name: string;
  ds_type: string;
  capacity_gb: number;
  free_gb: number;
  mount_path: string;
  external_id: string | null;
  host_id: string | null;
  accessible: number;
}

export interface DbVmRecord {
  id: string;
  host_id: string;
  datastore_id: string;
  network_id: string;
  name: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  power_state: string;
  external_id: string | null;
  managed_by: string | null;
}

export interface StorageMigrateInput {
  datastore_id?: string;
  target_datastore_external_id?: string;
}

export interface IntraVcenterRelocateInput {
  target_host_id?: string;
  target_esxi_host_ref?: string;
  datastore_id?: string;
  target_datastore_external_id?: string;
  target_pool_ref?: string;
  target_folder_ref?: string;
}

export interface EsxiHostMigrateInput {
  host_id: string;
  target_esxi_host_ref?: string;
  datastore_id?: string;
  target_datastore_external_id?: string;
  target_pool_ref?: string;
}

export interface HostRelocateTargetsResponse {
  host_id: string;
  host_name: string;
  driver: string;
  vcenter: boolean;
  single_esxi_host: boolean;
  esxi_hosts: Array<{
    host: string;
    name: string;
    connection_state: string;
    power_state: string;
    local_host_id: string | null;
  }>;
  datastores: Array<{
    datastore: string;
    name: string;
    type: string;
    free_space: number;
    capacity: number;
    free_gb: number;
    capacity_gb: number;
    local_datastore_id: string | null;
  }>;
  resource_pools: Array<{
    resource_pool: string;
    name: string;
  }>;
}

interface ResolvedDatastoreTarget {
  localDatastoreId: string;
  remoteDatastoreRef: string;
  createdDatastoreId: string | null;
}

function readOptString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function stripUrlScheme(address: string): string {
  return address.replace(/^https?:\/\//i, "").replace(/\/+$/, "").trim().toLowerCase();
}

function normalizeAddr(address: string): string {
  return stripUrlScheme(address).replace(/:443$/, "");
}

export function assertVmRelocateAllowed(ctx: ParityServerContext, vmId: string): void {
  const reason = ctx.fleet.vmGuardReason(vmId, "migrate");
  if (reason) {
    throw new Error(reason);
  }
}

function recordRelocateTask(
  ctx: ParityServerContext,
  action: string,
  vmId: string,
  vmName: string,
  actor: string,
  status: "success" | "error",
  detail: string,
): string {
  const id = `task-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
       VALUES (?, ?, 'vm', ?, ?, ?, ?, 100, ?, ?, ?)`,
    )
    .run(id, action, vmId, vmName, actor, status, detail, now, now);
  return id;
}

function getVmHostDriver(ctx: ParityServerContext, vmId: string): string | null {
  const row = ctx.db
    .prepare("SELECT h.driver AS driver FROM vms v JOIN hosts h ON h.id = v.host_id WHERE v.id = ?")
    .get(vmId) as { driver: string } | undefined;
  return row ? row.driver : null;
}

function lookupHostDatacenterId(ctx: ParityServerContext, hostId: string): string {
  const row = ctx.db
    .prepare("SELECT c.datacenter_id AS datacenter_id FROM hosts h JOIN clusters c ON c.id = h.cluster_id WHERE h.id = ?")
    .get(hostId) as { datacenter_id: string } | undefined;
  if (row?.datacenter_id) {
    return row.datacenter_id;
  }
  const fallback = ctx.db.prepare("SELECT id FROM datacenters LIMIT 1").get() as { id: string } | undefined;
  if (!fallback?.id) {
    throw new Error("No datacenter configured in OpenSphere database");
  }
  return fallback.id;
}

function findLocalDatastore(ctx: ParityServerContext, key: string): DbDatastoreRecord | undefined {
  return ctx.db
    .prepare("SELECT * FROM datastores WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
    .get(key, key, key) as DbDatastoreRecord | undefined;
}

async function resolveDatastoreForVcenter(
  ctx: ParityServerContext,
  host: HypervisorHost,
  datastoreIdInput: string | undefined,
  explicitExternalIdInput: string | undefined,
  cachedTargets?: VcenterRelocateTargets,
): Promise<ResolvedDatastoreTarget> {
  const transport = ctx.vcenterFor(host);
  const rawDsId = datastoreIdInput?.trim() || undefined;
  const explicitRef = explicitExternalIdInput?.trim()
    ? assertVcenterSafeId(explicitExternalIdInput.trim(), "target datastore MoRef")
    : undefined;

  if (!rawDsId && !explicitRef) {
    throw new Error("Target datastore_id or target_datastore_external_id is required");
  }

  const localById = rawDsId ? findLocalDatastore(ctx, rawDsId) : undefined;
  const localByRef = !localById && explicitRef ? findLocalDatastore(ctx, explicitRef) : undefined;
  const localMatch = localById ?? localByRef;

  if (localMatch) {
    if (localMatch.accessible === 0) {
      throw new Error(`Target datastore ${localMatch.name} is not accessible`);
    }
    if (explicitRef) {
      if (!localMatch.external_id) {
        ctx.db.prepare("UPDATE datastores SET external_id = ? WHERE id = ?").run(explicitRef, localMatch.id);
      }
      return {
        localDatastoreId: localMatch.id,
        remoteDatastoreRef: explicitRef,
        createdDatastoreId: null,
      };
    }
    if (localMatch.external_id && localMatch.external_id.trim().length > 0) {
      return {
        localDatastoreId: localMatch.id,
        remoteDatastoreRef: assertVcenterSafeId(localMatch.external_id.trim(), "target datastore MoRef"),
        createdDatastoreId: null,
      };
    }

    if (transport.canExecuteLiveHttp()) {
      const targets = cachedTargets ?? (await listVcenterRelocateTargets(transport, host));
      const matchedRemote = targets.datastores.find(
        (d) =>
          d.datastore === rawDsId ||
          d.name.toLowerCase() === localMatch.name.toLowerCase() ||
          (rawDsId !== undefined && d.name.toLowerCase() === rawDsId.toLowerCase()),
      );
      if (matchedRemote) {
        const safeRef = assertVcenterSafeId(matchedRemote.datastore, "target datastore MoRef");
        ctx.db.prepare("UPDATE datastores SET external_id = ? WHERE id = ?").run(safeRef, localMatch.id);
        return {
          localDatastoreId: localMatch.id,
          remoteDatastoreRef: safeRef,
          createdDatastoreId: null,
        };
      }
    }

    return {
      localDatastoreId: localMatch.id,
      remoteDatastoreRef: assertVcenterSafeId(rawDsId ?? localMatch.id, "target datastore MoRef"),
      createdDatastoreId: null,
    };
  }

  let matchedRemote: VcenterRelocateTargets["datastores"][number] | undefined;
  if (transport.canExecuteLiveHttp()) {
    const targets = cachedTargets ?? (await listVcenterRelocateTargets(transport, host));
    const lookup = explicitRef ?? rawDsId ?? "";
    matchedRemote = targets.datastores.find(
      (d) => d.datastore === lookup || d.name.toLowerCase() === lookup.toLowerCase(),
    );
  }

  const remoteDatastoreRef = assertVcenterSafeId(
    matchedRemote?.datastore ?? explicitRef ?? rawDsId ?? "",
    "target datastore MoRef",
  );

  const existingByResolved = findLocalDatastore(ctx, remoteDatastoreRef);
  if (existingByResolved) {
    return {
      localDatastoreId: existingByResolved.id,
      remoteDatastoreRef,
      createdDatastoreId: null,
    };
  }

  const datacenterId = lookupHostDatacenterId(ctx, host.id);
  const createdId = `ds-${host.id}-${remoteDatastoreRef}`.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 64);
  const baseName = matchedRemote?.name ?? remoteDatastoreRef;
  const nameTaken = ctx.db.prepare("SELECT id FROM datastores WHERE name = ?").get(baseName) as
    | { id: string }
    | undefined;
  const uniqueName = nameTaken ? `${baseName} (${host.name})` : baseName;
  const capacityGb = Math.max(1, matchedRemote?.capacity_gb ?? 1000);
  const freeGb = Math.max(0, matchedRemote?.free_gb ?? 500);
  const dsType = matchedRemote?.type ?? "VMFS";

  ctx.db
    .prepare(
      `INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, external_id, host_id, accessible)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
    )
    .run(
      createdId,
      datacenterId,
      uniqueName,
      dsType,
      capacityGb,
      freeGb,
      `/vmfs/volumes/${baseName}`,
      remoteDatastoreRef,
      host.id,
    );

  return {
    localDatastoreId: createdId,
    remoteDatastoreRef,
    createdDatastoreId: createdId,
  };
}

export async function getHostRelocateTargets(
  ctx: ParityServerContext,
  hostId: string,
): Promise<HostRelocateTargetsResponse> {
  const host = ctx.getHost(hostId);
  const localHosts = ctx.db
    .prepare("SELECT * FROM hosts WHERE driver = 'esxi-bridge'")
    .all() as unknown as DbHostRecord[];
  const localDatastores = ctx.db
    .prepare("SELECT * FROM datastores")
    .all() as unknown as DbDatastoreRecord[];

  if (host.driver !== "esxi-bridge") {
    const fallbackPools = ctx.db
      .prepare("SELECT r.id AS resource_pool, r.name AS name FROM resource_pools r JOIN hosts h ON h.cluster_id = r.cluster_id WHERE h.id = ?")
      .all(host.id) as Array<{ resource_pool: string; name: string }>;
    return {
      host_id: host.id,
      host_name: host.name,
      driver: host.driver,
      vcenter: false,
      single_esxi_host: false,
      esxi_hosts: [],
      datastores: localDatastores.map((ds) => ({
        datastore: ds.external_id ?? ds.id,
        name: ds.name,
        type: ds.ds_type,
        free_space: ds.free_gb * 1024 ** 3,
        capacity: ds.capacity_gb * 1024 ** 3,
        free_gb: ds.free_gb,
        capacity_gb: ds.capacity_gb,
        local_datastore_id: ds.id,
      })),
      resource_pools: fallbackPools,
    };
  }

  const remote = await listVcenterRelocateTargets(ctx.vcenterFor(host), host);

  const esxi_hosts = remote.hosts.map((rh) => {
    const matchedLocal = localHosts.find(
      (lh) =>
        lh.external_id === rh.host ||
        lh.name.toLowerCase() === rh.name.toLowerCase() ||
        stripUrlScheme(lh.address) === stripUrlScheme(rh.name),
    );
    return {
      ...rh,
      local_host_id: matchedLocal?.id ?? null,
    };
  });

  const datastores = remote.datastores.map((rd) => {
    const matchedDs = localDatastores.find(
      (ld) => ld.external_id === rd.datastore || ld.name.toLowerCase() === rd.name.toLowerCase(),
    );
    return {
      ...rd,
      local_datastore_id: matchedDs?.id ?? null,
    };
  });

  return {
    host_id: host.id,
    host_name: host.name,
    driver: host.driver,
    vcenter: true,
    single_esxi_host: esxi_hosts.length <= 1,
    esxi_hosts,
    datastores,
    resource_pools: remote.resource_pools,
  };
}

export async function storageMigrateVcenterVm(
  ctx: ParityServerContext,
  vmId: string,
  input: StorageMigrateInput,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmRelocateAllowed(ctx, vmId);

  if (host.driver !== "esxi-bridge") {
    const targetId = input.datastore_id?.trim() ?? "";
    if (!targetId) {
      throw new Error("datastore_id is required");
    }
    const migrated = ctx.sdn.storageMigrateVm(vmId, targetId, actor);
    return (migrated ?? {}) as unknown as Record<string, unknown>;
  }

  const resolvedDs = await resolveDatastoreForVcenter(
    ctx,
    host,
    input.datastore_id,
    input.target_datastore_external_id,
  );

  const prevDatastoreId = String(vm.datastore_id);
  const vmName = String(vm.name);

  ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(resolvedDs.localDatastoreId, vmId);

  let driverRes: DriverExecutionResult;
  try {
    driverRes = await relocateVcenterVm(ctx.vcenterFor(host), host, spec, {
      target_datastore_external_id: resolvedDs.remoteDatastoreRef,
    });
  } catch (err: unknown) {
    ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(prevDatastoreId, vmId);
    if (resolvedDs.createdDatastoreId) {
      ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
    }
    const msg = err instanceof Error ? err.message : String(err);
    recordRelocateTask(ctx, "vm.storage_vmotion", vmId, vmName, actor, "error", msg);
    ctx.sso.recordAudit(
      actor,
      "vm.storage_vmotion",
      vmId,
      "error",
      {
        from_datastore: prevDatastoreId,
        to_datastore: resolvedDs.localDatastoreId,
        target_datastore_external_id: resolvedDs.remoteDatastoreRef,
        detail: msg,
      },
      clientIp,
    );
    throw err;
  }

  if (!driverRes.ok) {
    ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(prevDatastoreId, vmId);
    if (resolvedDs.createdDatastoreId) {
      ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
    }
    recordRelocateTask(ctx, "vm.storage_vmotion", vmId, vmName, actor, "error", driverRes.detail);
    ctx.sso.recordAudit(
      actor,
      "vm.storage_vmotion",
      vmId,
      "error",
      {
        from_datastore: prevDatastoreId,
        to_datastore: resolvedDs.localDatastoreId,
        target_datastore_external_id: resolvedDs.remoteDatastoreRef,
        detail: driverRes.detail,
      },
      clientIp,
    );
    throw new Error(driverRes.detail);
  }

  recordRelocateTask(ctx, "vm.storage_vmotion", vmId, vmName, actor, "success", driverRes.detail);
  ctx.sso.recordAudit(
    actor,
    "vm.storage_vmotion",
    vmId,
    "success",
    {
      from_datastore: prevDatastoreId,
      to_datastore: resolvedDs.localDatastoreId,
      target_datastore_external_id: resolvedDs.remoteDatastoreRef,
      driver_execution: {
        live_executed: driverRes.live_executed,
        dry_run: driverRes.dry_run,
        commands: driverRes.commands,
      },
    },
    clientIp,
  );

  const updatedVm = ctx.fleet.getVm(vmId) ?? {};
  return {
    ...updatedVm,
    driver_execution: driverRes,
  };
}

export async function relocateVcenterVmInCluster(
  ctx: ParityServerContext,
  vmId: string,
  input: IntraVcenterRelocateInput,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmRelocateAllowed(ctx, vmId);

  if (input.target_host_id && input.target_host_id.trim() && input.target_host_id.trim() !== host.id) {
    return migrateEsxiToEsxiVm(
      ctx,
      vmId,
      {
        host_id: input.target_host_id.trim(),
        target_esxi_host_ref: input.target_esxi_host_ref,
        datastore_id: input.datastore_id,
        target_datastore_external_id: input.target_datastore_external_id,
        target_pool_ref: input.target_pool_ref,
      },
      actor,
      clientIp,
    );
  }

  if (host.driver !== "esxi-bridge") {
    throw new Error(`VM ${String(vm.name)} is on ${host.driver} host ${host.name}; vCenter relocate requires an esxi-bridge host`);
  }

  const targetHostRef = input.target_esxi_host_ref?.trim()
    ? assertVcenterSafeId(input.target_esxi_host_ref.trim(), "target host MoRef")
    : undefined;
  const targetPoolRef = input.target_pool_ref?.trim()
    ? assertVcenterSafeId(input.target_pool_ref.trim(), "target resource pool MoRef")
    : undefined;
  const targetFolderRef = input.target_folder_ref?.trim()
    ? assertVcenterSafeId(input.target_folder_ref.trim(), "target folder MoRef")
    : undefined;

  const hasDsInput = Boolean(input.datastore_id?.trim() || input.target_datastore_external_id?.trim());
  const resolvedDs = hasDsInput
    ? await resolveDatastoreForVcenter(ctx, host, input.datastore_id, input.target_datastore_external_id)
    : undefined;

  if (!targetHostRef && !resolvedDs && !targetPoolRef && !targetFolderRef) {
    throw new Error(
      "At least one relocate target (target_esxi_host_ref, datastore_id, target_datastore_external_id, or target_pool_ref) is required",
    );
  }

  let nextLocalHostId = String(vm.host_id);
  if (targetHostRef) {
    const matchedLocalHost = ctx.db
      .prepare("SELECT * FROM hosts WHERE driver = 'esxi-bridge' AND external_id = ? LIMIT 1")
      .get(targetHostRef) as DbHostRecord | undefined;
    if (matchedLocalHost) {
      if (matchedLocalHost.maintenance_mode === 1) {
        if (resolvedDs?.createdDatastoreId) {
          ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
        }
        throw new Error(`Target host ${matchedLocalHost.name} is in maintenance mode`);
      }
      nextLocalHostId = matchedLocalHost.id;
    }
  }

  const prevHostId = String(vm.host_id);
  const prevDatastoreId = String(vm.datastore_id);
  const nextDatastoreId = resolvedDs?.localDatastoreId ?? prevDatastoreId;
  const vmName = String(vm.name);

  ctx.db
    .prepare("UPDATE vms SET host_id = ?, datastore_id = ? WHERE id = ?")
    .run(nextLocalHostId, nextDatastoreId, vmId);

  let driverRes: DriverExecutionResult;
  try {
    driverRes = await relocateVcenterVm(ctx.vcenterFor(host), host, spec, {
      target_host_external_id: targetHostRef,
      target_datastore_external_id: resolvedDs?.remoteDatastoreRef,
      target_pool_external_id: targetPoolRef,
      target_folder_external_id: targetFolderRef,
    });
  } catch (err: unknown) {
    ctx.db
      .prepare("UPDATE vms SET host_id = ?, datastore_id = ? WHERE id = ?")
      .run(prevHostId, prevDatastoreId, vmId);
    if (resolvedDs?.createdDatastoreId) {
      ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
    }
    const msg = err instanceof Error ? err.message : String(err);
    recordRelocateTask(ctx, "vm.relocate", vmId, vmName, actor, "error", msg);
    ctx.sso.recordAudit(actor, "vm.relocate", vmId, "error", { detail: msg }, clientIp);
    throw err;
  }

  if (!driverRes.ok) {
    ctx.db
      .prepare("UPDATE vms SET host_id = ?, datastore_id = ? WHERE id = ?")
      .run(prevHostId, prevDatastoreId, vmId);
    if (resolvedDs?.createdDatastoreId) {
      ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
    }
    recordRelocateTask(ctx, "vm.relocate", vmId, vmName, actor, "error", driverRes.detail);
    ctx.sso.recordAudit(
      actor,
      "vm.relocate",
      vmId,
      "error",
      {
        from_host: prevHostId,
        to_host: nextLocalHostId,
        target_esxi_host_ref: targetHostRef ?? null,
        from_datastore: prevDatastoreId,
        to_datastore: nextDatastoreId,
        target_datastore_external_id: resolvedDs?.remoteDatastoreRef ?? null,
        detail: driverRes.detail,
      },
      clientIp,
    );
    throw new Error(driverRes.detail);
  }

  recordRelocateTask(ctx, "vm.relocate", vmId, vmName, actor, "success", driverRes.detail);
  ctx.sso.recordAudit(
    actor,
    "vm.relocate",
    vmId,
    "success",
    {
      from_host: prevHostId,
      to_host: nextLocalHostId,
      target_esxi_host_ref: targetHostRef ?? null,
      from_datastore: prevDatastoreId,
      to_datastore: nextDatastoreId,
      target_datastore_external_id: resolvedDs?.remoteDatastoreRef ?? null,
      target_pool_ref: targetPoolRef ?? null,
      driver_execution: {
        live_executed: driverRes.live_executed,
        dry_run: driverRes.dry_run,
        commands: driverRes.commands,
      },
    },
    clientIp,
  );

  const updatedVm = ctx.fleet.getVm(vmId) ?? {};
  return {
    ...updatedVm,
    relocated_to: {
      esxi_host_ref: targetHostRef ?? null,
      datastore_external_id: resolvedDs?.remoteDatastoreRef ?? null,
      resource_pool_ref: targetPoolRef ?? null,
    },
    driver_execution: driverRes,
  };
}

export async function migrateEsxiToEsxiVm(
  ctx: ParityServerContext,
  vmId: string,
  input: EsxiHostMigrateInput,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host: sourceHost, spec } = ctx.getVmAndHost(vmId);
  assertVmRelocateAllowed(ctx, vmId);

  const targetRow = ctx.db
    .prepare("SELECT * FROM hosts WHERE id = ?")
    .get(input.host_id) as DbHostRecord | undefined;
  if (!targetRow) {
    throw new Error(`Target host ${input.host_id} not found`);
  }
  if (targetRow.maintenance_mode === 1) {
    throw new Error(`Target host ${targetRow.name} is in maintenance mode`);
  }
  if (sourceHost.driver !== "esxi-bridge" || targetRow.driver !== "esxi-bridge") {
    throw new Error("migrateEsxiToEsxiVm requires both source and target hosts to use esxi-bridge");
  }

  const transport = ctx.vcenterFor(sourceHost);
  const sameVcenterEndpoint = normalizeAddr(sourceHost.address) === normalizeAddr(targetRow.address);
  const vmName = String(vm.name);
  const prevHostId = String(vm.host_id);
  const prevDatastoreId = String(vm.datastore_id);
  let cachedTargets: VcenterRelocateTargets | undefined;

  const refuseRelocate = (refusal: string): never => {
    recordRelocateTask(ctx, "vm.migrate", vmId, vmName, actor, "error", refusal);
    ctx.sso.recordAudit(
      actor,
      "vm.migrate",
      vmId,
      "error",
      { from_host: prevHostId, to_host: targetRow.id, detail: refusal },
      clientIp,
    );
    throw new Error(refusal);
  };

  let targetHostRef: string | undefined;
  if (sameVcenterEndpoint) {
    if (input.target_esxi_host_ref?.trim()) {
      targetHostRef = assertVcenterSafeId(input.target_esxi_host_ref.trim(), "target host MoRef");
    } else if (targetRow.external_id && targetRow.external_id.trim().length > 0) {
      targetHostRef = assertVcenterSafeId(targetRow.external_id.trim(), "target host MoRef");
    } else if (transport.canExecuteLiveHttp()) {
      cachedTargets = await listVcenterRelocateTargets(transport, sourceHost);
      const targetAddrNorm = normalizeAddr(targetRow.address);
      const targetNameNorm = targetRow.name.trim().toLowerCase();
      const matchedRemoteHost = cachedTargets.hosts.find(
        (h) =>
          h.name.trim().toLowerCase() === targetNameNorm ||
          normalizeAddr(h.name) === targetAddrNorm ||
          h.name.trim().toLowerCase() === targetAddrNorm,
      );
      if (matchedRemoteHost) {
        targetHostRef = assertVcenterSafeId(matchedRemoteHost.host, "target host MoRef");
      }
    } else {
      targetHostRef = assertVcenterSafeId(targetRow.id, "target host MoRef");
    }
  } else if (transport.canExecuteLiveHttp()) {
    cachedTargets = await listVcenterRelocateTargets(transport, sourceHost);
    const targetAddrNorm = normalizeAddr(targetRow.address);
    const targetNameNorm = targetRow.name.trim().toLowerCase();
    const matchedRemoteHost = cachedTargets.hosts.find(
      (h) =>
        h.name.trim().toLowerCase() === targetNameNorm ||
        normalizeAddr(h.name) === targetAddrNorm ||
        h.name.trim().toLowerCase() === targetAddrNorm,
    );
    if (!matchedRemoteHost) {
      return refuseRelocate(
        "Cross-vCenter relocate between separate vCenter endpoints is not supported; target host is not managed by source vCenter",
      );
    }
    if (input.target_esxi_host_ref?.trim()) {
      const explicitRef = assertVcenterSafeId(input.target_esxi_host_ref.trim(), "target host MoRef");
      if (explicitRef !== matchedRemoteHost.host) {
        refuseRelocate(
          `Explicit target_esxi_host_ref (${explicitRef}) does not match selected target host ${targetRow.name} (${matchedRemoteHost.host})`,
        );
      }
      targetHostRef = explicitRef;
    } else {
      targetHostRef = assertVcenterSafeId(matchedRemoteHost.host, "target host MoRef");
    }
  } else if ((ctx.db.prepare("SELECT cluster_id FROM hosts WHERE id = ?").get(sourceHost.id) as { cluster_id?: string } | undefined)?.cluster_id !== targetRow.cluster_id) {
    refuseRelocate(
      "Cross-vCenter relocate between separate vCenter endpoints is not supported; target host is not managed by source vCenter",
    );
  } else {
    targetHostRef = input.target_esxi_host_ref?.trim()
      ? assertVcenterSafeId(input.target_esxi_host_ref.trim(), "target host MoRef")
      : assertVcenterSafeId(targetRow.id, "target host MoRef");
  }

  const hasDsInput = Boolean(input.datastore_id?.trim() || input.target_datastore_external_id?.trim());
  const resolvedDs = hasDsInput
    ? await resolveDatastoreForVcenter(
        ctx,
        sourceHost,
        input.datastore_id,
        input.target_datastore_external_id,
        cachedTargets,
      )
    : undefined;

  const targetPoolRef = input.target_pool_ref?.trim()
    ? assertVcenterSafeId(input.target_pool_ref.trim(), "target resource pool MoRef")
    : undefined;

  if (!targetHostRef && !resolvedDs && !targetPoolRef) {
    const hostListSummary =
      cachedTargets && cachedTargets.hosts.length > 0
        ? cachedTargets.hosts.map((h) => `${h.name}[${h.host}]`).join(", ")
        : "none";
    refuseRelocate(
      `vCenter relocate refused: target ESXi host ${targetRow.name} (${targetRow.address}) was not found in ${sourceHost.name} /api/vcenter/host inventory (${hostListSummary})`,
    );
  }

  const nextDatastoreId = resolvedDs?.localDatastoreId ?? prevDatastoreId;
  ctx.db
    .prepare("UPDATE vms SET host_id = ?, datastore_id = ? WHERE id = ?")
    .run(targetRow.id, nextDatastoreId, vmId);

  let driverRes: DriverExecutionResult;
  try {
    driverRes = await relocateVcenterVm(transport, sourceHost, spec, {
      target_host_external_id: targetHostRef,
      target_datastore_external_id: resolvedDs?.remoteDatastoreRef,
      target_pool_external_id: targetPoolRef,
    });
  } catch (err: unknown) {
    ctx.db
      .prepare("UPDATE vms SET host_id = ?, datastore_id = ? WHERE id = ?")
      .run(prevHostId, prevDatastoreId, vmId);
    if (resolvedDs?.createdDatastoreId) {
      ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
    }
    const msg = err instanceof Error ? err.message : String(err);
    recordRelocateTask(ctx, "vm.migrate", vmId, vmName, actor, "error", msg);
    ctx.sso.recordAudit(
      actor,
      "vm.migrate",
      vmId,
      "error",
      { from_host: prevHostId, to_host: targetRow.id, detail: msg },
      clientIp,
    );
    throw err;
  }

  if (!driverRes.ok) {
    ctx.db
      .prepare("UPDATE vms SET host_id = ?, datastore_id = ? WHERE id = ?")
      .run(prevHostId, prevDatastoreId, vmId);
    if (resolvedDs?.createdDatastoreId) {
      ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(resolvedDs.createdDatastoreId);
    }
    recordRelocateTask(ctx, "vm.migrate", vmId, vmName, actor, "error", driverRes.detail);
    ctx.sso.recordAudit(
      actor,
      "vm.migrate",
      vmId,
      "error",
      {
        from_host: prevHostId,
        to_host: targetRow.id,
        target_esxi_host_ref: targetHostRef ?? null,
        detail: driverRes.detail,
      },
      clientIp,
    );
    throw new Error(driverRes.detail);
  }

  recordRelocateTask(ctx, "vm.migrate", vmId, vmName, actor, "success", driverRes.detail);
  ctx.sso.recordAudit(
    actor,
    "vm.migrate",
    vmId,
    "success",
    {
      from_host: prevHostId,
      to_host: targetRow.id,
      target_esxi_host_ref: targetHostRef ?? null,
      target_datastore_external_id: resolvedDs?.remoteDatastoreRef ?? null,
      live: vm.power_state === "poweredOn",
      driver: "esxi-bridge",
      driver_execution: {
        live_executed: driverRes.live_executed,
        dry_run: driverRes.dry_run,
        commands: driverRes.commands,
      },
    },
    clientIp,
  );

  const updatedVm = ctx.fleet.getVm(vmId) ?? {};
  return {
    ...updatedVm,
    driver_execution: driverRes,
  };
}

export const relocateRestHandler: ParityRestHandler = async (
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> => {
  const hostTargetsMatch = /^\/api\/v1\/hosts\/([^/]+)\/relocate-targets$/.exec(http.pathname);
  if (hostTargetsMatch && http.method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = decodeURIComponent(hostTargetsMatch[1]);
    const exists = ctx.db.prepare("SELECT id FROM hosts WHERE id = ?").get(hostId) as { id: string } | undefined;
    if (!exists) {
      http.sendProblem(404, "Not found", `Host ${hostId} does not exist.`);
      return true;
    }
    const targets = await getHostRelocateTargets(ctx, hostId);
    http.sendJson(200, targets);
    return true;
  }

  const vmRouteMatch = /^\/api\/v1\/vms\/([^/]+)\/(storage-migrate|relocate|migrate)$/.exec(http.pathname);
  if (!vmRouteMatch || http.method !== "POST") {
    return false;
  }

  const vmId = decodeURIComponent(vmRouteMatch[1]);
  const sub = vmRouteMatch[2];

  if (sub === "storage-migrate") {
    const vmDriver = getVmHostDriver(ctx, vmId);
    if (vmDriver !== "esxi-bridge") {
      return false;
    }
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const body = await http.readJsonBody();
    const result = await storageMigrateVcenterVm(
      ctx,
      vmId,
      {
        datastore_id: readOptString(body.datastore_id),
        target_datastore_external_id: readOptString(body.target_datastore_external_id),
      },
      p.username,
      http.clientIp,
    );
    http.sendJson(200, result);
    return true;
  }

  if (sub === "relocate") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const exists = ctx.db.prepare("SELECT id FROM vms WHERE id = ?").get(vmId) as { id: string } | undefined;
    if (!exists) {
      http.sendProblem(404, "Not found", `VM ${vmId} does not exist.`);
      return true;
    }
    const body = await http.readJsonBody();
    const result = await relocateVcenterVmInCluster(
      ctx,
      vmId,
      {
        target_host_id: readOptString(body.target_host_id),
        target_esxi_host_ref: readOptString(body.target_esxi_host_ref),
        datastore_id: readOptString(body.datastore_id),
        target_datastore_external_id: readOptString(body.target_datastore_external_id),
        target_pool_ref: readOptString(body.target_pool_ref),
        target_folder_ref: readOptString(body.target_folder_ref),
      },
      p.username,
      http.clientIp,
    );
    http.sendJson(200, result);
    return true;
  }

  if (sub === "migrate") {
    const vmDriver = getVmHostDriver(ctx, vmId);
    if (vmDriver !== "esxi-bridge") {
      return false;
    }
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const body = await http.readJsonBody();
    const targetHostId = readOptString(body.host_id);
    const targetEsxiRef = readOptString(body.target_esxi_host_ref);
    const datastoreId = readOptString(body.datastore_id);
    const targetDsExternalId = readOptString(body.target_datastore_external_id);
    const targetPoolRef = readOptString(body.target_pool_ref);

    if (targetHostId) {
      const targetHostRow = ctx.db
        .prepare("SELECT driver FROM hosts WHERE id = ?")
        .get(targetHostId) as { driver: string } | undefined;
      if (targetHostRow && targetHostRow.driver !== "esxi-bridge") {
        http.sendJson(200, ctx.fleet.migrateVm(vmId, targetHostId, p.username));
        return true;
      }
      const result = await migrateEsxiToEsxiVm(
        ctx,
        vmId,
        {
          host_id: targetHostId,
          target_esxi_host_ref: targetEsxiRef,
          datastore_id: datastoreId,
          target_datastore_external_id: targetDsExternalId,
          target_pool_ref: targetPoolRef,
        },
        p.username,
        http.clientIp,
      );
      http.sendJson(200, result);
      return true;
    }

    if (targetEsxiRef || datastoreId || targetDsExternalId || targetPoolRef) {
      const result = await relocateVcenterVmInCluster(
        ctx,
        vmId,
        {
          target_esxi_host_ref: targetEsxiRef,
          datastore_id: datastoreId,
          target_datastore_external_id: targetDsExternalId,
          target_pool_ref: targetPoolRef,
        },
        p.username,
        http.clientIp,
      );
      http.sendJson(200, result);
      return true;
    }

    throw new Error("Target host_id or target_esxi_host_ref is required");
  }

  return false;
};
