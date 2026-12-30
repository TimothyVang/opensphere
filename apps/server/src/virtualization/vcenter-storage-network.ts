import crypto from "node:crypto";
import path from "node:path";
import {
  browseDatastoreFolder,
  deleteDatastoreFile,
  downloadDatastoreFile,
  listRemoteDatastores,
  listRemoteNetworks,
  listVmPlacementBindings,
  normalizeDatastoreSubpath,
  uploadDatastoreFile,
  validateDatastoreName,
} from "../drivers/vcenter/storage-network.js";
import type { HypervisorHost } from "../drivers/index.js";
import type {
  ParityHttpHelpers,
  ParityRestHandler,
  ParityServerContext,
} from "./parity-context.js";

export interface SyncStorageNetworkSummary {
  host_id: string;
  driver: string;
  skipped: boolean;
  datastores_synced: number;
  networks_synced: number;
  vms_rebound: number;
  placeholders_pruned: number;
  datastores: Array<Record<string, unknown>>;
  networks: Array<Record<string, unknown>>;
}

export function sanitizePublicErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (/^ERR_(PROTECTED_VM|MANAGED_VM|PLAN_REQUIRED):/.test(raw)) {
    return raw;
  }
  if (/SQLite|error:[0-9a-f]{8}:|ERR_/i.test(raw)) {
    return "Invalid request parameters.";
  }
  return raw;
}

export function listDatastoresFromDb(
  ctx: ParityServerContext,
  opts?: { hostId?: string; dsType?: string; accessibleOnly?: boolean },
): Array<Record<string, unknown>> {
  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (opts?.hostId) {
    clauses.push("host_id = ?");
    params.push(opts.hostId);
  }
  if (opts?.dsType) {
    clauses.push("UPPER(ds_type) = UPPER(?)");
    params.push(opts.dsType);
  }
  if (opts?.accessibleOnly) {
    clauses.push("accessible = 1");
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  return ctx.db
    .prepare(`SELECT * FROM datastores ${whereSql} ORDER BY name ASC`)
    .all(...params) as Array<Record<string, unknown>>;
}

export function listNetworksFromDb(
  ctx: ParityServerContext,
  opts?: { hostId?: string; networkType?: string },
): Array<Record<string, unknown>> {
  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (opts?.hostId) {
    clauses.push("host_id = ?");
    params.push(opts.hostId);
  }
  if (opts?.networkType) {
    clauses.push("network_type = ?");
    params.push(opts.networkType);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  return ctx.db
    .prepare(`SELECT * FROM networks ${whereSql} ORDER BY name ASC`)
    .all(...params) as Array<Record<string, unknown>>;
}

export function resolveRemoteDatastoreName(
  ctx: ParityServerContext,
  host: HypervisorHost,
  datastoreIdOrName: string,
): string {
  const trimmed = datastoreIdOrName.trim();
  if (!trimmed) {
    throw new Error("Datastore identifier must not be empty");
  }

  const row = ctx.db
    .prepare("SELECT id, name, host_id, mount_path, external_id FROM datastores WHERE id = ? OR name = ? LIMIT 1")
    .get(trimmed, trimmed) as
    | { id: string; name: string; host_id: string | null; mount_path: string; external_id: string | null }
    | undefined;

  if (row) {
    const suffixes = [
      ...(row.external_id ? [` (${host.name} · ${row.external_id})`] : []),
      ` (${host.name} · ${host.id})`,
      ` (${host.name})`,
      ...(row.external_id ? [` (${row.external_id})`] : []),
    ];
    let unqualified = row.name;
    for (const sfx of suffixes) {
      if (sfx && unqualified.endsWith(sfx)) {
        unqualified = unqualified.slice(0, unqualified.length - sfx.length);
        break;
      }
    }
    return validateDatastoreName(unqualified);
  }

  return validateDatastoreName(trimmed);
}

export function checkDatastoreDeleteVmGuard(
  ctx: ParityServerContext,
  hostId: string,
  cleanFilePath: string,
): string | null {
  const firstSegment = cleanFilePath.split("/")[0]?.toLowerCase() ?? "";
  const baseNoExt = path.posix.basename(cleanFilePath).replace(/\.(vmdk|vmx|vmsd|vmxf|nvram)$/i, "").toLowerCase();
  if (!firstSegment && !baseNoExt) {
    return null;
  }

  const vmsOnHost = ctx.db
    .prepare("SELECT id, name FROM vms WHERE host_id = ?")
    .all(hostId) as Array<{ id: string; name: string }>;

  for (const vm of vmsOnHost) {
    const vmLower = vm.name.toLowerCase();
    if (vmLower && (firstSegment === vmLower || baseNoExt === vmLower || baseNoExt.startsWith(`${vmLower}-`))) {
      const reason = ctx.fleet.vmGuardReason(vm.id, "delete");
      if (reason) {
        return reason;
      }
    }
  }
  return null;
}

function chooseUniqueRowName(
  ctx: ParityServerContext,
  table: "datastores" | "networks",
  desiredName: string,
  host: HypervisorHost,
  externalId: string,
  existingRowId?: string,
  forceMoRefQualify = false,
): string {
  const findCollider = (
    candidate: string,
  ): { id: string; host_id: string | null; external_id: string | null } | undefined =>
    existingRowId
      ? (ctx.db
          .prepare(`SELECT id, host_id, external_id FROM ${table} WHERE name = ? AND id != ?`)
          .get(candidate, existingRowId) as
          | { id: string; host_id: string | null; external_id: string | null }
          | undefined)
      : (ctx.db
          .prepare(`SELECT id, host_id, external_id FROM ${table} WHERE name = ?`)
          .get(candidate) as
          | { id: string; host_id: string | null; external_id: string | null }
          | undefined);

  if (forceMoRefQualify) {
    const moRefQualified = `${desiredName} (${externalId})`;
    if (!findCollider(moRefQualified)) {
      return moRefQualified;
    }
    return `${desiredName} (${host.name} · ${externalId})`;
  }

  const directCollider = findCollider(desiredName);
  if (!directCollider) {
    return desiredName;
  }
  if (
    directCollider.host_id === host.id &&
    directCollider.external_id &&
    directCollider.external_id !== externalId
  ) {
    const moRefQualified = `${desiredName} (${externalId})`;
    if (!findCollider(moRefQualified)) {
      return moRefQualified;
    }
    return `${desiredName} (${host.name} · ${externalId})`;
  }

  const qualified = `${desiredName} (${host.name})`;
  const qualCollider = findCollider(qualified);
  if (!qualCollider) {
    return qualified;
  }
  if (
    qualCollider.host_id === host.id &&
    qualCollider.external_id &&
    qualCollider.external_id !== externalId
  ) {
    const moRefQualified = `${desiredName} (${externalId})`;
    if (!findCollider(moRefQualified)) {
      return moRefQualified;
    }
    return `${desiredName} (${host.name} · ${externalId})`;
  }
  return `${desiredName} (${host.name} · ${host.id})`;
}

export async function syncHostStorageAndNetworks(
  ctx: ParityServerContext,
  hostId: string,
  actor = "system",
): Promise<SyncStorageNetworkSummary> {
  const host = ctx.getHost(hostId);
  if (host.driver !== "esxi-bridge") {
    return {
      host_id: host.id,
      driver: host.driver,
      skipped: true,
      datastores_synced: 0,
      networks_synced: 0,
      vms_rebound: 0,
      placeholders_pruned: 0,
      datastores: [],
      networks: [],
    };
  }

  const dcJoin = ctx.db
    .prepare(
      `SELECT c.datacenter_id
       FROM hosts h
       JOIN clusters c ON c.id = h.cluster_id
       WHERE h.id = ?`,
    )
    .get(host.id) as { datacenter_id: string } | undefined;
  const fallbackDc = ctx.db
    .prepare("SELECT id FROM datacenters ORDER BY id ASC LIMIT 1")
    .get() as { id: string } | undefined;
  const datacenterId = dcJoin?.datacenter_id ?? fallbackDc?.id;
  if (!datacenterId) {
    throw new Error("No datacenter configured in OpenSphere database");
  }

  const transport = ctx.vcenterFor(host);
  const [remoteDatastores, remoteNetworks] = await Promise.all([
    listRemoteDatastores(transport, host),
    listRemoteNetworks(transport, host),
  ]);

  const localVms = ctx.db
    .prepare(
      "SELECT id, external_id, datastore_id, network_id, is_template, consolidation_needed FROM vms WHERE host_id = ?",
    )
    .all(host.id) as Array<{
    id: string;
    external_id: string | null;
    datastore_id: string;
    network_id: string;
    is_template: number;
    consolidation_needed: number;
  }>;

  const vmExternalIds = localVms
    .map((v) => (typeof v.external_id === "string" ? v.external_id.trim() : ""))
    .filter((ext) => ext.length > 0);

  const vmBindings =
    vmExternalIds.length > 0
      ? await listVmPlacementBindings(transport, host, vmExternalIds)
      : [];
  const bindingByVmExt = new Map(vmBindings.map((b) => [b.vm_external_id, b]));

  let datastoresSynced = 0;
  let networksSynced = 0;
  let vmsRebound = 0;
  let placeholdersPruned = 0;

  const dsIdByExt = new Map<string, string>();
  const dsIdByRemoteName = new Map<string, string>();
  const netIdByExt = new Map<string, string>();
  const netIdByRemoteName = new Map<string, string>();

  ctx.db.exec("BEGIN IMMEDIATE");
  try {
    for (const ds of remoteDatastores) {
      const byHostExt = ctx.db
        .prepare("SELECT id, name, host_id, external_id FROM datastores WHERE host_id = ? AND external_id = ?")
        .get(host.id, ds.external_id) as
        | { id: string; name: string; host_id: string | null; external_id: string | null }
        | undefined;

      let matchedId: string | undefined = byHostExt?.id;
      let forceMoRefQualify = false;
      if (!matchedId) {
        const existingByName = ctx.db
          .prepare("SELECT id, name, host_id, external_id FROM datastores WHERE name = ?")
          .get(ds.name) as
          | { id: string; name: string; host_id: string | null; external_id: string | null }
          | undefined;
        if (
          existingByName &&
          !existingByName.id.startsWith("ds-import-") &&
          (existingByName.host_id === null || existingByName.host_id === host.id)
        ) {
          if (!existingByName.external_id || existingByName.external_id === ds.external_id) {
            matchedId = existingByName.id;
          } else {
            forceMoRefQualify = true;
          }
        } else if (existingByName && existingByName.host_id !== null && existingByName.host_id !== host.id) {
          const qualCandidate = `${ds.name} (${host.name})`;
          const byQual = ctx.db
            .prepare("SELECT id, host_id, external_id FROM datastores WHERE name = ?")
            .get(qualCandidate) as
            | { id: string; host_id: string | null; external_id: string | null }
            | undefined;
          if (byQual && !byQual.id.startsWith("ds-import-") && (byQual.host_id === null || byQual.host_id === host.id)) {
            if (!byQual.external_id || byQual.external_id === ds.external_id) {
              matchedId = byQual.id;
            } else {
              forceMoRefQualify = true;
            }
          }
        }
      }

      const finalName = chooseUniqueRowName(
        ctx,
        "datastores",
        ds.name,
        host,
        ds.external_id,
        matchedId,
        forceMoRefQualify,
      );
      const accessibleInt = ds.accessible ? 1 : 0;

      if (matchedId) {
        ctx.db
          .prepare(
            `UPDATE datastores
             SET datacenter_id = ?, name = ?, ds_type = ?, capacity_gb = ?, free_gb = ?, mount_path = ?, external_id = ?, host_id = ?, accessible = ?
             WHERE id = ?`,
          )
          .run(
            datacenterId,
            finalName,
            ds.ds_type,
            ds.capacity_gb,
            ds.free_gb,
            ds.mount_path,
            ds.external_id,
            host.id,
            accessibleInt,
            matchedId,
          );
      } else {
        const baseId = `ds-vc-${host.id.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 48)}-${ds.external_id.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 48)}`;
        const idExists = ctx.db.prepare("SELECT id FROM datastores WHERE id = ?").get(baseId) as
          | { id: string }
          | undefined;
        matchedId = idExists ? `${baseId}-${crypto.randomUUID().slice(0, 6)}` : baseId;
        ctx.db
          .prepare(
            `INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, external_id, host_id, accessible)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            matchedId,
            datacenterId,
            finalName,
            ds.ds_type,
            ds.capacity_gb,
            ds.free_gb,
            ds.mount_path,
            ds.external_id,
            host.id,
            accessibleInt,
          );
      }

      dsIdByExt.set(ds.external_id, matchedId);
      if (!dsIdByRemoteName.has(ds.name)) {
        dsIdByRemoteName.set(ds.name, matchedId);
      }
      datastoresSynced += 1;
    }

    for (const net of remoteNetworks) {
      const byHostExt = ctx.db
        .prepare("SELECT id, name, host_id, external_id FROM networks WHERE host_id = ? AND external_id = ?")
        .get(host.id, net.external_id) as
        | { id: string; name: string; host_id: string | null; external_id: string | null }
        | undefined;

      let matchedId: string | undefined = byHostExt?.id;
      let forceMoRefQualify = false;
      if (!matchedId) {
        const existingByName = ctx.db
          .prepare("SELECT id, name, host_id, external_id FROM networks WHERE name = ?")
          .get(net.name) as
          | { id: string; name: string; host_id: string | null; external_id: string | null }
          | undefined;
        if (
          existingByName &&
          !existingByName.id.startsWith("net-import-") &&
          (existingByName.host_id === null || existingByName.host_id === host.id)
        ) {
          if (!existingByName.external_id || existingByName.external_id === net.external_id) {
            matchedId = existingByName.id;
          } else {
            forceMoRefQualify = true;
          }
        } else if (existingByName && existingByName.host_id !== null && existingByName.host_id !== host.id) {
          const qualCandidate = `${net.name} (${host.name})`;
          const byQual = ctx.db
            .prepare("SELECT id, host_id, external_id FROM networks WHERE name = ?")
            .get(qualCandidate) as
            | { id: string; host_id: string | null; external_id: string | null }
            | undefined;
          if (byQual && !byQual.id.startsWith("net-import-") && (byQual.host_id === null || byQual.host_id === host.id)) {
            if (!byQual.external_id || byQual.external_id === net.external_id) {
              matchedId = byQual.id;
            } else {
              forceMoRefQualify = true;
            }
          }
        }
      }

      const finalName = chooseUniqueRowName(
        ctx,
        "networks",
        net.name,
        host,
        net.external_id,
        matchedId,
        forceMoRefQualify,
      );
      if (matchedId) {
        ctx.db
          .prepare(
            `UPDATE networks
             SET datacenter_id = ?, name = ?, switch_name = ?, vlan_id = ?, external_id = ?, host_id = ?, network_type = ?
             WHERE id = ?`,
          )
          .run(
            datacenterId,
            finalName,
            net.switch_name,
            net.vlan_id,
            net.external_id,
            host.id,
            net.network_type,
            matchedId,
          );
      } else {
        const baseId = `net-vc-${host.id.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 48)}-${net.external_id.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 48)}`;
        const idExists = ctx.db.prepare("SELECT id FROM networks WHERE id = ?").get(baseId) as
          | { id: string }
          | undefined;
        matchedId = idExists ? `${baseId}-${crypto.randomUUID().slice(0, 6)}` : baseId;
        ctx.db
          .prepare(
            `INSERT INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated, external_id, host_id, network_type)
             VALUES (?, ?, ?, ?, ?, '0.0.0.0/0', 0, ?, ?, ?)`,
          )
          .run(
            matchedId,
            datacenterId,
            finalName,
            net.switch_name,
            net.vlan_id,
            net.external_id,
            host.id,
            net.network_type,
          );
      }

      netIdByExt.set(net.external_id, matchedId);
      if (!netIdByRemoteName.has(net.name)) {
        netIdByRemoteName.set(net.name, matchedId);
      }
      networksSynced += 1;
    }

    const roomiestDs = [...remoteDatastores].sort((a, b) => b.free_gb - a.free_gb)[0];
    const fallbackDsId = roomiestDs ? dsIdByExt.get(roomiestDs.external_id) : undefined;
    const preferredNet =
      remoteNetworks.find((n) => n.name === "VM Network") ?? remoteNetworks[0];
    const fallbackNetId = preferredNet ? netIdByExt.get(preferredNet.external_id) : undefined;

    const currentLocalVms = ctx.db
      .prepare(
        "SELECT id, external_id, datastore_id, network_id, is_template, consolidation_needed FROM vms WHERE host_id = ?",
      )
      .all(host.id) as Array<{
      id: string;
      external_id: string | null;
      datastore_id: string;
      network_id: string;
      is_template: number;
      consolidation_needed: number;
    }>;

    for (const vm of currentLocalVms) {
      const binding = vm.external_id ? bindingByVmExt.get(vm.external_id) : undefined;

      let nextDsId = vm.datastore_id;
      if (binding?.datastore_external_id && dsIdByExt.has(binding.datastore_external_id)) {
        nextDsId = dsIdByExt.get(binding.datastore_external_id)!;
      } else if (binding?.datastore_name && dsIdByRemoteName.has(binding.datastore_name)) {
        nextDsId = dsIdByRemoteName.get(binding.datastore_name)!;
      } else if (vm.datastore_id.startsWith("ds-import-") && fallbackDsId) {
        nextDsId = fallbackDsId;
      }

      let nextNetId = vm.network_id;
      if (binding?.network_external_id && netIdByExt.has(binding.network_external_id)) {
        nextNetId = netIdByExt.get(binding.network_external_id)!;
      } else if (binding?.network_name && netIdByRemoteName.has(binding.network_name)) {
        nextNetId = netIdByRemoteName.get(binding.network_name)!;
      } else if (vm.network_id.startsWith("net-import-") && fallbackNetId) {
        nextNetId = fallbackNetId;
      }

      const nextTemplate =
        binding?.is_template !== undefined ? (binding.is_template ? 1 : 0) : vm.is_template;
      const nextConsolidation =
        binding?.consolidation_needed !== undefined
          ? binding.consolidation_needed
            ? 1
            : 0
          : vm.consolidation_needed;

      if (
        nextDsId !== vm.datastore_id ||
        nextNetId !== vm.network_id ||
        nextTemplate !== vm.is_template ||
        nextConsolidation !== vm.consolidation_needed
      ) {
        ctx.db
          .prepare(
            "UPDATE vms SET datastore_id = ?, network_id = ?, is_template = ?, consolidation_needed = ? WHERE id = ?",
          )
          .run(nextDsId, nextNetId, nextTemplate, nextConsolidation, vm.id);
        vmsRebound += 1;
      }
    }

    const importKey = host.name.replace(/[^A-Za-z0-9_.-]/g, "-");
    const candidateDsPlaceholders = ctx.db
      .prepare("SELECT id FROM datastores WHERE id = ? OR (id LIKE 'ds-import-%' AND ds_type = 'remote')")
      .all(`ds-import-${importKey}`) as Array<{ id: string }>;

    for (const row of candidateDsPlaceholders) {
      const dsRefRow = ctx.db
        .prepare("SELECT COUNT(*) AS cnt FROM vms WHERE datastore_id = ?")
        .get(row.id) as { cnt: number } | undefined;
      if (Number(dsRefRow?.cnt ?? 0) === 0) {
        const del = ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(row.id);
        placeholdersPruned += Number(del.changes ?? 0);
      }
    }

    const candidateNetPlaceholders = ctx.db
      .prepare("SELECT id FROM networks WHERE id = ? OR (id LIKE 'net-import-%' AND switch_name = 'remote')")
      .all(`net-import-${importKey}`) as Array<{ id: string }>;

    for (const row of candidateNetPlaceholders) {
      const vmRefRow = ctx.db
        .prepare("SELECT COUNT(*) AS cnt FROM vms WHERE network_id = ?")
        .get(row.id) as { cnt: number } | undefined;
      const fwRefRow = ctx.db
        .prepare("SELECT COUNT(*) AS cnt FROM firewall_rules WHERE network_id = ?")
        .get(row.id) as { cnt: number } | undefined;
      if (Number(vmRefRow?.cnt ?? 0) === 0 && Number(fwRefRow?.cnt ?? 0) === 0) {
        const del = ctx.db.prepare("DELETE FROM networks WHERE id = ?").run(row.id);
        placeholdersPruned += Number(del.changes ?? 0);
      }
    }

    const staleHostDatastores = ctx.db
      .prepare("SELECT id, external_id FROM datastores WHERE host_id = ? AND external_id IS NOT NULL")
      .all(host.id) as Array<{ id: string; external_id: string }>;
    for (const row of staleHostDatastores) {
      if (dsIdByExt.has(row.external_id)) continue;
      if (fallbackDsId && fallbackDsId !== row.id) {
        ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE host_id = ? AND datastore_id = ?").run(fallbackDsId, host.id, row.id);
      }
      const dsRefRow = ctx.db.prepare("SELECT COUNT(*) AS cnt FROM vms WHERE datastore_id = ?").get(row.id) as { cnt: number } | undefined;
      if (Number(dsRefRow?.cnt ?? 0) === 0) {
        const del = ctx.db.prepare("DELETE FROM datastores WHERE id = ?").run(row.id);
        placeholdersPruned += Number(del.changes ?? 0);
      }
    }

    const staleHostNetworks = ctx.db
      .prepare("SELECT id, external_id FROM networks WHERE host_id = ? AND external_id IS NOT NULL")
      .all(host.id) as Array<{ id: string; external_id: string }>;
    for (const row of staleHostNetworks) {
      if (netIdByExt.has(row.external_id)) continue;
      if (fallbackNetId && fallbackNetId !== row.id) {
        ctx.db.prepare("UPDATE vms SET network_id = ? WHERE host_id = ? AND network_id = ?").run(fallbackNetId, host.id, row.id);
      }
      const vmRefRow = ctx.db.prepare("SELECT COUNT(*) AS cnt FROM vms WHERE network_id = ?").get(row.id) as { cnt: number } | undefined;
      const fwRefRow = ctx.db.prepare("SELECT COUNT(*) AS cnt FROM firewall_rules WHERE network_id = ?").get(row.id) as { cnt: number } | undefined;
      if (Number(vmRefRow?.cnt ?? 0) === 0 && Number(fwRefRow?.cnt ?? 0) === 0) {
        const del = ctx.db.prepare("DELETE FROM networks WHERE id = ?").run(row.id);
        placeholdersPruned += Number(del.changes ?? 0);
      }
    }

    ctx.db.exec("COMMIT");
  } catch (err) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }

  ctx.sso.recordAudit(actor, "host.storage_network.sync", host.id, "success", {
    datastores_synced: datastoresSynced,
    networks_synced: networksSynced,
    vms_rebound: vmsRebound,
    placeholders_pruned: placeholdersPruned,
  });

  return {
    host_id: host.id,
    driver: host.driver,
    skipped: false,
    datastores_synced: datastoresSynced,
    networks_synced: networksSynced,
    vms_rebound: vmsRebound,
    placeholders_pruned: placeholdersPruned,
    datastores: listDatastoresFromDb(ctx, { hostId: host.id }),
    networks: listNetworksFromDb(ctx, { hostId: host.id }),
  };
}

function resolveEsxiHostOrProblem(
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
  hostId: string,
): HypervisorHost | null {
  let host: HypervisorHost;
  try {
    host = ctx.getHost(hostId);
  } catch {
    http.sendProblem(404, "Not found", `Host ${hostId} not found`, "host_not_found");
    return null;
  }
  if (host.driver !== "esxi-bridge") {
    http.sendProblem(
      400,
      "Unsupported host driver",
      `Datastore browser requires an esxi-bridge host; ${host.name} uses ${host.driver}.`,
      "unsupported_driver",
    );
    return null;
  }
  return host;
}

export const storageNetworkRestHandler: ParityRestHandler = async (
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> => {
  const { pathname, method, url } = http;

  if (pathname === "/api/v1/datastores" && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = url.searchParams.get("host_id")?.trim() || undefined;
    const dsType = url.searchParams.get("ds_type")?.trim() || undefined;
    const accessibleOnly = url.searchParams.get("accessible_only") === "true";
    const items = listDatastoresFromDb(ctx, { hostId, dsType, accessibleOnly });
    http.sendJson(200, { items, total: items.length });
    return true;
  }

  if (pathname === "/api/v1/networks" && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = url.searchParams.get("host_id")?.trim() || undefined;
    const networkType = url.searchParams.get("network_type")?.trim() || undefined;
    const items = listNetworksFromDb(ctx, { hostId, networkType });
    http.sendJson(200, { items, total: items.length });
    return true;
  }

  const syncMatch = /^\/api\/v1\/hosts\/([^/]+)\/storage-network\/sync$/.exec(pathname);
  if (syncMatch && method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const hostId = decodeURIComponent(syncMatch[1]);
    try {
      ctx.getHost(hostId);
    } catch {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`, "host_not_found");
      return true;
    }
    try {
      const summary = await syncHostStorageAndNetworks(ctx, hostId, p.username);
      http.sendJson(200, summary);
    } catch (err) {
      http.sendProblem(
        502,
        "Storage and network sync failed",
        sanitizePublicErrorMessage(err),
        "vcenter_sync_failed",
      );
    }
    return true;
  }

  const dsFilesMatch = /^\/api\/v1\/hosts\/([^/]+)\/datastores\/([^/]+)\/files$/.exec(pathname);
  if (dsFilesMatch && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = decodeURIComponent(dsFilesMatch[1]);
    const dsParam = decodeURIComponent(dsFilesMatch[2]);
    const host = resolveEsxiHostOrProblem(ctx, http, hostId);
    if (!host) return true;

    const rawFolder = url.searchParams.get("folder") ?? "";
    let remoteDsName: string;
    let cleanFolder: string;
    try {
      remoteDsName = resolveRemoteDatastoreName(ctx, host, dsParam);
      cleanFolder = normalizeDatastoreSubpath(rawFolder, { allowEmpty: true, label: "folder" });
    } catch (err) {
      http.sendProblem(400, "Invalid datastore path", sanitizePublicErrorMessage(err), "invalid_path");
      return true;
    }

    try {
      const result = await browseDatastoreFolder(ctx.vcenterFor(host), host, remoteDsName, cleanFolder);
      http.sendJson(200, result);
    } catch (err) {
      const msg = sanitizePublicErrorMessage(err);
      const status = /not found/i.test(msg) ? 404 : 502;
      http.sendProblem(status, "Datastore browse failed", msg, "datastore_browse_failed");
    }
    return true;
  }

  if (dsFilesMatch && method === "DELETE") {
    const p = http.requireAuth("Administrator");
    if (!p) return true;
    const hostId = decodeURIComponent(dsFilesMatch[1]);
    const dsParam = decodeURIComponent(dsFilesMatch[2]);
    const host = resolveEsxiHostOrProblem(ctx, http, hostId);
    if (!host) return true;

    const rawPath = url.searchParams.get("path") ?? "";
    let remoteDsName: string;
    let cleanPath: string;
    try {
      remoteDsName = resolveRemoteDatastoreName(ctx, host, dsParam);
      cleanPath = normalizeDatastoreSubpath(rawPath, { allowEmpty: false, label: "path" });
    } catch (err) {
      http.sendProblem(400, "Invalid datastore path", sanitizePublicErrorMessage(err), "invalid_path");
      return true;
    }

    const guardReason = checkDatastoreDeleteVmGuard(ctx, host.id, cleanPath);
    if (guardReason) {
      ctx.sso.recordAudit(
        p.username,
        "datastore.file.delete",
        `[${remoteDsName}] ${cleanPath}`,
        "denied",
        { host_id: host.id, reason: guardReason },
        http.clientIp,
      );
      http.sendProblem(403, "Protected or externally managed VM", guardReason, "vm_guarded");
      return true;
    }

    try {
      const delRes = await deleteDatastoreFile(ctx.vcenterFor(host), host, remoteDsName, cleanPath);
      ctx.sso.recordAudit(
        p.username,
        "datastore.file.delete",
        `[${remoteDsName}] ${cleanPath}`,
        "success",
        { host_id: host.id, datastore: remoteDsName, path: cleanPath, dry_run: delRes.dry_run },
        http.clientIp,
      );
      http.sendJson(200, {
        deleted: `[${remoteDsName}] ${cleanPath}`,
        datastore: remoteDsName,
        path: cleanPath,
        dry_run: delRes.dry_run,
        live_executed: delRes.live_executed,
      });
    } catch (err) {
      const msg = sanitizePublicErrorMessage(err);
      ctx.sso.recordAudit(
        p.username,
        "datastore.file.delete",
        `[${remoteDsName}] ${cleanPath}`,
        "error",
        { host_id: host.id, error: msg },
        http.clientIp,
      );
      http.sendProblem(502, "Datastore file delete failed", msg, "datastore_delete_failed");
    }
    return true;
  }

  const dsDownloadMatch = /^\/api\/v1\/hosts\/([^/]+)\/datastores\/([^/]+)\/download$/.exec(pathname);
  if (dsDownloadMatch && method === "GET") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const hostId = decodeURIComponent(dsDownloadMatch[1]);
    const dsParam = decodeURIComponent(dsDownloadMatch[2]);
    const host = resolveEsxiHostOrProblem(ctx, http, hostId);
    if (!host) return true;

    const rawPath = url.searchParams.get("path") ?? "";
    let remoteDsName: string;
    let cleanPath: string;
    try {
      remoteDsName = resolveRemoteDatastoreName(ctx, host, dsParam);
      cleanPath = normalizeDatastoreSubpath(rawPath, { allowEmpty: false, label: "path" });
    } catch (err) {
      http.sendProblem(400, "Invalid datastore path", sanitizePublicErrorMessage(err), "invalid_path");
      return true;
    }

    try {
      const transfer = await downloadDatastoreFile(ctx.vcenterFor(host), host, remoteDsName, cleanPath);
      const bodyBuf = transfer.bytes ?? Buffer.alloc(0);
      const safeFilename =
        path.posix.basename(transfer.path).replace(/["\r\n\\]/g, "_") || "datastore-file.bin";
      http.res.writeHead(200, {
        "Content-Type": transfer.content_type || "application/octet-stream",
        "Content-Disposition": `attachment; filename="${safeFilename}"`,
        "Content-Length": String(bodyBuf.length),
        "Cache-Control": "no-store",
        "X-OpenSphere-Sha256": transfer.sha256,
      });
      http.res.end(bodyBuf);
    } catch (err) {
      const msg = sanitizePublicErrorMessage(err);
      const status = /not found|HTTP 404/i.test(msg) ? 404 : 502;
      http.sendProblem(status, "Datastore download failed", msg, "datastore_download_failed");
    }
    return true;
  }

  const dsUploadMatch = /^\/api\/v1\/hosts\/([^/]+)\/datastores\/([^/]+)\/upload$/.exec(pathname);
  if (dsUploadMatch && method === "PUT") {
    const p = http.requireAuth("Administrator");
    if (!p) return true;
    const hostId = decodeURIComponent(dsUploadMatch[1]);
    const dsParam = decodeURIComponent(dsUploadMatch[2]);
    const host = resolveEsxiHostOrProblem(ctx, http, hostId);
    if (!host) return true;

    const rawPath = url.searchParams.get("path") ?? "";
    let remoteDsName: string;
    let cleanPath: string;
    try {
      remoteDsName = resolveRemoteDatastoreName(ctx, host, dsParam);
      cleanPath = normalizeDatastoreSubpath(rawPath, { allowEmpty: false, label: "path" });
    } catch (err) {
      http.sendProblem(400, "Invalid datastore path", sanitizePublicErrorMessage(err), "invalid_path");
      return true;
    }

    let bytes: Buffer;
    try {
      const maxUploadBytes = Number(process.env.OPENSPHERE_MAX_UPLOAD_BYTES || 2 * 1024 * 1024 * 1024);
      bytes = await http.readRawBuffer(maxUploadBytes);
    } catch (err) {
      http.sendProblem(413, "Payload too large", sanitizePublicErrorMessage(err), "payload_too_large");
      return true;
    }

    const contentType = String(http.req.headers["content-type"] || "application/octet-stream");
    try {
      const uploaded = await uploadDatastoreFile(
        ctx.vcenterFor(host),
        host,
        remoteDsName,
        cleanPath,
        bytes,
        contentType,
      );
      ctx.sso.recordAudit(
        p.username,
        "datastore.file.upload",
        `[${uploaded.datastore}] ${uploaded.path}`,
        "success",
        {
          host_id: host.id,
          datastore: uploaded.datastore,
          path: uploaded.path,
          size_bytes: uploaded.size_bytes,
          sha256: uploaded.sha256,
          dry_run: uploaded.dry_run,
        },
        http.clientIp,
      );
      http.sendJson(201, {
        datastore: uploaded.datastore,
        path: uploaded.path,
        size_bytes: uploaded.size_bytes,
        sha256: uploaded.sha256,
        content_type: uploaded.content_type,
        dry_run: uploaded.dry_run,
        live_executed: uploaded.live_executed,
      });
    } catch (err) {
      const msg = sanitizePublicErrorMessage(err);
      ctx.sso.recordAudit(
        p.username,
        "datastore.file.upload",
        `[${remoteDsName}] ${cleanPath}`,
        "error",
        { host_id: host.id, error: msg },
        http.clientIp,
      );
      http.sendProblem(502, "Datastore upload failed", msg, "datastore_upload_failed");
    }
    return true;
  }

  return false;
};
