import crypto from "node:crypto";
import {
  cloneVmToTemplate,
  deployContentLibraryItem,
  deployVmFromTemplate,
  listRemoteContentLibraries,
  markTemplateAsVm,
  markVmAsTemplate,
} from "../drivers/vcenter/templates-library.js";
import type { RemoteLibraryInfo } from "../drivers/vcenter/types.js";
import type { ParityHttpHelpers, ParityRestHandler, ParityServerContext } from "./parity-context.js";

export interface ContentLibrarySyncResult {
  host_id: string;
  libraries: RemoteLibraryInfo[];
  imported: number;
  updated: number;
  removed: number;
  total: number;
}

function recordTaskEntry(
  ctx: ParityServerContext,
  action: string,
  targetType: string,
  targetId: string,
  targetName: string,
  actor: string,
  status: "success" | "error",
  detail: string,
): void {
  const id = `tsk-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 100, ?, ?, ?)`,
    )
    .run(id, action, targetType, targetId, targetName, actor, status, detail, now, now);
}

function inferGuestOsFromLibraryItem(name: string, description: string, itemType: string): string {
  if (itemType === "iso") {
    return "ISO Media";
  }
  const combined = `${name} ${description}`.toLowerCase();
  if (combined.includes("ubuntu")) return "Ubuntu 24.04 LTS (64-bit)";
  if (combined.includes("debian")) return "Debian 12 (64-bit)";
  if (combined.includes("rhel") || combined.includes("alma") || combined.includes("rocky")) return "RHEL 9 (64-bit)";
  if (combined.includes("windows") && combined.includes("server")) return "Windows Server 2022 (64-bit)";
  if (combined.includes("windows")) return "Windows 11 (64-bit)";
  return "Linux (64-bit)";
}

function allocateSimulatedIp(cidr: string): string {
  const prefix = cidr.split("/")[0]?.split(".").slice(0, 3).join(".") || "10.0.0";
  return `${prefix}.${100 + Math.floor(Math.random() * 140)}`;
}

function generateSimulatedMac(): string {
  const bytes = crypto.randomBytes(3).toString("hex").match(/.{2}/g);
  return `00:50:56:${(bytes ?? ["01", "02", "03"]).join(":")}`;
}

export async function syncHostContentLibraries(
  ctx: ParityServerContext,
  hostId: string,
  actor = "system",
): Promise<ContentLibrarySyncResult> {
  const host = ctx.getHost(hostId);
  if (host.driver !== "esxi-bridge") {
    throw new Error(`Host ${host.name} (${host.driver}) does not support vCenter Content Library sync`);
  }

  const remote = await listRemoteContentLibraries(ctx.vcenterFor(host), host);
  const existingRows = ctx.db
    .prepare(
      `SELECT id, external_id, name, item_type, size_mb, description, library_id, library_name
       FROM content_items
       WHERE host_id = ?`,
    )
    .all(hostId) as Array<{
    id: string;
    external_id: string | null;
    name: string;
    item_type: string;
    size_mb: number;
    description: string;
    library_id: string | null;
    library_name: string | null;
  }>;

  const byExternal = new Map<string, (typeof existingRows)[number]>();
  for (const row of existingRows) {
    if (row.external_id) {
      byExternal.set(row.external_id, row);
    }
  }

  let imported = 0;
  let updated = 0;
  let removed = 0;
  const seen = new Set<string>();

  for (const item of remote.items) {
    seen.add(item.external_id);
    const cur = byExternal.get(item.external_id);
    if (cur) {
      if (
        cur.name !== item.name ||
        cur.item_type !== item.item_type ||
        cur.size_mb !== item.size_mb ||
        cur.description !== item.description ||
        cur.library_id !== item.library_id ||
        cur.library_name !== item.library_name
      ) {
        ctx.db
          .prepare(
            `UPDATE content_items
             SET name = ?, item_type = ?, size_mb = ?, description = ?, library_id = ?, library_name = ?
             WHERE id = ?`,
          )
          .run(item.name, item.item_type, item.size_mb, item.description, item.library_id, item.library_name, cur.id);
        updated += 1;
      }
      continue;
    }

    const id = `cl-${crypto.randomUUID().slice(0, 8)}`;
    const guestOs = inferGuestOsFromLibraryItem(item.name, item.description, item.item_type);
    const defaultVcpus = item.item_type === "iso" ? 1 : 2;
    const defaultMemoryMb = item.item_type === "iso" ? 2048 : 4096;
    const defaultDiskGb = item.item_type === "iso" ? 0 : Math.max(20, Math.round(item.size_mb / 128) || 40);
    const sha256 = crypto
      .createHash("sha256")
      .update(`${hostId}:${item.library_id}:${item.external_id}:${item.name}:${item.size_mb}`)
      .digest("hex");

    ctx.db
      .prepare(
        `INSERT INTO content_items (
           id, name, item_type, guest_os, size_mb, default_vcpus, default_memory_mb, default_disk_gb,
           sha256, description, created_at, external_id, library_id, library_name, host_id
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        item.name,
        item.item_type,
        guestOs,
        item.size_mb,
        defaultVcpus,
        defaultMemoryMb,
        defaultDiskGb,
        sha256,
        item.description,
        item.created_at,
        item.external_id,
        item.library_id,
        item.library_name,
        hostId,
      );
    imported += 1;
  }

  for (const row of existingRows) {
    if (row.external_id && !seen.has(row.external_id)) {
      ctx.db.prepare("DELETE FROM content_items WHERE id = ?").run(row.id);
      removed += 1;
    }
  }

  recordTaskEntry(
    ctx,
    "content_library.sync",
    "host",
    hostId,
    host.name,
    actor,
    "success",
    `Synced ${remote.libraries.length} Content Library(s): ${imported} imported, ${updated} updated, ${removed} removed`,
  );
  ctx.sso.recordAudit(actor, "content_library.sync", hostId, "success", {
    libraries: remote.libraries.length,
    imported,
    updated,
    removed,
    total: remote.items.length,
  });

  return {
    host_id: hostId,
    libraries: remote.libraries,
    imported,
    updated,
    removed,
    total: remote.items.length,
  };
}

export async function syncAllContentLibraries(
  ctx: ParityServerContext,
  hostId?: string,
  actor = "system",
): Promise<
  | ContentLibrarySyncResult
  | {
      synced_hosts: number;
      imported: number;
      updated: number;
      removed: number;
      total: number;
      hosts: ContentLibrarySyncResult[];
    }
> {
  if (hostId && hostId.trim().length > 0) {
    return syncHostContentLibraries(ctx, hostId.trim(), actor);
  }
  const bridgeHosts = ctx.db
    .prepare("SELECT id FROM hosts WHERE driver = 'esxi-bridge' ORDER BY id ASC")
    .all() as Array<{ id: string }>;
  const results: ContentLibrarySyncResult[] = [];
  for (const h of bridgeHosts) {
    results.push(await syncHostContentLibraries(ctx, h.id, actor));
  }
  return {
    synced_hosts: results.length,
    imported: results.reduce((sum, r) => sum + r.imported, 0),
    updated: results.reduce((sum, r) => sum + r.updated, 0),
    removed: results.reduce((sum, r) => sum + r.removed, 0),
    total: results.reduce((sum, r) => sum + r.total, 0),
    hosts: results,
  };
}

export async function convertVmTemplateState(
  ctx: ParityServerContext,
  vmId: string,
  asTemplate: boolean,
  actor: string,
  sourceIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  const guardReason = ctx.fleet.vmGuardReason(vmId, asTemplate ? "delete" : "power");
  if (guardReason) {
    const code = guardReason.startsWith("ERR_PROTECTED_VM:") ? "ERR_PROTECTED_VM" : "ERR_MANAGED_VM";
    throw Object.assign(new Error(guardReason), { code });
  }

  const prevTemplate = Number(vm.is_template) === 1 ? 1 : 0;
  if (asTemplate) {
    if (String(vm.power_state) !== "poweredOff") {
      throw new Error(
        `VM ${String(vm.name)} must be poweredOff before converting to a template (current: ${String(vm.power_state)})`,
      );
    }
    if (prevTemplate === 1) {
      throw new Error(`VM ${String(vm.name)} is already a template`);
    }
  } else if (prevTemplate !== 1) {
    throw new Error(`VM ${String(vm.name)} is not a template`);
  }

  const nextVal = asTemplate ? 1 : 0;
  const action = asTemplate ? "vm.mark_template" : "vm.mark_vm";
  ctx.db.prepare("UPDATE vms SET is_template = ? WHERE id = ?").run(nextVal, vmId);

  try {
    if (host.driver === "esxi-bridge") {
      const hostRow = ctx.db.prepare("SELECT external_id FROM hosts WHERE id = ?").get(host.id) as
        | { external_id?: string | null }
        | undefined;
      const hostExternalId =
        typeof hostRow?.external_id === "string" && hostRow.external_id.trim() ? hostRow.external_id.trim() : undefined;
      const driverRes = asTemplate
        ? await markVmAsTemplate(ctx.vcenterFor(host), host, spec)
        : await markTemplateAsVm(ctx.vcenterFor(host), host, spec, { hostRef: hostExternalId });
      if (!driverRes.ok) {
        throw new Error(driverRes.detail);
      }
    } else if (host.driver !== "simulator") {
      throw new Error(`Template conversion is not supported on ${host.driver} hosts`);
    }
  } catch (err: unknown) {
    ctx.db.prepare("UPDATE vms SET is_template = ? WHERE id = ?").run(prevTemplate, vmId);
    const msg = err instanceof Error ? err.message : String(err);
    recordTaskEntry(ctx, action, "vm", vmId, String(vm.name), actor, "error", msg);
    ctx.sso.recordAudit(actor, action, vmId, "error", { detail: msg }, sourceIp);
    throw err;
  }

  recordTaskEntry(
    ctx,
    action,
    "vm",
    vmId,
    String(vm.name),
    actor,
    "success",
    asTemplate ? `Converted ${String(vm.name)} to VM template` : `Converted template ${String(vm.name)} to regular VM`,
  );
  ctx.sso.recordAudit(actor, action, vmId, "success", { vm_name: vm.name, is_template: asTemplate }, sourceIp);
  return (ctx.fleet.getVm(vmId) ?? ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId)) as Record<string, unknown>;
}

export async function cloneVmAsTemplate(
  ctx: ParityServerContext,
  vmId: string,
  templateName: string,
  actor: string,
  opts?: { datastore_id?: string; sourceIp?: string },
): Promise<Record<string, unknown>> {
  const safeName = templateName.trim();
  if (!safeName) {
    throw new Error("Missing required field: name");
  }
  const { vm: srcVm, host, spec: srcSpec } = ctx.getVmAndHost(vmId);
  const datastoreId = opts?.datastore_id?.trim() || String(srcVm.datastore_id);
  const dsRow = ctx.db.prepare("SELECT id, external_id FROM datastores WHERE id = ?").get(datastoreId) as
    | { id: string; external_id: string | null }
    | undefined;
  if (!dsRow) {
    throw new Error(`Datastore ${datastoreId} not found`);
  }

  const newId = `vm-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const owner = actor.replace(/^agent:/, "") || null;
  const simulated = host.driver === "simulator";
  const mac = simulated ? generateSimulatedMac() : "00:00:00:00:00:00";

  ctx.db
    .prepare(
      `INSERT INTO vms (
         id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb,
         power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status,
         is_template, notes, created_at, owner
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'poweredOff', NULL, ?, 0, 0, 'toolsNotRunning', 1, ?, ?, ?)`,
    )
    .run(
      newId,
      String(srcVm.host_id),
      datastoreId,
      String(srcVm.network_id),
      safeName,
      String(srcVm.guest_os),
      Number(srcVm.vcpus),
      Number(srcVm.memory_mb),
      Number(srcVm.disk_gb),
      mac,
      `Template cloned from ${String(srcVm.name)}`,
      now,
      owner,
    );

  try {
    if (host.driver === "esxi-bridge") {
      const dsRef = dsRow.external_id && dsRow.external_id.trim() ? dsRow.external_id.trim() : undefined;
      const driverRes = await cloneVmToTemplate(ctx.vcenterFor(host), host, srcSpec, safeName, {
        datastoreRef: dsRef,
      });
      if (!driverRes.ok) {
        throw new Error(driverRes.detail);
      }
      const externalId =
        typeof driverRes.data?.external_id === "string" && driverRes.data.external_id.trim()
          ? driverRes.data.external_id.trim()
          : null;
      if (externalId) {
        ctx.db.prepare("UPDATE vms SET external_id = ? WHERE id = ?").run(externalId, newId);
      }
    } else if (host.driver !== "simulator") {
      throw new Error(`Cloning to template is not supported on ${host.driver} hosts`);
    }
  } catch (err: unknown) {
    ctx.db.prepare("DELETE FROM vms WHERE id = ?").run(newId);
    const msg = err instanceof Error ? err.message : String(err);
    recordTaskEntry(ctx, "vm.clone_template", "vm", vmId, safeName, actor, "error", msg);
    ctx.sso.recordAudit(actor, "vm.clone_template", vmId, "error", { name: safeName, detail: msg }, opts?.sourceIp);
    throw err;
  }

  recordTaskEntry(
    ctx,
    "vm.clone_template",
    "vm",
    newId,
    safeName,
    actor,
    "success",
    `Cloned ${String(srcVm.name)} to template ${safeName}`,
  );
  ctx.sso.recordAudit(
    actor,
    "vm.clone_template",
    newId,
    "success",
    { source_vm_id: vmId, name: safeName, host_id: srcVm.host_id },
    opts?.sourceIp,
  );
  return (ctx.fleet.getVm(newId) ?? ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(newId)) as Record<string, unknown>;
}

export async function deployVmFromTemplateRow(
  ctx: ParityServerContext,
  templateVmId: string,
  input: {
    name: string;
    host_id?: string;
    datastore_id?: string;
    network_id?: string;
    power_on?: boolean;
    guest_hostname?: string;
    notes?: string;
  },
  actor: string,
  sourceIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const safeName = typeof input.name === "string" ? input.name.trim() : "";
  if (!safeName) {
    throw new Error("Missing required field: name");
  }
  const { vm: tplVm, spec: tplSpec } = ctx.getVmAndHost(templateVmId);
  if (Number(tplVm.is_template) !== 1) {
    throw new Error(`VM ${String(tplVm.name)} is not a template`);
  }

  const targetHostId = input.host_id?.trim() || String(tplVm.host_id);
  const targetHostRow = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(targetHostId) as
    | Record<string, unknown>
    | undefined;
  if (!targetHostRow) {
    throw new Error(`Host ${targetHostId} not found`);
  }
  if (Number(targetHostRow.maintenance_mode) === 1) {
    throw new Error(`Host ${String(targetHostRow.name)} is in maintenance mode`);
  }
  const targetHost = ctx.getHost(targetHostId);

  const datastoreId = input.datastore_id?.trim() || String(tplVm.datastore_id);
  const dsRow = ctx.db.prepare("SELECT id, external_id FROM datastores WHERE id = ?").get(datastoreId) as
    | { id: string; external_id: string | null }
    | undefined;
  if (!dsRow) {
    throw new Error(`Datastore ${datastoreId} not found`);
  }

  const networkId = input.network_id?.trim() || String(tplVm.network_id);
  const netRow = ctx.db
    .prepare("SELECT id, cidr, isolated, external_id FROM networks WHERE id = ?")
    .get(networkId) as { id: string; cidr: string; isolated: number; external_id: string | null } | undefined;
  if (!netRow) {
    throw new Error(`Network ${networkId} not found`);
  }

  const powerOn = Boolean(input.power_on);
  const powerState = powerOn ? "poweredOn" : "poweredOff";
  const simulated = targetHost.driver === "simulator";
  const mac = simulated ? generateSimulatedMac() : "00:00:00:00:00:00";
  const ip = simulated && powerOn && !netRow.isolated ? allocateSimulatedIp(netRow.cidr) : null;
  const newId = `vm-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const owner = actor.replace(/^agent:/, "") || null;
  const notes = input.notes !== undefined ? input.notes : `Deployed from template ${String(tplVm.name)}`;

  ctx.db
    .prepare(
      `INSERT INTO vms (
         id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb,
         power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status,
         is_template, notes, created_at, owner
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
    )
    .run(
      newId,
      targetHostId,
      datastoreId,
      networkId,
      safeName,
      String(tplVm.guest_os),
      Number(tplVm.vcpus),
      Number(tplVm.memory_mb),
      Number(tplVm.disk_gb),
      powerState,
      ip,
      mac,
      simulated && powerOn ? 8.5 : 0,
      simulated && powerOn ? 22.0 : 0,
      simulated ? "toolsOk" : "toolsNotRunning",
      notes,
      now,
      owner,
    );

  try {
    if (targetHost.driver === "esxi-bridge") {
      const hostExternalId =
        typeof targetHostRow.external_id === "string" && targetHostRow.external_id.trim()
          ? targetHostRow.external_id.trim()
          : undefined;
      const dsExternalId = dsRow.external_id && dsRow.external_id.trim() ? dsRow.external_id.trim() : undefined;
      const netExternalId = netRow.external_id && netRow.external_id.trim() ? netRow.external_id.trim() : undefined;

      const driverRes = await deployVmFromTemplate(ctx.vcenterFor(targetHost), targetHost, tplSpec, {
        name: safeName,
        datastore_external_id: dsExternalId,
        network_external_id: netExternalId,
        host_external_id: hostExternalId,
        power_on: powerOn,
        guest_hostname: input.guest_hostname?.trim() || undefined,
        notes: input.notes,
      });
      if (!driverRes.ok) {
        throw new Error(driverRes.detail);
      }
      const externalId =
        typeof driverRes.data?.external_id === "string" && driverRes.data.external_id.trim()
          ? driverRes.data.external_id.trim()
          : null;
      if (externalId) {
        ctx.db.prepare("UPDATE vms SET external_id = ? WHERE id = ?").run(externalId, newId);
      }
    } else if (targetHost.driver !== "simulator") {
      throw new Error(`Deploying from VM template is not supported on ${targetHost.driver} hosts`);
    }
  } catch (err: unknown) {
    ctx.db.prepare("DELETE FROM vms WHERE id = ?").run(newId);
    const msg = err instanceof Error ? err.message : String(err);
    recordTaskEntry(ctx, "vm.deploy_template", "vm", templateVmId, safeName, actor, "error", msg);
    ctx.sso.recordAudit(
      actor,
      "vm.deploy_template",
      templateVmId,
      "error",
      { name: safeName, detail: msg },
      sourceIp,
    );
    throw err;
  }

  recordTaskEntry(
    ctx,
    "vm.deploy_template",
    "vm",
    newId,
    safeName,
    actor,
    "success",
    `Deployed VM ${safeName} from template ${String(tplVm.name)}`,
  );
  ctx.sso.recordAudit(
    actor,
    "vm.deploy_template",
    newId,
    "success",
    { template_vm_id: templateVmId, name: safeName, host_id: targetHostId, power_on: powerOn },
    sourceIp,
  );
  return (ctx.fleet.getVm(newId) ?? ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(newId)) as Record<string, unknown>;
}

export async function deployRemoteContentLibraryItem(
  ctx: ParityServerContext,
  input: {
    item_id: string;
    name: string;
    host_id: string;
    datastore_id?: string;
    network_id?: string;
    power_on?: boolean;
  },
  actor: string,
  sourceIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const itemId = input.item_id.trim();
  const safeName = input.name.trim();
  const hostId = input.host_id.trim();
  if (!itemId) throw new Error("Missing required field: item_id");
  if (!safeName) throw new Error("Missing required field: name");
  if (!hostId) throw new Error("Missing required field: host_id");

  const item = ctx.db.prepare("SELECT * FROM content_items WHERE id = ?").get(itemId) as
    | Record<string, unknown>
    | undefined;
  if (!item) {
    throw new Error(`Content Library item ${itemId} not found`);
  }
  const itemType = String(item.item_type ?? "");
  if (itemType === "iso") {
    throw new Error(`Content Library item ${String(item.name)} is an ISO image and cannot be deployed as a VM`);
  }

  const hostRow = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as
    | Record<string, unknown>
    | undefined;
  if (!hostRow) {
    throw new Error(`Host ${hostId} not found`);
  }
  if (Number(hostRow.maintenance_mode) === 1) {
    throw new Error(`Host ${String(hostRow.name)} is in maintenance mode`);
  }
  const host = ctx.getHost(hostId);

  const hostDsRow = ctx.db.prepare("SELECT id FROM datastores WHERE host_id = ? ORDER BY free_gb DESC LIMIT 1").get(hostId);
  const anyDsRow = ctx.db.prepare("SELECT id FROM datastores ORDER BY free_gb DESC LIMIT 1").get();
  const fallbackDs =
    (hostDsRow && "id" in hostDsRow && typeof hostDsRow.id === "string" ? hostDsRow.id : undefined) ??
    (anyDsRow && "id" in anyDsRow && typeof anyDsRow.id === "string" ? anyDsRow.id : "");
  const datastoreId = input.datastore_id?.trim() || fallbackDs;
  const dsRow = ctx.db.prepare("SELECT id, external_id FROM datastores WHERE id = ?").get(datastoreId) as
    | { id: string; external_id: string | null }
    | undefined;
  if (!dsRow) {
    throw new Error(`Datastore ${datastoreId} not found`);
  }

  const hostNetRow = ctx.db.prepare("SELECT id FROM networks WHERE host_id = ? ORDER BY id ASC LIMIT 1").get(hostId);
  const anyNetRow = ctx.db.prepare("SELECT id FROM networks ORDER BY id ASC LIMIT 1").get();
  const fallbackNet =
    (hostNetRow && "id" in hostNetRow && typeof hostNetRow.id === "string" ? hostNetRow.id : undefined) ??
    (anyNetRow && "id" in anyNetRow && typeof anyNetRow.id === "string" ? anyNetRow.id : "");
  const networkId = input.network_id?.trim() || fallbackNet;
  const netRow = ctx.db
    .prepare("SELECT id, cidr, isolated, external_id FROM networks WHERE id = ?")
    .get(networkId) as { id: string; cidr: string; isolated: number; external_id: string | null } | undefined;
  if (!netRow) {
    throw new Error(`Network ${networkId} not found`);
  }

  if (host.driver === "simulator") {
    const deployed = ctx.fleet.deployFromContentItem(itemId, safeName, hostId, datastoreId, networkId, actor);
    if (input.power_on === false) {
      ctx.db.prepare("UPDATE vms SET power_state = 'poweredOff', ip_address = NULL WHERE id = ?").run(deployed.id);
    }
    return (ctx.fleet.getVm(deployed.id) ?? deployed) as unknown as Record<string, unknown>;
  }

  if (host.driver !== "esxi-bridge") {
    throw new Error(`Deploying from Content Library is not supported on ${host.driver} hosts`);
  }
  const itemExternalId = typeof item.external_id === "string" ? item.external_id.trim() : "";
  if (!itemExternalId) {
    throw new Error(`Content Library item ${String(item.name)} does not have a vCenter external_id`);
  }

  const powerOn = Boolean(input.power_on);
  const powerState = powerOn ? "poweredOn" : "poweredOff";
  const newId = `vm-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const owner = actor.replace(/^agent:/, "") || null;

  ctx.db
    .prepare(
      `INSERT INTO vms (
         id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb,
         power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status,
         is_template, notes, created_at, owner
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '00:00:00:00:00:00', 0, 0, 'toolsNotRunning', 0, ?, ?, ?)`,
    )
    .run(
      newId,
      hostId,
      datastoreId,
      networkId,
      safeName,
      String(item.guest_os || "Linux (64-bit)"),
      Number(item.default_vcpus || 2),
      Number(item.default_memory_mb || 4096),
      Number(item.default_disk_gb || 40),
      powerState,
      `Deployed from Content Library: ${String(item.name)}`,
      now,
      owner,
    );

  try {
    const hostExternalId =
      typeof hostRow.external_id === "string" && hostRow.external_id.trim()
        ? hostRow.external_id.trim()
        : undefined;
    const dsExternalId = dsRow.external_id && dsRow.external_id.trim() ? dsRow.external_id.trim() : undefined;
    const netExternalId = netRow.external_id && netRow.external_id.trim() ? netRow.external_id.trim() : undefined;
    const deployItemType: "ovf" | "ova" | "template" =
      itemType === "template" ? "template" : itemType === "ova" ? "ova" : "ovf";

    const driverRes = await deployContentLibraryItem(ctx.vcenterFor(host), host, {
      item_external_id: itemExternalId,
      item_type: deployItemType,
      name: safeName,
      datastore_external_id: dsExternalId,
      network_external_id: netExternalId,
      host_external_id: hostExternalId,
      power_on: powerOn,
    });
    if (!driverRes.ok) {
      throw new Error(driverRes.detail);
    }
    const externalId =
      typeof driverRes.data?.external_id === "string" && driverRes.data.external_id.trim()
        ? driverRes.data.external_id.trim()
        : null;
    if (externalId) {
      ctx.db.prepare("UPDATE vms SET external_id = ? WHERE id = ?").run(externalId, newId);
    }
  } catch (err: unknown) {
    ctx.db.prepare("DELETE FROM vms WHERE id = ?").run(newId);
    const msg = err instanceof Error ? err.message : String(err);
    recordTaskEntry(ctx, "content_library.deploy", "vm", itemId, safeName, actor, "error", msg);
    ctx.sso.recordAudit(
      actor,
      "content_library.deploy",
      itemId,
      "error",
      { item_id: itemId, name: safeName, detail: msg },
      sourceIp,
    );
    throw err;
  }

  recordTaskEntry(
    ctx,
    "content_library.deploy",
    "vm",
    newId,
    safeName,
    actor,
    "success",
    `Deployed ${safeName} from vCenter Content Library item ${String(item.name)}`,
  );
  ctx.sso.recordAudit(
    actor,
    "content_library.deploy",
    newId,
    "success",
    { item_id: itemId, name: safeName, host_id: hostId, power_on: powerOn },
    sourceIp,
  );
  return (ctx.fleet.getVm(newId) ?? ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(newId)) as Record<string, unknown>;
}

async function readRepeatableJsonBody(
  http: ParityHttpHelpers,
): Promise<{ body: Record<string, unknown>; restoreBodyStream: () => void }> {
  const rawBuf = await http.readRawBuffer(2_097_152);
  const rawText = rawBuf.toString("utf-8").trim();
  const contentType = String(http.req.headers["content-type"] ?? "");
  let body: Record<string, unknown> = {};
  if (rawText) {
    if (contentType.includes("application/x-www-form-urlencoded")) {
      body = Object.fromEntries(new URLSearchParams(rawText).entries());
    } else {
      const parsed: unknown = JSON.parse(rawText);
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        body = parsed as Record<string, unknown>;
      }
    }
  }
  const restoreBodyStream = (): void => {
    // Re-expose buffered bytes on req[Symbol.asyncIterator] so downstream handlers reading `for await (chunk of req)` receive the body intact.
    Object.defineProperty(http.req, Symbol.asyncIterator, {
      configurable: true,
      value: async function* () {
        if (rawBuf.length > 0) {
          yield rawBuf;
        }
      },
    });
  };
  return { body, restoreBodyStream };
}

export const templatesLibraryRestHandler: ParityRestHandler = async (
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> => {
  if (http.method === "POST" && http.pathname === "/api/v1/content-library/sync") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const body = await http.readJsonBody();
    const hostId = typeof body.host_id === "string" && body.host_id.trim() ? body.host_id.trim() : undefined;
    const result = await syncAllContentLibraries(ctx, hostId, p.username);
    http.sendJson(200, result);
    return true;
  }

  if (http.method === "POST" && http.pathname === "/api/v1/content-library/deploy") {
    const { body, restoreBodyStream } = await readRepeatableJsonBody(http);
    const hostId = typeof body.host_id === "string" ? body.host_id.trim() : "";
    const itemId = typeof body.item_id === "string" ? body.item_id.trim() : "";

    const hostRow = hostId
      ? (ctx.db.prepare("SELECT driver FROM hosts WHERE id = ?").get(hostId) as { driver?: string } | undefined)
      : undefined;
    const itemRow = itemId
      ? (ctx.db.prepare("SELECT external_id FROM content_items WHERE id = ?").get(itemId) as
          | { external_id?: string | null }
          | undefined)
      : undefined;

    if (
      hostRow?.driver !== "esxi-bridge" ||
      typeof itemRow?.external_id !== "string" ||
      itemRow.external_id.trim().length === 0
    ) {
      restoreBodyStream();
      return false;
    }

    const p = http.requireAuth("Operator");
    if (!p) return true;

    const vm = await deployRemoteContentLibraryItem(
      ctx,
      {
        item_id: itemId,
        name: String(body.name || "deployed-vm"),
        host_id: hostId,
        datastore_id: typeof body.datastore_id === "string" ? body.datastore_id : undefined,
        network_id: typeof body.network_id === "string" ? body.network_id : undefined,
        power_on: body.power_on !== undefined ? Boolean(body.power_on) : false,
      },
      p.username,
      http.clientIp,
    );
    http.replyIdem(201, vm);
    return true;
  }

  const vmActionMatch = /^\/api\/v1\/vms\/([^/]+)\/(mark-template|mark-vm|clone-template|deploy-template)$/.exec(
    http.pathname,
  );
  if (vmActionMatch && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const vmId = decodeURIComponent(vmActionMatch[1] ?? "");
    const action = vmActionMatch[2];
    const existing = ctx.db.prepare("SELECT id FROM vms WHERE id = ?").get(vmId);
    if (!existing) {
      http.sendProblem(404, "Not found", `VM ${vmId} does not exist.`);
      return true;
    }

    if (action === "mark-template") {
      const updated = await convertVmTemplateState(ctx, vmId, true, p.username, http.clientIp);
      http.replyIdem(200, updated);
      return true;
    }

    if (action === "mark-vm") {
      const updated = await convertVmTemplateState(ctx, vmId, false, p.username, http.clientIp);
      http.replyIdem(200, updated);
      return true;
    }

    if (action === "clone-template") {
      const body = await http.readJsonBody();
      const name = typeof body.name === "string" ? body.name : "";
      const datastoreId = typeof body.datastore_id === "string" ? body.datastore_id : undefined;
      const cloned = await cloneVmAsTemplate(ctx, vmId, name, p.username, {
        datastore_id: datastoreId,
        sourceIp: http.clientIp,
      });
      http.replyIdem(201, cloned);
      return true;
    }

    if (action === "deploy-template") {
      const body = await http.readJsonBody();
      const deployed = await deployVmFromTemplateRow(
        ctx,
        vmId,
        {
          name: typeof body.name === "string" ? body.name : "",
          host_id: typeof body.host_id === "string" ? body.host_id : undefined,
          datastore_id: typeof body.datastore_id === "string" ? body.datastore_id : undefined,
          network_id: typeof body.network_id === "string" ? body.network_id : undefined,
          power_on: body.power_on !== undefined ? Boolean(body.power_on) : undefined,
          guest_hostname: typeof body.guest_hostname === "string" ? body.guest_hostname : undefined,
          notes: typeof body.notes === "string" ? body.notes : undefined,
        },
        p.username,
        http.clientIp,
      );
      http.replyIdem(201, deployed);
      return true;
    }
  }

  return false;
};
