import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { DriverExecutionResult } from "../drivers/index.js";
import {
  consolidateVmDisks,
  createVmSnapshotWithOptions,
  deleteAllVmSnapshots,
  deleteVmSnapshotWithOptions,
  getVmSnapshotTree,
  revertVmSnapshot,
} from "../drivers/vcenter/snapshots.js";
import type { ParityHttpHelpers, ParityRestHandler, ParityServerContext } from "./parity-context.js";

export interface SnapshotRecord {
  id: string;
  vm_id: string;
  parent_id: string | null;
  name: string;
  description: string;
  power_state: "poweredOn" | "poweredOff" | "suspended";
  vcpus: number;
  memory_mb: number;
  is_current: boolean;
  created_at: string;
  external_id: string | null;
  include_memory: boolean;
  quiesced: boolean;
}

export interface SnapshotTreeNode extends SnapshotRecord {
  depth: number;
  children: SnapshotTreeNode[];
}

export interface VmSnapshotsTreeResult {
  vm_id: string;
  consolidation_needed: boolean;
  items: SnapshotRecord[];
  tree: SnapshotTreeNode[];
}

function protectedVmNames(): Set<string> {
  return new Set(
    (process.env.OPENSPHERE_PROTECTED_VMS ?? "")
      .split(",")
      .map((entry) => entry.trim().toLowerCase())
      .filter(Boolean),
  );
}

export function protectedSnapshotGuardReason(ctx: ParityServerContext, vmId: string): string | null {
  const engineReason = ctx.fleet.vmGuardReason(vmId, "power");
  if (engineReason) return engineReason;
  const row = ctx.db.prepare("SELECT name FROM vms WHERE id = ?").get(vmId) as { name: string } | undefined;
  if (row && protectedVmNames().has(row.name.toLowerCase())) {
    return `ERR_PROTECTED_VM: ${row.name} is protected (OPENSPHERE_PROTECTED_VMS); this action is refused`;
  }
  return null;
}

export function assertSnapshotVmNotProtected(ctx: ParityServerContext, vmId: string): void {
  const reason = protectedSnapshotGuardReason(ctx, vmId);
  if (reason) {
    throw Object.assign(new Error(reason), { code: "ERR_PROTECTED_VM" });
  }
}

function mapSnapshotRow(row: Record<string, unknown>): SnapshotRecord {
  const ps = String(row.power_state ?? "poweredOff");
  const powerState: SnapshotRecord["power_state"] =
    ps === "poweredOn" || ps === "suspended" ? ps : "poweredOff";
  return {
    id: String(row.id),
    vm_id: String(row.vm_id),
    parent_id: typeof row.parent_id === "string" && row.parent_id ? row.parent_id : null,
    name: String(row.name ?? ""),
    description: String(row.description ?? ""),
    power_state: powerState,
    vcpus: Number(row.vcpus ?? 1),
    memory_mb: Number(row.memory_mb ?? 1024),
    is_current: Boolean(Number(row.is_current ?? 0)),
    created_at: String(row.created_at ?? ""),
    external_id: typeof row.external_id === "string" && row.external_id ? row.external_id : null,
    include_memory: Boolean(Number(row.include_memory ?? 0)),
    quiesced: Boolean(Number(row.quiesced ?? 0)),
  };
}

function buildSnapshotHierarchy(items: SnapshotRecord[]): SnapshotTreeNode[] {
  const nodeById = new Map<string, SnapshotTreeNode>();
  for (const item of items) {
    nodeById.set(item.id, { ...item, depth: 0, children: [] });
  }

  const roots: SnapshotTreeNode[] = [];
  for (const item of items) {
    const node = nodeById.get(item.id)!;
    if (item.parent_id && item.parent_id !== item.id && nodeById.has(item.parent_id)) {
      nodeById.get(item.parent_id)!.children.push(node);
    } else {
      roots.push(node);
    }
  }

  const assignDepth = (nodes: SnapshotTreeNode[], depth: number, visited: Set<string>): void => {
    for (const node of nodes) {
      if (visited.has(node.id)) continue;
      visited.add(node.id);
      node.depth = depth;
      assignDepth(node.children, depth + 1, visited);
    }
  };
  assignDepth(roots, 0, new Set<string>());
  return roots;
}

export function collectSnapshotSubtreeIds(items: SnapshotRecord[], rootSnapId: string): string[] {
  const childrenByParent = new Map<string, string[]>();
  for (const item of items) {
    if (item.parent_id) {
      const list = childrenByParent.get(item.parent_id) ?? [];
      list.push(item.id);
      childrenByParent.set(item.parent_id, list);
    }
  }

  const collected: string[] = [];
  const seen = new Set<string>();
  const queue: string[] = [rootSnapId];
  while (queue.length > 0) {
    const current = queue.shift()!;
    if (seen.has(current)) continue;
    seen.add(current);
    collected.push(current);
    for (const childId of childrenByParent.get(current) ?? []) {
      if (!seen.has(childId)) {
        queue.push(childId);
      }
    }
  }
  return collected;
}

function rollbackFailedSnapshotCreate(
  db: DatabaseSync,
  vmId: string,
  snapId: string,
  previousCurrentId: string | null,
): void {
  db.exec("BEGIN IMMEDIATE");
  try {
    db.prepare("UPDATE snapshots SET parent_id = ? WHERE vm_id = ? AND parent_id = ?").run(
      previousCurrentId,
      vmId,
      snapId,
    );
    db.prepare("DELETE FROM snapshots WHERE id = ? AND vm_id = ?").run(snapId, vmId);
    const otherCurrent = db
      .prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1 LIMIT 1")
      .get(vmId) as { id: string } | undefined;
    if (!otherCurrent && previousCurrentId) {
      db.prepare("UPDATE snapshots SET is_current = 1 WHERE id = ? AND vm_id = ?").run(
        previousCurrentId,
        vmId,
      );
    }
    db.exec("COMMIT");
  } catch (err: unknown) {
    db.exec("ROLLBACK");
    throw err;
  }
}

function rollbackFailedSnapshotRevert(
  db: DatabaseSync,
  vmId: string,
  revertedSnapId: string,
  previousCurrentId: string | null,
  previousVm: { power_state: string; vcpus: number; memory_mb: number },
): void {
  db.exec("BEGIN IMMEDIATE");
  try {
    db.prepare("UPDATE vms SET power_state = ?, vcpus = ?, memory_mb = ? WHERE id = ?").run(
      previousVm.power_state,
      previousVm.vcpus,
      previousVm.memory_mb,
      vmId,
    );
    const activeCurrent = db
      .prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1 LIMIT 1")
      .get(vmId) as { id: string } | undefined;
    if (!activeCurrent || activeCurrent.id === revertedSnapId) {
      db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
      if (previousCurrentId) {
        db.prepare("UPDATE snapshots SET is_current = 1 WHERE id = ? AND vm_id = ?").run(
          previousCurrentId,
          vmId,
        );
      }
    }
    db.exec("COMMIT");
  } catch (err: unknown) {
    db.exec("ROLLBACK");
    throw err;
  }
}

function reinsertDeletedSnapshots(
  db: DatabaseSync,
  vmId: string,
  deletedSnapshots: SnapshotRecord[],
  reparentedChildren: Array<{ id: string; originalParentId: string | null }>,
  previousCurrentId: string | null,
  promotedParentId: string | null,
  previousConsolidationNeeded?: number,
): void {
  db.exec("BEGIN IMMEDIATE");
  try {
    const insertStmt = db.prepare(
      `INSERT OR IGNORE INTO snapshots
        (id, vm_id, parent_id, name, description, power_state, vcpus, memory_mb, is_current, created_at, external_id, include_memory, quiesced)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
    );
    for (const snap of deletedSnapshots) {
      insertStmt.run(
        snap.id,
        snap.vm_id,
        snap.parent_id,
        snap.name,
        snap.description,
        snap.power_state,
        snap.vcpus,
        snap.memory_mb,
        snap.created_at,
        snap.external_id,
        snap.include_memory ? 1 : 0,
        snap.quiesced ? 1 : 0,
      );
    }
    const reparentStmt = db.prepare("UPDATE snapshots SET parent_id = ? WHERE id = ? AND vm_id = ?");
    for (const child of reparentedChildren) {
      reparentStmt.run(child.originalParentId, child.id, vmId);
    }
    if (previousConsolidationNeeded !== undefined) {
      db.prepare("UPDATE vms SET consolidation_needed = ? WHERE id = ?").run(
        previousConsolidationNeeded,
        vmId,
      );
    }
    const activeCurrent = db
      .prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1 LIMIT 1")
      .get(vmId) as { id: string } | undefined;
    if (!activeCurrent || (promotedParentId !== null && activeCurrent.id === promotedParentId)) {
      db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
      if (previousCurrentId) {
        db.prepare("UPDATE snapshots SET is_current = 1 WHERE id = ? AND vm_id = ?").run(
          previousCurrentId,
          vmId,
        );
      }
    }
    db.exec("COMMIT");
  } catch (err: unknown) {
    db.exec("ROLLBACK");
    throw err;
  }
}

function insertSnapshotTask(
  db: DatabaseSync,
  action: string,
  vmId: string,
  vmName: string,
  actor: string,
  status: "running" | "success" | "error",
  detail: string,
): string {
  const taskId = `task-${crypto.randomUUID().slice(0, 10)}`;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
     VALUES (?, ?, 'vm', ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    taskId,
    action,
    vmId,
    vmName,
    actor,
    status,
    status === "running" ? 0 : 100,
    detail.slice(0, 4000),
    now,
    status === "running" ? null : now,
  );
  return taskId;
}

function finishSnapshotTask(
  db: DatabaseSync,
  taskId: string,
  status: "success" | "error",
  detail: string,
): void {
  db.prepare(
    "UPDATE tasks SET status = ?, progress = 100, detail = ?, completed_at = ? WHERE id = ?",
  ).run(status, detail.slice(0, 4000), new Date().toISOString(), taskId);
}

function formatDriverSummary(res: DriverExecutionResult): string {
  const mode = res.live_executed ? "live" : "dry-run";
  const cmds = res.commands.map((c) => `${c.cmd} ${c.args.join(" ")}`).join("; ");
  return `[driver=${res.driver} mode=${mode} ok=${res.ok}] ${res.detail}${cmds ? ` | cmds: ${cmds}` : ""}`;
}

export function listVmSnapshotsTree(ctx: ParityServerContext, vmId: string): VmSnapshotsTreeResult {
  const vm = ctx.db
    .prepare("SELECT id, consolidation_needed FROM vms WHERE id = ?")
    .get(vmId) as { id: string; consolidation_needed: number } | undefined;
  if (!vm) {
    throw new Error(`VM ${vmId} not found`);
  }
  const rawRows = ctx.db
    .prepare("SELECT * FROM snapshots WHERE vm_id = ? ORDER BY created_at ASC, rowid ASC")
    .all(vmId) as Array<Record<string, unknown>>;
  const items = rawRows.map(mapSnapshotRow);
  return {
    vm_id: vmId,
    consolidation_needed: Boolean(Number(vm.consolidation_needed ?? 0)),
    items,
    tree: buildSnapshotHierarchy(items),
  };
}

export async function syncVmSnapshots(
  ctx: ParityServerContext,
  vmId: string,
): Promise<VmSnapshotsTreeResult & { synced: boolean }> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  const transport = ctx.vcenterFor(host);
  if (host.driver !== "esxi-bridge" || !transport.canExecuteLiveHttp()) {
    return { ...listVmSnapshotsTree(ctx, vmId), synced: false };
  }

  const remote = await getVmSnapshotTree(transport, host, spec);
  const existingRows = ctx.db
    .prepare("SELECT * FROM snapshots WHERE vm_id = ? ORDER BY created_at ASC, rowid ASC")
    .all(vmId) as Array<Record<string, unknown>>;

  const claimedLocalIds = new Set<string>();
  const extToLocalId = new Map<string, string>();
  const existingById = new Map<string, Record<string, unknown>>();
  for (const row of existingRows) {
    existingById.set(String(row.id), row);
  }

  for (const remoteSnap of remote.snapshots) {
    const byExt = existingRows.find(
      (r) =>
        !claimedLocalIds.has(String(r.id)) &&
        typeof r.external_id === "string" &&
        r.external_id === remoteSnap.external_id,
    );
    if (byExt) {
      const id = String(byExt.id);
      claimedLocalIds.add(id);
      extToLocalId.set(remoteSnap.external_id, id);
      continue;
    }
    const byNameUnlinked = existingRows.find(
      (r) =>
        !claimedLocalIds.has(String(r.id)) &&
        (!r.external_id || String(r.external_id).length === 0) &&
        String(r.name) === remoteSnap.name,
    );
    if (byNameUnlinked) {
      const id = String(byNameUnlinked.id);
      claimedLocalIds.add(id);
      extToLocalId.set(remoteSnap.external_id, id);
      continue;
    }
    extToLocalId.set(remoteSnap.external_id, `snap-${crypto.randomUUID().slice(0, 8)}`);
  }

  const nowIso = new Date().toISOString();
  const keptLocalIds = new Set<string>(extToLocalId.values());

  ctx.db.exec("BEGIN IMMEDIATE");
  try {
    for (const remoteSnap of remote.snapshots) {
      const localId = extToLocalId.get(remoteSnap.external_id)!;
      const parentLocalId = remoteSnap.parent_external_id
        ? extToLocalId.get(remoteSnap.parent_external_id) ?? null
        : null;
      const existing = existingById.get(localId);
      const vcpus = existing ? Number(existing.vcpus) : Number(vm.vcpus ?? 1);
      const memoryMb = existing ? Number(existing.memory_mb) : Number(vm.memory_mb ?? 1024);
      const createdAt = remoteSnap.created_at || nowIso;

      if (existing) {
        ctx.db
          .prepare(
            `UPDATE snapshots
                SET parent_id = ?,
                    name = ?,
                    description = ?,
                    power_state = ?,
                    vcpus = ?,
                    memory_mb = ?,
                    is_current = ?,
                    created_at = ?,
                    external_id = ?,
                    include_memory = ?,
                    quiesced = ?
              WHERE id = ? AND vm_id = ?`,
          )
          .run(
            parentLocalId,
            remoteSnap.name,
            remoteSnap.description,
            remoteSnap.power_state,
            vcpus,
            memoryMb,
            remoteSnap.is_current ? 1 : 0,
            createdAt,
            remoteSnap.external_id,
            remoteSnap.include_memory ? 1 : 0,
            remoteSnap.quiesced ? 1 : 0,
            localId,
            vmId,
          );
      } else {
        ctx.db
          .prepare(
            `INSERT INTO snapshots
              (id, vm_id, parent_id, name, description, power_state, vcpus, memory_mb, is_current, created_at, external_id, include_memory, quiesced)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            localId,
            vmId,
            parentLocalId,
            remoteSnap.name,
            remoteSnap.description,
            remoteSnap.power_state,
            vcpus,
            memoryMb,
            remoteSnap.is_current ? 1 : 0,
            createdAt,
            remoteSnap.external_id,
            remoteSnap.include_memory ? 1 : 0,
            remoteSnap.quiesced ? 1 : 0,
          );
      }
    }

    for (const existing of existingRows) {
      const existingId = String(existing.id);
      if (!keptLocalIds.has(existingId)) {
        ctx.db.prepare("DELETE FROM snapshots WHERE id = ? AND vm_id = ?").run(existingId, vmId);
      }
    }

    ctx.db
      .prepare("UPDATE vms SET consolidation_needed = ? WHERE id = ?")
      .run(remote.consolidation_needed ? 1 : 0, vmId);

    ctx.db.exec("COMMIT");
  } catch (err: unknown) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }

  return { ...listVmSnapshotsTree(ctx, vmId), synced: true };
}

export async function createVmSnapshotTreeItem(
  ctx: ParityServerContext,
  vmId: string,
  input: { name: string; description?: string; memory?: boolean; quiesce?: boolean },
  actor: string,
): Promise<SnapshotRecord & { driver_execution?: DriverExecutionResult }> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  const trimmedName = String(input.name ?? "").trim();
  if (!trimmedName || trimmedName.length > 128 || /[\r\n\0]/.test(trimmedName)) {
    throw new Error("Snapshot name must be 1-128 printable characters");
  }
  const description = String(input.description ?? "");
  if (description.length > 2048 || /\0/.test(description)) {
    throw new Error("Snapshot description must be at most 2048 characters");
  }
  const includeMemory = Boolean(input.memory);
  const quiesced = Boolean(input.quiesce);
  const vmName = String(vm.name);

  const current = ctx.db
    .prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1")
    .get(vmId) as { id: string } | undefined;
  const previousCurrentId = current?.id ?? null;
  const snapId = `snap-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const savedPowerState =
    host.driver === "esxi-bridge" && !includeMemory && String(vm.power_state) === "poweredOn"
      ? "poweredOff"
      : String(vm.power_state);

  ctx.db.exec("BEGIN IMMEDIATE");
  try {
    ctx.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
    ctx.db
      .prepare(
        `INSERT INTO snapshots
          (id, vm_id, parent_id, name, description, power_state, vcpus, memory_mb, is_current, created_at, external_id, include_memory, quiesced)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, NULL, ?, ?)`,
      )
      .run(
        snapId,
        vmId,
        previousCurrentId,
        trimmedName,
        description,
        savedPowerState,
        Number(vm.vcpus),
        Number(vm.memory_mb),
        now,
        includeMemory ? 1 : 0,
        quiesced ? 1 : 0,
      );
    ctx.db.exec("COMMIT");
  } catch (err: unknown) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }

  if (host.driver === "simulator") {
    insertSnapshotTask(
      ctx.db,
      "vm.snapshot.create",
      vmId,
      vmName,
      actor,
      "success",
      `Captured snapshot "${trimmedName}" (memory=${includeMemory}, quiesce=${quiesced})`,
    );
    ctx.sso.recordAudit(actor, "vm.snapshot.create", vmId, "success", {
      snapshot_id: snapId,
      name: trimmedName,
      memory: includeMemory,
      quiesce: quiesced,
      driver: host.driver,
    });
    const row = ctx.db.prepare("SELECT * FROM snapshots WHERE id = ?").get(snapId) as Record<string, unknown>;
    return mapSnapshotRow(row);
  }

  const taskId = insertSnapshotTask(
    ctx.db,
    "vm.snapshot.create",
    vmId,
    vmName,
    actor,
    "running",
    `Capturing snapshot "${trimmedName}" on ${host.name}`,
  );

  let driverRes: DriverExecutionResult;
  try {
    driverRes =
      host.driver === "esxi-bridge"
        ? await createVmSnapshotWithOptions(ctx.vcenterFor(host), host, spec, trimmedName, {
            description,
            memory: includeMemory,
            quiesce: quiesced,
          })
        : await ctx.drivers.get(host.driver).createSnapshot(host, spec, trimmedName);
  } catch (err: unknown) {
    rollbackFailedSnapshotCreate(ctx.db, vmId, snapId, previousCurrentId);
    const msg = err instanceof Error ? err.message : String(err);
    finishSnapshotTask(ctx.db, taskId, "error", `[driver=${host.driver} error] ${msg}`);
    ctx.sso.recordAudit(actor, "vm.snapshot.create", vmId, "error", {
      snapshot_id: snapId,
      name: trimmedName,
      driver: host.driver,
      error: msg,
    });
    throw err;
  }

  if (!driverRes.ok) {
    rollbackFailedSnapshotCreate(ctx.db, vmId, snapId, previousCurrentId);
    finishSnapshotTask(ctx.db, taskId, "error", formatDriverSummary(driverRes));
    ctx.sso.recordAudit(actor, "vm.snapshot.create", vmId, "error", {
      snapshot_id: snapId,
      name: trimmedName,
      driver: host.driver,
      detail: driverRes.detail,
    });
    throw new Error(driverRes.detail);
  }

  const createdExternalId =
    typeof driverRes.data?.external_id === "string" && driverRes.data.external_id
      ? driverRes.data.external_id
      : null;
  if (createdExternalId) {
    ctx.db.prepare("UPDATE snapshots SET external_id = ? WHERE id = ?").run(createdExternalId, snapId);
  }

  finishSnapshotTask(ctx.db, taskId, "success", formatDriverSummary(driverRes));
  ctx.sso.recordAudit(actor, "vm.snapshot.create", vmId, "success", {
    snapshot_id: snapId,
    external_id: createdExternalId,
    name: trimmedName,
    memory: includeMemory,
    quiesce: quiesced,
    driver: host.driver,
    driver_execution: {
      live_executed: driverRes.live_executed,
      dry_run: driverRes.dry_run,
      commands: driverRes.commands,
    },
  });

  const savedRow = ctx.db.prepare("SELECT * FROM snapshots WHERE id = ?").get(snapId) as Record<string, unknown>;
  return { ...mapSnapshotRow(savedRow), driver_execution: driverRes };
}

export async function revertVmSnapshotTreeItem(
  ctx: ParityServerContext,
  vmId: string,
  snapId: string,
  actor: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertSnapshotVmNotProtected(ctx, vmId);

  const snapRow = ctx.db
    .prepare("SELECT * FROM snapshots WHERE id = ? AND vm_id = ?")
    .get(snapId, vmId) as Record<string, unknown> | undefined;
  if (!snapRow) {
    throw new Error(`Snapshot ${snapId} not found on VM ${vmId}`);
  }
  const snap = mapSnapshotRow(snapRow);
  const vmName = String(vm.name);
  const previousCurrentRow = ctx.db
    .prepare("SELECT id FROM snapshots WHERE vm_id = ? AND is_current = 1 LIMIT 1")
    .get(vmId) as { id: string } | undefined;
  const previousCurrentId = previousCurrentRow?.id ?? null;
  const previousVm = {
    power_state: String(vm.power_state),
    vcpus: Number(vm.vcpus),
    memory_mb: Number(vm.memory_mb),
  };

  ctx.db.exec("BEGIN IMMEDIATE");
  try {
    ctx.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
    ctx.db.prepare("UPDATE snapshots SET is_current = 1 WHERE id = ?").run(snap.id);
    ctx.db
      .prepare("UPDATE vms SET power_state = ?, vcpus = ?, memory_mb = ? WHERE id = ?")
      .run(snap.power_state, snap.vcpus, snap.memory_mb, vmId);
    ctx.db.exec("COMMIT");
  } catch (err: unknown) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }

  if (host.driver === "simulator") {
    insertSnapshotTask(
      ctx.db,
      "vm.snapshot.revert",
      vmId,
      vmName,
      actor,
      "success",
      `Reverted to snapshot "${snap.name}"`,
    );
    ctx.sso.recordAudit(actor, "vm.snapshot.revert", vmId, "success", {
      snapshot_id: snap.id,
      driver: host.driver,
    });
    return (ctx.fleet.getVm(vmId) ?? { id: vmId }) as unknown as Record<string, unknown>;
  }

  const taskId = insertSnapshotTask(
    ctx.db,
    "vm.snapshot.revert",
    vmId,
    vmName,
    actor,
    "running",
    `Reverting ${vmName} to snapshot "${snap.name}"`,
  );

  let driverRes: DriverExecutionResult;
  try {
    driverRes =
      host.driver === "esxi-bridge"
        ? await revertVmSnapshot(ctx.vcenterFor(host), host, spec, snap.external_id ?? snap.name)
        : await ctx.drivers.get(host.driver).revertSnapshot(host, spec, snap.name);
  } catch (err: unknown) {
    rollbackFailedSnapshotRevert(ctx.db, vmId, snap.id, previousCurrentId, previousVm);
    const msg = err instanceof Error ? err.message : String(err);
    finishSnapshotTask(ctx.db, taskId, "error", `[driver=${host.driver} error] ${msg}`);
    ctx.sso.recordAudit(actor, "vm.snapshot.revert", vmId, "error", {
      snapshot_id: snap.id,
      driver: host.driver,
      error: msg,
    });
    throw err;
  }

  if (!driverRes.ok) {
    rollbackFailedSnapshotRevert(ctx.db, vmId, snap.id, previousCurrentId, previousVm);
    finishSnapshotTask(ctx.db, taskId, "error", formatDriverSummary(driverRes));
    ctx.sso.recordAudit(actor, "vm.snapshot.revert", vmId, "error", {
      snapshot_id: snap.id,
      driver: host.driver,
      detail: driverRes.detail,
    });
    throw new Error(driverRes.detail);
  }

  finishSnapshotTask(ctx.db, taskId, "success", formatDriverSummary(driverRes));
  ctx.sso.recordAudit(actor, "vm.snapshot.revert", vmId, "success", {
    snapshot_id: snap.id,
    external_id: snap.external_id,
    driver: host.driver,
    driver_execution: {
      live_executed: driverRes.live_executed,
      dry_run: driverRes.dry_run,
      commands: driverRes.commands,
    },
  });

  const updatedVm = (ctx.fleet.getVm(vmId) ?? { id: vmId }) as unknown as Record<string, unknown>;
  return { ...updatedVm, reverted_snapshot_id: snap.id, driver_execution: driverRes };
}

export async function deleteVmSnapshotTreeItem(
  ctx: ParityServerContext,
  vmId: string,
  snapId: string,
  opts: { remove_children?: boolean },
  actor: string,
): Promise<{
  deleted: string;
  deleted_ids: string[];
  remove_children: boolean;
  driver_execution?: DriverExecutionResult;
}> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertSnapshotVmNotProtected(ctx, vmId);

  const allSnaps = (
    ctx.db
      .prepare("SELECT * FROM snapshots WHERE vm_id = ? ORDER BY created_at ASC, rowid ASC")
      .all(vmId) as Array<Record<string, unknown>>
  ).map(mapSnapshotRow);

  const target = allSnaps.find((s) => s.id === snapId);
  if (!target) {
    throw new Error(`Snapshot ${snapId} not found on VM ${vmId}`);
  }

  const removeChildren = Boolean(opts.remove_children);
  const idsToDelete = removeChildren ? collectSnapshotSubtreeIds(allSnaps, snapId) : [snapId];
  const deleteSet = new Set<string>(idsToDelete);
  const deletedSnapshots = allSnaps.filter((s) => deleteSet.has(s.id));
  const reparentedChildren = !removeChildren
    ? allSnaps
        .filter((s) => s.parent_id === target.id && !deleteSet.has(s.id))
        .map((s) => ({ id: s.id, originalParentId: s.parent_id }))
    : [];
  const previousCurrentId = allSnaps.find((s) => s.is_current)?.id ?? null;
  const currentWasDeleted = allSnaps.some((s) => deleteSet.has(s.id) && s.is_current);
  const promotedParentId =
    currentWasDeleted && target.parent_id && !deleteSet.has(target.parent_id)
      ? target.parent_id
      : null;
  const vmName = String(vm.name);
  ctx.db.exec("BEGIN IMMEDIATE");
  try {
    if (!removeChildren) {
      ctx.db
        .prepare("UPDATE snapshots SET parent_id = ? WHERE vm_id = ? AND parent_id = ?")
        .run(target.parent_id, vmId, target.id);
    }
    const delStmt = ctx.db.prepare("DELETE FROM snapshots WHERE id = ? AND vm_id = ?");
    for (const delId of idsToDelete) {
      delStmt.run(delId, vmId);
    }
    if (currentWasDeleted && target.parent_id && !deleteSet.has(target.parent_id)) {
      ctx.db.prepare("UPDATE snapshots SET is_current = 0 WHERE vm_id = ?").run(vmId);
      ctx.db
        .prepare("UPDATE snapshots SET is_current = 1 WHERE id = ? AND vm_id = ?")
        .run(target.parent_id, vmId);
    }
    ctx.db.exec("COMMIT");
  } catch (err: unknown) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }

  if (host.driver === "simulator") {
    insertSnapshotTask(
      ctx.db,
      "vm.snapshot.delete",
      vmId,
      vmName,
      actor,
      "success",
      `Deleted ${idsToDelete.length} snapshot(s) starting at "${target.name}" (remove_children=${removeChildren})`,
    );
    ctx.sso.recordAudit(actor, "vm.snapshot.delete", vmId, "success", {
      snapshot_id: snapId,
      deleted_ids: idsToDelete,
      remove_children: removeChildren,
      driver: host.driver,
    });
    return { deleted: snapId, deleted_ids: idsToDelete, remove_children: removeChildren };
  }

  const taskId = insertSnapshotTask(
    ctx.db,
    "vm.snapshot.delete",
    vmId,
    vmName,
    actor,
    "running",
    `Deleting snapshot "${target.name}" on ${host.name} (remove_children=${removeChildren})`,
  );

  let driverRes: DriverExecutionResult;
  try {
    driverRes =
      host.driver === "esxi-bridge"
        ? await deleteVmSnapshotWithOptions(
            ctx.vcenterFor(host),
            host,
            spec,
            target.external_id ?? target.name,
            { remove_children: removeChildren },
          )
        : await ctx.drivers.get(host.driver).deleteSnapshot(host, spec, target.name);
  } catch (err: unknown) {
    reinsertDeletedSnapshots(
      ctx.db,
      vmId,
      deletedSnapshots,
      reparentedChildren,
      previousCurrentId,
      promotedParentId,
    );
    const msg = err instanceof Error ? err.message : String(err);
    finishSnapshotTask(ctx.db, taskId, "error", `[driver=${host.driver} error] ${msg}`);
    ctx.sso.recordAudit(actor, "vm.snapshot.delete", vmId, "error", {
      snapshot_id: snapId,
      remove_children: removeChildren,
      driver: host.driver,
      error: msg,
    });
    throw err;
  }

  if (!driverRes.ok) {
    reinsertDeletedSnapshots(
      ctx.db,
      vmId,
      deletedSnapshots,
      reparentedChildren,
      previousCurrentId,
      promotedParentId,
    );
    finishSnapshotTask(ctx.db, taskId, "error", formatDriverSummary(driverRes));
    ctx.sso.recordAudit(actor, "vm.snapshot.delete", vmId, "error", {
      snapshot_id: snapId,
      remove_children: removeChildren,
      driver: host.driver,
      detail: driverRes.detail,
    });
    throw new Error(driverRes.detail);
  }

  finishSnapshotTask(ctx.db, taskId, "success", formatDriverSummary(driverRes));
  ctx.sso.recordAudit(actor, "vm.snapshot.delete", vmId, "success", {
    snapshot_id: snapId,
    external_id: target.external_id,
    deleted_ids: idsToDelete,
    remove_children: removeChildren,
    driver: host.driver,
    driver_execution: {
      live_executed: driverRes.live_executed,
      dry_run: driverRes.dry_run,
      commands: driverRes.commands,
    },
  });

  return {
    deleted: snapId,
    deleted_ids: idsToDelete,
    remove_children: removeChildren,
    driver_execution: driverRes,
  };
}

export async function deleteAllVmSnapshotsForVm(
  ctx: ParityServerContext,
  vmId: string,
  consolidate: boolean,
  actor: string,
): Promise<{
  vm_id: string;
  deleted_count: number;
  consolidate: boolean;
  consolidation_needed: boolean;
  driver_execution?: DriverExecutionResult;
}> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertSnapshotVmNotProtected(ctx, vmId);

  const vmName = String(vm.name);
  const deletedSnapshots = (
    ctx.db
      .prepare("SELECT * FROM snapshots WHERE vm_id = ? ORDER BY created_at ASC, rowid ASC")
      .all(vmId) as Array<Record<string, unknown>>
  ).map(mapSnapshotRow);
  const existingCount = deletedSnapshots.length;
  const previousCurrentId = deletedSnapshots.find((s) => s.is_current)?.id ?? null;
  const previousConsolidationNeeded = Number(vm.consolidation_needed ?? 0);
  ctx.db.exec("BEGIN IMMEDIATE");
  try {
    ctx.db.prepare("DELETE FROM snapshots WHERE vm_id = ?").run(vmId);
    if (consolidate) {
      ctx.db.prepare("UPDATE vms SET consolidation_needed = 0 WHERE id = ?").run(vmId);
    }
    ctx.db.exec("COMMIT");
  } catch (err: unknown) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }

  if (host.driver === "simulator") {
    insertSnapshotTask(
      ctx.db,
      "vm.snapshot.delete_all",
      vmId,
      vmName,
      actor,
      "success",
      `Deleted all ${existingCount} snapshot(s) on ${vmName}`,
    );
    ctx.sso.recordAudit(actor, "vm.snapshot.delete_all", vmId, "success", {
      deleted_count: existingCount,
      consolidate,
      driver: host.driver,
    });
    const updated = ctx.db
      .prepare("SELECT consolidation_needed FROM vms WHERE id = ?")
      .get(vmId) as { consolidation_needed: number };
    return {
      vm_id: vmId,
      deleted_count: existingCount,
      consolidate,
      consolidation_needed: Boolean(Number(updated?.consolidation_needed ?? 0)),
    };
  }

  const taskId = insertSnapshotTask(
    ctx.db,
    "vm.snapshot.delete_all",
    vmId,
    vmName,
    actor,
    "running",
    `Removing all snapshots on ${vmName} (${host.name})`,
  );

  const deletedOnDriver = new Set<string>();
  let driverRes: DriverExecutionResult;
  try {
    if (host.driver === "esxi-bridge") {
      driverRes = await deleteAllVmSnapshots(ctx.vcenterFor(host), host, spec, consolidate);
    } else {
      const adapter = ctx.drivers.get(host.driver);
      let lastRes: DriverExecutionResult = {
        ok: true,
        driver: host.driver,
        operation: "deleteAllSnapshots",
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `No snapshots to delete on ${vmName}`,
      };
      for (const snapRow of [...deletedSnapshots].reverse()) {
        const res = await adapter.deleteSnapshot(host, spec, snapRow.name);
        lastRes = res;
        if (!res.ok) break;
        deletedOnDriver.add(snapRow.id);
      }
      driverRes = lastRes;
    }
  } catch (err: unknown) {
    reinsertDeletedSnapshots(
      ctx.db,
      vmId,
      deletedSnapshots.filter((s) => !deletedOnDriver.has(s.id)),
      [],
      deletedOnDriver.has(previousCurrentId ?? "") ? null : previousCurrentId,
      null,
      consolidate ? previousConsolidationNeeded : undefined,
    );
    const msg = err instanceof Error ? err.message : String(err);
    finishSnapshotTask(ctx.db, taskId, "error", `[driver=${host.driver} error] ${msg}`);
    ctx.sso.recordAudit(actor, "vm.snapshot.delete_all", vmId, "error", {
      driver: host.driver,
      error: msg,
    });
    throw err;
  }

  if (!driverRes.ok) {
    reinsertDeletedSnapshots(
      ctx.db,
      vmId,
      deletedSnapshots.filter((s) => !deletedOnDriver.has(s.id)),
      [],
      deletedOnDriver.has(previousCurrentId ?? "") ? null : previousCurrentId,
      null,
      consolidate ? previousConsolidationNeeded : undefined,
    );
    finishSnapshotTask(ctx.db, taskId, "error", formatDriverSummary(driverRes));
    ctx.sso.recordAudit(actor, "vm.snapshot.delete_all", vmId, "error", {
      driver: host.driver,
      detail: driverRes.detail,
    });
    throw new Error(driverRes.detail);
  }

  finishSnapshotTask(ctx.db, taskId, "success", formatDriverSummary(driverRes));
  ctx.sso.recordAudit(actor, "vm.snapshot.delete_all", vmId, "success", {
    deleted_count: existingCount,
    consolidate,
    driver: host.driver,
    driver_execution: {
      live_executed: driverRes.live_executed,
      dry_run: driverRes.dry_run,
      commands: driverRes.commands,
    },
  });

  const updated = ctx.db
    .prepare("SELECT consolidation_needed FROM vms WHERE id = ?")
    .get(vmId) as { consolidation_needed: number };
  return {
    vm_id: vmId,
    deleted_count: existingCount,
    consolidate,
    consolidation_needed: Boolean(Number(updated?.consolidation_needed ?? 0)),
    driver_execution: driverRes,
  };
}

export async function consolidateVmSnapshotsForVm(
  ctx: ParityServerContext,
  vmId: string,
  actor: string,
): Promise<{
  vm_id: string;
  consolidated: boolean;
  consolidation_needed: boolean;
  driver_execution?: DriverExecutionResult;
}> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  const vmName = String(vm.name);
  const previousConsolidationNeeded = Number(vm.consolidation_needed ?? 0);

  ctx.db.prepare("UPDATE vms SET consolidation_needed = 0 WHERE id = ?").run(vmId);

  if (host.driver !== "esxi-bridge") {
    insertSnapshotTask(
      ctx.db,
      "vm.snapshot.consolidate",
      vmId,
      vmName,
      actor,
      "success",
      `Consolidated virtual disks on ${vmName}`,
    );
    ctx.sso.recordAudit(actor, "vm.snapshot.consolidate", vmId, "success", {
      driver: host.driver,
    });
    return { vm_id: vmId, consolidated: true, consolidation_needed: false };
  }

  const taskId = insertSnapshotTask(
    ctx.db,
    "vm.snapshot.consolidate",
    vmId,
    vmName,
    actor,
    "running",
    `Consolidating virtual disks on ${vmName} (${host.name})`,
  );

  let driverRes: DriverExecutionResult;
  try {
    driverRes = await consolidateVmDisks(ctx.vcenterFor(host), host, spec);
  } catch (err: unknown) {
    ctx.db
      .prepare("UPDATE vms SET consolidation_needed = ? WHERE id = ?")
      .run(previousConsolidationNeeded, vmId);
    const msg = err instanceof Error ? err.message : String(err);
    finishSnapshotTask(ctx.db, taskId, "error", `[driver=${host.driver} error] ${msg}`);
    ctx.sso.recordAudit(actor, "vm.snapshot.consolidate", vmId, "error", {
      driver: host.driver,
      error: msg,
    });
    throw err;
  }

  if (!driverRes.ok) {
    ctx.db
      .prepare("UPDATE vms SET consolidation_needed = ? WHERE id = ?")
      .run(previousConsolidationNeeded, vmId);
    finishSnapshotTask(ctx.db, taskId, "error", formatDriverSummary(driverRes));
    ctx.sso.recordAudit(actor, "vm.snapshot.consolidate", vmId, "error", {
      driver: host.driver,
      detail: driverRes.detail,
    });
    throw new Error(driverRes.detail);
  }

  finishSnapshotTask(ctx.db, taskId, "success", formatDriverSummary(driverRes));
  ctx.sso.recordAudit(actor, "vm.snapshot.consolidate", vmId, "success", {
    driver: host.driver,
    driver_execution: {
      live_executed: driverRes.live_executed,
      dry_run: driverRes.dry_run,
      commands: driverRes.commands,
    },
  });

  return {
    vm_id: vmId,
    consolidated: true,
    consolidation_needed: false,
    driver_execution: driverRes,
  };
}

function parseBoolParam(raw: unknown): boolean {
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "number") return raw !== 0;
  if (typeof raw === "string") {
    const lower = raw.trim().toLowerCase();
    return lower === "1" || lower === "true" || lower === "yes";
  }
  return false;
}

export const snapshotsRestHandler: ParityRestHandler = async (
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> => {
  const vmSnapshotsMatch = /^\/api\/v1\/vms\/([^/]+)\/snapshots(?:\/(.+))?$/.exec(http.pathname);
  if (!vmSnapshotsMatch) return false;

  const vmId = decodeURIComponent(vmSnapshotsMatch[1]!);
  const sub = vmSnapshotsMatch[2] ?? "";

  const ensureVmExists = (): Record<string, unknown> | null => {
    const row = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as
      | Record<string, unknown>
      | undefined;
    if (!row) {
      http.sendProblem(404, "Not found", `VM ${vmId} does not exist.`);
      return null;
    }
    return row;
  };

  if (!sub && http.method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    if (!ensureVmExists()) return true;
    const syncRequested = parseBoolParam(http.url.searchParams.get("sync"));
    const payload = syncRequested
      ? await syncVmSnapshots(ctx, vmId)
      : listVmSnapshotsTree(ctx, vmId);
    http.sendJson(200, {
      vm_id: payload.vm_id,
      consolidation_needed: payload.consolidation_needed,
      items: payload.items,
      tree: payload.tree,
    });
    return true;
  }

  if (!sub && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    const vmRow = ensureVmExists();
    if (!vmRow) return true;
    const body = await http.readJsonBody();
    const created = await createVmSnapshotTreeItem(
      ctx,
      vmId,
      {
        name: String(body.name || "snapshot"),
        description: body.description !== undefined ? String(body.description) : "",
        memory: parseBoolParam(body.memory),
        quiesce: parseBoolParam(body.quiesce),
      },
      p.username,
    );
    http.replyIdem(201, created);
    return true;
  }

  if (!sub && http.method === "DELETE") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    if (!ensureVmExists()) return true;
    const body = await http.readJsonBody();
    const consolidateQuery = http.url.searchParams.get("consolidate");
    const consolidate =
      consolidateQuery !== null
        ? parseBoolParam(consolidateQuery)
        : body.consolidate !== undefined
          ? parseBoolParam(body.consolidate)
          : true;
    const res = await deleteAllVmSnapshotsForVm(ctx, vmId, consolidate, p.username);
    http.sendJson(200, res);
    return true;
  }

  if (sub === "consolidate" && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    if (!ensureVmExists()) return true;
    const res = await consolidateVmSnapshotsForVm(ctx, vmId, p.username);
    http.sendJson(200, res);
    return true;
  }

  const revertMatch = /^([^/]+)\/revert$/.exec(sub);
  if (revertMatch && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    if (!ensureVmExists()) return true;
    const snapId = decodeURIComponent(revertMatch[1]!);
    const snapExists = ctx.db
      .prepare("SELECT 1 FROM snapshots WHERE id = ? AND vm_id = ?")
      .get(snapId, vmId);
    if (!snapExists) {
      http.sendProblem(404, "Not found", `Snapshot ${snapId} does not exist on VM ${vmId}.`);
      return true;
    }
    const res = await revertVmSnapshotTreeItem(ctx, vmId, snapId, p.username);
    http.sendJson(200, res);
    return true;
  }

  const singleSnapMatch = /^([^/]+)$/.exec(sub);
  if (singleSnapMatch && http.method === "DELETE") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    if (!ensureVmExists()) return true;
    const snapId = decodeURIComponent(singleSnapMatch[1]!);
    const snapExists = ctx.db
      .prepare("SELECT 1 FROM snapshots WHERE id = ? AND vm_id = ?")
      .get(snapId, vmId);
    if (!snapExists) {
      http.sendProblem(404, "Not found", `Snapshot ${snapId} does not exist on VM ${vmId}.`);
      return true;
    }
    const body = await http.readJsonBody();
    const queryRemoveChildren = http.url.searchParams.get("remove_children");
    const removeChildren =
      queryRemoveChildren !== null
        ? parseBoolParam(queryRemoveChildren)
        : parseBoolParam(body.remove_children);
    const res = await deleteVmSnapshotTreeItem(
      ctx,
      vmId,
      snapId,
      { remove_children: removeChildren },
      p.username,
    );
    http.sendJson(200, res);
    return true;
  }

  return false;
};
