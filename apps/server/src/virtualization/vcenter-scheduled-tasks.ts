import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { AuthPrincipal } from "../sso/oidc.js";
import { CONSOLE_PERMISSIONS, vmAccess } from "../sso/rbac.js";
import type { PowerAction } from "./engine.js";
import { HELD, isHeld } from "./fleet-operator.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";
import { acquireVmrcClientLink, createVcenterScheduledTask, getVcenterScheduledTaskTargetRef, listVcenterScheduledTasks, removeVcenterScheduledTask, runVcenterScheduledTask, type VcenterTaskScheduler } from "../drivers/vcenter/scheduled-tasks-vmrc.js";
import { createRealOrSimBackup, pruneBackupsWithArchives } from "./vcenter-ovf-backup.js";

type ScheduleType = "once" | "interval" | "daily" | "weekly";
type TaskAction = "vm.snapshot" | "vm.power" | "vm.backup" | "host.sync" | "backups.prune";
type Task = { id: string; name: string; action: TaskAction; target_id: string; schedule_type: ScheduleType; schedule_config: Record<string, unknown>; action_config: Record<string, unknown>; enabled: boolean; next_run_at: string | null; last_run_at: string | null; last_error: string | null; vcenter_host_id: string | null; vcenter_task_ref: string | null; created_at: string };
const actions: TaskAction[] = ["vm.snapshot", "vm.power", "vm.backup", "host.sync", "backups.prune"];
const schedules: ScheduleType[] = ["once", "interval", "daily", "weekly"];
const powers: PowerAction[] = ["on", "off", "reset", "suspend", "shutdown", "reboot"];
const object = (value: unknown): Record<string, unknown> => value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
function integer(value: unknown, min: number, max: number, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) throw new Error(`${name} must be an integer between ${min} and ${max}`);
  return value;
}
function text(value: unknown, name: string, max: number, required = false): string {
  if (value === undefined && !required) return "";
  if (typeof value !== "string" || value.length > max || (required && !value.trim())) throw new Error(`Invalid ${name}`);
  return value;
}
export function validateScheduledTaskInput(input: Record<string, unknown>): void {
  text(input.name, "name", 128, true);
  if (!actions.includes(input.action as TaskAction)) throw new Error("Invalid action");
  if (!schedules.includes(input.schedule_type as ScheduleType)) throw new Error("Invalid schedule_type");
  text(input.target_id, "target_id", 192, input.action !== "backups.prune");
  const s = object(input.schedule_config), a = object(input.action_config);
  if (input.schedule_type === "once") {
    const at = text(s.at, "at", 64, true);
    if (!Number.isFinite(Date.parse(at))) throw new Error("Invalid once time");
  } else if (input.schedule_type === "interval") integer(s.interval_minutes, 1, 525600, "interval_minutes");
  else {
    integer(s.hour, 0, 23, "hour"); integer(s.minute, 0, 59, "minute");
    if (input.schedule_type === "weekly") integer(s.weekday, 0, 6, "weekday");
  }
  if (input.action === "vm.power" && !powers.includes(a.action as PowerAction)) throw new Error("Invalid power action");
  for (const [key, max] of [["name", 128], ["description", 1024], ["policy", 128]] as const) if (a[key] !== undefined) text(a[key], key, max);
  if (a.retention_count !== undefined) integer(a.retention_count, 0, 10000, "retention_count");
  if (input.enabled !== undefined && typeof input.enabled !== "boolean") throw new Error("enabled must be boolean");
}
export function computeNextRunAt(type: ScheduleType, config: Record<string, unknown>, now: Date = new Date()): string | null {
  const current = now.getTime();
  if (!Number.isFinite(current)) throw new Error("Invalid current time");
  if (type === "once") { const value = Date.parse(String(config.at)); if (!Number.isFinite(value)) throw new Error("Invalid once time"); return new Date(value).toISOString(); }
  if (type === "interval") return new Date(current + integer(config.interval_minutes, 1, 525600, "interval_minutes") * 60000).toISOString();
  const hour = integer(config.hour, 0, 23, "hour"), minute = integer(config.minute, 0, 59, "minute");
  const next = new Date(current); next.setUTCHours(hour, minute, 0, 0);
  if (type === "weekly") { const day = integer(config.weekday, 0, 6, "weekday"); next.setUTCDate(next.getUTCDate() + (day - next.getUTCDay() + 7) % 7); if (next.getTime() <= current) next.setUTCDate(next.getUTCDate() + 7); }
  else if (type === "daily") { if (next.getTime() <= current) next.setUTCDate(next.getUTCDate() + 1); }
  else throw new Error("Invalid schedule_type");
  return next.toISOString();
}
function mapTask(row: Record<string, unknown>): Task {
  return { ...row, id: String(row.id), name: String(row.name), action: row.action as TaskAction, target_id: String(row.target_id), schedule_type: row.schedule_type as ScheduleType, schedule_config: JSON.parse(String(row.schedule_config)) as Record<string, unknown>, action_config: JSON.parse(String(row.action_config)) as Record<string, unknown>, enabled: Boolean(row.enabled), next_run_at: row.next_run_at as string | null, last_run_at: row.last_run_at as string | null, last_error: row.last_error as string | null, vcenter_host_id: row.vcenter_host_id as string | null, vcenter_task_ref: row.vcenter_task_ref as string | null, created_at: String(row.created_at) };
}
export function listScheduledTasks(ctx: ParityServerContext): Task[] { return (ctx.db.prepare("SELECT * FROM scheduled_tasks ORDER BY created_at, id").all() as Record<string, unknown>[]).map(mapTask); }
function getTask(ctx: ParityServerContext, id: string): Task { const row = ctx.db.prepare("SELECT * FROM scheduled_tasks WHERE id = ?").get(id) as Record<string, unknown> | undefined; if (!row) throw new Error("Scheduled task not found"); return mapTask(row); }
export function guardTaskVm(ctx: ParityServerContext, action: unknown, target: string): void {
  if (action !== "vm.snapshot" && action !== "vm.power" && action !== "vm.backup") return;
  const vm = ctx.fleet?.getVm(target);
  if (!vm) return;
  const reason = ctx.fleet?.vmGuardReason(vm.id, action === "vm.power" ? "power" : "delete");
  if (reason) throw new Error(reason);
}
export function createScheduledTask(ctx: ParityServerContext, input: Record<string, unknown>): Task {
  validateScheduledTaskInput(input);
  guardTaskVm(ctx, input.action, String(input.target_id));
  const id = `st-${crypto.randomUUID()}`, now = new Date(), enabled = input.enabled !== false;
  const schedule = object(input.schedule_config), action = object(input.action_config);
  ctx.db.prepare("INSERT INTO scheduled_tasks (id,name,action,target_id,schedule_type,schedule_config,action_config,enabled,next_run_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").run(id, String(input.name), String(input.action), String(input.target_id ?? ""), String(input.schedule_type), JSON.stringify(schedule), JSON.stringify(action), enabled ? 1 : 0, enabled ? computeNextRunAt(input.schedule_type as ScheduleType, schedule, now) : null, now.toISOString());
  return getTask(ctx, id);
}
export function updateScheduledTask(ctx: ParityServerContext, id: string, input: Record<string, unknown>): Task {
  const task = getTask(ctx, id); const merged = { ...task, ...input }; validateScheduledTaskInput(merged);
  guardTaskVm(ctx, merged.action, String(merged.target_id));
  const changedSchedule = input.schedule_type !== undefined || input.schedule_config !== undefined || (input.enabled === true && !task.enabled);
  const next = merged.enabled ? (changedSchedule ? computeNextRunAt(merged.schedule_type as ScheduleType, object(merged.schedule_config)) : task.next_run_at) : null;
  ctx.db.prepare("UPDATE scheduled_tasks SET name=?,action=?,target_id=?,schedule_type=?,schedule_config=?,action_config=?,enabled=?,next_run_at=? WHERE id=?").run(String(merged.name), String(merged.action), String(merged.target_id), String(merged.schedule_type), JSON.stringify(merged.schedule_config), JSON.stringify(merged.action_config), merged.enabled ? 1 : 0, next, id);
  return getTask(ctx, id);
}
export function deleteScheduledTask(ctx: ParityServerContext, id: string): Task { const task = getTask(ctx, id); ctx.db.prepare("DELETE FROM scheduled_tasks WHERE id = ?").run(id); return task; }
export async function executeScheduledTaskAction(ctx: ParityServerContext, task: Task, actor = "system"): Promise<unknown> {
  const a = task.action_config, target = task.target_id;
  guardTaskVm(ctx, task.action, target);
  switch (task.action) {
    case "vm.snapshot": return ctx.fleet.createSnapshotAsync(target, String(a.name || task.name), String(a.description || ""), actor);
    case "vm.power": return ctx.fleet.powerVmAsync(target, a.action as PowerAction, actor);
    case "vm.backup": { const policy = String(a.policy || "on-demand"); return await createRealOrSimBackup(ctx, target, policy, actor) ?? ctx.sdn.createBackup(target, policy, actor); }
    case "host.sync": return ctx.fleet.syncHostInventory(target, actor);
    case "backups.prune": return pruneBackupsWithArchives(ctx, target || undefined, Number(a.retention_count ?? 3), actor);
  }
}
const running = new WeakMap<DatabaseSync, Set<string>>();
export async function runScheduledTask(ctx: ParityServerContext, id: string, actor = "system", now = new Date()): Promise<unknown> {
  const task = getTask(ctx, id); let active = running.get(ctx.db); if (!active) { active = new Set(); running.set(ctx.db, active); }
  if (active.has(id)) throw new Error("Scheduled task is already running"); active.add(id);
  try {
    const result = await executeScheduledTaskAction(ctx, task, actor);
    const next = task.enabled && task.schedule_type !== "once" ? computeNextRunAt(task.schedule_type, task.schedule_config, now) : null;
    ctx.db.prepare("UPDATE scheduled_tasks SET last_run_at=?,last_error=NULL,enabled=?,next_run_at=? WHERE id=?").run(now.toISOString(), task.schedule_type === "once" ? 0 : Number(task.enabled), next, id);
    return result;
  } catch (error) {
    ctx.db.prepare("UPDATE scheduled_tasks SET last_run_at=?,last_error=? WHERE id=?").run(now.toISOString(), error instanceof Error ? error.message : String(error), id); throw error;
  } finally { active.delete(id); }
}
export type VmLeaseAction = "power_off" | "revert_snapshot" | "delete";
const LEASE_ACTIONS: Record<string, VmLeaseAction> = {
  power_off: "power_off",
  revert_snapshot: "revert_snapshot",
  delete: "delete",
};

export function inspectVmLease(ctx: ParityServerContext, vmId: string) {
  const row = ctx.db
    .prepare("SELECT id, name, power_state, lease_expires_at, lease_action, lease_snapshot_id FROM vms WHERE id = ?")
    .get(vmId) as
    | {
        id: string;
        name: string;
        power_state: string;
        lease_expires_at: string | null;
        lease_action: string | null;
        lease_snapshot_id: string | null;
      }
    | undefined;
  if (!row) throw new Error(`VM ${vmId} not found`);
  const remainingSec = row.lease_expires_at ? Math.max(0, Math.round((Date.parse(row.lease_expires_at) - Date.now()) / 1000)) : null;
  return {
    vm_id: row.id,
    vm_name: row.name,
    active: Boolean(row.lease_expires_at),
    lease_expires_at: row.lease_expires_at ?? null,
    on_expire: (row.lease_action as VmLeaseAction | null) ?? null,
    snapshot_id: row.lease_snapshot_id ?? null,
    remaining_seconds: remainingSec,
  };
}

export function validateAndPlanVmLease(ctx: ParityServerContext, input: Record<string, unknown>, now = new Date()) {
  const vmId = text(input.vm_id, "vm_id", 64, true);
  const act = input.action === undefined ? "set" : String(input.action);
  if (act !== "get" && act !== "set" && act !== "clear") throw new Error("action must be get, set, or clear");
  const current = inspectVmLease(ctx, vmId);
  if (act === "get" || act === "clear") {
    return { action: act, vm_id: vmId, vm_name: current.vm_name, expires_at: null, on_expire: null, snapshot_id: null };
  }
  const ttlMin = integer(input.ttl_minutes ?? 60, 1, 43_200, "ttl_minutes");
  const onExpire = LEASE_ACTIONS[String(input.on_expire ?? "power_off")];
  if (!onExpire) throw new Error("on_expire must be power_off, revert_snapshot, or delete");
  guardTaskVm(ctx, onExpire === "power_off" ? "vm.power" : "vm.snapshot", vmId);
  let snapId: string | null = null;
  if (onExpire === "revert_snapshot") {
    const requested = typeof input.snapshot_id === "string" && input.snapshot_id.trim() ? text(input.snapshot_id, "snapshot_id", 64, true) : null;
    const snap = requested
      ? (ctx.db.prepare("SELECT id FROM snapshots WHERE id = ? AND vm_id = ?").get(requested, vmId) as { id: string } | undefined)
      : (ctx.db.prepare("SELECT id FROM snapshots WHERE vm_id = ? ORDER BY is_current DESC, created_at DESC LIMIT 1").get(vmId) as { id: string } | undefined);
    if (!snap) throw new Error(`VM ${vmId} has no matching snapshot for revert_snapshot lease`);
    snapId = snap.id;
  }
  const expiresAt = new Date(now.getTime() + ttlMin * 60_000).toISOString();
  return { action: "set" as const, vm_id: vmId, vm_name: current.vm_name, ttl_minutes: ttlMin, expires_at: expiresAt, on_expire: onExpire, snapshot_id: snapId };
}

export function manageVmLease(ctx: ParityServerContext, input: Record<string, unknown>, actor = "system", ip?: string, now = new Date()) {
  const plan = validateAndPlanVmLease(ctx, input, now);
  if (plan.action === "get") return inspectVmLease(ctx, plan.vm_id);
  if (plan.action === "clear") {
    ctx.db.prepare("UPDATE vms SET lease_expires_at = NULL, lease_action = NULL, lease_snapshot_id = NULL WHERE id = ?").run(plan.vm_id);
    ctx.sso.recordAudit(actor, "vm.lease.clear", plan.vm_id, "success", {}, ip);
    return inspectVmLease(ctx, plan.vm_id);
  }
  ctx.db
    .prepare("UPDATE vms SET lease_expires_at = ?, lease_action = ?, lease_snapshot_id = ? WHERE id = ?")
    .run(plan.expires_at, plan.on_expire, plan.snapshot_id, plan.vm_id);
  ctx.sso.recordAudit(actor, "vm.lease.set", plan.vm_id, "success", { expires_at: plan.expires_at, on_expire: plan.on_expire, snapshot_id: plan.snapshot_id }, ip);
  return inspectVmLease(ctx, plan.vm_id);
}

export async function sweepExpiredVmLeases(ctx: ParityServerContext, now: Date = new Date()): Promise<Array<{ vm_id: string; action: string; error?: string }>> {
  const due = ctx.db
    .prepare("SELECT id, power_state, lease_action, lease_snapshot_id FROM vms WHERE lease_expires_at IS NOT NULL AND lease_expires_at <= ? ORDER BY lease_expires_at ASC")
    .all(now.toISOString()) as Array<{ id: string; power_state: string; lease_action: string | null; lease_snapshot_id: string | null }>;
  const out: Array<{ vm_id: string; action: string; error?: string }> = [];
  for (const vm of due) {
    // Claiming clears the lease, so a held VM keeps it until release.
    if (isHeld(ctx, [vm.id])) continue;
    const claimed = ctx.db
      .prepare("UPDATE vms SET lease_expires_at = NULL, lease_action = NULL, lease_snapshot_id = NULL WHERE id = ? AND lease_expires_at IS NOT NULL")
      .run(vm.id);
    if (!Number(claimed.changes ?? 0)) continue;
    const act = LEASE_ACTIONS[vm.lease_action ?? "power_off"] ?? "power_off";
    try {
      guardTaskVm(ctx, act === "power_off" ? "vm.power" : "vm.snapshot", vm.id);
      if (act === "power_off") {
        if (vm.power_state !== "poweredOff") await ctx.fleet.powerVmAsync(vm.id, "off", "lease-reaper");
      } else if (act === "revert_snapshot") {
        const snapId =
          vm.lease_snapshot_id ??
          (ctx.db.prepare("SELECT id FROM snapshots WHERE vm_id = ? ORDER BY is_current DESC, created_at DESC LIMIT 1").get(vm.id) as { id: string } | undefined)?.id;
        if (!snapId) throw new Error("No snapshot available for lease revert");
        await ctx.fleet.revertSnapshotAsync(vm.id, snapId, "lease-reaper");
      } else if (act === "delete") {
        if (vm.power_state !== "poweredOff") await ctx.fleet.powerVmAsync(vm.id, "off", "lease-reaper");
        ctx.fleet.deleteVm(vm.id, "lease-reaper");
      }
      ctx.sso.recordAudit("lease-reaper", `vm.lease.expired.${act}`, vm.id, "success", {});
      out.push({ vm_id: vm.id, action: act });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      ctx.sso.recordAudit("lease-reaper", `vm.lease.expired.${act}`, vm.id, "error", { error: msg.slice(0, 300) });
      out.push({ vm_id: vm.id, action: act, error: msg });
    }
  }
  return out;
}

export async function runDueScheduledTasks(ctx: ParityServerContext, now: Date = new Date()): Promise<Array<{ id: string; error?: string }>> {
  const rows = ctx.db.prepare("SELECT id, target_id FROM scheduled_tasks WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at,id").all(now.toISOString()) as Array<{ id: string; target_id: string }>;
  const results: Array<{ id: string; error?: string }> = [];
  for (const row of rows) {
    if (isHeld(ctx, [row.target_id])) {
      // Still due: it runs once after release.
      ctx.db.prepare("UPDATE scheduled_tasks SET last_error=? WHERE id=? AND last_error IS NOT ?").run(HELD, row.id, HELD);
      continue;
    }
    try { await runScheduledTask(ctx, row.id, "system", now); results.push({ id: row.id }); } catch (error) { results.push({ id: row.id, error: error instanceof Error ? error.message : String(error) }); }
  }
  const leases = await sweepExpiredVmLeases(ctx, now);
  for (const l of leases) results.push({ id: `lease:${l.vm_id}`, ...(l.error ? { error: l.error } : {}) });
  return results;
}
export function getConsolePolicy(ctx: ParityServerContext): { max_concurrent_per_vm: number; lock_guest_on_disconnect: boolean } {
  if (!ctx.db.isOpen) return { max_concurrent_per_vm: 4, lock_guest_on_disconnect: false };
  const row = ctx.db.prepare("SELECT max_concurrent_per_vm,lock_guest_on_disconnect FROM console_settings WHERE id=1").get() as { max_concurrent_per_vm: number; lock_guest_on_disconnect: number } | undefined;
  return { max_concurrent_per_vm: row?.max_concurrent_per_vm ?? 4, lock_guest_on_disconnect: Boolean(row?.lock_guest_on_disconnect) };
}
export function setConsolePolicy(ctx: ParityServerContext, input: Record<string, unknown>) {
  const old = getConsolePolicy(ctx), max = input.max_concurrent_per_vm === undefined ? old.max_concurrent_per_vm : integer(input.max_concurrent_per_vm, 1, 100, "max_concurrent_per_vm");
  if (input.lock_guest_on_disconnect !== undefined && typeof input.lock_guest_on_disconnect !== "boolean") throw new Error("lock_guest_on_disconnect must be boolean");
  const lock = input.lock_guest_on_disconnect === undefined ? old.lock_guest_on_disconnect : input.lock_guest_on_disconnect;
  ctx.db.prepare("INSERT INTO console_settings(id,max_concurrent_per_vm,lock_guest_on_disconnect) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET max_concurrent_per_vm=excluded.max_concurrent_per_vm,lock_guest_on_disconnect=excluded.lock_guest_on_disconnect").run(max, lock ? 1 : 0);
  return getConsolePolicy(ctx);
}
const CONSOLE_LEASE_TTL_MS = 4 * 3600_000;
function sweepConsoleLeases(db: DatabaseSync): void {
  if (!db.isOpen) return;
  try {
    db.prepare("DELETE FROM console_leases WHERE expires_at <= ?").run(new Date().toISOString());
  } catch { /* pre-M0003 fallback */ }
}
export function isReadOnlyViewOnlyAllowed(ctx: ParityServerContext): boolean {
  if (!ctx.db.isOpen) return true;
  try {
    const row = ctx.db.prepare("SELECT allow_readonly_view_only FROM console_settings WHERE id=1").get() as { allow_readonly_view_only?: number } | undefined;
    return row?.allow_readonly_view_only === undefined ? true : Boolean(row.allow_readonly_view_only);
  } catch {
    return true;
  }
}
export function acquireConsoleLease(ctx: ParityServerContext, vmId: string, opts?: { username?: string; viewOnly?: boolean; ttlMs?: number }): string {
  ctx.getVmAndHost(vmId);
  sweepConsoleLeases(ctx.db);
  const count = Number((ctx.db.prepare("SELECT COUNT(*) AS n FROM console_leases WHERE vm_id = ?").get(vmId) as { n?: number } | undefined)?.n ?? 0);
  if (count >= getConsolePolicy(ctx).max_concurrent_per_vm) throw new Error("Concurrent console session limit reached");
  const id = crypto.randomUUID();
  const now = Date.now();
  ctx.db
    .prepare("INSERT INTO console_leases (id, vm_id, username, view_only, acquired_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run(id, vmId, opts?.username ?? "", opts?.viewOnly ? 1 : 0, new Date(now).toISOString(), new Date(now + (opts?.ttlMs ?? CONSOLE_LEASE_TTL_MS)).toISOString());
  return id;
}
export function releaseConsoleLease(ctx: ParityServerContext, vmId: string, leaseId: string): boolean {
  if (!ctx.db.isOpen) return false;
  const res = ctx.db.prepare("DELETE FROM console_leases WHERE id = ? AND vm_id = ?").run(leaseId, vmId);
  return Number(res.changes ?? 0) > 0;
}
export function listConsoleLeases(ctx: ParityServerContext, vmId?: string): Array<{ id: string; vm_id: string; username: string; view_only: boolean; acquired_at: string; expires_at: string }> {
  sweepConsoleLeases(ctx.db);
  const rows = (vmId
    ? ctx.db.prepare("SELECT id, vm_id, username, view_only, acquired_at, expires_at FROM console_leases WHERE vm_id = ? ORDER BY acquired_at DESC").all(vmId)
    : ctx.db.prepare("SELECT id, vm_id, username, view_only, acquired_at, expires_at FROM console_leases ORDER BY acquired_at DESC").all()) as Array<Record<string, unknown>>;
  return rows.map((r) => ({ id: String(r.id), vm_id: String(r.vm_id), username: String(r.username), view_only: Number(r.view_only) === 1, acquired_at: String(r.acquired_at), expires_at: String(r.expires_at) }));
}
class VmrcAccessDenied extends Error {}

export async function getVmrcLink(ctx: ParityServerContext, vmId: string, principal: AuthPrincipal) {
  if (!vmAccess(ctx, principal)(vmId, CONSOLE_PERMISSIONS)) throw new VmrcAccessDenied("VM access denied");
  const { host, spec } = ctx.getVmAndHost(vmId);
  if (host.driver !== "esxi-bridge") throw new Error(`VMRC console links are only supported on esxi-bridge hosts (got ${host.driver})`);
  const result = await acquireVmrcClientLink(ctx.vcenterFor(host), host, spec);
  return { url: result.uri };
}
export async function syncVcenterScheduledTasks(ctx: ParityServerContext, hostId: string) { const host = ctx.getHost(hostId); return listVcenterScheduledTasks(ctx.vcenterFor(host), host); }
export function prepareVcenterTask(ctx: ParityServerContext, input: Record<string, unknown>) {
  const hostId = text(input.host_id, "host_id", 192, true);
  const vmId = text(input.vm_id, "vm_id", 192, true);
  const name = text(input.name, "name", 128, true);
  const { host, spec } = ctx.getVmAndHost(vmId);
  if (host.id !== hostId) throw new Error("VM does not belong to the selected host");
  const action = object(input.action_config), config = object(input.schedule_config);
  if (input.action !== "power" && input.action !== "snapshot") throw new Error("Invalid action");
  guardTaskVm(ctx, input.action === "power" ? "vm.power" : "vm.snapshot", vmId);
  const methods: Record<string, string> = { on: "PowerOnVM_Task", off: "PowerOffVM_Task", reset: "ResetVM_Task", suspend: "SuspendVM_Task", shutdown: "ShutdownGuest", reboot: "RebootGuest" };
  const method = input.action === "snapshot" ? "CreateSnapshot_Task" : methods[String(action.action)];
  if (!method) throw new Error("Invalid power action");
  let scheduler: VcenterTaskScheduler;
  if (input.schedule_type === "once") {
    const at = text(config.at, "at", 64, true);
    if (!Number.isFinite(Date.parse(at))) throw new Error("Invalid once time");
    scheduler = { type: "once", runAt: at };
  }
  else if (input.schedule_type === "hourly") scheduler = { type: "hourly", minute: integer(config.minute, 0, 59, "minute"), ...(config.interval === undefined ? {} : { interval: integer(config.interval, 1, 2147483647, "interval") }) };
  else if (input.schedule_type === "daily") scheduler = { type: "daily", hour: integer(config.hour, 0, 23, "hour"), minute: integer(config.minute, 0, 59, "minute"), ...(config.interval === undefined ? {} : { interval: integer(config.interval, 1, 2147483647, "interval") }) };
  else throw new Error("Unsupported vCenter schedule_type");
  let snapshot: { name: string; description: string; memory: boolean; quiesce: boolean } | undefined;
  if (input.action === "snapshot") {
    if (action.memory !== undefined && typeof action.memory !== "boolean") throw new Error("memory must be boolean");
    if (action.quiesce !== undefined && typeof action.quiesce !== "boolean") throw new Error("quiesce must be boolean");
    snapshot = { name: action.name === undefined ? name : text(action.name, "snapshot name", 128, true), description: text(action.description, "description", 1024), memory: action.memory === true, quiesce: action.quiesce === true };
  }
  return { host, task: { name, entityRef: spec.external_id ?? spec.id, method, scheduler, snapshot } };
}
export async function createVcenterTask(ctx: ParityServerContext, input: Record<string, unknown>) {
  const { host, task } = prepareVcenterTask(ctx, input);
  const result = await createVcenterScheduledTask(ctx.vcenterFor(host), host, task);
  if (!result.ok || !result.live_executed || typeof result.data?.id !== "string") throw new Error(result.detail);
  return { vcenter_task_ref: result.data.id };
}

async function changeVcenterTask(ctx: ParityServerContext, hostId: string, taskRef: string, run: boolean, authorize?: (vmIds: string[]) => void) {
  const host = ctx.getHost(hostId);
  const transport = ctx.vcenterFor(host);
  if (transport.canExecuteLiveHttp()) {
    const target = await getVcenterScheduledTaskTargetRef(transport, host, taskRef);
    if (!target) throw new Error("Unable to resolve vCenter scheduled task target entity for guard verification");
    const vms = ctx.db.prepare("SELECT id FROM vms WHERE external_id = ?").all(target) as Array<{ id: string }>;
    if (vms.length === 0) throw new Error("Target VM is not synced in OpenSphere inventory; sync host inventory before modifying this vCenter task");
    for (const vm of vms) {
      const reason = ctx.fleet?.vmGuardReason(vm.id, "delete");
      if (reason) throw new Error(reason);
    }
    authorize?.(vms.map((vm) => vm.id));
  }
  const result = await (run ? runVcenterScheduledTask : removeVcenterScheduledTask)(transport, host, taskRef);
  if (!result.ok || !result.live_executed) throw new Error(result.detail);
  return result;
}

export { changeVcenterTask };
export const scheduledTasksRestHandler: ParityRestHandler = async (ctx, http) => {
  const path = http.pathname, method = http.method;
  const taskPath = /^\/api\/v1\/scheduled-tasks\/([^/]+)(?:\/(run))?$/.exec(path);
  const vmrc = /^\/api\/v1\/vms\/([^/]+)\/vmrc-link$/.exec(path);
  const vmLease = /^\/api\/v1\/vms\/([^/]+)\/lease$/.exec(path);
  const base = path === "/api/v1/scheduled-tasks", policy = path === "/api/v1/console/policy", sync = path === "/api/v1/scheduled-tasks/sync-vcenter";
  const vcenterBase = path === "/api/v1/scheduled-tasks/vcenter";
  const vcenterTask = /^\/api\/v1\/scheduled-tasks\/vcenter\/([^/]+)\/([^/]+)(?:\/(run))?$/.exec(path);
  if (!base && !policy && !sync && !vcenterBase && !taskPath && !vmrc && !vmLease && !vcenterTask) return false;
  const role = vmrc ? "ConsoleOnly" : policy && method === "PATCH" ? "Administrator" : method === "GET" ? "ReadOnly" : "Operator";
  const principal = http.requireAuth(role); if (!principal) return true;
  if (base && method === "GET") http.sendJson(200, { items: listScheduledTasks(ctx) });
  else if (base && method === "POST") http.replyIdem(201, createScheduledTask(ctx, await http.readJsonBody()));
  else if (sync && method === "POST") { const body = await http.readJsonBody(); http.sendJson(200, { items: await syncVcenterScheduledTasks(ctx, text(body.host_id, "host_id", 192, true)) }); }
  else if (vcenterBase && method === "POST") http.sendJson(201, await createVcenterTask(ctx, await http.readJsonBody()));
  else if (vcenterTask && method === "POST" && vcenterTask[3] === "run") http.sendJson(200, await changeVcenterTask(ctx, decodeURIComponent(vcenterTask[1]), decodeURIComponent(vcenterTask[2]), true));
  else if (vcenterTask && method === "DELETE" && !vcenterTask[3]) http.sendJson(200, await changeVcenterTask(ctx, decodeURIComponent(vcenterTask[1]), decodeURIComponent(vcenterTask[2]), false));
  else if (policy && method === "GET") http.sendJson(200, getConsolePolicy(ctx));
  else if (policy && method === "PATCH") http.sendJson(200, setConsolePolicy(ctx, await http.readJsonBody()));
  else if (vmrc && method === "GET") {
    try {
      http.sendJson(200, await getVmrcLink(ctx, decodeURIComponent(vmrc[1]), principal));
    } catch (err) {
      if (!(err instanceof VmrcAccessDenied)) throw err;
      http.sendProblem(403, "Forbidden", err.message);
    }
  }
  else if (vmLease) {
    const id = decodeURIComponent(vmLease[1]!);
    if (method === "GET") http.sendJson(200, inspectVmLease(ctx, id));
    else if (method === "POST") http.replyIdem(200, manageVmLease(ctx, { ...(await http.readJsonBody()), vm_id: id, action: "set" }, principal.username, http.clientIp));
    else if (method === "DELETE") http.sendJson(200, manageVmLease(ctx, { vm_id: id, action: "clear" }, principal.username, http.clientIp));
    else return false;
  }
  else if (taskPath && !sync && !vcenterBase) {
    const id = decodeURIComponent(taskPath[1]);
    if (method === "PATCH" && !taskPath[2]) http.sendJson(200, updateScheduledTask(ctx, id, await http.readJsonBody()));
    else if (method === "DELETE" && !taskPath[2]) http.sendJson(200, deleteScheduledTask(ctx, id));
    else if (method === "POST" && taskPath[2] === "run") http.sendJson(200, await runScheduledTask(ctx, id, principal.username));
    else return false;
  } else return false;
  return true;
};
