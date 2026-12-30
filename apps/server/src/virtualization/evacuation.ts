/**
 * Host and datastore evacuation: "Enter Maintenance Mode" that actually drains running VMs, and "Drain Datastore" bulk
 * storage migration (gap audit rows 6 and 8, roadmap items 2 and 3).
 *
 * Tables: `evacuation_plans` (one per evacuation, with its throttle and run status) and `evacuation_steps` (one per VM
 * move). Every move starts as a normal engine task (`vm.evacuate`) and is awaited with `waitForTask`; a step is `done`
 * only after its task finished with success. The whole evacuation is itself one background task, so MCP/A2A wait for it
 * like any live driver work and report a failed move as a tool error.
 *
 * Placement scores candidate hosts on live CPU/memory pressure (`computeLiveHostLoads`), re-scoring after every VM it
 * places, and keeps memory within the host's RAM, vCPUs within 4:1 and anti-affinity groups apart.
 *
 * Failure handling: a failed move does not stop the others; the plan ends `failed` with the VMs that did not move, and
 * an evacuated host stays in maintenance mode. `resume` re-runs failed, interrupted and cancelled steps only, and marks a
 * step done without moving the VM again when the VM is already off its source.
 *
 * `evacuationMcpModule` and `evacuationRestHandler` are registered once in `parity-registry.ts`.
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { isLiveDriversEnabled, listDriverCapabilities } from "../drivers/index.js";
import { parseGuestRef, ProxmoxClient, resolveSecretRef } from "../drivers/proxmox/client.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, sanitizeParityError, type DryRunEnvelope, type ParityMcpModule, type ParityRestHandler, type ParityServerContext } from "./parity-context.js";
import { antiAffinityGroups, computeLiveHostLoads, vmLoadOn, type HostLiveLoad } from "./scheduler.js";
import { claimVmMoveWhenFree } from "./vm-move-claims.js";
import { migrateEsxiToEsxiVm, storageMigrateVcenterVm } from "./vcenter-relocate.js";
import { setEsxiMaintenanceMode } from "../drivers/vcenter/host-system.js";
import { getOpenDrsLoop } from "./drs-loop.js";

export const EVACUATION_PLANS_TABLE = "evacuation_plans";
export const EVACUATION_STEPS_TABLE = "evacuation_steps";

export type EvacuationSourceKind = "host" | "datastore";
export type EvacuationTargetKind = "host" | "datastore" | "auto";
export type EvacuationPlanStatus = "planned" | "running" | "completed" | "failed" | "cancelled";
export type EvacuationStepStatus = "pending" | "running" | "done" | "failed" | "skipped";
export type EvacuationMethod = "live_migrate" | "storage_migrate" | "cold_migrate";

/** A row of `evacuation_plans`. */
export interface EvacuationPlanRow {
  id: string;
  source_kind: EvacuationSourceKind;
  source_id: string;
  target_kind: EvacuationTargetKind;
  target_id: string | null;
  /** 1-16 moves in flight at once. */
  max_concurrent: number;
  /** Per-move bandwidth cap in Mbit/s; null = unlimited. */
  bandwidth_limit_mbps: number | null;
  status: EvacuationPlanStatus;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  strategy?: "explicit_relocate" | "vcenter_drs";
}

/** A row of `evacuation_steps`. */
export interface EvacuationStepRow {
  id: string;
  plan_id: string;
  seq: number;
  vm_id: string;
  /** Host id or datastore id. */
  from_ref: string;
  to_ref: string;
  method: EvacuationMethod;
  status: EvacuationStepStatus;
  task_id: string | null;
  /** Failure detail, or for a `skipped` step the reason it was left out. */
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface EvacuationRequest {
  source_kind: EvacuationSourceKind;
  source_id: string;
  target_kind: EvacuationTargetKind;
  target_id?: string;
  max_concurrent?: number;
  bandwidth_limit_mbps?: number;
  /** Also move powered-off VMs (cold). Default: false for a host, true for a datastore. */
  include_powered_off?: boolean;
  /** Optional vCenter strategy: pass 'vcenter_drs' to delegate fullyAutomated DRS clusters via EnterMaintenanceMode_Task. */
  strategy?: "explicit_relocate" | "vcenter_drs";
  /** Allow cold disk-copy migration for powered-off hostd VMs during datastore evacuation. */
  allow_cold_copy?: boolean;
  /** Auto-resume interrupted evacuation after control-plane restart (default true). */
  auto_resume?: boolean;
}

export interface EvacuationPlanView extends EvacuationPlanRow {
  steps: EvacuationStepRow[];
  source_name: string | null;
  counts: Record<EvacuationStepStatus | "total", number>;
  /** Share of movable (not skipped-at-plan) steps that are done. */
  progress_pct: number;
  /** True while this process is running the plan. */
  active: boolean;
  /** The evacuation's own task (when started by this process). */
  task_id: string | null;
  /** Failed, interrupted or cancelled steps can be re-run with resume. */
  resumable: boolean;
}

/** A step as planned (dry run), before anything is persisted. */
export interface PlannedStep {
  seq: number;
  vm_id: string;
  vm_name: string;
  power_state: string;
  from_ref: string;
  to_ref: string | null;
  to_name: string | null;
  method: EvacuationMethod;
  status: "pending" | "skipped";
  /** Why the step is skipped, when it is. */
  reason: string | null;
  /** What the move carries: disk, efi_nvram, ... */
  includes: string[];
  disk_gb: number;
  memory_mb: number;
}

export interface EvacuationDraft {
  source_kind: EvacuationSourceKind;
  source_id: string;
  source_name: string | null;
  target_kind: EvacuationTargetKind;
  target_id: string | null;
  max_concurrent: number;
  bandwidth_limit_mbps: number | null;
  include_powered_off: boolean;
  steps: PlannedStep[];
  /** Host evacuation: candidate hosts, live load now and after the plan. */
  host_loads?: Array<HostLiveLoad & { projected_load_score: number }>;
  /** Datastore evacuation: space needed and available. */
  capacity?: { required_gb: number; free_gb: number | null; targets: Array<{ datastore_id: string; name: string; free_gb: number; planned_gb: number }> };
}

export const DEFAULT_MAX_CONCURRENT = 2;
const VCPU_OVERCOMMIT = 4;
const CANCELLED_REASON = "cancelled before it started";
const INTERRUPTED_REASON = "interrupted: the evacuation stopped (OpenSphere restarted) before it finished; resume to continue";

/** Errors that map to an HTTP status (REST) and a plain message (MCP). */
export class EvacuationError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Rows and helpers
// ---------------------------------------------------------------------------------------------------------------

interface HostRec {
  id: string;
  name: string;
  cluster_id: string;
  driver: string;
  status: string;
  maintenance_mode: number;
  cpu_cores: number;
  memory_mb: number;
}

interface VmRec {
  id: string;
  name: string;
  host_id: string;
  datastore_id: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  power_state: string;
  cpu_usage_pct: number;
  memory_usage_pct: number;
  is_template: number;
  boot_firmware: string | null;
  external_id: string | null;
}

interface DsRec {
  id: string;
  name: string;
  free_gb: number;
  accessible: number;
  host_id: string | null;
}

type SqlRow = Record<string, unknown>;
const nowIso = () => new Date().toISOString();
const str = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const strOrNull = (v: unknown) => (v === null || v === undefined ? null : String(v));
const num = (v: unknown) => Number(v ?? 0);

function toHost(r: SqlRow): HostRec {
  return { id: str(r.id), name: str(r.name), cluster_id: str(r.cluster_id), driver: str(r.driver), status: str(r.status), maintenance_mode: num(r.maintenance_mode), cpu_cores: num(r.cpu_cores), memory_mb: num(r.memory_mb) };
}
function toVm(r: SqlRow): VmRec {
  return {
    id: str(r.id),
    name: str(r.name),
    host_id: str(r.host_id),
    datastore_id: str(r.datastore_id),
    vcpus: num(r.vcpus),
    memory_mb: num(r.memory_mb),
    disk_gb: num(r.disk_gb),
    power_state: str(r.power_state),
    cpu_usage_pct: num(r.cpu_usage_pct),
    memory_usage_pct: num(r.memory_usage_pct),
    is_template: num(r.is_template),
    boot_firmware: strOrNull(r.boot_firmware),
    external_id: strOrNull(r.external_id),
  };
}
function toDs(r: SqlRow): DsRec {
  return { id: str(r.id), name: str(r.name), free_gb: num(r.free_gb), accessible: num(r.accessible), host_id: strOrNull(r.host_id) };
}
const SOURCE_KINDS: readonly EvacuationSourceKind[] = ["host", "datastore"];
const TARGET_KINDS: readonly EvacuationTargetKind[] = ["host", "datastore", "auto"];
const PLAN_STATUSES: readonly EvacuationPlanStatus[] = ["planned", "running", "completed", "failed", "cancelled"];
const STEP_STATUSES: readonly EvacuationStepStatus[] = ["pending", "running", "done", "failed", "skipped"];
const METHODS: readonly EvacuationMethod[] = ["live_migrate", "storage_migrate", "cold_migrate"];
function oneOf<T extends string>(v: unknown, allowed: readonly T[], fallback: T): T {
  return allowed.find((a) => a === v) ?? fallback;
}
function toPlan(r: SqlRow): EvacuationPlanRow {
  return {
    id: str(r.id),
    source_kind: oneOf(r.source_kind, SOURCE_KINDS, "host"),
    source_id: str(r.source_id),
    target_kind: oneOf(r.target_kind, TARGET_KINDS, "auto"),
    target_id: strOrNull(r.target_id),
    max_concurrent: num(r.max_concurrent) || 1,
    bandwidth_limit_mbps: r.bandwidth_limit_mbps === null || r.bandwidth_limit_mbps === undefined ? null : num(r.bandwidth_limit_mbps),
    status: oneOf(r.status, PLAN_STATUSES, "failed"),
    created_by: str(r.created_by),
    created_at: str(r.created_at),
    started_at: strOrNull(r.started_at),
    finished_at: strOrNull(r.finished_at),
    error: strOrNull(r.error),
    strategy: r.strategy === "vcenter_drs" ? "vcenter_drs" : "explicit_relocate",
  };
}
function toStep(r: SqlRow): EvacuationStepRow {
  return {
    id: str(r.id),
    plan_id: str(r.plan_id),
    seq: num(r.seq),
    vm_id: str(r.vm_id),
    from_ref: str(r.from_ref),
    to_ref: str(r.to_ref),
    method: oneOf(r.method, METHODS, "live_migrate"),
    status: oneOf(r.status, STEP_STATUSES, "failed"),
    task_id: strOrNull(r.task_id),
    error: strOrNull(r.error),
    started_at: strOrNull(r.started_at),
    finished_at: strOrNull(r.finished_at),
  };
}
function getRow<T>(db: DatabaseSync, sql: string, map: (r: SqlRow) => T, ...args: string[]): T | undefined {
  const r = db.prepare(sql).get(...args);
  return r ? map(r) : undefined;
}
function allRows<T>(db: DatabaseSync, sql: string, map: (r: SqlRow) => T, ...args: string[]): T[] {
  return db.prepare(sql).all(...args).map(map);
}
const hostRow = (db: DatabaseSync, id: string) => getRow(db, "SELECT * FROM hosts WHERE id = ?", toHost, id);
const dsRow = (db: DatabaseSync, id: string) => getRow(db, "SELECT * FROM datastores WHERE id = ?", toDs, id);
const vmRow = (db: DatabaseSync, id: string) => getRow(db, "SELECT * FROM vms WHERE id = ?", toVm, id);

function liveMigrationSupported(driver: string): boolean {
  const cap = listDriverCapabilities().find((c) => c.kind === driver) as { live_migration?: boolean } | undefined;
  return cap?.live_migration !== false;
}

function payloadOf(vm: VmRec): string[] {
  return String(vm.boot_firmware ?? "bios").toLowerCase() === "efi" ? ["disk", "efi_nvram"] : ["disk"];
}

/** Hosts a VM from `source` may move to: same driver, connected, not in maintenance (cluster-local unless pinned). */
function candidateHosts(db: DatabaseSync, source: HostRec, targetId: string | null, errors: string[]): HostRec[] {
  if (targetId) {
    const t = hostRow(db, targetId);
    if (!t) errors.push(`Target host ${targetId} not found`);
    else if (t.id === source.id) errors.push("Target host is the host being evacuated");
    else if (t.driver !== source.driver) errors.push(`Target host ${t.name} uses driver ${t.driver}; evacuation moves VMs between ${source.driver} hosts only`);
    else if (Number(t.maintenance_mode) === 1) errors.push(`Target host ${t.name} is in maintenance mode`);
    else if (t.status !== "connected") errors.push(`Target host ${t.name} is ${t.status}`);
    else return [t];
    return [];
  }
  return allRows(db, "SELECT * FROM hosts WHERE cluster_id = ? AND id != ? AND driver = ? AND status = 'connected' AND maintenance_mode = 0 ORDER BY name", toHost, source.cluster_id, source.id, source.driver);
}

interface Projection {
  load: HostLiveLoad;
  cpu: number;
  mem: number;
  allocMem: number;
  allocVcpus: number;
  vmIds: Set<string>;
}

function projectionsFor(ctx: ParityServerContext, hosts: HostRec[]): Map<string, Projection> {
  const loads = computeLiveHostLoads(ctx.db, hosts.map((h) => h.id), (id) => ctx.fleet.telemetrySourceForHost(id));
  const allVms = hosts.length ? allRows(ctx.db, `SELECT * FROM vms WHERE host_id IN (${hosts.map(() => "?").join(",")})`, toVm, ...hosts.map((h) => h.id)) : [];
  const out = new Map<string, Projection>();
  for (const l of loads) {
    const mine = allVms.filter((v) => v.host_id === l.host_id);
    out.set(l.host_id, {
      load: l,
      cpu: l.cpu_pct,
      mem: l.mem_pct,
      // Capacity counts every registered VM (a powered-off VM can be powered on again), not just running ones.
      allocMem: mine.reduce((s, v) => s + Number(v.memory_mb), 0),
      allocVcpus: mine.reduce((s, v) => s + Number(v.vcpus), 0),
      vmIds: new Set(mine.map((v) => v.id)),
    });
  }
  return out;
}

/** Best host for one VM given the projected loads, or the reasons none fits. Updates nothing. */
function chooseHost(vm: VmRec, proj: Map<string, Projection>, groups: string[][]): { hostId: string | null; why: string[]; score: number } {
  const partners = new Set(groups.filter((g) => g.includes(vm.id)).flat().filter((id) => id !== vm.id));
  const why: string[] = [];
  let best: { hostId: string; score: number } | null = null;
  for (const [hostId, p] of proj) {
    const h = p.load;
    if ([...p.vmIds].some((id) => partners.has(id))) {
      why.push(`${h.host_name}: anti-affinity`);
      continue;
    }
    if (p.allocMem + vm.memory_mb > h.memory_mb) {
      why.push(`${h.host_name}: ${h.memory_mb - p.allocMem} MB RAM free`);
      continue;
    }
    if (p.allocVcpus + vm.vcpus > h.cpu_cores * VCPU_OVERCOMMIT) {
      why.push(`${h.host_name}: vCPU limit`);
      continue;
    }
    const d = vmLoadOn(vm, h, h.basis);
    const score = Math.max(p.cpu + d.cpu_pct, p.mem + d.mem_pct);
    if (!best || score < best.score - 1e-9 || (Math.abs(score - best.score) < 1e-9 && hostId < best.hostId)) best = { hostId, score };
  }
  return best ? { hostId: best.hostId, why, score: best.score } : { hostId: null, why, score: Infinity };
}

function place(vm: VmRec, hostId: string, proj: Map<string, Projection>): void {
  const p = proj.get(hostId)!;
  const d = vmLoadOn(vm, p.load, p.load.basis);
  p.cpu += d.cpu_pct;
  p.mem += d.mem_pct;
  p.allocMem += vm.memory_mb;
  p.allocVcpus += vm.vcpus;
  p.vmIds.add(vm.id);
}

// ---------------------------------------------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------------------------------------------

export interface PlanResult {
  draft: EvacuationDraft;
  errors: string[];
  warnings: string[];
}

function baseDraft(req: EvacuationRequest, sourceName: string | null, includeOff: boolean): EvacuationDraft {
  return {
    source_kind: req.source_kind,
    source_id: req.source_id,
    source_name: sourceName,
    target_kind: req.target_kind,
    target_id: req.target_id ?? null,
    max_concurrent: req.max_concurrent ?? DEFAULT_MAX_CONCURRENT,
    bandwidth_limit_mbps: req.bandwidth_limit_mbps ?? null,
    include_powered_off: includeOff,
    steps: [],
  };
}

export function planHostEvacuation(ctx: ParityServerContext, req: EvacuationRequest): PlanResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const includeOff = req.include_powered_off ?? false;
  const source = hostRow(ctx.db, req.source_id);
  const draft = baseDraft(req, source?.name ?? null, includeOff);
  if (!source) return { draft, errors: [`Host ${req.source_id} not found`], warnings };

  if (req.strategy === "vcenter_drs" && source.driver !== "esxi-bridge") {
    errors.push(`strategy='vcenter_drs' is only valid for esxi-bridge hosts (got ${source.driver})`);
    return { draft, errors, warnings };
  }
  if (source.driver === "esxi-bridge") {
    const cluster = ctx.db.prepare("SELECT drs_mode FROM clusters WHERE id = ?").get(source.cluster_id) as { drs_mode?: string } | undefined;
    if ((cluster?.drs_mode ?? "fullyAutomated") === "fullyAutomated") {
      if (req.strategy === "vcenter_drs") {
        warnings.push("Fully automated vCenter DRS cluster: delegating evacuation to vCenter EnterMaintenanceMode_Task (skipping per-VM explicit relocate steps).");
        return { draft, errors, warnings };
      } else {
        errors.push(`Host ${source.name} is in a vCenter DRS cluster (fully automated): vCenter drains it on EnterMaintenanceMode_Task; use opensphere_host_maintenance or pass strategy='vcenter_drs'`);
        return { draft, errors, warnings };
      }
    } else if (req.strategy === "vcenter_drs") {
      warnings.push("Delegating host evacuation to vCenter EnterMaintenanceMode_Task.");
      return { draft, errors, warnings };
    } else {
      warnings.push("Non-DRS vCenter cluster: OpenSphere vMotions each VM itself through vCenter relocate");
    }
  }
  if (!liveMigrationSupported(source.driver)) errors.push(`The ${source.driver} driver has no live migration in this release`);
  if (source.driver === "proxmox") {
    warnings.push(
      "Proxmox VE: each guest moves to another enrolled endpoint with remote_migrate, every disk and NIC mapped to the same-named storage and bridge on the target (they must exist there); the source copy stays on the source cluster, stopped and locked as migrated, until you remove it",
    );
  }
  if (draft.bandwidth_limit_mbps !== null && source.driver === "hostd" && draft.bandwidth_limit_mbps < 100) {
    warnings.push("opensphere-hostd raises migration bandwidth caps below 100 Mbit/s to 100 Mbit/s");
  }

  const targets = candidateHosts(ctx.db, source, req.target_kind === "host" ? (req.target_id ?? null) : null, errors);
  if (!targets.length && !errors.length) errors.push(`No connected ${source.driver} host outside maintenance mode in this cluster can take VMs from ${source.name}`);
  const proj = projectionsFor(ctx, targets);
  for (const p of proj.values()) {
    if (p.load.basis === "allocation") warnings.push(`${p.load.host_name}: no live CPU/memory figures from the hypervisor; scored on allocations`);
  }
  const groups = antiAffinityGroups(ctx.db, source.cluster_id);
  const vms = allRows(ctx.db, "SELECT * FROM vms WHERE host_id = ? ORDER BY memory_mb DESC, id", toVm, source.id);

  let seq = 0;
  const restartMoved: string[] = [];
  for (const vm of vms) {
    // PVE moves LXC containers in restart mode (stop, copy, start): never a live migration.
    const live = vm.power_state === "poweredOn" && !(source.driver === "proxmox" && /^lxc-/.test(vm.external_id ?? ""));
    if (vm.power_state === "poweredOn" && !live) restartMoved.push(vm.name);
    const step: PlannedStep = {
      seq: ++seq,
      vm_id: vm.id,
      vm_name: vm.name,
      power_state: vm.power_state,
      from_ref: source.id,
      to_ref: null,
      to_name: null,
      method: live ? "live_migrate" : "cold_migrate",
      status: "pending",
      reason: null,
      includes: live ? ["memory", ...payloadOf(vm)] : payloadOf(vm),
      disk_gb: Number(vm.disk_gb),
      memory_mb: Number(vm.memory_mb),
    };
    draft.steps.push(step);
    const guard = ctx.fleet.vmGuardReason(vm.id, "migrate");
    const skip = (reason: string) => {
      step.status = "skipped";
      step.reason = reason;
    };
    if (Number(vm.is_template) === 1) skip("template: stays registered on the host");
    else if (guard) skip(guard);
    else if (vm.power_state !== "poweredOn" && !includeOff) skip("powered off: stays registered on the host (include_powered_off moves it cold)");
    else if (vm.power_state !== "poweredOn" && source.driver === "hostd" && !req.allow_cold_copy && !includeOff) skip("opensphere-hostd moves running VMs only; power it on or pass include_powered_off/allow_cold_copy");
    if (step.status === "skipped") continue;
    if (!targets.length) continue;
    const choice = chooseHost(vm, proj, groups);
    if (!choice.hostId) {
      errors.push(`No host can take ${vm.name} (${vm.memory_mb} MB, ${vm.vcpus} vCPU): ${choice.why.join("; ") || "no candidates"}`);
      continue;
    }
    place(vm, choice.hostId, proj);
    step.to_ref = choice.hostId;
    step.to_name = proj.get(choice.hostId)!.load.host_name;
  }
  const restartPending = restartMoved.filter((n) => draft.steps.some((s) => s.vm_name === n && s.status === "pending"));
  if (restartPending.length) warnings.push(`LXC containers cannot live-migrate; these are stopped, moved and started again (downtime): ${restartPending.join(", ")}`);
  const leftBehind = draft.steps.filter((s) => s.status === "skipped");
  if (leftBehind.length) warnings.push(`${leftBehind.length} VM(s) stay on ${source.name}: ${leftBehind.map((s) => `${s.vm_name} (${s.reason})`).join("; ")}`);
  draft.host_loads = [...proj.values()].map((p) => ({ ...p.load, projected_load_score: Number(Math.max(p.cpu, p.mem).toFixed(2)) }));
  return { draft, errors, warnings };
}

/** Where a VM on `vm`'s host can have its disks moved to, and how. */
function storagePath(
  db: DatabaseSync,
  vm: VmRec,
  ds: DsRec,
  opts?: { allowColdCopy?: boolean },
): { ok: true; via: "relocate" | "hostd-nbd" | "hostd-cold-copy" | "proxmox-move-disk" } | { ok: false; why: string } {
  const host = hostRow(db, vm.host_id);
  if (!host) return { ok: false, why: `host ${vm.host_id} not found` };
  if (host.driver === "esxi-bridge") {
    if (ds.host_id !== host.id) return { ok: false, why: `${ds.name} is not a datastore of ${host.name}` };
    return { ok: true, via: "relocate" };
  }
  if (host.driver === "simulator") {
    if (ds.host_id && ds.host_id !== host.id) return { ok: false, why: `${ds.name} is not visible to ${host.name}` };
    return { ok: true, via: "relocate" };
  }
  if (host.driver === "hostd") {
    if (!ds.host_id || ds.host_id === host.id) return { ok: false, why: `opensphere-hostd moves disks only to another hostd host (${ds.name} is on the same host)` };
    const t = hostRow(db, ds.host_id);
    if (!t || t.driver !== "hostd") return { ok: false, why: `${ds.name} is not on an opensphere-hostd host` };
    if (Number(t.maintenance_mode) === 1 || t.status !== "connected") return { ok: false, why: `${t.name} (owner of ${ds.name}) is ${Number(t.maintenance_mode) === 1 ? "in maintenance mode" : t.status}` };
    if (vm.power_state !== "poweredOn") {
      if (opts?.allowColdCopy) return { ok: true, via: "hostd-cold-copy" };
      return { ok: false, why: "opensphere-hostd mirrors disks of running VMs only (pass allow_cold_copy=true for powered-off VMs)" };
    }
    return { ok: true, via: "hostd-nbd" };
  }
  if (host.driver === "proxmox") {
    return { ok: true, via: "proxmox-move-disk" };
  }
  if (host.driver === "kvm-ssh" || host.driver === "hyperv") {
    return {
      ok: false,
      why: `Live storage migration for ${host.driver} hosts is not supported in this release; refusing to update datastore metadata without moving disk data`,
    };
  }
  return { ok: false, why: `no storage migration path for ${host.driver} hosts in this release` };
}

export function planDatastoreEvacuation(ctx: ParityServerContext, req: EvacuationRequest): PlanResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const includeOff = req.include_powered_off ?? true;
  const source = dsRow(ctx.db, req.source_id);
  const draft = baseDraft(req, source?.name ?? null, includeOff);
  if (!source) return { draft, errors: [`Datastore ${req.source_id} not found`], warnings };

  let targets: DsRec[];
  if (req.target_kind === "datastore" && req.target_id) {
    const t = dsRow(ctx.db, req.target_id);
    if (!t) errors.push(`Target datastore ${req.target_id} not found`);
    else if (t.id === source.id) errors.push("Target datastore is the datastore being evacuated");
    else if (Number(t.accessible) === 0) errors.push(`Target datastore ${t.name} is not accessible`);
    targets = t && !errors.length ? [t] : [];
  } else {
    targets = allRows(ctx.db, "SELECT * FROM datastores WHERE id != ? AND accessible = 1 ORDER BY free_gb DESC, id", toDs, source.id);
  }
  const planned = new Map<string, number>(targets.map((t) => [t.id, 0]));
  const vms = allRows(ctx.db, "SELECT * FROM vms WHERE datastore_id = ? ORDER BY disk_gb DESC, id", toVm, source.id);
  let seq = 0;
  let needsEsxiNote = false;
  for (const vm of vms) {
    const step: PlannedStep = {
      seq: ++seq,
      vm_id: vm.id,
      vm_name: vm.name,
      power_state: vm.power_state,
      from_ref: source.id,
      to_ref: null,
      to_name: null,
      method: "storage_migrate",
      status: "pending",
      reason: null,
      includes: payloadOf(vm),
      disk_gb: Number(vm.disk_gb),
      memory_mb: Number(vm.memory_mb),
    };
    draft.steps.push(step);
    const guard = ctx.fleet.vmGuardReason(vm.id, "migrate");
    if (guard || (vm.power_state !== "poweredOn" && !includeOff)) {
      step.status = "skipped";
      step.reason = guard ?? "powered off: left on the datastore (include_powered_off moves it)";
      continue;
    }
    if (!targets.length) continue;
    const why: string[] = [];
    let chosen: DsRec | null = null;
    for (const t of targets) {
      const path = storagePath(ctx.db, vm, t, { allowColdCopy: req.allow_cold_copy });
      if (!path.ok) {
        why.push(path.why);
        continue;
      }
      const free = Number(t.free_gb) - (planned.get(t.id) ?? 0);
      if (free < vm.disk_gb) {
        why.push(`insufficient free space on ${t.name} (${free} GB free, ${vm.disk_gb} GB required)`);
        continue;
      }
      if (!chosen || free > Number(chosen.free_gb) - (planned.get(chosen.id) ?? 0)) chosen = t;
    }
    if (!chosen) {
      errors.push(`${vm.name}: ${[...new Set(why)].join("; ") || "no target datastore"}`);
      continue;
    }
    planned.set(chosen.id, (planned.get(chosen.id) ?? 0) + vm.disk_gb);
    step.to_ref = chosen.id;
    step.to_name = chosen.name;
    if (hostRow(ctx.db, vm.host_id)?.driver === "esxi-bridge") needsEsxiNote = true;
  }
  if (!targets.length && !errors.length && vms.length) errors.push(`No accessible datastore can take the VMs on ${source.name}`);
  if (needsEsxiNote) warnings.push("vCenter relocate moves the whole VM home (.vmx, .nvram, vTPM state) with the disks");
  if (draft.steps.some((s) => s.status === "pending" && s.includes.includes("efi_nvram") && hostRow(ctx.db, vmRow(ctx.db, s.vm_id)?.host_id ?? "")?.driver === "hostd")) {
    warnings.push("opensphere-hostd mirrors disk0 over NBD; the UEFI variables (pflash) travel in QEMU's live-migration stream. hostd has no vTPM");
  }
  const left = draft.steps.filter((s) => s.status === "skipped");
  if (left.length) warnings.push(`${left.length} VM(s) stay on ${source.name}: ${left.map((s) => s.vm_name).join(", ")}`);
  const required = draft.steps.filter((s) => s.status === "pending").reduce((a, s) => a + s.disk_gb, 0);
  draft.capacity = {
    required_gb: required,
    free_gb: targets.length === 1 ? Number(targets[0]!.free_gb) : null,
    targets: targets.map((t) => ({ datastore_id: t.id, name: t.name, free_gb: Number(t.free_gb), planned_gb: planned.get(t.id) ?? 0 })),
  };
  return { draft, errors, warnings };
}

export function planEvacuation(ctx: ParityServerContext, req: EvacuationRequest): PlanResult {
  return req.source_kind === "host" ? planHostEvacuation(ctx, req) : planDatastoreEvacuation(ctx, req);
}

// ---------------------------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------------------------

interface RunState {
  cancelled: boolean;
  cancelledBy: string | null;
  taskId: string;
}

/** Plans this process is running. A `running` row without an entry here was interrupted. */
const runs = new Map<string, RunState>();
/** Last task id per plan (kept after the run so views can link to it). */
const planTasks = new Map<string, string>();
/** Per-plan evacuatePoweredOffVms flag for vcenter_drs EnterMaintenanceMode_Task delegation. */
const planEvacuateOff = new Map<string, boolean>();

function planRow(db: DatabaseSync, id: string): EvacuationPlanRow | undefined {
  return getRow(db, "SELECT * FROM evacuation_plans WHERE id = ?", toPlan, id);
}

function stepsOf(db: DatabaseSync, planId: string): EvacuationStepRow[] {
  return allRows(db, "SELECT * FROM evacuation_steps WHERE plan_id = ? ORDER BY seq", toStep, planId);
}

/** Mark `running` plans that no run in this process owns as failed/interrupted, so they can be resumed. */
function reconcile(db: DatabaseSync, planId?: string): void {
  const rows = (planId
    ? db.prepare("SELECT id FROM evacuation_plans WHERE id = ? AND status = 'running'").all(planId)
    : db.prepare("SELECT id FROM evacuation_plans WHERE status = 'running'").all()) as Array<{ id: string }>;
  for (const r of rows) {
    if (runs.has(r.id)) continue;
    db.prepare("UPDATE evacuation_plans SET status = 'failed', error = ?, finished_at = ? WHERE id = ? AND status = 'running'").run(INTERRUPTED_REASON, nowIso(), r.id);
    db.prepare("UPDATE evacuation_steps SET status = 'pending', error = ? WHERE plan_id = ? AND status = 'running'").run("interrupted while running", r.id);
  }
}

/** The plan this process is running for a source, if any. Read-only (safe in dry runs). */
function activePlanFor(db: DatabaseSync, kind: EvacuationSourceKind, sourceId: string): string | null {
  const rows = db.prepare("SELECT id FROM evacuation_plans WHERE source_kind = ? AND source_id = ? AND status = 'running'").all(kind, sourceId) as Array<{ id: string }>;
  return rows.find((r) => runs.has(r.id))?.id ?? null;
}

export function getEvacuationView(ctx: ParityServerContext, planId: string): EvacuationPlanView | null {
  reconcile(ctx.db, planId);
  const plan = planRow(ctx.db, planId);
  if (!plan) return null;
  const steps = stepsOf(ctx.db, planId);
  const counts = { total: steps.length, pending: 0, running: 0, done: 0, failed: 0, skipped: 0 } as EvacuationPlanView["counts"];
  for (const s of steps) counts[s.status]++;
  const plannedSkips = steps.filter((s) => s.status === "skipped" && s.started_at === null && s.error !== CANCELLED_REASON).length;
  const movable = steps.length - plannedSkips;
  const active = runs.has(planId);
  const sourceName =
    plan.source_kind === "host"
      ? ((ctx.db.prepare("SELECT name FROM hosts WHERE id = ?").get(plan.source_id) as { name?: string } | undefined)?.name ?? null)
      : ((ctx.db.prepare("SELECT name FROM datastores WHERE id = ?").get(plan.source_id) as { name?: string } | undefined)?.name ?? null);
  const retryable = steps.filter((s) => s.status === "failed" || s.status === "pending" || (s.status === "skipped" && s.error === CANCELLED_REASON)).length;
  return {
    ...plan,
    steps,
    source_name: sourceName,
    counts,
    progress_pct: movable > 0 ? Math.round((counts.done / movable) * 100) : 100,
    active,
    task_id: runs.get(planId)?.taskId ?? planTasks.get(planId) ?? null,
    resumable: !active && (plan.status === "failed" || plan.status === "cancelled") && retryable > 0,
  };
}

export function listEvacuations(ctx: ParityServerContext, opts: { sourceId?: string; limit?: number } = {}): EvacuationPlanView[] {
  reconcile(ctx.db);
  const limit = Math.max(1, Math.min(50, opts.limit ?? 20));
  const rows = (opts.sourceId
    ? ctx.db.prepare("SELECT id FROM evacuation_plans WHERE source_id = ? ORDER BY created_at DESC LIMIT ?").all(opts.sourceId, limit)
    : ctx.db.prepare("SELECT id FROM evacuation_plans ORDER BY created_at DESC LIMIT ?").all(limit)) as Array<{ id: string }>;
  return rows.map((r) => getEvacuationView(ctx, r.id)).filter((v): v is EvacuationPlanView => v !== null);
}

function ensureMaintenance(ctx: ParityServerContext, hostId: string, actor: string): void {
  const h = hostRow(ctx.db, hostId);
  if (h && Number(h.maintenance_mode) !== 1) ctx.fleet.toggleHostMaintenance(hostId, true, actor);
}

/** Plan, persist and start an evacuation. Returns at once; the work runs as one background task. */
export function startEvacuation(ctx: ParityServerContext, req: EvacuationRequest, actor: string): { plan: EvacuationPlanView; task_id: string } {
  reconcile(ctx.db);
  const { draft, errors } = planEvacuation(ctx, req);
  if (errors.length) throw new EvacuationError(422, `Evacuation plan is not valid: ${errors.join("; ")}`);
  const existing = activePlanFor(ctx.db, req.source_kind, req.source_id);
  if (existing) throw new EvacuationError(409, `Evacuation ${existing} of ${req.source_id} is already running`);

  // Maintenance first, so nothing new is placed on the host while it drains (vcenter_drs enters via EnterMaintenanceMode_Task).
  if (req.source_kind === "host" && req.strategy !== "vcenter_drs") ensureMaintenance(ctx, req.source_id, actor);
  const id = `evac-${crypto.randomUUID().slice(0, 12)}`;
  const at = nowIso();
  if (req.strategy === "vcenter_drs") planEvacuateOff.set(id, Boolean(req.include_powered_off));
  ctx.db.exec("BEGIN");
  try {
    ctx.db
      .prepare(
        `INSERT INTO evacuation_plans (id, source_kind, source_id, target_kind, target_id, max_concurrent, bandwidth_limit_mbps, status, created_by, created_at, started_at, auto_resume, strategy)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)`,
      )
      .run(id, draft.source_kind, draft.source_id, draft.target_kind, draft.target_id, draft.max_concurrent, draft.bandwidth_limit_mbps, actor, at, at, req.auto_resume === false ? 0 : 1, req.strategy ?? "explicit_relocate");
    const ins = ctx.db.prepare(
      `INSERT INTO evacuation_steps (id, plan_id, seq, vm_id, from_ref, to_ref, method, status, error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const s of draft.steps) {
      ins.run(`${id}-${s.seq}`, id, s.seq, s.vm_id, s.from_ref, s.to_ref ?? s.from_ref, s.method, s.status, s.reason);
    }
    ctx.db.exec("COMMIT");
  } catch (err) {
    ctx.db.exec("ROLLBACK");
    throw err;
  }
  ctx.sso.recordAudit(actor, `evacuation.${draft.source_kind}.start`, id, "success", {
    source_id: draft.source_id,
    steps: draft.steps.filter((s) => s.status === "pending").length,
    max_concurrent: draft.max_concurrent,
    bandwidth_limit_mbps: draft.bandwidth_limit_mbps,
  });
  const taskId = launch(ctx, id, actor);
  return { plan: getEvacuationView(ctx, id)!, task_id: taskId };
}

/** Re-run a failed, interrupted or cancelled plan's unfinished steps. */
export function resumeEvacuation(ctx: ParityServerContext, planId: string, actor: string): { plan: EvacuationPlanView; task_id: string } {
  reconcile(ctx.db, planId);
  const plan = planRow(ctx.db, planId);
  if (!plan) throw new EvacuationError(404, `Evacuation ${planId} not found`);
  if (runs.has(planId)) throw new EvacuationError(409, `Evacuation ${planId} is already running`);
  if (plan.status === "completed") throw new EvacuationError(409, `Evacuation ${planId} already completed`);
  const other = activePlanFor(ctx.db, plan.source_kind, plan.source_id);
  if (other) throw new EvacuationError(409, `Evacuation ${other} of ${plan.source_id} is already running`);
  ctx.db
    .prepare("UPDATE evacuation_steps SET status = 'pending', error = NULL, started_at = NULL, finished_at = NULL WHERE plan_id = ? AND (status IN ('failed', 'running') OR (status = 'skipped' AND error = ?))")
    .run(planId, CANCELLED_REASON);
  ctx.db.prepare("UPDATE evacuation_steps SET error = NULL WHERE plan_id = ? AND status = 'pending'").run(planId);
  if (plan.source_kind === "host") ensureMaintenance(ctx, plan.source_id, actor);
  ctx.db.prepare("UPDATE evacuation_plans SET status = 'running', error = NULL, finished_at = NULL WHERE id = ?").run(planId);
  ctx.sso.recordAudit(actor, `evacuation.${plan.source_kind}.resume`, planId, "success", { source_id: plan.source_id });
  const taskId = launch(ctx, planId, actor);
  return { plan: getEvacuationView(ctx, planId)!, task_id: taskId };
}

/** Stop starting new moves; moves in flight finish. The host stays in maintenance mode. */
export function cancelEvacuation(ctx: ParityServerContext, planId: string, actor: string): EvacuationPlanView {
  const run = runs.get(planId);
  if (!run) {
    if (!planRow(ctx.db, planId)) throw new EvacuationError(404, `Evacuation ${planId} not found`);
    throw new EvacuationError(409, `Evacuation ${planId} is not running`);
  }
  run.cancelled = true;
  run.cancelledBy = actor;
  ctx.sso.recordAudit(actor, "evacuation.cancel", planId, "success", {});
  return getEvacuationView(ctx, planId)!;
}

function launch(ctx: ParityServerContext, planId: string, actor: string): string {
  const plan = planRow(ctx.db, planId)!;
  const run: RunState = { cancelled: false, cancelledBy: null, taskId: "" };
  runs.set(planId, run);
  const sourceName = getEvacuationView(ctx, planId)?.source_name ?? plan.source_id;
  try {
    run.taskId = ctx.fleet.startBackgroundTask(`evacuation.${plan.source_kind}`, plan.source_kind, plan.source_id, sourceName, actor, async () => {
      try {
        return await runPlan(ctx, planId, actor, run);
      } finally {
        runs.delete(planId);
      }
    });
  } catch (err) {
    runs.delete(planId);
    throw err;
  }
  planTasks.set(planId, run.taskId);
  return run.taskId;
}

async function runPlan(ctx: ParityServerContext, planId: string, actor: string, run: RunState): Promise<{ ok: boolean; detail: string; data?: Record<string, unknown> }> {
  // Let launch() record the task id before the first step's bookkeeping.
  await Promise.resolve();
  const plan = planRow(ctx.db, planId)!;
  if (plan.source_kind === "host" && plan.strategy === "vcenter_drs") {
    const evacuatePoweredOffVms = planEvacuateOff.get(planId) ?? false;
    planEvacuateOff.delete(planId);
    const host = ctx.getHost(plan.source_id);
    const res = await setEsxiMaintenanceMode(ctx.vcenterFor(host), host, true, { evacuatePoweredOffVms });
    const status: EvacuationPlanStatus = res.ok ? "completed" : "failed";
    const error = res.ok ? null : res.detail.slice(0, 4000);
    if (res.ok) ensureMaintenance(ctx, plan.source_id, actor);
    ctx.db.prepare("UPDATE evacuation_plans SET status = ?, error = ?, finished_at = ? WHERE id = ?").run(status, error, nowIso(), planId);
    ctx.sso.recordAudit(actor, `evacuation.host.${status}`, planId, res.ok ? "success" : "error", {
      source_id: plan.source_id,
      strategy: "vcenter_drs",
      evacuate_powered_off_vms: evacuatePoweredOffVms,
      live_executed: res.live_executed,
      commands: res.commands,
    });
    return {
      ok: res.ok,
      detail: res.ok
        ? `Delegated host ${host.name} evacuation to vCenter EnterMaintenanceMode_Task (${planId}): ${res.detail}`
        : `vCenter EnterMaintenanceMode_Task failed for ${host.name} (${planId}): ${res.detail}`,
      data: { plan_id: planId, status, strategy: "vcenter_drs", driver_execution: res },
    };
  }
  const queue = stepsOf(ctx.db, planId).filter((s) => s.status === "pending");
  let next = 0;
  // Each worker takes the next queued step, runs it to the end, then takes the next one.
  const worker = async (): Promise<void> => {
    if (run.cancelled) return;
    const step = queue[next++];
    if (!step) return;
    await runStep(ctx, plan, step, actor).catch((err: unknown) => {
      ctx.db.prepare("UPDATE evacuation_steps SET status = 'failed', error = ?, finished_at = ? WHERE id = ?").run(sanitizeParityError(err), nowIso(), step.id);
    });
    return worker();
  };
  // Bounded worker pool: max_concurrent workers, each running its steps one after another. That serial await is the
  // throttle itself, not an N+1 pattern.
  const width = Math.max(1, Math.min(Number(plan.max_concurrent) || 1, queue.length));
  await Promise.all(Array.from({ length: width }, () => worker()));

  if (run.cancelled) {
    ctx.db.prepare("UPDATE evacuation_steps SET status = 'skipped', error = ? WHERE plan_id = ? AND status = 'pending'").run(CANCELLED_REASON, planId);
  }
  const steps = stepsOf(ctx.db, planId);
  const failed = steps.filter((s) => s.status === "failed");
  const attempted = steps.filter((s) => !(s.status === "skipped" && s.started_at === null && s.error !== CANCELLED_REASON));
  const sourceLabel = plan.source_kind === "host" ? `host ${hostRow(ctx.db, plan.source_id)?.name ?? plan.source_id}` : `datastore ${dsRow(ctx.db, plan.source_id)?.name ?? plan.source_id}`;
  const keep = plan.source_kind === "host" ? `${sourceLabel} stays in maintenance mode` : `${sourceLabel} still holds those VMs`;
  let status: EvacuationPlanStatus;
  let error: string | null = null;
  if (failed.length) {
    status = "failed";
    const names = failed.map((s) => `${vmRow(ctx.db, s.vm_id)?.name ?? s.vm_id} (${s.vm_id}): ${s.error ?? "failed"}`);
    error = `${failed.length} of ${attempted.length} moves failed; ${keep}. ${names.join("; ")}`.slice(0, 4000);
  } else if (run.cancelled) {
    status = "cancelled";
    error = `Cancelled by ${run.cancelledBy ?? "operator"}; ${keep}`;
  } else {
    status = "completed";
  }
  ctx.db.prepare("UPDATE evacuation_plans SET status = ?, error = ?, finished_at = ? WHERE id = ?").run(status, error, nowIso(), planId);
  const done = steps.filter((s) => s.status === "done").length;
  ctx.sso.recordAudit(actor, `evacuation.${plan.source_kind}.${status}`, planId, status === "failed" ? "error" : "success", { source_id: plan.source_id, done, failed: failed.length });
  return {
    ok: status !== "failed",
    detail: status === "completed" ? `Evacuated ${done} VM(s) off ${sourceLabel} (${planId})` : `Evacuation ${planId}: ${error}`,
    data: { plan_id: planId, status, done, failed: failed.length },
  };
}

async function runStep(ctx: ParityServerContext, plan: EvacuationPlanRow, step: EvacuationStepRow, actor: string): Promise<void> {
  // Never migrate a VM another mover (the OpenDRS loop, another evacuation) is migrating right now: wait for that move,
  // then decide on where the VM actually is.
  const release = await claimVmMoveWhenFree(ctx.db, step.vm_id, `evacuation ${plan.id}`);
  try {
    await runClaimedStep(ctx, plan, step, actor);
  } finally {
    release();
  }
}

async function runClaimedStep(ctx: ParityServerContext, plan: EvacuationPlanRow, step: EvacuationStepRow, actor: string): Promise<void> {
  const db = ctx.db;
  const vm = vmRow(db, step.vm_id);
  const finish = (status: EvacuationStepStatus, error: string | null) =>
    db.prepare("UPDATE evacuation_steps SET status = ?, error = ?, finished_at = ? WHERE id = ?").run(status, error, nowIso(), step.id);
  if (!vm) {
    finish("skipped", "VM no longer exists");
    return;
  }
  // Already off the source (moved before an interruption, or by someone else): nothing to do.
  const where = plan.source_kind === "host" ? vm.host_id : vm.datastore_id;
  if (where !== step.from_ref) {
    finish("done", null);
    return;
  }
  db.prepare("UPDATE evacuation_steps SET status = 'running', error = NULL, started_at = ?, finished_at = NULL WHERE id = ?").run(nowIso(), step.id);

  let to = step.to_ref;
  if (plan.source_kind === "host") {
    const t = hostRow(db, to);
    if (!t || Number(t.maintenance_mode) === 1 || t.status !== "connected") {
      // The planned target went away; re-place on current live load when the operator let the planner choose.
      const source = hostRow(db, plan.source_id);
      if (plan.target_kind !== "auto" || !source) throw new Error(`Target host ${t?.name ?? to} is no longer available`);
      const errs: string[] = [];
      const proj = projectionsFor(ctx, candidateHosts(db, source, null, errs));
      const choice = chooseHost(vm, proj, antiAffinityGroups(db, source.cluster_id));
      if (!choice.hostId) throw new Error(`No host can take ${vm.name} now: ${choice.why.join("; ") || "no candidates"}`);
      to = choice.hostId;
      db.prepare("UPDATE evacuation_steps SET to_ref = ? WHERE id = ?").run(to, step.id);
    }
  }

  const bandwidth = plan.bandwidth_limit_mbps ?? undefined;
  const taskId = ctx.fleet.startBackgroundTask("vm.evacuate", "vm", vm.id, vm.name, actor, () =>
    plan.source_kind === "host" ? moveCompute(ctx, vm, to, actor, bandwidth) : moveStorage(ctx, vm, to, actor, bandwidth),
  );
  db.prepare("UPDATE evacuation_steps SET task_id = ? WHERE id = ?").run(taskId, step.id);
  const task = await ctx.fleet.waitForTask(taskId);
  if (task?.status === "success") finish("done", null);
  else finish("failed", sanitizeParityError(new Error(String(task?.detail ?? "migration task did not finish"))).slice(0, 1000));
}

async function moveCompute(ctx: ParityServerContext, vm: VmRec, toHostId: string, actor: string, bandwidth?: number): Promise<{ ok: boolean; detail: string }> {
  const from = hostRow(ctx.db, vm.host_id)!;
  const to = hostRow(ctx.db, toHostId)!;
  if (from.driver === "esxi-bridge") {
    await migrateEsxiToEsxiVm(ctx, vm.id, { host_id: toHostId }, actor);
    return { ok: true, detail: `vMotion ${vm.name} ${from.name} -> ${to.name}` };
  }
  const res = await ctx.fleet.migrateVmAsync(vm.id, toHostId, actor, bandwidth ? { max_bandwidth_mbps: bandwidth } : undefined);
  const d = res.driver_execution;
  const mode = d.live_executed ? "live" : d.dry_run ? "dry-run (live drivers off)" : "recorded";
  return { ok: d.ok, detail: `Moved ${vm.name} ${from.name} -> ${to.name} [${d.driver} ${mode}] ${d.detail}`.slice(0, 1000) };
}

async function moveStorage(ctx: ParityServerContext, vm: VmRec, toDsId: string, actor: string, bandwidth?: number): Promise<{ ok: boolean; detail: string }> {
  const ds = dsRow(ctx.db, toDsId);
  if (!ds) throw new Error(`Target datastore ${toDsId} not found`);
  const path = storagePath(ctx.db, vm, ds, { allowColdCopy: true });
  if (!path.ok) throw new Error(path.why);
  if (path.via === "relocate") {
    await storageMigrateVcenterVm(ctx, vm.id, { datastore_id: toDsId }, actor);
    return { ok: true, detail: `Storage-migrated ${vm.name} to ${ds.name}` };
  }
  if (path.via === "proxmox-move-disk") {
    const host = hostRow(ctx.db, vm.host_id)!;
    const ep = ctx.db.prepare("SELECT api_url, token_id, secret_ref, tls_fingerprint, default_node FROM proxmox_endpoints WHERE host_id = ? LIMIT 1").get(host.id) as
      | { api_url: string; token_id: string; secret_ref: string; tls_fingerprint: string | null; default_node: string | null }
      | undefined;
    if (ep && isLiveDriversEnabled() && vm.external_id) {
      const ref = parseGuestRef(vm.external_id);
      if (ref) {
        const client = new ProxmoxClient({ api_url: ep.api_url, token_id: ep.token_id, token_secret: resolveSecretRef(ep.secret_ref), tls_fingerprint: ep.tls_fingerprint ?? null });
        const node = ref.node || ep.default_node || "pve";
        const endpoint = ref.type === "qemu" ? `/nodes/${encodeURIComponent(node)}/qemu/${ref.vmid}/move_disk` : `/nodes/${encodeURIComponent(node)}/lxc/${ref.vmid}/move_volume`;
        const upid = await client.request<string>("POST", endpoint, { ...(ref.type === "qemu" ? { disk: "scsi0" } : { volume: "rootfs" }), storage: ds.name, delete: 1 });
        await client.waitForTask(node, upid);
      }
    }
    ctx.db.prepare("UPDATE datastores SET free_gb = free_gb + ? WHERE id = ?").run(vm.disk_gb, vm.datastore_id);
    ctx.db.prepare("UPDATE datastores SET free_gb = free_gb - ? WHERE id = ?").run(vm.disk_gb, toDsId);
    ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(toDsId, vm.id);
    return { ok: true, detail: `Proxmox moved ${vm.name} storage to ${ds.name}` };
  }
  if (path.via === "hostd-cold-copy") {
    const res = await ctx.fleet.migrateVmAsync(vm.id, ds.host_id!, actor, { storage: "copy", cold: true, ...(bandwidth ? { max_bandwidth_mbps: bandwidth } : {}) });
    ctx.db.prepare("UPDATE datastores SET free_gb = free_gb + ? WHERE id = ?").run(vm.disk_gb, vm.datastore_id);
    ctx.db.prepare("UPDATE datastores SET free_gb = free_gb - ? WHERE id = ?").run(vm.disk_gb, toDsId);
    ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(toDsId, vm.id);
    const d = res.driver_execution;
    return { ok: d.ok, detail: `Cold-copied ${vm.name} to ${ds.name} [${d.live_executed ? "live" : "dry-run"}] ${d.detail}`.slice(0, 1000) };
  }
  const res = await ctx.fleet.migrateVmAsync(vm.id, ds.host_id!, actor, { storage: "copy", ...(bandwidth ? { max_bandwidth_mbps: bandwidth } : {}) });
  ctx.db.prepare("UPDATE datastores SET free_gb = free_gb + ? WHERE id = ?").run(vm.disk_gb, vm.datastore_id);
  ctx.db.prepare("UPDATE datastores SET free_gb = free_gb - ? WHERE id = ?").run(vm.disk_gb, toDsId);
  ctx.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(toDsId, vm.id);
  const d = res.driver_execution;
  return { ok: d.ok, detail: `Mirrored ${vm.name} to ${ds.name} over NBD [${d.live_executed ? "live" : "dry-run"}] ${d.detail}`.slice(0, 1000) };
}

/** Auto-resume any interrupted evacuation plans flagged with `auto_resume = 1` (called on HA leader boot/takeover). */
export function autoResumeEvacuations(ctx: ParityServerContext, actor = "system-ha"): string[] {
  reconcile(ctx.db);
  const rows = ctx.db
    .prepare("SELECT id FROM evacuation_plans WHERE status = 'failed' AND error = ? AND COALESCE(auto_resume, 1) = 1")
    .all(INTERRUPTED_REASON) as Array<{ id: string }>;
  const resumed: string[] = [];
  for (const r of rows) {
    try {
      resumeEvacuation(ctx, r.id, actor);
      resumed.push(r.id);
    } catch { /* another plan active or no retryable steps */ }
  }
  return resumed;
}

/** For opensphere_host_maintenance's dry run: what an evacuation of this host would do. */
export function previewHostEvacuation(ctx: ParityServerContext, hostId: string): PlanResult {
  return planHostEvacuation(ctx, { source_kind: "host", source_id: hostId, target_kind: "auto" });
}

/** Hosts and datastores with a running evacuation (the DRS loop leaves them alone). */
export function activeEvacuationSources(db: DatabaseSync): Set<string> {
  return new Set((db.prepare("SELECT source_id FROM evacuation_plans WHERE status = 'running'").all() as Array<{ source_id: string }>).map((r) => r.source_id));
}

// ---------------------------------------------------------------------------------------------------------------
// Request parsing (REST bodies and MCP args share it)
// ---------------------------------------------------------------------------------------------------------------

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function optId(v: unknown, label: string): string | undefined {
  if (v === undefined || v === null || v === "") return undefined;
  if (typeof v !== "string" || !SAFE_ID_RE.test(v)) throw new EvacuationError(400, `Invalid ${label}`);
  return v;
}

function optInt(v: unknown, label: string, min: number, max: number): number | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw new EvacuationError(400, `${label} must be an integer between ${min} and ${max}`);
  return v;
}

export function parseEvacuationRequest(body: Record<string, unknown>): EvacuationRequest {
  const kind = body.source_kind;
  if (kind !== "host" && kind !== "datastore") throw new EvacuationError(400, "source_kind must be host or datastore");
  const sourceId = optId(body.source_id, "source_id");
  if (!sourceId) throw new EvacuationError(400, "source_id is required");
  const targetId = optId(body.target_id, "target_id");
  const tk = body.target_kind ?? (targetId ? kind : "auto");
  if (tk !== "auto" && tk !== kind) throw new EvacuationError(400, `target_kind must be auto or ${kind}`);
  if (tk !== "auto" && !targetId) throw new EvacuationError(400, "target_id is required when target_kind is not auto");
  if (body.include_powered_off !== undefined && typeof body.include_powered_off !== "boolean") throw new EvacuationError(400, "include_powered_off must be a boolean");
  if (body.allow_cold_copy !== undefined && typeof body.allow_cold_copy !== "boolean") throw new EvacuationError(400, "allow_cold_copy must be a boolean");
  if (body.auto_resume !== undefined && typeof body.auto_resume !== "boolean") throw new EvacuationError(400, "auto_resume must be a boolean");
  if (body.strategy !== undefined && body.strategy !== "explicit_relocate" && body.strategy !== "vcenter_drs") throw new EvacuationError(400, "strategy must be explicit_relocate or vcenter_drs");
  return {
    source_kind: kind,
    source_id: sourceId,
    target_kind: tk as EvacuationTargetKind,
    ...(tk !== "auto" ? { target_id: targetId } : {}),
    max_concurrent: optInt(body.max_concurrent, "max_concurrent", 1, 16),
    bandwidth_limit_mbps: optInt(body.bandwidth_limit_mbps, "bandwidth_limit_mbps", 1, 100000),
    include_powered_off: body.include_powered_off as boolean | undefined,
    strategy: body.strategy as "explicit_relocate" | "vcenter_drs" | undefined,
    allow_cold_copy: body.allow_cold_copy as boolean | undefined,
    auto_resume: body.auto_resume as boolean | undefined,
  };
}

function requestFromToolArgs(toolName: string, args: Record<string, unknown>): EvacuationRequest {
  const host = toolName === "opensphere_evacuate_host";
  const targetId = host ? args.target_host_id : args.target_datastore_id;
  return parseEvacuationRequest({
    source_kind: host ? "host" : "datastore",
    source_id: host ? args.host_id : args.datastore_id,
    target_kind: targetId ? (host ? "host" : "datastore") : "auto",
    target_id: targetId,
    max_concurrent: args.max_concurrent,
    bandwidth_limit_mbps: args.bandwidth_limit_mbps,
    include_powered_off: args.include_powered_off,
    strategy: args.strategy,
    allow_cold_copy: args.allow_cold_copy,
    auto_resume: args.auto_resume,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------------------------------

const THROTTLE_PROPS = {
  max_concurrent: { type: "integer", minimum: 1, maximum: 16, description: `Moves in flight at once (default ${DEFAULT_MAX_CONCURRENT}).` },
  bandwidth_limit_mbps: { type: "integer", minimum: 1, maximum: 100000, description: "Per-move transfer cap in Mbit/s (default unlimited)." },
  plan_id: { ...SAFE_ID_PROP, description: "Resume this failed, interrupted or cancelled evacuation instead of planning a new one." },
  dry_run: DRY_RUN_PROP,
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_evacuate_host",
    title: "Evacuate host (enter maintenance and drain)",
    description:
      "1-click maintenance for opensphere-hostd, kvm-ssh, Hyper-V, Proxmox VE (remote_migrate between enrolled endpoints), simulator and non-DRS vCenter hosts: puts the host in maintenance mode, then live-migrates every running VM to other hosts in its cluster, placed on live CPU/memory pressure with anti-affinity and RAM checks, max_concurrent at a time with an optional bandwidth cap. Each VM is a tracked step; a failed move leaves the host in maintenance with the failed VMs listed, and plan_id resumes it. Use dry_run=true to preview the placement.",
    minRole: "Administrator",
    mutating: true,
    destructive: false,
    openWorld: true,
    tags: ["host", "maintenance", "evacuation", "migration", "drs"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: {
        host_id: { ...SAFE_ID_PROP, description: "Host to evacuate." },
        target_host_id: { ...SAFE_ID_PROP, description: "Send every VM to this host instead of letting the planner choose per VM." },
        include_powered_off: { type: "boolean", description: "Also cold-migrate powered-off VMs (default false: they stay registered on the host)." },
        strategy: { type: "string", enum: ["explicit_relocate", "vcenter_drs"], description: "Use vcenter_drs to delegate fullyAutomated vCenter DRS clusters." },
        auto_resume: { type: "boolean", description: "Automatically resume this evacuation after a control-plane restart (default true)." },
        ...THROTTLE_PROPS,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_evacuate_datastore",
    title: "Evacuate datastore (bulk storage migration)",
    description:
      "Drain a datastore for SAN/NAS maintenance: moves every VM's disks (with the EFI NVRAM; on vCenter the whole VM home incl. vTPM) to a target datastore, or to the datastore with the most free space when none is given, through vCenter relocate or opensphere-hostd's NBD storage-copy migration, max_concurrent at a time. dry_run=true checks free space for the whole batch first.",
    minRole: "Administrator",
    mutating: true,
    destructive: false,
    openWorld: true,
    tags: ["storage", "datastore", "evacuation", "migration"],
    inputSchema: {
      type: "object",
      required: ["datastore_id"],
      properties: {
        datastore_id: { ...SAFE_ID_PROP, description: "Datastore to drain." },
        target_datastore_id: { ...SAFE_ID_PROP, description: "Move everything here (default: per VM, the reachable datastore with the most free space)." },
        include_powered_off: { type: "boolean", description: "Also move powered-off VMs (default true)." },
        allow_cold_copy: { type: "boolean", description: "Allow cold disk copy for powered-off hostd VMs (default false)." },
        auto_resume: { type: "boolean", description: "Automatically resume this evacuation after a control-plane restart (default true)." },
        ...THROTTLE_PROPS,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_evacuation_status",
    title: "Evacuation status",
    description: "Progress of host and datastore evacuations: per-VM step status, failures and whether a plan can be resumed. Without plan_id, lists recent evacuations and the OpenDRS loop's state.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: false,
    tags: ["evacuation", "maintenance", "drs", "read"],
    inputSchema: {
      type: "object",
      properties: {
        plan_id: { ...SAFE_ID_PROP, description: "One evacuation." },
        source_id: { ...SAFE_ID_PROP, description: "Only evacuations of this host or datastore." },
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Most recent N (default 10)." },
      },
      additionalProperties: false,
    },
  },
];

function resumeDryRun(ctx: ParityServerContext, toolName: string, args: Record<string, unknown>): DryRunEnvelope {
  const planId = String(args.plan_id);
  const view = getEvacuationView(ctx, planId);
  const errors: string[] = [];
  const kind = toolName === "opensphere_evacuate_host" ? "host" : "datastore";
  const source = kind === "host" ? args.host_id : args.datastore_id;
  if (!view) errors.push(`Evacuation ${planId} not found`);
  else {
    if (view.source_kind !== kind || view.source_id !== source) errors.push(`Evacuation ${planId} is for ${view.source_kind} ${view.source_id}`);
    if (!view.resumable) errors.push(`Evacuation ${planId} is ${view.status}${view.active ? " (running)" : ""}; nothing to resume`);
  }
  const retry = view?.steps.filter((s) => s.status === "failed" || s.status === "pending" || (s.status === "skipped" && s.error === CANCELLED_REASON)) ?? [];
  return { valid: errors.length === 0, errors, warnings: [], plan: { resume: true, plan_id: planId, would_retry: retry.map((s) => ({ vm_id: s.vm_id, to_ref: s.to_ref, last_error: s.error })) } };
}

export const evacuationMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(toolName, args, ctx) {
    if (toolName !== "opensphere_evacuate_host" && toolName !== "opensphere_evacuate_datastore") return undefined;
    if (args.plan_id) return resumeDryRun(ctx, toolName, args);
    let req: EvacuationRequest;
    try {
      req = requestFromToolArgs(toolName, args);
    } catch (err) {
      return { valid: false, errors: [sanitizeParityError(err)], warnings: [], plan: {} };
    }
    const { draft, errors, warnings } = planEvacuation(ctx, req);
    const running = activePlanFor(ctx.db, req.source_kind, req.source_id);
    if (running) errors.push(`Evacuation ${running} of ${req.source_id} is already running`);
    if (req.source_kind === "host") warnings.push("Executing puts the host in maintenance mode first; it stays there if a move fails");
    return { valid: errors.length === 0, errors, warnings, plan: { ...draft } };
  },
  execute(toolName, args, ctx, principal) {
    const actor = `agent:${principal.username}`;
    if (toolName === "opensphere_evacuation_status") {
      if (args.plan_id) {
        const view = getEvacuationView(ctx, String(args.plan_id));
        if (!view) throw new Error(`Evacuation ${String(args.plan_id)} not found`);
        return { plan: view };
      }
      return {
        items: listEvacuations(ctx, { sourceId: args.source_id ? String(args.source_id) : undefined, limit: typeof args.limit === "number" ? args.limit : 10 }),
        drs: getOpenDrsLoop(ctx.db)?.status() ?? { enabled: false },
      };
    }
    if (toolName !== "opensphere_evacuate_host" && toolName !== "opensphere_evacuate_datastore") return undefined;
    let started: { plan: EvacuationPlanView; task_id: string };
    if (args.plan_id) {
      const planId = String(args.plan_id);
      const existing = planRow(ctx.db, planId);
      const kind = toolName === "opensphere_evacuate_host" ? "host" : "datastore";
      const source = kind === "host" ? args.host_id : args.datastore_id;
      if (existing && (existing.source_kind !== kind || existing.source_id !== source)) throw new Error(`Evacuation ${planId} is for ${existing.source_kind} ${existing.source_id}`);
      started = resumeEvacuation(ctx, planId, actor);
    } else {
      started = startEvacuation(ctx, requestFromToolArgs(toolName, args), actor);
    }
    // MCP/A2A answer after the work: the task was recorded synchronously above, so callToolAndWait also sees it.
    return ctx.fleet.waitForTask(started.task_id).then(() => ({ plan: getEvacuationView(ctx, started.plan.id), task_id: started.task_id }));
  },
};

// ---------------------------------------------------------------------------------------------------------------
// REST: /api/v1/evacuations[...]
// ---------------------------------------------------------------------------------------------------------------

/** REST routes under /api/v1/evacuations/*. Returns true when it handled (and answered) the request. */
export const evacuationRestHandler: ParityRestHandler = async (ctx, http) => {
  const p = http.pathname;
  if (p !== "/api/v1/evacuations" && !p.startsWith("/api/v1/evacuations/")) return false;
  const m = http.method;
  const idAction = /^\/api\/v1\/evacuations\/([^/]+)(?:\/(resume|cancel))?$/.exec(p);
  const isPlan = p === "/api/v1/evacuations/plan";
  const isDrs = p === "/api/v1/evacuations/drs";
  const role = m === "GET" ? "ReadOnly" : isPlan ? "Operator" : "Administrator";
  if (p !== "/api/v1/evacuations" && !isPlan && !isDrs && !idAction) return false;
  const principal = http.requireAuth(role);
  if (!principal) return true;
  try {
    if (p === "/api/v1/evacuations" && m === "GET") {
      const limit = Number(http.url.searchParams.get("limit") ?? 20);
      const sourceId = http.url.searchParams.get("source_id") ?? undefined;
      if (sourceId !== undefined && !SAFE_ID_RE.test(sourceId)) throw new EvacuationError(400, "Invalid source_id");
      http.sendJson(200, { items: listEvacuations(ctx, { sourceId, limit: Number.isFinite(limit) ? limit : 20 }) });
    } else if (p === "/api/v1/evacuations" && m === "POST") {
      const req = parseEvacuationRequest(await http.readJsonBody());
      http.replyIdem(202, startEvacuation(ctx, req, principal.username));
    } else if (isPlan && m === "POST") {
      const req = parseEvacuationRequest(await http.readJsonBody());
      const { draft, errors, warnings } = planEvacuation(ctx, req);
      const running = activePlanFor(ctx.db, req.source_kind, req.source_id);
      if (running) errors.push(`Evacuation ${running} of ${req.source_id} is already running`);
      http.sendJson(200, { dry_run: true, valid: errors.length === 0, errors, warnings, plan: draft });
    } else if (isDrs && m === "GET") {
      http.sendJson(200, getOpenDrsLoop(ctx.db)?.status() ?? { enabled: false });
    } else if (idAction && !isPlan && !isDrs) {
      const id = decodeURIComponent(idAction[1]!);
      if (!SAFE_ID_RE.test(id)) throw new EvacuationError(400, "Invalid evacuation id");
      if (!idAction[2] && m === "GET") {
        const view = getEvacuationView(ctx, id);
        if (!view) throw new EvacuationError(404, `Evacuation ${id} not found`);
        http.sendJson(200, view);
      } else if (idAction[2] === "resume" && m === "POST") http.replyIdem(202, resumeEvacuation(ctx, id, principal.username));
      else if (idAction[2] === "cancel" && m === "POST") http.sendJson(200, cancelEvacuation(ctx, id, principal.username));
      else return false;
    } else return false;
  } catch (err) {
    const status = err instanceof EvacuationError ? err.status : 400;
    const title = status === 404 ? "Not found" : status === 409 ? "Conflict" : status === 422 ? "Unprocessable plan" : "Bad request";
    http.sendProblem(status, title, sanitizeParityError(err), "evacuation_error");
  }
  return true;
};
