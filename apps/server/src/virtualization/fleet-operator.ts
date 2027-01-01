import { randomUUID } from "node:crypto";
import { DurableKvStore } from "../db/adapter.js";
import { parseGuestRef } from "../drivers/proxmox/client.js";
import type { HaLeaderElector } from "../supervisor/ha-leader.js";
import { sanitizeParityError, type ParityServerContext } from "./parity-context.js";
import type { FleetMission, FleetRequest, FleetStatus, FleetWorker } from "./fleet-contract.js";
import { NotSubmitted, OutcomeUnknown, planWorker, reservationKey, runWorkerStep } from "./fleet-steps.js";

/** Persisted per mission. The database row is the only copy: leadership can move between processes at any await. */
interface Job {
  mission: FleetMission;
  bindings: string[];
  /** Approval order. */
  order?: number;
  /** Workers whose current step has been handed to a driver. */
  submitted: number[];
}
interface Loaded {
  job: Job;
  /** The row as read, so a write cannot overwrite one it has not seen. */
  raw: string;
}
type Controls = Pick<FleetStatus, "paused" | "held_vm_ids">;

const MAX_ACTIVE = 16;
const HISTORY = 24;
const MAX_RUNNING = 4;
const JOBS = "fleet.missions";
const RETRY_MS = 1_000;
const operators = new WeakMap<ParityServerContext["db"], FleetOperator>();

export function prepareFleet(ctx: ParityServerContext, request: FleetRequest) {
  const bindings: string[] = [];
  const workers = request.vm_ids.map((vm_id): FleetWorker => {
    const { vm, host } = ctx.getVmAndHost(vm_id);
    const plan = planWorker(ctx, request, vm_id);
    bindings.push(plan.fingerprint);
    return { vm_id, name: String(vm.name), driver: host.driver, state: "pending", steps: plan.steps, evidence: [] };
  });
  return { workers, bindings };
}

function revalidate(ctx: ParityServerContext, job: Job, index: number) {
  const worker = job.mission.workers[index];
  const plan = planWorker(ctx, job.mission.request, worker.vm_id);
  if (plan.fingerprint !== job.bindings[index]) throw new Error(`Target ${worker.vm_id} changed. Review a new proposal.`);
}

function stopWaiting(mission: FleetMission, state: "cancelled" | "interrupted") {
  for (const worker of mission.workers) {
    if (worker.state === "pending" || worker.state === "queued") worker.state = state;
  }
}

/** A worker that may still have a hypervisor call in progress. */
function occupied(w: FleetWorker) {
  return w.state === "running" || w.state === "unknown";
}

function unfinished(m: FleetMission) {
  return m.state === "pending" || m.state === "active" || m.workers.some(occupied);
}

function readControls(ctx: ParityServerContext): Controls {
  return new DurableKvStore(ctx.db).get<Controls>("fleet", "controls") ?? { paused: false, held_vm_ids: [] };
}

export const HELD = "Target is held for manual control.";

/** Also true for another inventory record of a held guest. */
export function isHeld(ctx: ParityServerContext, vmIds: readonly string[]): boolean {
  const held = readControls(ctx).held_vm_ids;
  if (!held.length) return false;
  const keys = new Set(held.map(id => reservationKey(ctx, id)));
  return vmIds.some(id => keys.has(reservationKey(ctx, id)));
}

export function checkAgentWrite(ctx: ParityServerContext, vmIds: readonly string[]) {
  if (readControls(ctx).paused) throw new Error("Agent changes are paused in Mission Control.");
  if (isHeld(ctx, vmIds)) throw new Error(HELD);
}

/** The VMs a hygiene finding would change. Findings name a guest by inventory id, vCenter reference or Proxmox VMID. */
function findingTargets(ctx: ParityServerContext, findingId: string): string[] {
  const row = ctx.db.prepare("SELECT host_id, detail_json FROM hygiene_findings WHERE id = ?").get(findingId);
  if (!row) return [];
  const detail = JSON.parse(String(row.detail_json)) as { vm_id?: unknown; vm_ref?: unknown; pve_type?: unknown; vmid?: unknown };
  if (typeof detail.vm_id === "string") return [detail.vm_id];
  return ctx.db.prepare("SELECT id, external_id FROM vms WHERE host_id = ?").all(row.host_id ?? null).filter(vm => {
    if (detail.vm_ref !== undefined) return vm.external_id === detail.vm_ref;
    const guest = parseGuestRef(String(vm.external_id ?? ""));
    return guest !== null && guest.type === detail.pve_type && guest.vmid === Number(detail.vmid);
  }).map(vm => String(vm.id));
}

/** Every VM an agent tool call names, directly or through a schedule, finding, backup point or source-host name. */
export function agentTargetIds(ctx: ParityServerContext, args: Record<string, unknown>): string[] {
  const ids = [args.vm_id, args.target_id, ...(Array.isArray(args.vm_ids) ? args.vm_ids : [])];
  if (typeof args.task_id === "string") ids.push(ctx.db.prepare("SELECT target_id FROM scheduled_tasks WHERE id = ?").get(args.task_id)?.target_id);
  if (typeof args.finding_id === "string") ids.push(...findingTargets(ctx, args.finding_id));
  if (typeof args.point_id === "string") ids.push(ctx.db.prepare("SELECT vm_id FROM backup_chains WHERE id = ?").get(args.point_id)?.vm_id);
  if (typeof args.esxi_host_id === "string" && typeof args.vm_name === "string") {
    ids.push(...ctx.db.prepare("SELECT id FROM vms WHERE host_id = ? AND name = ?").all(args.esxi_host_id, args.vm_name).map(vm => vm.id));
  }
  return ids.filter((id): id is string => typeof id === "string" && id !== "");
}

export function fleetOperator(ctx: ParityServerContext) {
  const operator = operators.get(ctx.db);
  if (!operator?.available()) throw new Error("Mission Control is available on the active control-plane leader only.");
  return operator;
}

export function attachFleetOperator(ctx: ParityServerContext, leader: HaLeaderElector) {
  const inflight = new Map<string, Promise<void>>();
  leader.onGainLeadership(() => {
    const operator = new FleetOperator(ctx, leader, inflight);
    operators.set(ctx.db, operator);
  });
  leader.onLoseLeadership(() => operators.delete(ctx.db));
  return async () => {
    operators.delete(ctx.db);
    await Promise.allSettled(inflight.values());
  };
}

class FleetOperator {
  private readonly store: DurableKvStore;
  /** Identifies this term of leadership; renewals keep it, every other acquisition changes it. */
  private readonly acquired: string | undefined;
  private scheduled = false;
  private retry: NodeJS.Timeout | undefined;

  constructor(private readonly ctx: ParityServerContext, private readonly leader: HaLeaderElector, private readonly inflight: Map<string, Promise<void>>) {
    this.store = new DurableKvStore(ctx.db);
    this.acquired = leader.status()?.acquired_at;
    for (const loaded of this.load()) {
      const m = loaded.job.mission;
      if (m.state !== "active" && !m.workers.some(w => w.state === "running")) continue;
      // Approved work is never replayed. A call already handed to a driver may still be running, so its VM stays reserved.
      stopWaiting(m, "interrupted");
      m.workers.forEach((w, i) => {
        if (w.state !== "running") return;
        w.state = loaded.job.submitted.includes(i) ? "unknown" : "interrupted";
        if (w.state === "unknown") w.error = "The control plane changed while this call was running. Its outcome is unconfirmed.";
      });
      m.state = "interrupted";
      if (this.save(loaded)) ctx.sso.recordAudit("system", "fleet.interrupt", m.id, "error");
    }
  }

  available() {
    if (operators.get(this.ctx.db) !== this) return false;
    const lease = this.leader.status();
    return lease?.is_self === true && !lease.expired && lease.acquired_at === this.acquired;
  }

  private load(): Loaded[] {
    return this.ctx.db.prepare("SELECT value_json FROM durable_kv WHERE namespace = ? ORDER BY rowid DESC").all(JOBS).map(row => {
      const raw = String(row.value_json);
      return { raw, job: JSON.parse(raw) as Job };
    });
  }

  private find(id: unknown): Loaded | undefined {
    const row = this.ctx.db.prepare("SELECT value_json FROM durable_kv WHERE namespace = ? AND key = ?").get(JOBS, String(id));
    if (!row) return;
    const raw = String(row.value_json);
    return { raw, job: JSON.parse(raw) as Job };
  }

  /** Writes only over the row that was read and, unless settling a finished call, only while this term holds the lease. */
  private save(loaded: Loaded, settling = false): boolean {
    const next = JSON.stringify(loaded.job);
    const now = new Date().toISOString();
    const fence = settling ? "" : " AND EXISTS (SELECT 1 FROM control_plane_leases WHERE holder_id = ? AND acquired_at = ? AND expires_at > ?)";
    const saved = Number(this.ctx.db.prepare(`UPDATE durable_kv SET value_json = ?, updated_at = ? WHERE namespace = ? AND key = ? AND value_json = ?${fence}`)
      .run(next, now, JOBS, loaded.job.mission.id, loaded.raw, ...(settling ? [] : [this.leader.nodeId, this.acquired ?? "", now])).changes) === 1;
    if (saved) loaded.raw = next;
    return saved;
  }

  private loadCurrent(): Loaded[] {
    const now = Date.now();
    const all = this.load();
    for (const loaded of all) {
      const m = loaded.job.mission;
      if (m.state !== "pending" || Date.parse(m.expires_at) > now) continue;
      m.state = "expired";
      stopWaiting(m, "cancelled");
      this.save(loaded);
    }
    return all;
  }

  status(admin: boolean): FleetStatus {
    return {
      ...readControls(this.ctx),
      missions: this.loadCurrent().map(({ job: { mission: m } }) => {
        if (admin || m.request.action !== "guest") return m;
        const { action, vm_ids, concurrency, checkpoint } = m.request;
        return { ...m, request: { action, vm_ids, concurrency, checkpoint }, workers: m.workers.map(w => ({
          ...w, steps: w.steps.map(() => "Guest operation"), evidence: w.evidence.map(() => "Verified"), error: w.error && "Guest operation failed",
        })) };
      }),
    };
  }

  propose(request: FleetRequest, actor: string) {
    const jobs = this.loadCurrent();
    if (jobs.filter(({ job }) => unfinished(job.mission)).length >= MAX_ACTIVE) throw new Error("Mission queue full. Complete, cancel or resolve an outstanding mission.");
    const { workers, bindings } = prepareFleet(this.ctx, request);
    const now = Date.now();
    const mission: FleetMission = {
      id: `mission-${randomUUID()}`, request, actor, state: "pending", workers,
      created_at: new Date(now).toISOString(), expires_at: new Date(now + 15 * 60_000).toISOString(),
    };
    const job: Job = { mission, bindings, submitted: [] };
    this.store.set(JOBS, mission.id, job);
    const finished = jobs.filter(old => !unfinished(old.job.mission));
    for (const old of finished.slice(HISTORY)) this.store.delete(JOBS, old.job.mission.id);
    this.ctx.sso.recordAudit(actor, "fleet.propose", mission.id, "success", { action: request.action, vm_ids: request.vm_ids });
    return mission;
  }

  control(input: Record<string, unknown>, actor: string) {
    const { action, vm_id, mission_id } = input;
    const allowed = action === "approve" || action === "cancel" ? ["mission_id"]
      : action === "hold" || action === "release" ? ["vm_id"]
      : action === "resolve" ? ["mission_id", "vm_id"] : [];
    if (Object.keys(input).some(key => key !== "action" && !allowed.includes(key))) throw new Error("Unexpected control parameter");
    if (allowed.includes("vm_id") && (typeof vm_id !== "string" || !vm_id)) throw new Error("vm_id is required");
    let resource = "fleet";
    if (allowed.includes("mission_id")) {
      const all = this.loadCurrent();
      const loaded = all.find(({ job }) => job.mission.id === mission_id);
      if (!loaded) throw new Error("Unknown mission");
      const { job } = loaded;
      const m = job.mission;
      resource = m.id;
      if (action === "resolve") {
        const w = m.workers.find(v => v.vm_id === vm_id);
        if (w?.state !== "unknown") throw new Error("This VM has no unconfirmed outcome to resolve.");
        if (this.inflight.has(`${m.id}/${w.vm_id}`)) throw new Error("The driver call is still running. Wait for it to return.");
        w.state = "failed";
        w.error = `${w.error ?? "Outcome unconfirmed."} Reservation released by ${actor}.`;
      } else if (m.state !== "pending" && !(action === "cancel" && m.state === "active")) {
        throw new Error(`Mission already ${m.state}`);
      } else if (action === "approve") {
        m.workers.forEach((_, i) => revalidate(this.ctx, job, i));
        m.approved_by = actor;
        m.state = "active";
        for (const w of m.workers) w.state = "queued";
        job.order = Math.max(0, ...all.map(other => other.job.order ?? 0)) + 1;
      } else {
        m.state = "cancelled";
        stopWaiting(m, "cancelled");
      }
      if (!this.save(loaded)) throw new Error("The mission changed meanwhile. Reload and try again.");
    } else {
      const controls = readControls(this.ctx);
      if (action === "hold" || action === "release") {
        const id = String(vm_id);
        if (action === "hold") {
          this.ctx.getVmAndHost(id);
          if (!controls.held_vm_ids.includes(id)) controls.held_vm_ids.push(id);
        } else {
          const key = reservationKey(this.ctx, id);
          controls.held_vm_ids = controls.held_vm_ids.filter(held => reservationKey(this.ctx, held) !== key);
        }
        resource = id;
      } else if (action === "pause" || action === "resume") controls.paused = action === "pause";
      else throw new Error("Unknown mission control action");
      this.store.set("fleet", "controls", controls);
    }
    this.ctx.sso.recordAudit(actor, `fleet.${action}`, resource, "success", action === "resolve" ? { vm_id } : undefined);
    this.schedule();
  }

  private schedule() {
    if (this.scheduled) return;
    this.scheduled = true;
    setImmediate(() => {
      this.scheduled = false;
      if (!this.ctx.db.isOpen) return;
      if (this.available()) this.dispatch();
      // A lease that lapsed without a takeover is renewed in place, which announces nothing.
      else this.retryLater();
    });
  }

  private retryLater() {
    if (this.retry || operators.get(this.ctx.db) !== this) return;
    this.retry = setTimeout(() => {
      this.retry = undefined;
      this.schedule();
    }, RETRY_MS);
    this.retry.unref();
  }

  private dispatch() {
    const controls = readControls(this.ctx);
    const jobs = this.load();
    const reserved = new Set(controls.held_vm_ids.map(id => reservationKey(this.ctx, id)));
    let unconfirmed = false;
    for (const { job } of jobs) {
      for (const w of job.mission.workers) {
        if (!occupied(w)) continue;
        reserved.add(reservationKey(this.ctx, w.vm_id));
        unconfirmed ||= w.state === "unknown";
      }
    }
    const active = jobs.filter(({ job }) => job.mission.state === "active").sort((a, b) => a.job.order! - b.job.order!);
    for (const loaded of active) {
      const m = loaded.job.mission;
      let running = m.workers.filter(w => w.state === "running").length;
      for (const [index, w] of m.workers.entries()) {
        if (w.state !== "queued") continue;
        const key = reservationKey(this.ctx, w.vm_id);
        if (reserved.has(key)) continue;
        // Reserve even when this job is at capacity: later jobs must not overtake a queued VM.
        reserved.add(key);
        if (controls.paused || running >= m.request.concurrency! || this.inflight.size >= MAX_RUNNING) continue;
        w.state = "running";
        loaded.job.submitted = loaded.job.submitted.filter(i => i !== index);
        if (!this.save(loaded)) return this.retryLater();
        running++;
        const id = `${m.id}/${w.vm_id}`;
        this.inflight.set(id, this.runStep(loaded.job, index).finally(() => {
          this.inflight.delete(id);
          operators.get(this.ctx.db)?.schedule();
        }));
      }
    }
    // Another process may still confirm a call it started before this one took over.
    if (unconfirmed && active.length) this.retryLater();
  }

  /** Last check before a driver call. Leadership, pause, hold and mission state can all change during preflight. */
  private gate(missionId: string, index: number, submit: boolean) {
    const loaded = this.available() ? this.find(missionId) : undefined;
    const w = loaded?.job.mission.workers[index];
    if (!loaded || !w || w.state !== "running" || loaded.job.mission.state !== "active") throw new NotSubmitted();
    try {
      checkAgentWrite(this.ctx, [w.vm_id]);
    } catch {
      throw new NotSubmitted();
    }
    if (!submit) return;
    loaded.job.submitted.push(index);
    if (!this.save(loaded)) throw new NotSubmitted();
  }

  private async runStep(job: Job, index: number) {
    const m = job.mission;
    const { vm_id, evidence } = m.workers[index];
    const step = evidence.length;
    let result: string | undefined;
    let failure: unknown;
    try {
      revalidate(this.ctx, job, index);
      result = await runWorkerStep(this.ctx, m.request, vm_id, step, m.approved_by!, {
        check: () => this.gate(m.id, index, false),
        submit: () => this.gate(m.id, index, true),
      });
    } catch (err) {
      failure = err;
    }
    this.settle(m.id, index, result, failure);
  }

  /** Records what a finished call did. Runs after a leadership change too: only this process knows the outcome. */
  private settle(missionId: string, index: number, result: string | undefined, failure: unknown) {
    let loaded = this.find(missionId);
    for (; loaded; loaded = this.find(missionId)) {
      const { job } = loaded;
      const m = job.mission;
      const w = m.workers[index];
      if (!occupied(w)) return;
      const step = w.evidence.length;
      const stopped = m.state === "interrupted" ? "interrupted" : "cancelled";
      job.submitted = job.submitted.filter(i => i !== index);
      delete w.error;
      if (result !== undefined) {
        w.evidence.push(result);
        w.state = w.steps.length === w.evidence.length ? "verified" : m.state === "active" ? "queued" : stopped;
      } else if (failure instanceof NotSubmitted) {
        w.state = m.state === "active" ? "queued" : stopped;
      } else {
        w.state = failure instanceof OutcomeUnknown ? "unknown" : "failed";
        w.error = sanitizeParityError(failure).slice(0, 500);
        if (m.request.action === "guest" && m.state === "active") {
          m.state = "failed";
          stopWaiting(m, "cancelled");
        }
      }
      if (m.state === "active" && !m.workers.some(v => v.state === "running" || v.state === "queued")) {
        m.state = m.workers.every(v => v.state === "verified") ? "completed" : "failed";
      }
      if (!this.save(loaded, true)) continue;
      if (!(failure instanceof NotSubmitted)) {
        this.ctx.sso.recordAudit(m.approved_by!, "fleet.step", w.vm_id, w.error ? "error" : "success", { mission_id: m.id, action: m.request.action, step, outcome: w.state });
      }
      return;
    }
  }
}
