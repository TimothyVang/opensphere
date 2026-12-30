/**
 * Live OpenDRS: a background loop that balances clusters on measured CPU/memory pressure and honours `clusters.drs_mode`
 * (manual / partiallyAutomated = recommendations only, fullyAutomated = apply, anything else = off; clusters with
 * vCenter hosts are left to vCenter DRS).
 *
 * Damping against migration ping-pong ("ProxLB storms"):
 * - host loads are smoothed with an EWMA (`smoothing_alpha`) so one telemetry spike does not trigger moves;
 * - nothing happens below `min_imbalance_pct` (spread between the busiest and least busy host), and the imbalance has to
 *   be seen on `stable_ticks` consecutive ticks; after a move the streak starts again;
 * - a move must cut the spread by at least `min_improvement_pct`, and must not make the target busier than the source
 *   it relieves (otherwise the next tick would just move it back);
 * - a VM moved by anyone (DRS, an operator, an evacuation) is not touched again for `vm_cooldown_sec`;
 * - at most `max_moves_per_interval` moves per cluster per tick.
 *
 * Off unless OPENSPHERE_DRS_LOOP=1 (see `startOpenDrsLoop`): cluster rows default to fullyAutomated, and an operator has
 * to opt in before OpenSphere starts live-migrating VMs on its own.
 */
import type { DatabaseSync } from "node:sqlite";
import type { FleetEngine } from "./engine.js";
import type { SsoService } from "../sso/oidc.js";
import { antiAffinityGroups, computeLiveHostLoads, positiveAffinityGroups, toLoadVm, vmLoadOn, type HostLiveLoad } from "./scheduler.js";
import { claimVmMove, vmMoveInFlight } from "./vm-move-claims.js";
import { MetricsTsdb } from "../observability/tsdb.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type DryRunEnvelope, type ParityMcpModule, type ParityRestHandler } from "./parity-context.js";

export interface DrsDampingConfig {
  min_imbalance_pct: number;
  min_improvement_pct: number;
  /** false reproduces the undamped legacy behaviour (any imbalance -> move); only for comparison tests. */
  require_improvement: boolean;
  vm_cooldown_sec: number;
  max_moves_per_interval: number;
  stable_ticks: number;
  /** EWMA weight of the newest sample (1 = no smoothing). */
  smoothing_alpha: number;
}

export const DEFAULT_DRS_DAMPING: DrsDampingConfig = {
  min_imbalance_pct: 15,
  min_improvement_pct: 5,
  require_improvement: true,
  vm_cooldown_sec: 1800,
  max_moves_per_interval: 2,
  stable_ticks: 2,
  smoothing_alpha: 0.5,
};

export type DrsLoopMode = "manual" | "partiallyAutomated" | "fullyAutomated" | "vcenter" | "off";

export interface DrsLoopRecommendation {
  cluster_id: string;
  vm_id: string;
  vm_name: string;
  from_host_id: string;
  from_host_name: string;
  to_host_id: string;
  to_host_name: string;
  reason: string;
  spread_before: number;
  spread_after: number;
  applied: boolean;
  error: string | null;
  /** Epoch ms (loop clock). */
  at: number;
}

export interface DrsClusterTick {
  cluster_id: string;
  cluster_name: string;
  mode: DrsLoopMode;
  spread: number | null;
  streak: number;
  note: string | null;
  host_loads: Array<{ host_id: string; host_name: string; load_score: number; smoothed: number; basis: HostLiveLoad["basis"] }>;
  recommendations: DrsLoopRecommendation[];
}

export interface DrsTickReport {
  at: string;
  clusters: DrsClusterTick[];
}

export interface DrsLoopDeps {
  db: DatabaseSync;
  fleet: FleetEngine;
  sso: SsoService;
  isLeader?: () => boolean;
}

const loops = new WeakMap<DatabaseSync, OpenDrsLoop>();

/** The loop serving this database, if the server created one. */
export function getOpenDrsLoop(db: DatabaseSync): OpenDrsLoop | null {
  return loops.get(db) ?? null;
}

const r2 = (n: number) => Number(n.toFixed(2));

interface HostState {
  load: HostLiveLoad;
  cpu: number;
  mem: number;
  allocMem: number;
  vmIds: Set<string>;
}

function modeOf(raw: unknown): DrsLoopMode {
  const s = String(raw ?? "");
  return s === "manual" || s === "partiallyAutomated" || s === "fullyAutomated" ? s : "off";
}

export class OpenDrsLoop {
  readonly config: DrsDampingConfig;
  private readonly smoothed = new Map<string, { cpu: number; mem: number }>();
  private readonly streaks = new Map<string, number>();
  private readonly lastMoved = new Map<string, number>();
  private readonly history: DrsLoopRecommendation[] = [];
  private last: DrsTickReport | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private intervalMs: number | null = null;
  private ticking = false;

  constructor(
    private readonly deps: DrsLoopDeps,
    config: Partial<DrsDampingConfig> = {},
    private readonly now: () => number = Date.now,
  ) {
    this.config = { ...DEFAULT_DRS_DAMPING, ...config };
    loops.set(deps.db, this);
    this.loadPersistedState();
  }

  private loadPersistedState(): void {
    try {
      const rows = this.deps.db.prepare("SELECT cluster_id, smoothed_json, streaks_json, cooldowns_json FROM drs_runtime_state").all() as Array<Record<string, unknown>>;
      for (const r of rows) {
        const sm = JSON.parse(String(r.smoothed_json ?? "{}")) as Record<string, { cpu: number; mem: number }>;
        for (const [k, v] of Object.entries(sm)) this.smoothed.set(k, v);
        const st = JSON.parse(String(r.streaks_json ?? "{}")) as Record<string, number>;
        for (const [k, v] of Object.entries(st)) this.streaks.set(k, Number(v));
        const cd = JSON.parse(String(r.cooldowns_json ?? "{}")) as Record<string, number>;
        for (const [k, v] of Object.entries(cd)) this.lastMoved.set(k, Number(v));
      }
    } catch { /* pre-M0003 */ }
  }

  private persistClusterState(clusterId: string, hostIds: string[], report?: Record<string, unknown>): void {
    try {
      const sm: Record<string, { cpu: number; mem: number }> = {};
      for (const hid of hostIds) {
        const v = this.smoothed.get(hid);
        if (v) sm[hid] = v;
      }
      const st: Record<string, number> = { [clusterId]: this.streaks.get(clusterId) ?? 0 };
      const cd: Record<string, number> = {};
      for (const [vid, ts] of this.lastMoved) cd[vid] = ts;
      this.deps.db
        .prepare(
          `INSERT INTO drs_runtime_state (cluster_id, smoothed_json, streaks_json, cooldowns_json, last_tick_json, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(cluster_id) DO UPDATE SET smoothed_json = excluded.smoothed_json, streaks_json = excluded.streaks_json, cooldowns_json = excluded.cooldowns_json, last_tick_json = excluded.last_tick_json, updated_at = excluded.updated_at`,
        )
        .run(clusterId, JSON.stringify(sm), JSON.stringify(st), JSON.stringify(cd), report ? JSON.stringify(report) : null, new Date(this.now()).toISOString());
    } catch { /* pre-M0003 */ }
  }

  private clusterConfig(clusterId: string): DrsDampingConfig {
    try {
      const row = this.deps.db.prepare("SELECT * FROM drs_cluster_policies WHERE cluster_id = ?").get(clusterId) as Record<string, unknown> | undefined;
      if (row) {
        return {
          ...this.config,
          min_imbalance_pct: Number(row.min_imbalance_pct ?? this.config.min_imbalance_pct),
          min_improvement_pct: Number(row.min_improvement_pct ?? this.config.min_improvement_pct),
          vm_cooldown_sec: Number(row.vm_cooldown_sec ?? this.config.vm_cooldown_sec),
          max_moves_per_interval: Number(row.max_moves_per_interval ?? this.config.max_moves_per_interval),
          stable_ticks: Number(row.stable_ticks ?? this.config.stable_ticks),
          smoothing_alpha: Number(row.smoothing_alpha ?? this.config.smoothing_alpha),
        };
      }
    } catch { /* pre-M0003 */ }
    return this.config;
  }

  start(intervalMs: number): void {
    this.stop();
    this.intervalMs = intervalMs;
    this.timer = setInterval(() => {
      if (this.deps.isLeader && !this.deps.isLeader()) return;
      void this.tick().catch((err) => console.error(`[opendrs] ${err instanceof Error ? err.message : String(err)}`));
    }, intervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  status() {
    return {
      enabled: this.timer !== null,
      interval_sec: this.intervalMs === null ? null : Math.round(this.intervalMs / 1000),
      config: this.config,
      last_tick: this.last,
      moves_applied: this.history.filter((h) => h.applied).length,
      history: this.history.slice(),
    };
  }

  private inCooldown(vmId: string, cooldownSec = this.config.vm_cooldown_sec): boolean {
    const ms = cooldownSec * 1000;
    if (ms <= 0) return false;
    const t = this.now();
    const mine = this.lastMoved.get(vmId);
    if (mine !== undefined && t - mine < ms) return true;
    // Moves by anyone else (operators, evacuations, a previous process) count too.
    const row = this.deps.db
      .prepare("SELECT started_at FROM tasks WHERE target_id = ? AND action IN ('vm.migrate', 'vm.evacuate') AND status = 'success' ORDER BY started_at DESC LIMIT 1")
      .get(vmId) as { started_at?: string } | undefined;
    const at = row?.started_at ? Date.parse(row.started_at) : NaN;
    return Number.isFinite(at) && t - at < ms;
  }

  /**
   * Apply recommendations one after another. Later ones assume the earlier ones happened, so the first move that fails
   * or no longer holds ends the pass.
   */
  private async applyInOrder(clusterId: string, recs: DrsLoopRecommendation[], state: Map<string, HostState>): Promise<void> {
    const [rec, ...rest] = recs;
    if (!rec) return;
    const db = this.deps.db;
    const skipRest = () => {
      for (const r of rest) r.error = "not applied: an earlier move in this pass did not happen";
    };
    // The cluster may have changed while earlier moves ran (an evacuation started, a host entered maintenance, an
    // operator moved the VM): re-check right before migrating, and never race another mover for the same VM.
    const stale = this.staleReason(rec);
    const release = stale ? null : claimVmMove(db, rec.vm_id, "opendrs");
    if (!release) {
      rec.error = `not applied: ${stale ?? `VM is being moved by ${vmMoveInFlight(db, rec.vm_id)?.owner ?? "another operation"}`}`;
      return skipRest();
    }
    try {
      await this.deps.fleet.migrateVmAsync(rec.vm_id, rec.to_host_id, "opendrs:auto");
      rec.applied = true;
      this.lastMoved.set(rec.vm_id, this.now());
      // Carry the projection into the smoothed state, so the lagging average does not see the old placement.
      const s = state.get(rec.from_host_id)!, t = state.get(rec.to_host_id)!;
      this.smoothed.set(rec.from_host_id, { cpu: s.cpu, mem: s.mem });
      this.smoothed.set(rec.to_host_id, { cpu: t.cpu, mem: t.mem });
      this.deps.sso.recordAudit("opendrs:auto", "drs.auto_migrate", rec.vm_id, "success", { cluster_id: clusterId, from_host: rec.from_host_id, to_host: rec.to_host_id, reason: rec.reason });
    } catch (err) {
      rec.error = (err instanceof Error ? err.message : String(err)).slice(0, 500);
      this.deps.sso.recordAudit("opendrs:auto", "drs.auto_migrate", rec.vm_id, "error", { cluster_id: clusterId, error: rec.error });
      return skipRest();
    } finally {
      release();
    }
    return this.applyInOrder(clusterId, rest, state);
  }

  /** Why a recommendation computed earlier in this tick must not be applied now, or null when it still holds. */
  private staleReason(rec: DrsLoopRecommendation): string | null {
    const db = this.deps.db;
    const vm = db.prepare("SELECT host_id FROM vms WHERE id = ?").get(rec.vm_id) as { host_id?: string } | undefined;
    if (!vm) return "VM no longer exists";
    if (String(vm.host_id) !== rec.from_host_id) return "VM is no longer on the source host";
    const busy = new Set((db.prepare("SELECT source_id FROM evacuation_plans WHERE status = 'running'").all() as Array<{ source_id: string }>).map((r) => r.source_id));
    for (const id of [rec.from_host_id, rec.to_host_id]) {
      if (busy.has(id)) return `host ${id} is under evacuation`;
      const h = db.prepare("SELECT status, maintenance_mode FROM hosts WHERE id = ?").get(id) as { status?: string; maintenance_mode?: number } | undefined;
      if (!h || h.status !== "connected" || Number(h.maintenance_mode) === 1) return `host ${id} is no longer available (maintenance or disconnected)`;
    }
    return null;
  }

  /** One balancing pass over every cluster. Overlapping calls return the previous report. */
  async tick(): Promise<DrsTickReport> {
    if (this.ticking) return this.last ?? { at: new Date(this.now()).toISOString(), clusters: [] };
    this.ticking = true;
    try {
      const db = this.deps.db;
      const clusters = db.prepare("SELECT id, name, drs_mode FROM clusters ORDER BY id").all() as Array<{ id: string; name: string; drs_mode: string }>;
      const busy = new Set((db.prepare("SELECT source_id FROM evacuation_plans WHERE status = 'running'").all() as Array<{ source_id: string }>).map((r) => r.source_id));
      const report: DrsTickReport = { at: new Date(this.now()).toISOString(), clusters: [] };
      for (const c of clusters) report.clusters.push(await this.tickCluster(c, busy));
      this.last = report;
      return report;
    } finally {
      this.ticking = false;
    }
  }

  private async tickCluster(c: { id: string; name: string; drs_mode: string }, busy: Set<string>): Promise<DrsClusterTick> {
    const db = this.deps.db;
    const out: DrsClusterTick = { cluster_id: c.id, cluster_name: c.name, mode: modeOf(c.drs_mode), spread: null, streak: this.streaks.get(c.id) ?? 0, note: null, host_loads: [], recommendations: [] };
    const all = db.prepare("SELECT id, name, driver, cpu_cores, memory_mb FROM hosts WHERE cluster_id = ? AND status = 'connected' AND maintenance_mode = 0 ORDER BY id").all(c.id) as Array<{ id: string; name: string; driver: string; cpu_cores: number; memory_mb: number }>;
    if (all.some((h) => h.driver === "esxi-bridge")) {
      out.mode = "vcenter";
      out.note = "vCenter runs DRS for its hosts";
      return out;
    }
    if (out.mode === "off") {
      out.note = `DRS is off for this cluster (drs_mode=${c.drs_mode})`;
      return out;
    }
    const notes: string[] = [];
    const evac = all.filter((h) => busy.has(h.id));
    if (evac.length) notes.push(`host(s) under evacuation left alone: ${evac.map((h) => h.name).join(", ")}`);
    const hosts = all.filter((h) => !busy.has(h.id));
    if (hosts.length < 2) {
      this.streaks.set(c.id, 0);
      out.streak = 0;
      out.note = [...notes, "fewer than two hosts to balance"].join("; ");
      return out;
    }

    const tsdb = new MetricsTsdb(db);
    const loads = computeLiveHostLoads(db, hosts.map((h) => h.id), (id) => {
      const base = this.deps.fleet.telemetrySourceForHost(id);
      if (base !== "unavailable") return base;
      const latest = tsdb.latest("host", id);
      return latest && latest.source !== "simulator" && latest.source !== "unavailable" ? "live" : "unavailable";
    });
    const effectiveCfg = this.clusterConfig(c.id);
    const state = new Map<string, HostState>();
    const allVms = db
      .prepare(`SELECT id, name, host_id, vcpus, memory_mb, cpu_usage_pct, memory_usage_pct, power_state, is_template FROM vms WHERE host_id IN (${hosts.map(() => "?").join(",")})`)
      .all(...hosts.map((h) => h.id))
      .map((r) => ({ ...toLoadVm(r), name: String(r.name), host_id: String(r.host_id), power_state: String(r.power_state), is_template: Number(r.is_template ?? 0) }));
    for (const l of loads) {
      const prev = this.smoothed.get(l.host_id);
      const a = effectiveCfg.smoothing_alpha;
      const s = prev ? { cpu: a * l.cpu_pct + (1 - a) * prev.cpu, mem: a * l.mem_pct + (1 - a) * prev.mem } : { cpu: l.cpu_pct, mem: l.mem_pct };
      this.smoothed.set(l.host_id, s);
      const mine = allVms.filter((v) => v.host_id === l.host_id);
      state.set(l.host_id, { load: l, cpu: s.cpu, mem: s.mem, allocMem: mine.reduce((x, v) => x + Number(v.memory_mb), 0), vmIds: new Set(mine.map((v) => v.id)) });
    }
    const score = (h: { cpu: number; mem: number }) => Math.max(h.cpu, h.mem);
    const spreadOf = (vals: number[]) => Math.max(...vals) - Math.min(...vals);
    let spread = spreadOf([...state.values()].map(score));
    out.spread = r2(spread);
    out.host_loads = [...state.values()].map((h) => ({ host_id: h.load.host_id, host_name: h.load.host_name, load_score: h.load.load_score, smoothed: r2(score(h)), basis: h.load.basis }));
    if (spread < effectiveCfg.min_imbalance_pct) {
      this.streaks.set(c.id, 0);
      out.streak = 0;
      out.note = [...notes, `balanced: spread ${r2(spread)}% is under ${effectiveCfg.min_imbalance_pct}%`].join("; ");
      this.persistClusterState(c.id, hosts.map((h) => h.id), out as unknown as Record<string, unknown>);
      return out;
    }
    const streak = (this.streaks.get(c.id) ?? 0) + 1;
    this.streaks.set(c.id, streak);
    out.streak = streak;
    if (streak < effectiveCfg.stable_ticks) {
      out.note = [...notes, `imbalance ${r2(spread)}% seen on ${streak} tick(s); waiting until it is stable for ${effectiveCfg.stable_ticks}`].join("; ");
      this.persistClusterState(c.id, hosts.map((h) => h.id), out as unknown as Record<string, unknown>);
      return out;
    }

    const groups = antiAffinityGroups(db, c.id);
    const posGroups = positiveAffinityGroups(db, c.id);
    const where = new Map(allVms.map((v) => [v.id, v.host_id]));
    const picked = new Set<string>();
    const recs: DrsLoopRecommendation[] = [];
    for (let k = 0; k < effectiveCfg.max_moves_per_interval; k++) {
      const ranked = [...state.values()].sort((x, y) => score(y) - score(x));
      const src = ranked[0]!;
      let best: { vm: (typeof allVms)[number]; to: HostState; newSrc: { cpu: number; mem: number }; newDst: { cpu: number; mem: number }; spread: number } | null = null;
      for (const vm of allVms) {
        if (where.get(vm.id) !== src.load.host_id || vm.power_state !== "poweredOn" || Number(vm.is_template) === 1 || picked.has(vm.id)) continue;
        if (this.inCooldown(vm.id, effectiveCfg.vm_cooldown_sec) || this.deps.fleet.vmGuardReason(vm.id, "migrate")) continue;
        // Positive affinity: never split a VM away from co-located affinity peers on src
        const coPeers = new Set(posGroups.filter((g) => g.includes(vm.id)).flat().filter((id) => id !== vm.id));
        if ([...src.vmIds].some((id) => coPeers.has(id))) continue;
        const partners = new Set(groups.filter((g) => g.includes(vm.id)).flat().filter((id) => id !== vm.id));
        const dS = vmLoadOn(vm, src.load, src.load.basis);
        const newSrc = { cpu: src.cpu - dS.cpu_pct, mem: src.mem - dS.mem_pct };
        for (const to of state.values()) {
          if (to === src || to.load.driver !== src.load.driver) continue;
          if (to.allocMem + Number(vm.memory_mb) > to.load.memory_mb) continue;
          if ([...to.vmIds].some((id) => partners.has(id))) continue;
          const dT = vmLoadOn(vm, to.load, to.load.basis);
          const newDst = { cpu: to.cpu + dT.cpu_pct, mem: to.mem + dT.mem_pct };
          const after = spreadOf([...state.values()].map((h) => (h === src ? score(newSrc) : h === to ? score(newDst) : score(h))));
          if (effectiveCfg.require_improvement) {
            if (after > spread - effectiveCfg.min_improvement_pct) continue;
            if (score(newDst) > score(newSrc)) continue;
          }
          if (!best || after < best.spread - 1e-9) best = { vm, to, newSrc, newDst, spread: after };
        }
      }
      if (!best) break;
      recs.push({
        cluster_id: c.id,
        vm_id: best.vm.id,
        vm_name: best.vm.name,
        from_host_id: src.load.host_id,
        from_host_name: src.load.host_name,
        to_host_id: best.to.load.host_id,
        to_host_name: best.to.load.host_name,
        reason: `Live load ${r2(score(src))}% vs ${r2(score(best.to))}%: spread ${r2(spread)}% -> ${r2(best.spread)}%`,
        spread_before: r2(spread),
        spread_after: r2(best.spread),
        applied: false,
        error: null,
        at: this.now(),
      });
      src.cpu = best.newSrc.cpu;
      src.mem = best.newSrc.mem;
      src.vmIds.delete(best.vm.id);
      src.allocMem -= Number(best.vm.memory_mb);
      best.to.cpu = best.newDst.cpu;
      best.to.mem = best.newDst.mem;
      best.to.vmIds.add(best.vm.id);
      best.to.allocMem += Number(best.vm.memory_mb);
      where.set(best.vm.id, best.to.load.host_id);
      picked.add(best.vm.id);
      spread = best.spread;
      if (effectiveCfg.require_improvement && spread < effectiveCfg.min_imbalance_pct) break;
    }

    if (out.mode === "fullyAutomated") {
      // One migration at a time on purpose: DRS must never cause a migration storm.
      await this.applyInOrder(c.id, recs, state);
      if (recs.some((r) => r.applied)) this.streaks.set(c.id, 0);
    } else if (recs.length) {
      notes.push(`recommendations only (drs_mode=${out.mode})`);
    }
    if (!recs.length) notes.push(`imbalance ${r2(spread)}% but no move improves it by ${effectiveCfg.min_improvement_pct}% without overshooting (or candidates are cooling down)`);
    out.recommendations = recs;
    out.note = notes.join("; ") || null;
    this.history.push(...recs);
    if (this.history.length > 200) this.history.splice(0, this.history.length - 200);
    this.persistClusterState(c.id, hosts.map((h) => h.id), out as unknown as Record<string, unknown>);
    try {
      const ins = db.prepare("INSERT INTO drs_decision_history (cluster_id, recorded_at, action, vm_id, from_host_id, to_host_id, basis, imbalance_before, imbalance_after, detail_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
      for (const rec of recs) {
        ins.run(c.id, new Date(rec.at).toISOString(), rec.applied ? "applied" : "recommended", rec.vm_id, rec.from_host_id, rec.to_host_id, out.host_loads[0]?.basis ?? "live", rec.spread_before, rec.spread_after, JSON.stringify(rec));
      }
    } catch { /* pre-M0003 */ }
    return out;
  }
}

export function getClusterDrsPolicy(db: DatabaseSync, clusterId: string) {
  const row = db.prepare("SELECT * FROM drs_cluster_policies WHERE cluster_id = ?").get(clusterId) as Record<string, unknown> | undefined;
  if (row) return row;
  return { cluster_id: clusterId, mode: "recommend", interval_sec: 300, ...DEFAULT_DRS_DAMPING };
}

export function setClusterDrsPolicy(db: DatabaseSync, clusterId: string, patch: Record<string, unknown>) {
  const cur = getClusterDrsPolicy(db, clusterId) as Record<string, unknown>;
  const mode = typeof patch.mode === "string" && ["off", "recommend", "automated"].includes(patch.mode) ? patch.mode : String(cur.mode ?? "recommend");
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO drs_cluster_policies (cluster_id, mode, interval_sec, min_imbalance_pct, min_improvement_pct, vm_cooldown_sec, max_moves_per_interval, stable_ticks, smoothing_alpha, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(cluster_id) DO UPDATE SET mode = excluded.mode, interval_sec = excluded.interval_sec, min_imbalance_pct = excluded.min_imbalance_pct, min_improvement_pct = excluded.min_improvement_pct, vm_cooldown_sec = excluded.vm_cooldown_sec, max_moves_per_interval = excluded.max_moves_per_interval, stable_ticks = excluded.stable_ticks, smoothing_alpha = excluded.smoothing_alpha, updated_at = excluded.updated_at`,
  ).run(
    clusterId,
    mode,
    Number(patch.interval_sec ?? cur.interval_sec ?? 300),
    Number(patch.min_imbalance_pct ?? cur.min_imbalance_pct ?? 15),
    Number(patch.min_improvement_pct ?? cur.min_improvement_pct ?? 5),
    Number(patch.vm_cooldown_sec ?? cur.vm_cooldown_sec ?? 1800),
    Number(patch.max_moves_per_interval ?? cur.max_moves_per_interval ?? 2),
    Number(patch.stable_ticks ?? cur.stable_ticks ?? 2),
    Number(patch.smoothing_alpha ?? cur.smoothing_alpha ?? 0.5),
    now,
  );
  const mappedMode = mode === "automated" ? "fullyAutomated" : mode === "recommend" ? "partiallyAutomated" : "manual";
  db.prepare("UPDATE clusters SET drs_mode = ? WHERE id = ?").run(mappedMode, clusterId);
  const loop = loops.get(db);
  if (loop && mode === "automated") {
    loop.start(Math.max(10, Number(patch.interval_sec ?? cur.interval_sec ?? 300)) * 1000);
  }
  return getClusterDrsPolicy(db, clusterId);
}

const DRS_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_configure_drs",
    title: "Configure persistent OpenDRS cluster policy and trigger ticks",
    description: "Get/update per-cluster OpenDRS damping policy (off/recommend/automated, thresholds, cooldown, EWMA), trigger an evaluation tick, or inspect persisted decision history.",
    minRole: "Administrator",
    mutating: true,
    tags: ["drs", "cluster", "rebalance"],
    inputSchema: {
      type: "object",
      required: ["action", "cluster_id"],
      properties: {
        action: { type: "string", enum: ["get_policy", "set_policy", "tick", "history"] },
        cluster_id: SAFE_ID_PROP,
        mode: { type: "string", enum: ["off", "recommend", "automated"] },
        interval_sec: { type: "integer", minimum: 10, maximum: 86400 },
        min_imbalance_pct: { type: "number", minimum: 1, maximum: 100 },
        min_improvement_pct: { type: "number", minimum: 0.5, maximum: 100 },
        vm_cooldown_sec: { type: "integer", minimum: 0, maximum: 86400 },
        max_moves_per_interval: { type: "integer", minimum: 1, maximum: 16 },
        stable_ticks: { type: "integer", minimum: 1, maximum: 20 },
        smoothing_alpha: { type: "number", minimum: 0.05, maximum: 1 },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const drsEnterpriseMcpModule: ParityMcpModule = {
  tools: DRS_TOOLS,
  planDryRun(_tool, args): DryRunEnvelope {
    return { valid: true, errors: [], warnings: [], plan: { action: args.action, cluster_id: args.cluster_id } };
  },
  async execute(_tool, args, ctx) {
    const action = String(args.action);
    const cid = String(args.cluster_id);
    if (action === "get_policy") return getClusterDrsPolicy(ctx.db, cid);
    if (action === "set_policy") return setClusterDrsPolicy(ctx.db, cid, args);
    if (action === "tick") {
      const loop = loops.get(ctx.db);
      if (!loop) throw new Error("OpenDRS loop not initialized");
      return loop.tick();
    }
    if (action === "history") {
      return { items: ctx.db.prepare("SELECT * FROM drs_decision_history WHERE cluster_id = ? ORDER BY id DESC LIMIT 100").all(cid) };
    }
    throw new Error(`Unsupported DRS action: ${action}`);
  },
};

export const drsEnterpriseRestHandler: ParityRestHandler = async (ctx, http) => {
  const m = /^\/api\/v1\/clusters\/([^/]+)\/drs\/(policy|tick|history)$/.exec(http.pathname);
  if (!m) return false;
  const cid = decodeURIComponent(m[1]!);
  const sub = m[2]!;
  const principal = http.requireAuth(http.method === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  if (sub === "policy" && http.method === "GET") { http.sendJson(200, getClusterDrsPolicy(ctx.db, cid)); return true; }
  if (sub === "policy" && (http.method === "PATCH" || http.method === "PUT")) { http.sendJson(200, setClusterDrsPolicy(ctx.db, cid, await http.readJsonBody())); return true; }
  if (sub === "tick" && http.method === "POST") {
    const loop = loops.get(ctx.db);
    if (!loop) { http.sendJson(503, { error: "OpenDRS loop not active" }); return true; }
    http.sendJson(200, await loop.tick());
    return true;
  }
  if (sub === "history" && http.method === "GET") {
    http.sendJson(200, { items: ctx.db.prepare("SELECT * FROM drs_decision_history WHERE cluster_id = ? ORDER BY id DESC LIMIT 100").all(cid) });
    return true;
  }
  return false;
};

/** Env-driven config: OPENSPHERE_DRS_MIN_IMBALANCE_PCT, OPENSPHERE_DRS_VM_COOLDOWN_SEC, OPENSPHERE_DRS_MAX_MOVES. */
export function drsConfigFromEnv(env: NodeJS.ProcessEnv = process.env): Partial<DrsDampingConfig> {
  const num = (k: string, min: number, max: number) => {
    const v = Number(env[k]);
    return env[k] !== undefined && Number.isFinite(v) ? Math.max(min, Math.min(max, v)) : undefined;
  };
  const out: Partial<DrsDampingConfig> = {};
  const imb = num("OPENSPHERE_DRS_MIN_IMBALANCE_PCT", 1, 100);
  const cool = num("OPENSPHERE_DRS_VM_COOLDOWN_SEC", 0, 86400);
  const moves = num("OPENSPHERE_DRS_MAX_MOVES", 1, 16);
  if (imb !== undefined) out.min_imbalance_pct = imb;
  if (cool !== undefined) out.vm_cooldown_sec = cool;
  if (moves !== undefined) out.max_moves_per_interval = Math.round(moves);
  return out;
}

/**
 * Create the server's OpenDRS loop. It always exists (status, recommendations on demand) but only runs on a timer when
 * `enabled` and OPENSPHERE_DRS_LOOP=1; OPENSPHERE_DRS_INTERVAL_SEC sets the period (default 300 s, minimum 10 s).
 */
export function startOpenDrsLoop(deps: DrsLoopDeps, opts: { enabled: boolean }): OpenDrsLoop {
  const loop = new OpenDrsLoop(deps, drsConfigFromEnv());
  if (opts.enabled && process.env.OPENSPHERE_DRS_LOOP === "1") {
    loop.start(Math.max(10, Number(process.env.OPENSPHERE_DRS_INTERVAL_SEC || 300)) * 1000);
  }
  return loop;
}
