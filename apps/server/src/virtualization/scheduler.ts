/**
 * OpenDRS (Distributed Resource Scheduler) + OpenHA (High Availability Failover)
 * + Affinity/Anti-Affinity Rules + Resource Pools.
 * Included natively under MIT — no Enterprise Plus license paywall.
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { FleetEngine, VmRow } from "./engine.js";
import type { SsoService } from "../sso/oidc.js";

export interface DrsRecommendation {
  vm_id: string;
  vm_name: string;
  from_host_id: string;
  from_host_name: string;
  to_host_id: string;
  to_host_name: string;
  reason: string;
}

export interface ClusterBalanceReport {
  cluster_id: string;
  cluster_name: string;
  healthy_hosts: number;
  imbalance_score: number;
  balanced: boolean;
  host_loads: Array<{ host_id: string; host_name: string; vm_count: number; allocated_vcpus: number; allocated_mem_mb: number; utilization_score: number }>;
  recommendations: DrsRecommendation[];
}

export class ClusterScheduler {
  constructor(
    private db: DatabaseSync,
    private fleet: FleetEngine,
    private sso: SsoService,
  ) {}

  listResourcePools() {
    return this.db.prepare("SELECT * FROM resource_pools ORDER BY name ASC").all();
  }

  createResourcePool(input: { cluster_id: string; name: string; cpu_shares?: number; cpu_limit_mhz?: number; memory_shares?: number; memory_reservation_mb?: number }, actor: string) {
    const id = `rp-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO resource_pools (id, cluster_id, name, cpu_shares, cpu_limit_mhz, memory_shares, memory_reservation_mb, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `,
      )
      .run(id, input.cluster_id, input.name, input.cpu_shares ?? 4000, input.cpu_limit_mhz ?? -1, input.memory_shares ?? 16384, input.memory_reservation_mb ?? 0, now);
    this.sso.recordAudit(actor, "resource_pool.create", id, "success", { name: input.name, cluster_id: input.cluster_id });
    return this.db.prepare("SELECT * FROM resource_pools WHERE id = ?").get(id);
  }

  listAffinityRules() {
    const rows = this.db.prepare("SELECT * FROM affinity_rules ORDER BY created_at DESC").all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({ ...r, vm_ids: JSON.parse(String(r.vm_ids || "[]")), enabled: Boolean(r.enabled) }));
  }

  createAffinityRule(input: { cluster_id: string; name: string; rule_type: "affinity" | "anti-affinity"; vm_ids: string[] }, actor: string) {
    const id = `aff-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO affinity_rules (id, cluster_id, name, rule_type, vm_ids, enabled, created_at)
      VALUES (?, ?, ?, ?, ?, 1, ?)
    `,
      )
      .run(id, input.cluster_id, input.name, input.rule_type, JSON.stringify(input.vm_ids), now);
    this.sso.recordAudit(actor, "affinity_rule.create", id, "success", { name: input.name, rule_type: input.rule_type, vm_ids: input.vm_ids });
    const row = this.db.prepare("SELECT * FROM affinity_rules WHERE id = ?").get(id) as Record<string, unknown>;
    return { ...row, vm_ids: input.vm_ids, enabled: true };
  }

  analyzeCluster(clusterId: string): ClusterBalanceReport {
    const cluster = this.db.prepare("SELECT * FROM clusters WHERE id = ?").get(clusterId) as Record<string, unknown> | undefined;
    if (!cluster) throw new Error(`Cluster ${clusterId} not found`);

    const hosts = this.db
      .prepare("SELECT * FROM hosts WHERE cluster_id = ? AND status = 'connected' AND maintenance_mode = 0 ORDER BY name")
      .all(clusterId) as Array<Record<string, unknown>>;

    const hostIds = hosts.map((h) => String(h.id));
    const vms = hostIds.length
      ? (this.db.prepare(`SELECT * FROM vms WHERE host_id IN (${hostIds.map(() => "?").join(",")}) AND power_state = 'poweredOn'`).all(...hostIds) as unknown as VmRow[])
      : [];

    const rules = (this.db.prepare("SELECT * FROM affinity_rules WHERE cluster_id = ? AND enabled = 1").all(clusterId) as Array<Record<string, unknown>>).map((r) => ({
      id: String(r.id),
      name: String(r.name),
      rule_type: String(r.rule_type),
      vm_ids: JSON.parse(String(r.vm_ids || "[]")) as string[],
    }));

    const loadMap = new Map<string, { host_id: string; host_name: string; cpu_cores: number; memory_mb: number; vm_count: number; allocated_vcpus: number; allocated_mem_mb: number; vms: VmRow[] }>();
    for (const h of hosts) {
      loadMap.set(String(h.id), {
        host_id: String(h.id),
        host_name: String(h.name),
        cpu_cores: Number(h.cpu_cores),
        memory_mb: Number(h.memory_mb),
        vm_count: 0,
        allocated_vcpus: 0,
        allocated_mem_mb: 0,
        vms: [],
      });
    }

    for (const vm of vms) {
      const entry = loadMap.get(vm.host_id);
      if (entry) {
        entry.vm_count++;
        entry.allocated_vcpus += vm.vcpus;
        entry.allocated_mem_mb += vm.memory_mb;
        entry.vms.push(vm);
      }
    }

    const hostLoads = Array.from(loadMap.values()).map((e) => {
      const cpuRatio = e.allocated_vcpus / Math.max(1, e.cpu_cores);
      const memRatio = e.allocated_mem_mb / Math.max(1, e.memory_mb);
      const score = Number((((cpuRatio + memRatio) / 2) * 100).toFixed(2));
      return {
        host_id: e.host_id,
        host_name: e.host_name,
        vm_count: e.vm_count,
        allocated_vcpus: e.allocated_vcpus,
        allocated_mem_mb: e.allocated_mem_mb,
        utilization_score: score,
      };
    });

    const mean = hostLoads.length ? hostLoads.reduce((a, b) => a + b.utilization_score, 0) / hostLoads.length : 0;
    const variance = hostLoads.length ? hostLoads.reduce((a, b) => a + (b.utilization_score - mean) ** 2, 0) / hostLoads.length : 0;
    const imbalance = Number(Math.sqrt(variance).toFixed(2));

    const recommendations: DrsRecommendation[] = [];

    // 1. Check anti-affinity and affinity rule violations first
    if (hosts.length >= 2) {
      for (const rule of rules) {
        const ruleVms = vms.filter((v) => rule.vm_ids.includes(v.id));
        if (rule.rule_type === "anti-affinity") {
          const byHost = new Map<string, VmRow[]>();
          for (const v of ruleVms) {
            const arr = byHost.get(v.host_id) || [];
            arr.push(v);
            byHost.set(v.host_id, arr);
          }
          for (const [hid, group] of byHost.entries()) {
            if (group.length > 1) {
              const mover = group[1];
              const target = hostLoads.slice().sort((a, b) => a.utilization_score - b.utilization_score).find((hl) => hl.host_id !== hid);
              if (target) {
                const fromName = loadMap.get(hid)?.host_name || hid;
                recommendations.push({
                  vm_id: mover.id,
                  vm_name: mover.name,
                  from_host_id: hid,
                  from_host_name: fromName,
                  to_host_id: target.host_id,
                  to_host_name: target.host_name,
                  reason: `Resolve anti-affinity rule "${rule.name}"`,
                });
              }
            }
          }
        } else if (rule.rule_type === "affinity" && ruleVms.length >= 2) {
          const anchor = ruleVms[0];
          const anchorHostName = loadMap.get(anchor.host_id)?.host_name || anchor.host_id;
          for (const follower of ruleVms.slice(1)) {
            if (follower.host_id !== anchor.host_id) {
              recommendations.push({
                vm_id: follower.id,
                vm_name: follower.name,
                from_host_id: follower.host_id,
                from_host_name: loadMap.get(follower.host_id)?.host_name || follower.host_id,
                to_host_id: anchor.host_id,
                to_host_name: anchorHostName,
                reason: `Co-locate for affinity rule "${rule.name}"`,
              });
            }
          }
        }
      }

      // 2. Load balancing recommendation if imbalance > 2.5%
      if (recommendations.length === 0 && hostLoads.length >= 2) {
        const sorted = hostLoads.slice().sort((a, b) => b.utilization_score - a.utilization_score);
        const busiest = sorted[0];
        const least = sorted[sorted.length - 1];
        if (busiest.utilization_score - least.utilization_score > 2.5 && busiest.vm_count > least.vm_count) {
          const candidates = loadMap.get(busiest.host_id)?.vms || [];
          const pick = candidates.slice().sort((a, b) => a.memory_mb - b.memory_mb)[0];
          if (pick) {
            recommendations.push({
              vm_id: pick.id,
              vm_name: pick.name,
              from_host_id: busiest.host_id,
              from_host_name: busiest.host_name,
              to_host_id: least.host_id,
              to_host_name: least.host_name,
              reason: `Balance cluster load (${busiest.utilization_score}% -> ${least.utilization_score}%)`,
            });
          }
        }
      }
    }

    return {
      cluster_id: clusterId,
      cluster_name: String(cluster.name),
      healthy_hosts: hosts.length,
      imbalance_score: imbalance,
      balanced: recommendations.length === 0,
      host_loads: hostLoads,
      recommendations,
    };
  }

  /** vCenter runs DRS and HA for its own hosts; OpenSphere's versions would only move rows in its own database there. */
  private assertNotVcenterManaged(what: string, where: { clusterId?: string; hostId?: string }): void {
    const row = where.hostId
      ? (this.db.prepare("SELECT driver FROM hosts WHERE id = ? AND driver = 'esxi-bridge'").get(where.hostId) as { driver: string } | undefined)
      : (this.db.prepare("SELECT driver FROM hosts WHERE cluster_id = ? AND driver = 'esxi-bridge' LIMIT 1").get(where.clusterId ?? "") as { driver: string } | undefined);
    if (row) throw new Error(`${what} is handled by vCenter for vCenter-managed hosts; use vSphere DRS/HA there`);
  }

  executeDrsRebalance(clusterId: string, actor: string) {
    this.assertNotVcenterManaged("DRS rebalancing", { clusterId });
    const report = this.analyzeCluster(clusterId);
    const executed: DrsRecommendation[] = [];
    for (const rec of report.recommendations) {
      this.fleet.migrateVm(rec.vm_id, rec.to_host_id, actor);
      executed.push(rec);
    }
    this.sso.recordAudit(actor, "drs.rebalance", clusterId, "success", { migrations: executed.length });
    return {
      cluster_id: clusterId,
      migrations_executed: executed.length,
      migrations: executed,
      post_balance: this.analyzeCluster(clusterId),
    };
  }

  async executeDrsRebalanceAsync(clusterId: string, actor: string) {
    this.assertNotVcenterManaged("DRS rebalancing", { clusterId });
    const report = this.analyzeCluster(clusterId);
    const executed: DrsRecommendation[] = [];
    for (const rec of report.recommendations) {
      await this.fleet.migrateVmAsync(rec.vm_id, rec.to_host_id, actor);
      executed.push(rec);
    }
    this.sso.recordAudit(actor, "drs.rebalance", clusterId, "success", { migrations: executed.length });
    return {
      cluster_id: clusterId,
      migrations_executed: executed.length,
      migrations: executed,
      post_balance: this.analyzeCluster(clusterId),
    };
  }

  simulateHostFailureHa(hostId: string, actor: string) {
    this.assertNotVcenterManaged("HA failover", { hostId });
    const host = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!host) throw new Error(`Host ${hostId} not found`);
    const clusterId = String(host.cluster_id);
    const cluster = this.db.prepare("SELECT * FROM clusters WHERE id = ?").get(clusterId) as Record<string, unknown>;

    this.db.prepare("UPDATE hosts SET status = 'failed' WHERE id = ?").run(hostId);
    const healthyTargets = this.db
      .prepare("SELECT * FROM hosts WHERE cluster_id = ? AND id != ? AND status = 'connected' AND maintenance_mode = 0 ORDER BY memory_used_mb ASC")
      .all(clusterId, hostId) as Array<Record<string, unknown>>;

    const affectedVms = this.db.prepare("SELECT * FROM vms WHERE host_id = ? AND power_state = 'poweredOn'").all(hostId) as unknown as VmRow[];
    const failedOver: Array<{ vm_id: string; vm_name: string; new_host_id: string; new_host_name: string }> = [];

    if (Number(cluster.ha_enabled) === 1 && healthyTargets.length > 0) {
      affectedVms.forEach((vm, idx) => {
        const target = healthyTargets[idx % healthyTargets.length];
        this.fleet.migrateVm(vm.id, String(target.id), `openha:${actor}`);
        failedOver.push({
          vm_id: vm.id,
          vm_name: vm.name,
          new_host_id: String(target.id),
          new_host_name: String(target.name),
        });
      });
    }

    this.sso.recordAudit(actor, "ha.host_failover", hostId, "success", {
      host_name: host.name,
      ha_enabled: Boolean(cluster.ha_enabled),
      failed_over_count: failedOver.length,
    });

    return {
      failed_host: { id: hostId, name: host.name, status: "failed" },
      ha_enabled: Boolean(cluster.ha_enabled),
      failed_over: failedOver,
    };
  }

  async simulateHostFailureHaAsync(hostId: string, actor: string) {
    this.assertNotVcenterManaged("HA failover", { hostId });
    const host = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!host) throw new Error(`Host ${hostId} not found`);
    const clusterId = String(host.cluster_id);
    const cluster = this.db.prepare("SELECT * FROM clusters WHERE id = ?").get(clusterId) as Record<string, unknown>;

    this.db.prepare("UPDATE hosts SET status = 'failed' WHERE id = ?").run(hostId);
    const healthyTargets = this.db
      .prepare("SELECT * FROM hosts WHERE cluster_id = ? AND id != ? AND status = 'connected' AND maintenance_mode = 0 ORDER BY memory_used_mb ASC")
      .all(clusterId, hostId) as Array<Record<string, unknown>>;

    const affectedVms = this.db.prepare("SELECT * FROM vms WHERE host_id = ? AND power_state = 'poweredOn'").all(hostId) as unknown as VmRow[];
    const failedOver: Array<{ vm_id: string; vm_name: string; new_host_id: string; new_host_name: string }> = [];

    if (Number(cluster.ha_enabled) === 1 && healthyTargets.length > 0) {
      for (let idx = 0; idx < affectedVms.length; idx++) {
        const vm = affectedVms[idx];
        const target = healthyTargets[idx % healthyTargets.length];
        await this.fleet.migrateVmAsync(vm.id, String(target.id), `openha:${actor}`);
        failedOver.push({
          vm_id: vm.id,
          vm_name: vm.name,
          new_host_id: String(target.id),
          new_host_name: String(target.name),
        });
      }
    }

    this.sso.recordAudit(actor, "ha.host_failover", hostId, "success", {
      host_name: host.name,
      ha_enabled: Boolean(cluster.ha_enabled),
      failed_over_count: failedOver.length,
    });

    return {
      failed_host: { id: hostId, name: host.name, status: "failed" },
      ha_enabled: Boolean(cluster.ha_enabled),
      failed_over: failedOver,
    };
  }

  recoverHost(hostId: string, actor: string) {
    const host = this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!host) throw new Error(`Host ${hostId} not found`);
    this.db.prepare("UPDATE hosts SET status = 'connected', maintenance_mode = 0 WHERE id = ?").run(hostId);
    this.sso.recordAudit(actor, "host.recover", hostId, "success", { name: host.name });
    return this.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Live load (evacuation placement and the OpenDRS background loop)
// ---------------------------------------------------------------------------------------------------------------

/** Where a host's VM utilisation figures come from (see FleetEngine.telemetrySourceForHost). */
export type TelemetrySource = "simulated" | "unavailable" | "live";

/**
 * One host's load, scored on what its powered-on VMs actually use (`vms.cpu_usage_pct` / `memory_usage_pct`, refreshed
 * from vCenter quickStats or the simulator) rather than on what they were allocated. Hosts whose hypervisor reports no
 * live figures fall back to allocations, and say so in `basis`.
 */
export interface HostLiveLoad {
  host_id: string;
  host_name: string;
  cluster_id: string;
  driver: string;
  cpu_cores: number;
  memory_mb: number;
  vm_count: number;
  allocated_vcpus: number;
  allocated_mem_mb: number;
  /** CPU demand in percent of the host's cores. */
  cpu_pct: number;
  /** Memory pressure in percent of the host's RAM (active memory when live, allocated otherwise). */
  mem_pct: number;
  /** max(cpu_pct, mem_pct): the bottleneck resource decides. */
  load_score: number;
  basis: "live" | "allocation";
}

export interface LoadVm {
  id: string;
  vcpus: number;
  memory_mb: number;
  cpu_usage_pct: number;
  memory_usage_pct: number;
}

const round2 = (n: number) => Number(n.toFixed(2));

/** A vms row (or the subset of its columns) as the load model needs it. */
export function toLoadVm(r: Record<string, unknown>): LoadVm {
  return { id: String(r.id), vcpus: Number(r.vcpus ?? 0), memory_mb: Number(r.memory_mb ?? 0), cpu_usage_pct: Number(r.cpu_usage_pct ?? 0), memory_usage_pct: Number(r.memory_usage_pct ?? 0) };
}

/** What one VM adds to a host's cpu_pct / mem_pct, on the given basis. */
export function vmLoadOn(vm: LoadVm, host: { cpu_cores: number; memory_mb: number }, basis: HostLiveLoad["basis"]): { cpu_pct: number; mem_pct: number } {
  const cores = Math.max(1, host.cpu_cores);
  const mem = Math.max(1, host.memory_mb);
  if (basis === "allocation") return { cpu_pct: (vm.vcpus / cores) * 100, mem_pct: (vm.memory_mb / mem) * 100 };
  return {
    cpu_pct: ((vm.vcpus * Math.max(0, vm.cpu_usage_pct)) / 100 / cores) * 100,
    mem_pct: ((vm.memory_mb * Math.max(0, vm.memory_usage_pct)) / 100 / mem) * 100,
  };
}

export function computeLiveHostLoads(db: DatabaseSync, hostIds: string[], telemetrySource: (hostId: string) => TelemetrySource): HostLiveLoad[] {
  if (hostIds.length === 0) return [];
  const marks = hostIds.map(() => "?").join(",");
  const hosts = db.prepare(`SELECT id, name, cluster_id, driver, cpu_cores, memory_mb FROM hosts WHERE id IN (${marks})`).all(...hostIds) as Array<Record<string, unknown>>;
  const vms = db
    .prepare(`SELECT id, host_id, vcpus, memory_mb, cpu_usage_pct, memory_usage_pct FROM vms WHERE host_id IN (${marks}) AND power_state = 'poweredOn' AND is_template = 0`)
    .all(...hostIds)
    .map((r) => ({ ...toLoadVm(r), host_id: String(r.host_id) }));
  return hosts.map((h) => {
    const host = { cpu_cores: Number(h.cpu_cores), memory_mb: Number(h.memory_mb) };
    const basis: HostLiveLoad["basis"] = telemetrySource(String(h.id)) === "unavailable" ? "allocation" : "live";
    let cpu = 0, mem = 0, vcpus = 0, memMb = 0, n = 0;
    for (const vm of vms) {
      if (vm.host_id !== h.id) continue;
      const l = vmLoadOn(vm, host, basis);
      cpu += l.cpu_pct;
      mem += l.mem_pct;
      vcpus += Number(vm.vcpus);
      memMb += Number(vm.memory_mb);
      n++;
    }
    return {
      host_id: String(h.id),
      host_name: String(h.name),
      cluster_id: String(h.cluster_id),
      driver: String(h.driver),
      cpu_cores: host.cpu_cores,
      memory_mb: host.memory_mb,
      vm_count: n,
      allocated_vcpus: vcpus,
      allocated_mem_mb: memMb,
      cpu_pct: round2(cpu),
      mem_pct: round2(mem),
      load_score: round2(Math.max(cpu, mem)),
      basis,
    };
  });
}

/** Enabled positive affinity groups (co-location VM id sets) in a cluster. */
export function positiveAffinityGroups(db: DatabaseSync, clusterId: string): string[][] {
  const rows = db.prepare("SELECT vm_ids FROM affinity_rules WHERE cluster_id = ? AND enabled = 1 AND rule_type = 'affinity'").all(clusterId) as Array<{ vm_ids: string }>;
  return rows.map((r) => {
    try {
      const ids = JSON.parse(String(r.vm_ids || "[]")) as unknown;
      return Array.isArray(ids) ? ids.map(String) : [];
    } catch {
      return [];
    }
  });
}

/** Enabled anti-affinity groups (VM id sets) in a cluster. */
export function antiAffinityGroups(db: DatabaseSync, clusterId: string): string[][] {
  const rows = db.prepare("SELECT vm_ids FROM affinity_rules WHERE cluster_id = ? AND enabled = 1 AND rule_type = 'anti-affinity'").all(clusterId) as Array<{ vm_ids: string }>;
  return rows.map((r) => {
    try {
      const ids = JSON.parse(String(r.vm_ids || "[]")) as unknown;
      return Array.isArray(ids) ? ids.map(String) : [];
    } catch {
      return [];
    }
  });
}
