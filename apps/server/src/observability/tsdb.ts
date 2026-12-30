/**
 * Persistent Time-Series Metrics Store with 1m/5m/1h Rollups & Real Multi-Hypervisor I/O Telemetry (SPEC-14).
 * Replaces the ephemeral 10-minute in-memory ring buffer and eliminates hardcoded disk_kbps=0 / net_kbps=0.
 */
import type { DatabaseSync, StatementSync } from "node:sqlite";

export interface MetricSampleInput {
  entity_type: "host" | "vm" | "datastore";
  entity_id: string;
  recorded_at?: string;
  cpu_pct?: number;
  mem_pct?: number;
  disk_kbps?: number;
  net_kbps?: number;
  free_gb?: number | null;
  source?: string;
}

export interface MetricPoint {
  recorded_at: string;
  cpu_pct: number;
  mem_pct: number;
  disk_kbps: number;
  net_kbps: number;
  free_gb: number | null;
  source: string;
}

function floorBucket(ms: number, bucketSec: number): string {
  return new Date(Math.floor(ms / (bucketSec * 1000)) * bucketSec * 1000).toISOString();
}

export class MetricsTsdb {
  private stmts: { sample: StatementSync; host: StatementSync; vm: StatementSync; rollup: StatementSync } | null = null;

  constructor(private readonly db: DatabaseSync) {}

  private statements() {
    return (this.stmts ??= {
      sample: this.db.prepare(
        "INSERT INTO metric_samples (entity_type, entity_id, recorded_at, cpu_pct, mem_pct, disk_kbps, net_kbps, free_gb, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      ),
      host: this.db.prepare(
        "UPDATE hosts SET cpu_usage_pct = ?, memory_used_mb = CASE WHEN memory_mb > 0 AND ? > 0 THEN ROUND(memory_mb * ? / 100.0) ELSE memory_used_mb END, disk_kbps = ?, net_kbps = ? WHERE id = ?",
      ),
      vm: this.db.prepare("UPDATE vms SET cpu_usage_pct = ?, disk_kbps = ?, net_kbps = ? WHERE id = ?"),
      rollup: this.db.prepare(`
      INSERT INTO metric_rollups (entity_type, entity_id, bucket, bucket_start, samples, cpu_avg, cpu_max, mem_avg, mem_max, disk_avg, net_avg)
      VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(entity_type, entity_id, bucket, bucket_start) DO UPDATE SET
        cpu_avg = ((cpu_avg * samples) + excluded.cpu_avg) / (samples + 1),
        cpu_max = MAX(cpu_max, excluded.cpu_max),
        mem_avg = ((mem_avg * samples) + excluded.mem_avg) / (samples + 1),
        mem_max = MAX(mem_max, excluded.mem_max),
        disk_avg = ((disk_avg * samples) + excluded.disk_avg) / (samples + 1),
        net_avg = ((net_avg * samples) + excluded.net_avg) / (samples + 1),
        samples = samples + 1
    `),
    });
  }

  record(sample: MetricSampleInput): void {
    if (!this.db.isOpen) return;
    const ts = sample.recorded_at ?? new Date().toISOString();
    const ms = Date.parse(ts) || Date.now();
    const cpu = Number(sample.cpu_pct ?? 0);
    const mem = Number(sample.mem_pct ?? 0);
    const disk = Number(sample.disk_kbps ?? 0);
    const net = Number(sample.net_kbps ?? 0);
    const freeGb = sample.free_gb === undefined ? null : sample.free_gb;
    const source = sample.source ?? "live";

    const stmts = this.statements();
    stmts.sample.run(sample.entity_type, sample.entity_id, ts, cpu, mem, disk, net, freeGb, source);
    if (sample.entity_type === "host") stmts.host.run(cpu, mem, mem, disk, net, sample.entity_id);
    else if (sample.entity_type === "vm") stmts.vm.run(cpu, disk, net, sample.entity_id);
    for (const [bucket, sec] of [["1m", 60], ["5m", 300], ["1h", 3600]] as const) {
      stmts.rollup.run(sample.entity_type, sample.entity_id, bucket, floorBucket(ms, sec), cpu, cpu, mem, mem, disk, net);
    }
  }

  /**
   * Snapshot current fleet host/VM/datastore metrics into persistent TSDB (called eagerly on telemetry tick).
   * Accepts either a static source label or a per-host source resolver `(hostId) => "live" | "simulator" | "unavailable"`.
   * Hosts whose source resolves to `"unavailable"` are never recorded so OpenDRS's unavailable-telemetry guard stays intact.
   * The whole snapshot is one transaction: one commit per tick instead of one per statement, and no partial snapshot.
   */
  snapshotFleet(sourceOrResolver: string | ((hostId: string) => "live" | "simulator" | "simulated" | "unavailable") = "live"): number {
    if (!this.db.isOpen) return 0;
    if (this.db.isTransaction) return this.recordFleet(sourceOrResolver);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const count = this.recordFleet(sourceOrResolver);
      this.db.exec("COMMIT");
      return count;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  private recordFleet(sourceOrResolver: string | ((hostId: string) => "live" | "simulator" | "simulated" | "unavailable")): number {
    const now = new Date().toISOString();
    let count = 0;
    const resolveHostSource = (hostId: string, driver: string): "live" | "simulator" | "unavailable" => {
      if (typeof sourceOrResolver === "function") {
        const resolved = sourceOrResolver(hostId);
        if (resolved === "unavailable") return "unavailable";
        if (resolved === "simulated" || resolved === "simulator") return "simulator";
        return "live";
      }
      if (driver === "simulator") return "simulator";
      if (sourceOrResolver === "unavailable") return "unavailable";
      if (sourceOrResolver === "simulated" || sourceOrResolver === "simulator") return "simulator";
      return "live";
    };

    const hostSources = new Map<string, "live" | "simulator" | "unavailable">();
    const hosts = this.db.prepare("SELECT id, cpu_usage_pct, memory_mb, memory_used_mb, disk_kbps, net_kbps, driver FROM hosts").all() as Array<Record<string, unknown>>;
    for (const h of hosts) {
      const hostId = String(h.id);
      const resolvedSource = resolveHostSource(hostId, String(h.driver ?? ""));
      hostSources.set(hostId, resolvedSource);
      if (resolvedSource === "unavailable") continue;
      const memPct = Number(h.memory_mb) > 0 ? Math.min(100, (Number(h.memory_used_mb) / Number(h.memory_mb)) * 100) : 0;
      this.record({
        entity_type: "host",
        entity_id: hostId,
        recorded_at: now,
        cpu_pct: Number(h.cpu_usage_pct ?? 0),
        mem_pct: Number(memPct.toFixed(2)),
        disk_kbps: Number(h.disk_kbps ?? 0),
        net_kbps: Number(h.net_kbps ?? 0),
        source: resolvedSource,
      });
      count++;
    }
    const vms = this.db.prepare("SELECT id, host_id, cpu_usage_pct, memory_usage_pct, disk_kbps, net_kbps FROM vms WHERE power_state = 'poweredOn'").all() as Array<Record<string, unknown>>;
    for (const v of vms) {
      const vmSource = hostSources.get(String(v.host_id)) ?? (typeof sourceOrResolver === "function" ? "unavailable" : sourceOrResolver === "unavailable" ? "unavailable" : "live");
      if (vmSource === "unavailable") continue;
      this.record({
        entity_type: "vm",
        entity_id: String(v.id),
        recorded_at: now,
        cpu_pct: Number(v.cpu_usage_pct ?? 0),
        mem_pct: Number(Number(v.memory_usage_pct ?? 0).toFixed(2)),
        disk_kbps: Number(v.disk_kbps ?? 0),
        net_kbps: Number(v.net_kbps ?? 0),
        source: vmSource,
      });
      count++;
    }
    const datastores = this.db.prepare("SELECT id, host_id, capacity_gb, free_gb FROM datastores").all() as Array<Record<string, unknown>>;
    for (const d of datastores) {
      const dsHostId = d.host_id ? String(d.host_id) : null;
      const dsSource = dsHostId
        ? (hostSources.get(dsHostId) ?? "live")
        : typeof sourceOrResolver === "string"
          ? (sourceOrResolver === "simulated" ? "simulator" : sourceOrResolver)
          : "live";
      if (dsSource === "unavailable") continue;
      const cap = Number(d.capacity_gb ?? 0);
      const free = Number(d.free_gb ?? 0);
      const usedPct = cap > 0 ? Number((((cap - free) / cap) * 100).toFixed(2)) : 0;
      this.record({
        entity_type: "datastore",
        entity_id: String(d.id),
        recorded_at: now,
        cpu_pct: usedPct,
        mem_pct: usedPct,
        free_gb: free,
        source: dsSource,
      });
      count++;
    }
    return count;
  }

  query(entityType: "host" | "vm" | "datastore", entityId: string, opts?: { range?: "1h" | "24h" | "7d" | "30d"; limit?: number }): MetricPoint[] {
    const range = opts?.range ?? "1h";
    const limit = Math.max(1, Math.min(2000, opts?.limit ?? 300));
    const windowMs = range === "30d" ? 30 * 86400_000 : range === "7d" ? 7 * 86400_000 : range === "24h" ? 86400_000 : 3600_000;
    const since = new Date(Date.now() - windowMs).toISOString();
    if (range === "7d" || range === "30d") {
      const bucket = range === "30d" ? "1h" : "5m";
      const rows = this.db
        .prepare("SELECT bucket_start, cpu_avg, mem_avg, disk_avg, net_avg FROM metric_rollups WHERE entity_type = ? AND entity_id = ? AND bucket = ? AND bucket_start >= ? ORDER BY bucket_start ASC LIMIT ?")
        .all(entityType, entityId, bucket, since, limit) as Array<Record<string, unknown>>;
      return rows.map((r) => ({
        recorded_at: String(r.bucket_start),
        cpu_pct: Number(r.cpu_avg ?? 0),
        mem_pct: Number(r.mem_avg ?? 0),
        disk_kbps: Number(r.disk_avg ?? 0),
        net_kbps: Number(r.net_avg ?? 0),
        free_gb: null,
        source: `rollup:${bucket}`,
      }));
    }
    const rows = this.db
      .prepare("SELECT recorded_at, cpu_pct, mem_pct, disk_kbps, net_kbps, free_gb, source FROM metric_samples WHERE entity_type = ? AND entity_id = ? AND recorded_at >= ? ORDER BY recorded_at ASC LIMIT ?")
      .all(entityType, entityId, since, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      recorded_at: String(r.recorded_at),
      cpu_pct: Number(r.cpu_pct ?? 0),
      mem_pct: Number(r.mem_pct ?? 0),
      disk_kbps: Number(r.disk_kbps ?? 0),
      net_kbps: Number(r.net_kbps ?? 0),
      free_gb: r.free_gb === null ? null : Number(r.free_gb),
      source: String(r.source ?? "live"),
    }));
  }

  /** Latest live sample for an entity, used by OpenDRS (SPEC-20) to prefer real telemetry over static allocation. */
  latest(entityType: "host" | "vm", entityId: string, maxAgeMs = 300_000): MetricPoint | null {
    const row = this.db
      .prepare("SELECT recorded_at, cpu_pct, mem_pct, disk_kbps, net_kbps, free_gb, source FROM metric_samples WHERE entity_type = ? AND entity_id = ? ORDER BY recorded_at DESC LIMIT 1")
      .get(entityType, entityId) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (Date.now() - Date.parse(String(row.recorded_at)) > maxAgeMs) return null;
    return {
      recorded_at: String(row.recorded_at),
      cpu_pct: Number(row.cpu_pct ?? 0),
      mem_pct: Number(row.mem_pct ?? 0),
      disk_kbps: Number(row.disk_kbps ?? 0),
      net_kbps: Number(row.net_kbps ?? 0),
      free_gb: row.free_gb === null ? null : Number(row.free_gb),
      source: String(row.source ?? "live"),
    };
  }

  prune(rawRetentionHours = 24): number {
    const cutoff = new Date(Date.now() - rawRetentionHours * 3600_000).toISOString();
    return Number(this.db.prepare("DELETE FROM metric_samples WHERE recorded_at < ?").run(cutoff).changes ?? 0);
  }
}
