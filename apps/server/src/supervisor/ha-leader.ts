/**
 * Multi-node Control-Plane HA Leader Election & Cluster Event Bus (SPEC-13).
 * Uses atomic lease acquisition/renewal in `control_plane_leases` so singleton background loops
 * (inventory sync, telemetry, DRS, hygiene, alert evaluation) execute on exactly one active leader
 * and fail over to a standby node within <10s if the leader dies.
 */
import crypto from "node:crypto";
import os from "node:os";
import type { DatabaseSync } from "node:sqlite";

export interface LeaseStatus {
  lease_name: string;
  holder_id: string;
  acquired_at: string;
  renewed_at: string;
  expires_at: string;
  epoch: number;
  is_self: boolean;
  expired: boolean;
}

export class HaLeaderElector {
  readonly nodeId: string;
  private timer: NodeJS.Timeout | null = null;
  private leader = false;
  private currentEpoch = 0;
  private readonly onGainCallbacks: Array<(epoch: number) => void> = [];
  private readonly onLoseCallbacks: Array<() => void> = [];

  constructor(
    private readonly db: DatabaseSync,
    private readonly leaseName = "opensphere-control-plane-leader",
    private readonly ttlMs = 8_000,
    nodeId?: string,
  ) {
    this.nodeId = nodeId ?? `${os.hostname()}-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  }

  isLeader(): boolean {
    return this.leader;
  }

  epoch(): number {
    return this.currentEpoch;
  }

  onGainLeadership(cb: (epoch: number) => void): void {
    this.onGainCallbacks.push(cb);
  }

  onLoseLeadership(cb: () => void): void {
    this.onLoseCallbacks.push(cb);
  }

  /** Attempt atomic acquire or renewal of the leader lease. Returns true if this node now holds leadership. */
  tick(nowMs = Date.now()): boolean {
    if (!this.db.isOpen) return false;
    const nowIso = new Date(nowMs).toISOString();
    const expIso = new Date(nowMs + this.ttlMs).toISOString();
    const wasLeader = this.leader;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const cur = this.db.prepare("SELECT * FROM control_plane_leases WHERE lease_name = ?").get(this.leaseName) as
        | { holder_id: string; expires_at: string; epoch: number }
        | undefined;
      if (!cur) {
        this.db
          .prepare("INSERT INTO control_plane_leases (lease_name, holder_id, acquired_at, renewed_at, expires_at, epoch) VALUES (?, ?, ?, ?, ?, 1)")
          .run(this.leaseName, this.nodeId, nowIso, nowIso, expIso);
        this.leader = true;
        this.currentEpoch = 1;
      } else if (cur.holder_id === this.nodeId) {
        this.db
          .prepare("UPDATE control_plane_leases SET renewed_at = ?, expires_at = ? WHERE lease_name = ? AND holder_id = ?")
          .run(nowIso, expIso, this.leaseName, this.nodeId);
        this.leader = true;
        this.currentEpoch = Number(cur.epoch);
      } else if (Date.parse(cur.expires_at) <= nowMs) {
        const nextEpoch = Number(cur.epoch) + 1;
        this.db
          .prepare("UPDATE control_plane_leases SET holder_id = ?, acquired_at = ?, renewed_at = ?, expires_at = ?, epoch = ? WHERE lease_name = ?")
          .run(this.nodeId, nowIso, nowIso, expIso, nextEpoch, this.leaseName);
        this.leader = true;
        this.currentEpoch = nextEpoch;
      } else {
        this.leader = false;
        this.currentEpoch = Number(cur.epoch);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    if (!wasLeader && this.leader) {
      for (const cb of this.onGainCallbacks) {
        try { cb(this.currentEpoch); } catch { /* callback isolation */ }
      }
    } else if (wasLeader && !this.leader) {
      for (const cb of this.onLoseCallbacks) {
        try { cb(); } catch { /* callback isolation */ }
      }
    }
    return this.leader;
  }

  start(renewIntervalMs?: number): void {
    if (this.timer) return;
    this.tick();
    const interval = Math.max(250, renewIntervalMs ?? Math.floor(this.ttlMs / 3));
    this.timer = setInterval(() => {
      try { this.tick(); } catch { /* db closing */ }
    }, interval);
    this.timer.unref();
  }

  release(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    const wasLeader = this.leader;
    this.leader = false;
    if (this.db.isOpen) {
      try {
        this.db.prepare("DELETE FROM control_plane_leases WHERE lease_name = ? AND holder_id = ?").run(this.leaseName, this.nodeId);
      } catch { /* ignore on close */ }
    }
    if (wasLeader) {
      for (const cb of this.onLoseCallbacks) {
        try { cb(); } catch { /* ignore */ }
      }
    }
  }

  status(nowMs = Date.now()): LeaseStatus | null {
    if (!this.db.isOpen) return null;
    const row = this.db.prepare("SELECT * FROM control_plane_leases WHERE lease_name = ?").get(this.leaseName) as
      | { lease_name: string; holder_id: string; acquired_at: string; renewed_at: string; expires_at: string; epoch: number }
      | undefined;
    if (!row) return null;
    return {
      ...row,
      epoch: Number(row.epoch),
      is_self: row.holder_id === this.nodeId,
      expired: Date.parse(row.expires_at) <= nowMs,
    };
  }
}
