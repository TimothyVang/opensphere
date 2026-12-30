/**
 * OpenSphere HA agent (per host) — clean-room MIT.
 *
 * Failure detection
 *   - network heartbeat: GET {peer}/host/v1/health every `interval_ms`
 *   - datastore heartbeat: every host bumps a sequence file on the shared datastore
 *     (`<datastore>/.opensphere-ha/hb/<host_id>`); a peer whose network heartbeat is gone but whose
 *     datastore heartbeat still advances is ISOLATED (alive, still holding its VMs), otherwise FAILED.
 * Recovery (fence first, then restart)
 *   - the acting host fences the peer out-of-band (Redfish/IPMI) and only proceeds once the BMC
 *     confirms PowerState=Off. QEMU image locks on the shared datastore are a second guard.
 *   - shared-datastore VMs are restarted by the leader (lowest host_id among live hosts);
 *     replica-backed VMs are restarted by the host that holds the synchronous replica.
 *   - ownership lives in `<datastore>/.opensphere-ha/vms/<vm_id>.json` with an epoch; a claim is
 *     a compare-and-swap (read epoch, write temp file, rename).
 * Isolation response
 *   - a host that loses every peer heartbeat and cannot reach `isolation_address` powers off its
 *     protected VMs so the survivors can restart them.
 */
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fenceHost, redactFence, type FenceConfig, type RedactedFence } from "./fence.js";

const execFileAsync = promisify(execFile);

export interface HaPeer {
  host_id: string;
  url: string;
  token?: string;
  fence?: FenceConfig;
}

export interface HaConfig {
  enabled: boolean;
  cluster_id: string;
  host_id: string;
  datastore_dir?: string | null;
  peers: HaPeer[];
  interval_ms: number;
  failure_timeout_ms: number;
  isolation_address?: string | null;
  isolation_response: "poweroff" | "leave";
  require_fence: boolean;
  /** Optional external quorum witness / QDevice HTTP URL for 2-node tie-breaker & quorum voting. */
  witness_url?: string | null;
  /** Optional Ceph RBD pool for lock-backed HA when no POSIX/NFS shared datastore exists. */
  rados_pool?: string | null;
  /** Asymmetric fence delay (ms) on 2-node clusters so higher host_id yields to lower host_id (prevents mutual STONITH). */
  two_node_fence_delay_ms?: number;
  /** vSphere-style admission control: refuse to power on HA-protected VMs unless the protected memory & vCPU of any
   *  `host_failures_to_tolerate` failed hosts still fits on the survivors. 0 = off. */
  admission_control: { host_failures_to_tolerate: number; cpu_oversubscribe_ratio?: number };
  /** Redacted fence summary for THIS host (never carries credentials), so the UI shows it even when all peers are down. */
  self_fence?: RedactedFence;
}
/** Restart order after a failure (vSphere VM restart priority). "disabled" VMs are never restarted. */
export type HaPriority = "high" | "medium" | "low" | "disabled";
const PRIORITY_ORDER: Record<HaPriority, number> = { high: 0, medium: 1, low: 2, disabled: 3 };
export function haPriorityOf(spec: Record<string, unknown>): HaPriority {
  const p = String(spec.ha_priority ?? "medium");
  return (p in PRIORITY_ORDER ? p : "medium") as HaPriority;
}

export interface HaRegistryEntry {
  vm_id: string;
  owner: string;
  epoch: number;
  replica_host?: string | null;
  /** Desired protection. "replica": keep a synchronous replica on another host; after a failover the new
   *  owner re-protects the VM to a live peer (it is not left running unprotected). */
  protection?: "replica" | null;
  spec: Record<string, unknown>;
  updated_at: string;
}

export interface HaLocalReplica {
  vm_id: string;
  source_host: string;
  disk_path: string;
  spec: Record<string, unknown>;
}

export interface HaHooks {
  /** VM ids running on this host that HA protects. */
  protectedLocalVms(): string[];
  /** Start a VM on this host from a spec; `diskPath` overrides the spec's disk (replica failover). */
  restartVm(spec: Record<string, unknown>, diskPath?: string): Promise<void>;
  /** Isolation response: power a local VM off. */
  powerOffVm(vmId: string): Promise<void>;
  /** Replicas held on this host. */
  localReplicas(): HaLocalReplica[];
  /** Stop serving a replica (release the image) before booting it. */
  releaseReplica(vmId: string): Promise<void>;
  /** Can this host run the VM (is its disk, or the given replica disk, visible here)? */
  canRun(spec: Record<string, unknown>, diskPath?: string): Promise<boolean>;
  /** Re-protection: start synchronous replication of a running local VM to a peer hostd. Optional. */
  replicateTo?(vmId: string, peer: HaPeer): Promise<void>;
  /** Is this VM running here right now? (re-protection only touches running VMs) Optional. */
  isRunningLocally?(vmId: string): boolean;
  /** This host's memory capacity in MiB, for admission control. Optional. */
  memoryCapacityMb?(): number;
  /** This host's physical CPU cores, for CPU admission control. Optional. */
  cpuCoresCapacity?(): number;
}

/** "unfenced": its VMs were restarted here although no fence device confirmed it is off (require_fence is off). */
type PeerState = "unknown" | "alive" | "isolated" | "failed" | "fencing" | "fenced" | "unfenced" | "fence-failed";

interface PeerRuntime {
  peer: HaPeer;
  state: PeerState;
  last_net_ok: number;
  ds_seq: number;
  ds_seq_changed_at: number;
  handled: boolean;
  /** Memory capacity reported by the peer's last health probe (MiB), for admission control. */
  memory_mb?: number;
  /** CPU cores reported by the peer's last health probe, for admission control. */
  cpu_cores?: number;
  /** Exponential backoff counter & next retry timestamp for fence-failed peers. */
  fence_attempts?: number;
  fence_retry_after?: number;
}

export interface HaEvent {
  at: string;
  type: string;
  detail: string;
  [k: string]: unknown;
}

const HOST_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ISOLATION_ADDR_RE = /^[A-Za-z0-9][A-Za-z0-9._:\[\]-]{0,252}$/;

export function normalizeHaConfig(input: Record<string, unknown>, fallbackHostId: string): HaConfig {
  const hostId = String(input.host_id || fallbackHostId);
  if (!HOST_ID_RE.test(hostId)) throw new Error("invalid host_id");
  const peers = (Array.isArray(input.peers) ? input.peers : []).map((p) => {
    const o = p as Record<string, unknown>;
    const id = String(o.host_id || "");
    if (!HOST_ID_RE.test(id) || id === hostId) throw new Error(`invalid peer host_id ${id}`);
    const url = String(o.url || "");
    if (!/^https?:\/\/[^\s]+$/.test(url)) throw new Error(`invalid peer url for ${id}`);
    return { host_id: id, url: url.replace(/\/+$/, ""), token: o.token ? String(o.token) : undefined, fence: (o.fence as FenceConfig) || { type: "none" } };
  });
  const interval = Math.max(200, Number(input.interval_ms || 1000));
  const clusterId = String(input.cluster_id || "default");
  if (!HOST_ID_RE.test(clusterId)) throw new Error("invalid cluster_id");
  const isoAddr = input.isolation_address ? String(input.isolation_address).trim() : null;
  if (isoAddr !== null && !ISOLATION_ADDR_RE.test(isoAddr)) throw new Error("invalid isolation_address");
  const witnessUrl = input.witness_url ? String(input.witness_url).trim().replace(/\/+$/, "") : null;
  if (witnessUrl !== null && !/^https?:\/\/[^\s]+$/.test(witnessUrl)) throw new Error("invalid witness_url");
  const radosPool = input.rados_pool ? String(input.rados_pool).trim() : null;
  if (radosPool !== null && !HOST_ID_RE.test(radosPool)) throw new Error("invalid rados_pool");
  const adm = input.admission_control as Record<string, unknown> | undefined;
  const rawSelfFence = input.self_fence;
  const selfFence = rawSelfFence && typeof rawSelfFence === "object" ? redactFence(rawSelfFence as FenceConfig) : undefined;
  return {
    enabled: input.enabled !== false,
    cluster_id: clusterId,
    host_id: hostId,
    datastore_dir: input.datastore_dir ? path.resolve(String(input.datastore_dir)) : null,
    peers,
    interval_ms: interval,
    failure_timeout_ms: Math.max(interval * 3, Number(input.failure_timeout_ms || interval * 5)),
    isolation_address: isoAddr,
    isolation_response: input.isolation_response === "leave" ? "leave" : "poweroff",
    require_fence: input.require_fence !== false,
    witness_url: witnessUrl,
    rados_pool: radosPool,
    two_node_fence_delay_ms: Math.max(0, Math.min(30_000, Number(input.two_node_fence_delay_ms ?? 1500))),
    admission_control: {
      host_failures_to_tolerate: Math.max(0, Math.min(8, Math.floor(Number(adm?.host_failures_to_tolerate ?? 0)) || 0)),
      cpu_oversubscribe_ratio: Math.max(1, Math.min(16, Number(adm?.cpu_oversubscribe_ratio ?? 4) || 4)),
    },
    ...(selfFence ? { self_fence: selfFence } : {}),
  };
}

/**
 * When an operator re-applies HA settings from a preloaded UI form without retyping unchanged BMC passwords,
 * `preserve_password: true` keeps the peer's existing secret iff type, endpoint, username (and system_id) match.
 */
function findMatchingStoredPassword(peerId: string, f: Record<string, unknown>, prevConfig: HaConfig | null | undefined): string | null {
  const prevFence = prevConfig?.peers.find((x) => x.host_id === peerId)?.fence;
  if (!prevFence || prevFence.type !== f.type) return null;
  if (prevFence.type === "ipmi") {
    return prevFence.username === String(f.username || "") && prevFence.host === String(f.host || "") && prevFence.password ? prevFence.password : null;
  }
  if (prevFence.type === "redfish") {
    const match =
      prevFence.username === String(f.username || "") &&
      prevFence.url === String(f.url || "") &&
      String(prevFence.system_id || "") === String(f.system_id || "");
    return match && prevFence.password ? prevFence.password : null;
  }
  return null;
}

function resolvePeerSecret(rawPeer: unknown, prevConfig: HaConfig | null | undefined): unknown {
  if (!rawPeer || typeof rawPeer !== "object") return rawPeer;
  const p = { ...(rawPeer as Record<string, unknown>) };
  if (!p.fence || typeof p.fence !== "object") return p;
  const f = { ...(p.fence as Record<string, unknown>) };
  if (f.preserve_password !== true) return p;
  delete f.preserve_password;
  if ((f.type === "redfish" || f.type === "ipmi") && !f.password) {
    const kept = findMatchingStoredPassword(String(p.host_id || ""), f, prevConfig);
    if (!kept) throw new Error(`Cannot preserve fence password for ${String(p.host_id || "peer")}: no matching credential on file; re-enter password`);
    f.password = kept;
  }
  p.fence = f;
  return p;
}

export function mergePreservedPeerSecrets(cfgInput: Record<string, unknown>, prevConfig: HaConfig | null | undefined): Record<string, unknown> {
  if (!Array.isArray(cfgInput.peers)) return cfgInput;
  return { ...cfgInput, peers: cfgInput.peers.map((rawPeer) => resolvePeerSecret(rawPeer, prevConfig)) };
}

export class HaAgent {
  private timer: NodeJS.Timeout | null = null;
  private peers = new Map<string, PeerRuntime>();
  private dsSeq = 0;
  private busy = false;
  private isolated = false;
  private lastPeerContact = Date.now();
  readonly events: HaEvent[] = [];

  constructor(
    public config: HaConfig,
    private hooks: HaHooks,
  ) {
    for (const p of config.peers) {
      this.peers.set(p.host_id, { peer: p, state: "unknown", last_net_ok: Date.now(), ds_seq: -1, ds_seq_changed_at: Date.now(), handled: false });
    }
    if (config.datastore_dir) {
      fs.mkdirSync(path.join(config.datastore_dir, ".opensphere-ha", "hb"), { recursive: true });
      fs.mkdirSync(path.join(config.datastore_dir, ".opensphere-ha", "vms"), { recursive: true });
      fs.mkdirSync(path.join(config.datastore_dir, ".opensphere-ha", "locks"), { recursive: true });
    }
  }

  private log(type: string, detail: string, extra: Record<string, unknown> = {}) {
    const ev = { at: new Date().toISOString(), type, detail, ...extra };
    this.events.push(ev);
    if (this.events.length > 300) this.events.shift();
    console.log(`[ha:${this.config.host_id}] ${type} ${detail}`);
  }

  start() {
    if (!this.config.enabled || this.timer) return;
    this.log("ha.start", `cluster=${this.config.cluster_id} peers=${this.config.peers.map((p) => p.host_id).join(",") || "none"}`);
    this.timer = setInterval(() => void this.tick(), this.config.interval_ms);
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  // ---- registry (shared datastore) ----
  private regDir() {
    return this.config.datastore_dir ? path.join(this.config.datastore_dir, ".opensphere-ha", "vms") : null;
  }

  readRegistry(): HaRegistryEntry[] {
    const dir = this.regDir();
    if (!dir || !fs.existsSync(dir)) return [];
    const out: HaRegistryEntry[] = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(path.join(dir, f), "utf-8")) as HaRegistryEntry;
        if (HOST_ID_RE.test(String(parsed.vm_id || "")) && HOST_ID_RE.test(String(parsed.owner || ""))) out.push(parsed);
      } catch {
        // partially written entries are skipped until the next tick
      }
    }
    return out;
  }

  getRegistryEntry(vmId: string): HaRegistryEntry | null {
    if (!HOST_ID_RE.test(vmId)) return null;
    const dir = this.regDir();
    if (!dir) return null;
    const f = path.join(dir, `${vmId}.json`);
    if (!fs.existsSync(f)) return null;
    try {
      return JSON.parse(fs.readFileSync(f, "utf-8")) as HaRegistryEntry;
    } catch {
      return null;
    }
  }

  /**
   * Atomic lock-protected compare-and-swap claim of a VM registry entry.
   * Uses O_CREAT|O_EXCL lockfile (eliminating renameSync TOCTOU races across concurrent NFS/POSIX claimants).
   */
  claim(vmId: string, spec: Record<string, unknown>, opts: { expectEpoch?: number; replica_host?: string | null; protection?: "replica" | null } = {}): boolean {
    if (!HOST_ID_RE.test(vmId)) throw new Error("invalid vm_id");
    const dir = this.regDir();
    if (!dir) return true;
    const lockDir = path.join(this.config.datastore_dir!, ".opensphere-ha", "locks");
    fs.mkdirSync(lockDir, { recursive: true });
    const lockFile = path.join(lockDir, `${vmId}.lock`);
    let lockFd: number | null = null;
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        lockFd = fs.openSync(lockFile, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
        fs.writeSync(lockFd, JSON.stringify({ owner: this.config.host_id, pid: process.pid, at: Date.now() }));
        break;
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code !== "EEXIST") return false;
        // Reap stale lock older than 15s (crashed host)
        try {
          const st = fs.statSync(lockFile);
          if (Date.now() - st.mtimeMs > 15_000) fs.rmSync(lockFile, { force: true });
        } catch {
          // raced with unlock
        }
      }
    }
    if (lockFd === null) return false;
    try {
      const cur = this.getRegistryEntry(vmId);
      if (opts.expectEpoch !== undefined && cur && cur.epoch !== opts.expectEpoch) return false;
      const replicaHost = opts.replica_host !== undefined ? opts.replica_host : (cur?.replica_host ?? null);
      const entry: HaRegistryEntry = {
        vm_id: vmId,
        owner: this.config.host_id,
        epoch: (cur?.epoch ?? 0) + 1,
        replica_host: replicaHost,
        protection: opts.protection !== undefined ? opts.protection : replicaHost ? "replica" : (cur?.protection ?? (cur?.replica_host ? "replica" : null)),
        spec,
        updated_at: new Date().toISOString(),
      };
      const tmp = path.join(dir, `.${vmId}.${this.config.host_id}.${process.pid}.tmp`);
      fs.writeFileSync(tmp, JSON.stringify(entry, null, 2));
      fs.renameSync(tmp, path.join(dir, `${vmId}.json`));
      const after = this.getRegistryEntry(vmId);
      return after?.owner === this.config.host_id && after.epoch === entry.epoch;
    } finally {
      try {
        fs.closeSync(lockFd);
      } catch {
        // ignore
      }
      fs.rmSync(lockFile, { force: true });
    }
  }

  unregister(vmId: string) {
    if (!HOST_ID_RE.test(vmId)) return;
    const dir = this.regDir();
    if (!dir) return;
    const e = this.getRegistryEntry(vmId);
    if (e && e.owner === this.config.host_id) fs.rmSync(path.join(dir, `${vmId}.json`), { force: true });
  }

  /** On hostd start: VMs that another host now owns must not be started here again. */
  ownedElsewhere(vmId: string): boolean {
    const e = this.getRegistryEntry(vmId);
    return !!e && e.owner !== this.config.host_id;
  }

  // ---- heartbeats ----
  // Datastore I/O is asynchronous and time-bounded: on a hard-mounted NFS datastore that has
  // become unreachable, a synchronous call would block the event loop and with it the
  // isolation response. A write still outstanding from a previous tick is not re-issued.
  private dsWriteInFlight = false;
  private dsWriteStartedAt = 0;
  private datastoreReachable = true;

  /**
   * A heartbeat write counts as stuck only after a grace period: one write that is merely slower than a tick (a busy
   * NFS server, a loaded host) must not flap the datastore to unreachable. A hung mount never completes the write,
   * so it is still detected, at most one extra interval later.
   */
  private datastoreWriteStuck(now = Date.now()): boolean {
    return this.dsWriteInFlight && now - this.dsWriteStartedAt >= Math.max(2 * this.config.interval_ms, 1000);
  }

  private writeDatastoreHeartbeat() {
    if (!this.config.datastore_dir || this.dsWriteInFlight) return;
    this.dsSeq += 1;
    const f = path.join(this.config.datastore_dir, ".opensphere-ha", "hb", this.config.host_id);
    this.dsWriteInFlight = true;
    this.dsWriteStartedAt = Date.now();
    fs.promises
      .writeFile(`${f}.tmp`, String(this.dsSeq))
      .then(() => fs.promises.rename(`${f}.tmp`, f))
      .then(() => {
        if (!this.datastoreReachable) this.log("ha.datastore.ok", "datastore heartbeat writes resumed");
        this.datastoreReachable = true;
      })
      .catch((e) => this.log("ha.datastore.error", e instanceof Error ? e.message : String(e)))
      .finally(() => {
        this.dsWriteInFlight = false;
      });
  }

  /** `writeStuck`: our heartbeat write from a *previous* tick is still outstanding (the one this tick just issued
   *  is always in flight and says nothing about the datastore). */
  private async readDatastoreSeq(hostId: string, writeStuck: boolean): Promise<number> {
    if (!this.config.datastore_dir || writeStuck) {
      // A stuck write means our own view of the datastore is stale; do not trust reads either.
      if (writeStuck && this.datastoreReachable) {
        this.datastoreReachable = false;
        this.log("ha.datastore.unreachable", "datastore heartbeat write still pending");
      }
      return -1;
    }
    const read = fs.promises.readFile(path.join(this.config.datastore_dir, ".opensphere-ha", "hb", hostId), "utf-8").then((s) => Number(s) || 0);
    const timeout = new Promise<number>((resolve) => setTimeout(() => resolve(-1), Math.min(1000, this.config.interval_ms)));
    return Promise.race([read.catch(() => -1), timeout]);
  }

  private async probePeer(p: HaPeer): Promise<boolean> {
    try {
      const r = await fetch(`${p.url}/host/v1/health`, { signal: AbortSignal.timeout(Math.min(1500, this.config.interval_ms * 2)) });
      if (r.ok) {
        const body = (await r.json().catch(() => ({}))) as { memory_mb?: unknown; cpu_cores?: unknown };
        const mem = Number(body.memory_mb);
        const cores = Number(body.cpu_cores);
        const rt = this.peers.get(p.host_id);
        if (rt && Number.isFinite(mem) && mem > 0) rt.memory_mb = mem;
        if (rt && Number.isFinite(cores) && cores > 0) rt.cpu_cores = cores;
      }
      return r.ok;
    } catch {
      return false;
    }
  }

  /**
   * Strict majority quorum check for split-brain prevention:
   * - N >= 3 (odd): requires strict majority alive > floor(N / 2). Witness is NEVER used on odd clusters
   *   (otherwise a 1-node minority on a 3-node cluster could tie-break while the 2-node majority is alive).
   * - N >= 4 (even): requires alive > N / 2, or an exact 50/50 tie (alive === N / 2) with witness vote.
   * - N === 2: if witness_url is configured, requires witness tie-breaker vote when peer is unreachable.
   */
  async checkQuorum(): Promise<{ quorate: boolean; alive: number; total: number; witness_vote?: boolean }> {
    const total = this.peers.size + 1;
    const alivePeers = Array.from(this.peers.values()).filter((r) => r.state === "alive").length;
    const alive = alivePeers + 1;
    if (total === 1) return { quorate: true, alive, total };
    if (total >= 3) {
      if (alive > Math.floor(total / 2)) return { quorate: true, alive, total };
      if (this.config.witness_url && total % 2 === 0 && alive === total / 2) {
        const vote = await this.requestWitnessVote();
        return { quorate: vote, alive, total, witness_vote: vote };
      }
      return { quorate: false, alive, total };
    }
    // 2-node cluster
    if (alive === 2) return { quorate: true, alive, total };
    if (this.config.witness_url) {
      const vote = await this.requestWitnessVote();
      return { quorate: vote, alive, total, witness_vote: vote };
    }
    return { quorate: true, alive, total };
  }

  private async requestWitnessVote(): Promise<boolean> {
    if (!this.config.witness_url) return false;
    try {
      const r = await fetch(`${this.config.witness_url}/vote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cluster_id: this.config.cluster_id, host_id: this.config.host_id }),
        signal: AbortSignal.timeout(2500),
      });
      if (!r.ok) return false;
      const d = (await r.json().catch(() => ({}))) as { granted?: boolean };
      return d.granted === true;
    } catch {
      return false;
    }
  }

  // ---- admission control (RAM + CPU across all N-failure combinations) ----
  admissionCheck(vmId: string, memoryMb: number, vcpus = 0): { ok: boolean; reason?: string; plan?: Record<string, unknown> } {
    const n = this.config.admission_control.host_failures_to_tolerate;
    if (!n) return { ok: true };
    const cap: Record<string, number> = { [this.config.host_id]: this.hooks.memoryCapacityMb?.() ?? 0 };
    const cpuRatio = this.config.admission_control.cpu_oversubscribe_ratio ?? 4;
    const cpuCap: Record<string, number> = { [this.config.host_id]: (this.hooks.cpuCoresCapacity?.() ?? 0) * cpuRatio };
    for (const rt of this.peers.values()) {
      cap[rt.peer.host_id] = rt.state === "alive" && rt.memory_mb ? rt.memory_mb : 0;
      cpuCap[rt.peer.host_id] = rt.state === "alive" && rt.cpu_cores ? rt.cpu_cores * cpuRatio : 0;
    }
    const demand: Record<string, number> = Object.fromEntries(Object.keys(cap).map((h) => [h, 0]));
    const cpuDemand: Record<string, number> = Object.fromEntries(Object.keys(cap).map((h) => [h, 0]));
    for (const e of this.readRegistry()) {
      if (e.vm_id === vmId || !(e.owner in demand) || haPriorityOf(e.spec) === "disabled") continue;
      demand[e.owner] += Number(e.spec.memory_mb) || 0;
      cpuDemand[e.owner] += Number(e.spec.vcpus) || 0;
    }
    demand[this.config.host_id] += memoryMb;
    cpuDemand[this.config.host_id] += vcpus;
    const hosts = Object.keys(cap);
    if (hosts.length <= n) return { ok: false, reason: `admission control: ${hosts.length} host(s) cannot tolerate ${n} host failure(s)` };
    const combos = (arr: string[], k: number): string[][] => (k === 0 ? [[]] : arr.flatMap((h, i) => combos(arr.slice(i + 1), k - 1).map((c) => [h, ...c])));
    for (const failed of combos(hosts, n)) {
      const need = failed.reduce((s, h) => s + demand[h], 0);
      const spare = hosts.filter((h) => !failed.includes(h)).reduce((s, h) => s + Math.max(0, cap[h] - demand[h]), 0);
      if (need > spare) {
        return {
          ok: false,
          reason: `admission control: if ${failed.join(" + ")} failed, ${need} MiB of protected VMs would need restarting but the other hosts have ${spare} MiB free (host_failures_to_tolerate=${n})`,
          plan: { capacity_mb: cap, protected_demand_mb: demand },
        };
      }
      const checkCpu = vcpus > 0 && Object.values(cpuCap).every((v) => v > 0);
      if (checkCpu) {
        const needCpu = failed.reduce((s, h) => s + cpuDemand[h], 0);
        const spareCpu = hosts.filter((h) => !failed.includes(h)).reduce((s, h) => s + Math.max(0, cpuCap[h] - cpuDemand[h]), 0);
        if (needCpu > spareCpu) {
          return {
            ok: false,
            reason: `admission control (CPU): if ${failed.join(" + ")} failed, ${needCpu} vCPUs need failover but survivors have ${spareCpu} vCPU capacity`,
            plan: { cpu_capacity: cpuCap, cpu_demand: cpuDemand },
          };
        }
      }
    }
    return { ok: true, plan: { capacity_mb: cap, protected_demand_mb: demand, cpu_capacity: cpuCap, cpu_demand: cpuDemand } };
  }

  // ---- capacity-aware re-protection after a failover ----
  private reprotectTried = new Map<string, number>();
  private reprotecting = false;
  private async reprotect() {
    if (!this.hooks.replicateTo) return;
    const alive = Array.from(this.peers.values())
      .filter((r) => r.state === "alive")
      .sort((a, b) => (b.memory_mb ?? 0) - (a.memory_mb ?? 0));
    if (!alive.length) return;
    for (const e of this.registryCache) {
      if (e.owner !== this.config.host_id || e.protection !== "replica" || e.replica_host) continue;
      if (!this.hooks.isRunningLocally?.(e.vm_id)) continue;
      if (Date.now() - (this.reprotectTried.get(e.vm_id) ?? 0) < 30_000) continue;
      this.reprotectTried.set(e.vm_id, Date.now());
      const target = alive[0].peer;
      try {
        await this.hooks.replicateTo(e.vm_id, target);
        this.log("ha.reprotect.ok", `${e.vm_id} replicated to ${target.host_id} again (protection restored after failover)`, { vm_id: e.vm_id, peer: target.host_id });
      } catch (err) {
        this.log("ha.reprotect.retry", `${e.vm_id}: ${err instanceof Error ? err.message : String(err)}; retrying in 30 s`, { vm_id: e.vm_id });
      }
    }
  }

  private async pingIsolationAddress(): Promise<boolean> {
    if (!this.config.isolation_address) return true;
    try {
      await execFileAsync("ping", ["-c", "1", "-W", "1", "--", this.config.isolation_address], { timeout: 3000 });
      return true;
    } catch {
      return false;
    }
  }

  private leaderId(): string {
    const alive = [this.config.host_id, ...Array.from(this.peers.values()).filter((r) => r.state === "alive").map((r) => r.peer.host_id)];
    return alive.sort()[0];
  }

  /** Registry snapshot for status/health, refreshed asynchronously so a stalled NFS mount never blocks the API. */
  private registryCache: HaRegistryEntry[] = [];
  private registryRefreshing = false;

  private refreshRegistryCache() {
    const dir = this.regDir();
    if (!dir || this.registryRefreshing) return;
    this.registryRefreshing = true;
    const work = (async () => {
      const out: HaRegistryEntry[] = [];
      for (const f of await fs.promises.readdir(dir)) {
        if (!f.endsWith(".json")) continue;
        try {
          const parsed = JSON.parse(await fs.promises.readFile(path.join(dir, f), "utf-8")) as HaRegistryEntry;
          if (HOST_ID_RE.test(String(parsed.vm_id || "")) && HOST_ID_RE.test(String(parsed.owner || ""))) out.push(parsed);
        } catch {
          // skip partial entries
        }
      }
      this.registryCache = out;
    })();
    work.catch(() => undefined).finally(() => {
      this.registryRefreshing = false;
    });
  }

  get isIsolated() {
    return this.isolated;
  }

  private async tick() {
    if (this.busy) return;
    this.busy = true;
    try {
      const writeStuck = this.datastoreWriteStuck();
      this.writeDatastoreHeartbeat();
      this.refreshRegistryCache();
      const now = Date.now();
      await Promise.all(
        Array.from(this.peers.values()).map(async (rt) => {
          const [ok, seq] = await Promise.all([this.probePeer(rt.peer), this.readDatastoreSeq(rt.peer.host_id, writeStuck)]);
          if (seq >= 0 && seq !== rt.ds_seq) {
            rt.ds_seq = seq;
            rt.ds_seq_changed_at = now;
          }
          if (ok) {
            rt.last_net_ok = now;
            this.lastPeerContact = now;
            if (rt.state !== "alive") this.log("ha.peer.alive", `${rt.peer.host_id} heartbeat ok`, { peer: rt.peer.host_id, previous: rt.state });
            rt.state = "alive";
            rt.handled = false;
          }
        }),
      );

      // Self-isolation check. Losing every peer only means *this* host is cut off if the isolation address is
      // unreachable too; otherwise (e.g. the only peer of a two-host cluster died) fall through and treat the
      // silent peers as failed.
      if (this.peers.size > 0 && now - this.lastPeerContact > this.config.failure_timeout_ms) {
        if (!this.isolated && !(await this.pingIsolationAddress())) {
          this.isolated = true;
          this.log("ha.self.isolated", `no peer heartbeats for ${now - this.lastPeerContact}ms and isolation address unreachable`);
          if (this.config.isolation_response === "poweroff") {
            for (const vmId of this.hooks.protectedLocalVms()) {
              await this.hooks.powerOffVm(vmId).catch(() => undefined);
              this.log("ha.isolation.poweroff", `powered off ${vmId} (isolation response)`, { vm_id: vmId });
            }
          }
        }
        if (this.isolated) return;
      }
      if (this.isolated && now - this.lastPeerContact <= this.config.failure_timeout_ms) {
        this.isolated = false;
        this.log("ha.self.rejoined", "peer heartbeats restored");
      }

      for (const rt of this.peers.values()) {
        // Fix boot-dead peer bug: peers stuck in "unknown" past failure_timeout_ms ALSO transition to isolated/failed!
        if ((rt.state === "alive" || rt.state === "unknown") && now - rt.last_net_ok > this.config.failure_timeout_ms) {
          const dsAlive = rt.ds_seq >= 0 && now - rt.ds_seq_changed_at < this.config.failure_timeout_ms;
          rt.state = dsAlive ? "isolated" : "failed";
          this.log(`ha.peer.${rt.state}`, `${rt.peer.host_id}: no network heartbeat for ${now - rt.last_net_ok}ms, datastore heartbeat ${dsAlive ? "still advancing" : "stopped"}`, {
            peer: rt.peer.host_id,
          });
        }
        if ((rt.state === "isolated" || rt.state === "failed" || rt.state === "fence-failed") && !rt.handled) {
          if (rt.state === "fence-failed" && rt.fence_retry_after && now < rt.fence_retry_after) continue;
          await this.recoverFrom(rt);
        }
      }
      if (!this.reprotecting) {
        this.reprotecting = true;
        void this.reprotect().finally(() => {
          this.reprotecting = false;
        });
      }
    } finally {
      this.busy = false;
    }
  }

  private async recoverFrom(rt: PeerRuntime) {
    const failedId = rt.peer.host_id;
    // Strict majority quorum / witness guard before fencing or restarting failed peer's VMs
    const quorum = await this.checkQuorum();
    if (!quorum.quorate) {
      this.log("ha.quorum.lost", `refusing to fence/recover ${failedId}: partition lacks quorum (${quorum.alive}/${quorum.total})`, { peer: failedId, ...quorum });
      return;
    }
    // 2-node asymmetric fence delay: higher host_id yields briefly so lower host_id wins deterministically (prevents mutual STONITH)
    if (this.peers.size === 1 && this.config.host_id > failedId && (this.config.two_node_fence_delay_ms ?? 0) > 0) {
      await new Promise((r) => setTimeout(r, this.config.two_node_fence_delay_ms));
      if (await this.probePeer(rt.peer)) {
        rt.state = "alive";
        rt.last_net_ok = Date.now();
        return;
      }
    }
    const leader = this.leaderId();
    const registry = this.readRegistry().filter((e) => e.owner === failedId);
    const byPriority = <T extends { spec: Record<string, unknown> }>(xs: T[]) => xs.slice().sort((a, b) => PRIORITY_ORDER[haPriorityOf(a.spec)] - PRIORITY_ORDER[haPriorityOf(b.spec)]);
    const mine = byPriority(registry.filter((e) => (e.replica_host ? e.replica_host === this.config.host_id : leader === this.config.host_id)));
    const replicas = byPriority(this.hooks.localReplicas().filter((r) => r.source_host === failedId && !mine.some((m) => m.vm_id === r.vm_id)));
    if (mine.length === 0 && replicas.length === 0) {
      rt.handled = true;
      this.log("ha.recover.skip", `${failedId}: nothing for ${this.config.host_id} to restart (leader=${leader})`, { peer: failedId });
      return;
    }

    rt.state = "fencing";
    this.log("ha.fence.start", `fencing ${failedId} via ${rt.peer.fence?.type || "none"}`, { peer: failedId, fence: redactFence(rt.peer.fence) });
    const res = await fenceHost(rt.peer.fence || { type: "none" });
    if (!res.fenced && this.config.require_fence) {
      rt.state = "fence-failed";
      rt.fence_attempts = (rt.fence_attempts ?? 0) + 1;
      const backoffMs = Math.min(60_000, this.config.interval_ms * Math.pow(2, Math.min(6, rt.fence_attempts)));
      rt.fence_retry_after = Date.now() + backoffMs;
      this.log("ha.fence.failed", `${failedId}: ${res.detail}; VMs NOT restarted (split-brain protection, next retry in ${backoffMs}ms)`, { peer: failedId, backoff_ms: backoffMs, ...res });
      return;
    }
    rt.fence_attempts = 0;
    rt.fence_retry_after = undefined;
    rt.state = res.fenced ? "fenced" : "unfenced";
    this.log(res.fenced ? "ha.fence.ok" : "ha.fence.skipped", `${failedId}: ${res.detail} in ${res.elapsed_ms}ms`, { peer: failedId, ...res });
    // One restart list in priority order: registered VMs this host must restart (shared storage as leader, or
    // replica holder) and local replicas of the failed host the registry does not attribute here.
    type Job = { kind: "registered"; e: HaRegistryEntry } | { kind: "replica"; r: HaLocalReplica };
    const jobs: Job[] = [...mine.map((e) => ({ kind: "registered" as const, e })), ...replicas.map((r) => ({ kind: "replica" as const, r }))].sort(
      (x, y) => PRIORITY_ORDER[haPriorityOf(x.kind === "registered" ? x.e.spec : x.r.spec)] - PRIORITY_ORDER[haPriorityOf(y.kind === "registered" ? y.e.spec : y.r.spec)],
    );
    for (const job of jobs) {
      if (job.kind === "replica") {
        const r = job.r;
        if (haPriorityOf(r.spec) === "disabled") {
          this.log("ha.restart.disabled", `${r.vm_id}: restart priority "disabled"; not restarted`, { vm_id: r.vm_id });
          continue;
        }
        try {
          this.claim(r.vm_id, r.spec, { replica_host: null, protection: "replica" });
          await this.hooks.releaseReplica(r.vm_id);
          await this.hooks.restartVm(r.spec, r.disk_path);
          this.log("ha.restart.ok", `${r.vm_id} restarted on ${this.config.host_id} from synchronous replica`, { vm_id: r.vm_id, source: "replica" });
        } catch (err) {
          this.log("ha.restart.error", `${r.vm_id}: ${err instanceof Error ? err.message : String(err)}`, { vm_id: r.vm_id });
        }
        continue;
      }
      const e = job.e;
      if (haPriorityOf(e.spec) === "disabled") {
        this.log("ha.restart.disabled", `${e.vm_id}: restart priority "disabled"; not restarted`, { vm_id: e.vm_id });
        continue;
      }
      const replicaHere = this.hooks.localReplicas().find((r) => r.vm_id === e.vm_id);
      if (!(await this.hooks.canRun(e.spec, replicaHere?.disk_path))) {
        this.log("ha.restart.unavailable", `${e.vm_id}: disk not reachable from ${this.config.host_id} (local storage on ${failedId}, no replica here); not claimed`, { vm_id: e.vm_id });
        continue;
      }
      // restarting from our replica makes it the primary: no replica now, protection stays wanted (re-protect)
      if (!this.claim(e.vm_id, e.spec, { expectEpoch: e.epoch, ...(e.replica_host === this.config.host_id || replicaHere ? { replica_host: null } : {}) })) {
        this.log("ha.restart.lost-claim", `${e.vm_id}: another host claimed it first`, { vm_id: e.vm_id });
        continue;
      }
      try {
        if (replicaHere) await this.hooks.releaseReplica(e.vm_id);
        await this.hooks.restartVm(e.spec, replicaHere?.disk_path);
        this.log("ha.restart.ok", `${e.vm_id} restarted on ${this.config.host_id}${replicaHere ? " from synchronous replica" : " from shared datastore"}`, {
          vm_id: e.vm_id,
          source: replicaHere ? "replica" : "shared",
        });
      } catch (err) {
        this.log("ha.restart.error", `${e.vm_id}: ${err instanceof Error ? err.message : String(err)}`, { vm_id: e.vm_id });
      }
    }
    rt.handled = true;
  }

  status() {
    return {
      enabled: this.config.enabled,
      cluster_id: this.config.cluster_id,
      host_id: this.config.host_id,
      leader: this.leaderId(),
      isolated: this.isolated,
      datastore_dir: this.config.datastore_dir,
      interval_ms: this.config.interval_ms,
      failure_timeout_ms: this.config.failure_timeout_ms,
      self_fence: this.config.self_fence ?? null,
      peers: Array.from(this.peers.values()).map((r) => ({
        host_id: r.peer.host_id,
        url: r.peer.url,
        state: r.state,
        last_heartbeat_ms_ago: Date.now() - r.last_net_ok,
        datastore_seq: r.ds_seq,
        fence: redactFence(r.peer.fence),
      })),
      admission_control: this.config.admission_control,
      registry: this.registryCache.map((e) => ({ vm_id: e.vm_id, owner: e.owner, epoch: e.epoch, replica_host: e.replica_host, protection: e.protection ?? null, ha_priority: haPriorityOf(e.spec) })),
      events: this.events.slice(-100),
    };
  }
}
