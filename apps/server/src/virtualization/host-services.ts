/**
 * Control-plane orchestration of opensphere-hostd host services — clean-room MIT.
 *
 * hostd owns the data plane on each host (kernel overlays, DFW apply, HA agent, replication). This
 * module drives it cluster-wide the way vCenter drives ESXi + FDM + NSX host preparation:
 *   - overlays: deploy one segment to every hostd host in a cluster with the full peer (VTEP) list
 *   - DFW: push the compiled `opensphere_dfw` ruleset to every host (bridge family for overlays)
 *   - HA: configure every host's HA agent with its peers and their out-of-band fence devices;
 *         fence credentials are passed through to the hosts and never stored in the control plane
 *   - replication: start/inspect/stop synchronous VM disk replication between two hosts
 * Without OPENSPHERE_ENABLE_LIVE_DRIVERS=1 every operation returns its validated plan (dry run).
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { DatabaseSync } from "node:sqlite";
import { fenceHost as bmcFence, getPowerState as bmcPowerState, type FenceConfig } from "../../../hostd/src/fence.js";
import { assertSafeHostAddress, isLiveDriversEnabled } from "../drivers/index.js";
import type { SsoService } from "../sso/oidc.js";
import { compileOvsFlowsFromDb, type OvsCompilationResult } from "./sdn.js";

export interface HostdHostRow {
  id: string;
  name: string;
  address: string;
  cluster_id: string;
  maintenance_mode: number;
}

export interface HostCall {
  host_id: string;
  host_name: string;
  method: string;
  url: string;
  body?: unknown;
}

export interface HostCallResult extends HostCall {
  ok: boolean;
  status?: number;
  result?: unknown;
  error?: string;
}

type FenceInput = { type: "redfish" | "ipmi" | "pdu" | "none"; [k: string]: unknown };

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function hostdBaseUrl(address: string): string {
  const addr = assertSafeHostAddress(address, "hostd address").replace(/\/+$/, "");
  if (addr.startsWith("http://") || addr.startsWith("https://")) return addr;
  return addr.includes(":") ? `http://${addr}` : `http://${addr}:8445`;
}

/** The host's underlay/VTEP IPv4: the host part of its management address (override with vtep_ips). */
export function hostVtepIp(address: string): string | null {
  const a = address.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  return IPV4_RE.test(a) ? a : null;
}

const SECRET_KEY_RE = /^(password|passwd|chap_password|mutual_chap_password|token|target_token|target_token_sealed|secret|ca_pem|private_key)$/i;

/** Deep-copy a host response with every secret-named field masked (hosts must never be able to
 *  bounce fence credentials or tokens back to API callers). */
export function scrubSecrets(v: unknown, depth = 0): unknown {
  if (depth > 12 || v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((x) => scrubSecrets(x, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    out[k] = SECRET_KEY_RE.test(k) && x !== undefined && x !== null && x !== "" ? "***" : scrubSecrets(x, depth + 1);
  }
  return out;
}

function redactFence(f: FenceInput | undefined) {
  if (!f) return { type: "none" };
  const { password: _p, ...rest } = f as Record<string, unknown>;
  return { ...rest, password: f.password ? "***" : undefined };
}

function badFence(msg: string): never {
  throw Object.assign(new Error(msg), { status: 400 });
}

function assertFenceSecret(hid: string, kind: "redfish" | "ipmi", f: FenceInput): void {
  if (!String(f.username || "").trim()) badFence(`fence for ${hid}: ${kind} username required`);
  if (!String(f.password || "") && f.preserve_password !== true) badFence(`fence for ${hid}: ${kind} password required`);
}

function validateClusterFence(hid: string, f: FenceInput | undefined, hostIds: ReadonlySet<string>): void {
  if (!hostIds.has(hid)) badFence(`fence given for unknown host ${hid}`);
  if (!f || !["redfish", "ipmi", "pdu", "none"].includes(String(f.type))) {
    badFence(`fence for ${hid}: type must be redfish, ipmi, pdu or none`);
  }
  if (f.type === "redfish") {
    if (!/^https?:\/\/\S+$/.test(String(f.url || ""))) badFence(`fence for ${hid}: redfish url required`);
    assertFenceSecret(hid, "redfish", f);
  } else if (f.type === "ipmi") {
    if (!String(f.host || "").trim()) badFence(`fence for ${hid}: ipmi host required`);
    assertFenceSecret(hid, "ipmi", f);
  } else if (f.type === "pdu") {
    if (!/^https?:\/\/\S+$/.test(String(f.url || "")) || !String(f.outlet || "").trim()) {
      badFence(`fence for ${hid}: pdu url and outlet required`);
    }
  }
}

export class HostServices {
  constructor(
    private db: DatabaseSync,
    private sso: SsoService,
    private compileNftables: () => { ruleset: string; sha256: string; rules_count: number },
    private fetchFn: typeof fetch = (i, init) => fetch(i, init),
    private compileOvs?: () => OvsCompilationResult,
  ) {}

  private token() {
    return process.env.OPENSPHERE_HOSTD_TOKEN || "";
  }

  /** Set while an agent dry run (MCP/A2A `dry_run=true`) is planning: validate everything, contact nothing. */
  private readonly planning = new AsyncLocalStorage<boolean>();

  /** Run `fn` in plan mode: the same validation and call construction as a real run, no host contact, no audit. */
  plan<T>(fn: () => Promise<T>): Promise<T> {
    return this.planning.run(true, fn);
  }

  live() {
    return isLiveDriversEnabled() && !this.planning.getStore();
  }

  hostdHosts(clusterId?: string): HostdHostRow[] {
    const sql = "SELECT id, name, address, cluster_id, maintenance_mode FROM hosts WHERE driver = 'hostd'" + (clusterId ? " AND cluster_id = ?" : "") + " ORDER BY name";
    return (clusterId ? this.db.prepare(sql).all(clusterId) : this.db.prepare(sql).all()) as unknown as HostdHostRow[];
  }

  hostdHost(hostId: string): HostdHostRow {
    const h = this.db.prepare("SELECT id, name, address, cluster_id, maintenance_mode, driver FROM hosts WHERE id = ?").get(hostId) as
      | (HostdHostRow & { driver: string })
      | undefined;
    if (!h) throw Object.assign(new Error(`Host ${hostId} not found`), { status: 404 });
    if (h.driver !== "hostd") throw Object.assign(new Error(`Host ${h.name} uses driver ${h.driver}; host services need opensphere-hostd`), { status: 409 });
    return h;
  }

  private clusterHosts(clusterId: string): HostdHostRow[] {
    const c = this.db.prepare("SELECT id FROM clusters WHERE id = ?").get(clusterId);
    if (!c) throw Object.assign(new Error(`Cluster ${clusterId} not found`), { status: 404 });
    const hosts = this.hostdHosts(clusterId);
    if (hosts.length === 0) throw Object.assign(new Error(`Cluster ${clusterId} has no opensphere-hostd hosts`), { status: 409 });
    return hosts;
  }

  private async call(c: HostCall, timeoutMs = 60_000): Promise<HostCallResult> {
    if (!this.live()) return { ...c, ok: true, result: { dry_run: true } };
    try {
      const tok = this.token();
      const r = await this.fetchFn(c.url, {
        method: c.method,
        headers: { "Content-Type": "application/json", ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
        body: c.body === undefined ? undefined : JSON.stringify(c.body),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await r.text();
      let json: unknown = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = text;
      }
      if (!r.ok) return { ...c, ok: false, status: r.status, error: String((json as { error?: string })?.error || `HTTP ${r.status}`) };
      return { ...c, ok: true, status: r.status, result: scrubSecrets(json) };
    } catch (e) {
      return { ...c, ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  }

  private redactCall<T extends HostCall>(c: T): T {
    const b = c.body as Record<string, unknown> | undefined;
    if (!b || !Array.isArray(b.peers) || !b.peers.length || typeof b.peers[0] !== "object") return c;
    return { ...c, body: { ...b, peers: (b.peers as Array<Record<string, unknown>>).map((p) => ({ ...p, token: p.token ? "***" : undefined, fence: redactFence(p.fence as FenceInput) })) } };
  }

  private async fanOut(action: string, target: string, actor: string, calls: HostCall[], timeoutMs?: number) {
    const results = await Promise.all(calls.map((c) => this.call(c, timeoutMs)));
    const ok = results.every((r) => r.ok);
    if (!this.planning.getStore()) {
      this.sso.recordAudit(actor, action, target, ok ? "success" : "error", {
        live: this.live(),
        hosts: results.map((r) => ({ host: r.host_name, ok: r.ok, error: r.error })),
      });
    }
    return {
      ok,
      live_executed: this.live(),
      dry_run: !this.live(),
      results: results.map((r) => ({ ...this.redactCall(r), body: this.live() ? undefined : this.redactCall(r).body })),
    };
  }

  // ---------------- per-host ----------------
  async hostStatus(hostId: string) {
    const h = this.hostdHost(hostId);
    const base = hostdBaseUrl(h.address);
    const [health, segments, ha] = await Promise.all([
      this.call({ host_id: h.id, host_name: h.name, method: "GET", url: `${base}/host/v1/health` }, 5000),
      this.call({ host_id: h.id, host_name: h.name, method: "GET", url: `${base}/host/v1/network/segments` }, 5000),
      this.call({ host_id: h.id, host_name: h.name, method: "GET", url: `${base}/host/v1/ha` }, 5000),
    ]);
    return {
      host_id: h.id,
      host_name: h.name,
      address: h.address,
      vtep_ip: hostVtepIp(h.address),
      live_executed: this.live(),
      reachable: this.live() ? health.ok : null, // null = not probed (dry run)
      health: health.result ?? null,
      segments: (segments.result as { items?: unknown[] } | null)?.items ?? [],
      ha: ha.result ?? null,
      error: health.ok ? undefined : health.error,
    };
  }

  async clusterStatus(clusterId: string) {
    const hosts = this.clusterHosts(clusterId);
    return { cluster_id: clusterId, live_executed: this.live(), hosts: await Promise.all(hosts.map((h) => this.hostStatus(h.id))) };
  }

  // ---------------- overlays ----------------
  async deployOverlay(clusterId: string, input: Record<string, unknown>, actor: string) {
    const hosts = this.clusterHosts(clusterId).filter((h) => !h.maintenance_mode);
    const id = String(input.id || "");
    if (!SAFE_ID_RE.test(id)) throw Object.assign(new Error("overlay id required (letters, digits, . _ -)"), { status: 400 });
    const vni = Number(input.vni);
    if (!Number.isInteger(vni) || vni < 1 || vni > 16_777_215) throw Object.assign(new Error("vni must be 1..16777215"), { status: 400 });
    const type = String(input.type || "geneve");
    if (input.datapath !== undefined && input.datapath !== "linux" && input.datapath !== "ovs") throw Object.assign(new Error("datapath must be linux or ovs"), { status: 400 });
    if (type !== "geneve" && type !== "vxlan") throw Object.assign(new Error("type must be geneve or vxlan"), { status: 400 });
    const overrides = (input.vtep_ips || {}) as Record<string, string>;
    // optional per-host bridge address on the segment (host-to-VM reachability, probes, gateways)
    const cidrs = (input.host_cidrs || {}) as Record<string, string>;
    for (const [hid, c] of Object.entries(cidrs)) {
      if (!hosts.some((h) => h.id === hid)) throw Object.assign(new Error(`host_cidrs given for unknown host ${hid}`), { status: 400 });
      if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(String(c))) throw Object.assign(new Error(`host_cidrs.${hid} must be an IPv4 CIDR`), { status: 400 });
    }
    const vtep = (h: HostdHostRow) => {
      const ip = overrides[h.id] || hostVtepIp(h.address);
      if (!ip || !IPV4_RE.test(ip)) throw Object.assign(new Error(`cannot derive a VTEP IPv4 for host ${h.name}; pass vtep_ips.${h.id}`), { status: 400 });
      return ip;
    };
    const peers = hosts.map(vtep);
    const calls = hosts.map((h) => ({
      host_id: h.id,
      host_name: h.name,
      method: "POST",
      url: `${hostdBaseUrl(h.address)}/host/v1/network/segments`,
      body: {
        id,
        vni,
        type,
        local_ip: vtep(h),
        peers,
        ...(input.mtu ? { mtu: Number(input.mtu) } : {}),
        ...(input.learning === false ? { learning: false } : {}),
        ...(input.underlay_dev ? { underlay_dev: String(input.underlay_dev) } : {}),
        ...(input.datapath === "ovs" ? { datapath: "ovs" } : {}),
        ...(cidrs[h.id] ? { host_cidr: cidrs[h.id] } : {}),
      },
    }));
    return { overlay: { id, vni, type, hosts: hosts.map((h) => h.name), vteps: peers }, ...(await this.fanOut("hostd.overlay.deploy", `${clusterId}/${id}`, actor, calls)) };
  }

  async removeOverlay(clusterId: string, segmentId: string, actor: string) {
    if (!SAFE_ID_RE.test(segmentId)) throw Object.assign(new Error("invalid overlay id"), { status: 400 });
    const calls = this.clusterHosts(clusterId).map((h) => ({ host_id: h.id, host_name: h.name, method: "DELETE", url: `${hostdBaseUrl(h.address)}/host/v1/network/segments/${encodeURIComponent(segmentId)}` }));
    return this.fanOut("hostd.overlay.remove", `${clusterId}/${segmentId}`, actor, calls);
  }

  // ---------------- distributed firewall (nftables + OVS OpenFlow) ----------------
  async applyDfw(clusterId: string, input: Record<string, unknown>, actor: string) {
    if (input.datapath === "ovs") {
      const compiled = this.compileOvs ? this.compileOvs() : compileOvsFlowsFromDb(this.db);
      const bridge = typeof input.bridge === "string" && input.bridge ? input.bridge : compiled.bridges[0] || "br-opensphere";
      const flows = Array.isArray(input.flows)
        ? input.flows
        : compiled.flows
            .filter((f) => f.bridge === bridge || !input.bridge)
            .map((f) => ({ table: f.table, priority: f.priority, match: f.match, actions: f.actions }));
      const calls = this.clusterHosts(clusterId).map((h) => ({
        host_id: h.id,
        host_name: h.name,
        method: "POST",
        url: `${hostdBaseUrl(h.address)}/host/v1/network/dfw/ovs`,
        body: { bridge, flows },
      }));
      const res = await this.fanOut("hostd.dfw.ovs.apply", clusterId, actor, calls);
      return { datapath: "ovs", bridge, sha256: compiled.sha256, rules_count: compiled.rules_count, flows_count: flows.length, ...res };
    }
    const family = input.family === "inet" ? "inet" : "bridge";
    const compiled = this.compileNftables();
    const calls = this.clusterHosts(clusterId).map((h) => ({ host_id: h.id, host_name: h.name, method: "POST", url: `${hostdBaseUrl(h.address)}/host/v1/network/dfw`, body: { ruleset: compiled.ruleset, family } }));
    const res = await this.fanOut("hostd.dfw.apply", clusterId, actor, calls);
    return { family, sha256: compiled.sha256, rules_count: compiled.rules_count, ...res, results: res.results.map((r) => ({ ...r, body: undefined })) };
  }

  async removeDfw(clusterId: string, family: string, actor: string) {
    const fam = family === "inet" ? "inet" : "bridge";
    const calls = this.clusterHosts(clusterId).map((h) => ({ host_id: h.id, host_name: h.name, method: "DELETE", url: `${hostdBaseUrl(h.address)}/host/v1/network/dfw?family=${fam}` }));
    return this.fanOut("hostd.dfw.remove", clusterId, actor, calls);
  }

  // ---------------- HA ----------------
  async configureHa(clusterId: string, input: Record<string, unknown>, actor: string) {
    const hosts = this.clusterHosts(clusterId);
    if (hosts.length < 2) throw Object.assign(new Error("HA needs at least two opensphere-hostd hosts in the cluster"), { status: 409 });
    const fences = (input.fence || {}) as Record<string, FenceInput>;
    const hostIds = new Set(hosts.map((h) => h.id));
    for (const [hid, f] of Object.entries(fences)) validateClusterFence(hid, f, hostIds);
    const requireFence = input.require_fence !== false;
    const missing = hosts.filter((h) => !fences[h.id] || fences[h.id].type === "none").map((h) => h.name);
    const base = {
      enabled: input.enabled !== false,
      cluster_id: clusterId,
      datastore_dir: input.datastore_dir ? String(input.datastore_dir) : undefined,
      interval_ms: input.interval_ms ? Number(input.interval_ms) : 1000,
      failure_timeout_ms: input.failure_timeout_ms ? Number(input.failure_timeout_ms) : 6000,
      isolation_address: input.isolation_address ? String(input.isolation_address) : undefined,
      isolation_response: input.isolation_response === "leave" ? "leave" : "poweroff",
      require_fence: requireFence,
      ...(input.witness_url ? { witness_url: String(input.witness_url) } : {}),
      ...(input.two_node_fence_delay_ms !== undefined ? { two_node_fence_delay_ms: Number(input.two_node_fence_delay_ms) } : {}),
      ...(input.rados_pool ? { rados_pool: String(input.rados_pool) } : {}),
      ...(input.admission_control ? { admission_control: input.admission_control } : {}),
    };
    const token = this.token() || undefined;
    const calls = hosts.map((h) => ({
      host_id: h.id,
      host_name: h.name,
      method: "PUT",
      url: `${hostdBaseUrl(h.address)}/host/v1/ha`,
      body: {
        ...base,
        host_id: h.id,
        self_fence: redactFence(fences[h.id] || { type: "none" }),
        peers: hosts.filter((p) => p.id !== h.id).map((p) => ({ host_id: p.id, url: hostdBaseUrl(p.address), token, fence: fences[p.id] || { type: "none" } })),
      },
    }));
    const res = await this.fanOut("hostd.ha.configure", clusterId, actor, calls);
    return {
      cluster_id: clusterId,
      hosts: hosts.map((h) => h.name),
      warnings: missing.length ? [`no fence device for ${missing.join(", ")}: ${requireFence ? "their VMs will NOT be restarted if they fail (split-brain protection)" : "restarts would happen without fencing"}`] : [],
      ...res,
    };
  }

  async disableHa(clusterId: string, actor: string) {
    const calls = this.clusterHosts(clusterId).map((h) => ({ host_id: h.id, host_name: h.name, method: "DELETE", url: `${hostdBaseUrl(h.address)}/host/v1/ha` }));
    return this.fanOut("hostd.ha.disable", clusterId, actor, calls);
  }

  async haStatus(clusterId: string) {
    const hosts = this.clusterHosts(clusterId);
    const res = await Promise.all(hosts.map((h) => this.call({ host_id: h.id, host_name: h.name, method: "GET", url: `${hostdBaseUrl(h.address)}/host/v1/ha` }, 5000)));
    return {
      cluster_id: clusterId,
      live_executed: this.live(),
      agents: res.map((r) => ({ host_id: r.host_id, host_name: r.host_name, reachable: this.live() ? r.ok : null, status: r.result ?? null, error: r.error })),
    };
  }

  // ---------------- replication ----------------
  /** hostd addresses a VM by its own id: for VMs imported from the host that is external_id, not our id. */
  private vmHost(vmId: string) {
    const vm = this.db.prepare("SELECT id, name, host_id, external_id FROM vms WHERE id = ?").get(vmId) as { id: string; name: string; host_id: string; external_id: string | null } | undefined;
    if (!vm) throw Object.assign(new Error(`VM ${vmId} not found`), { status: 404 });
    const hid = vm.external_id || vm.id;
    if (!SAFE_ID_RE.test(hid)) throw Object.assign(new Error(`VM ${vmId} has an invalid host-side id`), { status: 409 });
    return { vm: { ...vm, hid }, host: this.hostdHost(vm.host_id) };
  }

  /** mode sync = write-blocking mirror (RPO 0); zfs = snapshot send/recv every interval_sec (zvol disks; RPO = interval). */
  async startReplication(vmId: string, targetHostId: string, actor: string, opts: { mode?: unknown; interval_sec?: unknown } = {}) {
    const { vm, host } = this.vmHost(vmId);
    const target = this.hostdHost(targetHostId);
    if (target.id === host.id) throw Object.assign(new Error("replica target must be a different host"), { status: 400 });
    const zfs = opts.mode === "zfs";
    const res = await this.fanOut(zfs ? "hostd.zfs-replication.start" : "hostd.replication.start", vm.id, actor, [
      {
        host_id: host.id,
        host_name: host.name,
        method: "POST",
        url: `${hostdBaseUrl(host.address)}/host/v1/vms/${encodeURIComponent(vm.hid)}/${zfs ? "zfs-replication" : "replication"}`,
        body: { target_url: hostdBaseUrl(target.address), target_token: this.token() || undefined, ...(zfs && opts.interval_sec !== undefined ? { interval_sec: Number(opts.interval_sec) } : {}) },
      },
    ], 600_000);
    return { vm_id: vm.id, mode: zfs ? "zfs" : "sync", source_host: host.name, target_host: target.name, ...res, results: res.results.map((r) => ({ ...r, body: undefined })) };
  }

  async replicationStatus(vmId: string) {
    const { vm, host } = this.vmHost(vmId);
    const base = `${hostdBaseUrl(host.address)}/host/v1/vms/${encodeURIComponent(vm.hid)}`;
    const [r, z] = await Promise.all([
      this.call({ host_id: host.id, host_name: host.name, method: "GET", url: `${base}/replication` }, 5000),
      this.call({ host_id: host.id, host_name: host.name, method: "GET", url: `${base}/zfs-replication` }, 5000),
    ]);
    return { vm_id: vm.id, source_host: host.name, live_executed: this.live(), ok: r.ok, status: r.result ?? null, zfs: z.ok ? z.result : null, error: r.error };
  }

  async stopReplication(vmId: string, actor: string, opts: { mode?: unknown } = {}) {
    const { vm, host } = this.vmHost(vmId);
    const zfs = opts.mode === "zfs";
    return this.fanOut(zfs ? "hostd.zfs-replication.stop" : "hostd.replication.stop", vm.id, actor, [
      { host_id: host.id, host_name: host.name, method: "DELETE", url: `${hostdBaseUrl(host.address)}/host/v1/vms/${encodeURIComponent(vm.hid)}/${zfs ? "zfs-replication" : "replication"}` },
    ]);
  }

  // ---------------- storage: ZFS pools + replication, Ceph ----------------
  async storageStatus(hostId: string) {
    const h = this.hostdHost(hostId);
    const base = hostdBaseUrl(h.address);
    const [st, ceph] = await Promise.all([
      this.call({ host_id: h.id, host_name: h.name, method: "GET", url: `${base}/host/v1/storage` }, 10_000),
      this.call({ host_id: h.id, host_name: h.name, method: "GET", url: `${base}/host/v1/storage/ceph/status` }, 20_000),
    ]);
    return { host_id: h.id, host_name: h.name, live_executed: this.live(), storage: st.result ?? null, ceph: ceph.result ?? null, error: st.ok ? undefined : st.error };
  }

  /** Create a ZFS pool on whole, unused disks of one host and register `<datastore>=zfs:<pool>/opensphere` there. */
  async createZfsPool(hostId: string, input: Record<string, unknown>, actor: string) {
    const h = this.hostdHost(hostId);
    const name = String(input.name || "");
    if (!/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(name)) throw Object.assign(new Error("invalid pool name"), { status: 400 });
    const devices = Array.isArray(input.devices) ? input.devices.map(String) : [];
    if (!devices.length) throw Object.assign(new Error("devices: at least one whole disk"), { status: 400 });
    const ds = input.datastore ? String(input.datastore) : null;
    if (ds !== null && !SAFE_ID_RE.test(ds)) throw Object.assign(new Error("invalid datastore name"), { status: 400 });
    const layout = input.layout === undefined ? "stripe" : String(input.layout);
    if (!["stripe", "mirror", "raidz1", "raidz2", "raidz3"].includes(layout)) {
      throw Object.assign(new Error(`unsupported ZFS pool layout: ${layout}`), { status: 400 });
    }
    const base = hostdBaseUrl(h.address);
    const zfsBody: Record<string, unknown> = {
      name,
      devices,
      force: input.force === true,
      layout,
      ...(Array.isArray(input.spares) ? { spares: input.spares.map(String) } : {}),
      ...(Array.isArray(input.log) ? { log: input.log.map(String) } : {}),
      ...(Array.isArray(input.cache) ? { cache: input.cache.map(String) } : {}),
      ...(Array.isArray(input.special) ? { special: input.special.map(String) } : {}),
      ...(input.encryption && typeof input.encryption === "object" ? { encryption: input.encryption } : {}),
      ...(input.ashift !== undefined ? { ashift: Number(input.ashift) } : {}),
    };
    const calls: HostCall[] = [{ host_id: h.id, host_name: h.name, method: "POST", url: `${base}/host/v1/storage/zfs/pools`, body: zfsBody }];
    const pool = await this.fanOut("hostd.zfs.pool.create", `${h.id}/${name}`, actor, calls, 180_000);
    if (!pool.ok || !ds) return { host: h.name, pool: name, ...pool };
    const reg = await this.fanOut("hostd.datastore.add", `${h.id}/${ds}`, actor, [{ host_id: h.id, host_name: h.name, method: "POST", url: `${base}/host/v1/storage/datastores`, body: { name: ds, root: `zfs:${name}/opensphere` } }]);
    return { host: h.name, pool: name, datastore: ds, ok: reg.ok, live_executed: this.live(), dry_run: !this.live(), results: [...pool.results, ...reg.results] };
  }

  /**
   * Deploy Ceph across the cluster's hostd hosts: bootstrap mon+mgr on one host, join the others, one BlueStore OSD
   * per given disk, then a replicated pool that every host registers as an `rbd:` datastore. Steps run in order and
   * stop at the first failure (the result says which).
   */
  async deployCeph(clusterId: string, input: Record<string, unknown>, actor: string) {
    const hosts = this.clusterHosts(clusterId);
    const mon = hosts.find((h) => h.id === String(input.mon_host_id || ""));
    if (!mon) throw Object.assign(new Error("mon_host_id must be a hostd host of this cluster"), { status: 400 });
    const net = String(input.public_network || "");
    if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(net)) throw Object.assign(new Error("public_network must be an IPv4 CIDR"), { status: 400 });
    const monIp = String(input.mon_ip || hostVtepIp(mon.address) || "");
    if (!IPV4_RE.test(monIp)) throw Object.assign(new Error("mon_ip required (cannot derive it from the host address)"), { status: 400 });
    const osds = (input.osds || {}) as Record<string, string[]>;
    for (const [hid, devs] of Object.entries(osds)) {
      if (!hosts.some((h) => h.id === hid)) throw Object.assign(new Error(`osds given for unknown host ${hid}`), { status: 400 });
      if (!Array.isArray(devs) || !devs.length || devs.some((d) => !/^\/dev\/[A-Za-z0-9/_.:-]{1,64}$/.test(String(d)))) throw Object.assign(new Error(`osds.${hid}: list of /dev paths`), { status: 400 });
    }
    const pool = (input.pool || {}) as Record<string, unknown>;
    const poolName = String(pool.name || "opensphere");
    if (!SAFE_ID_RE.test(poolName)) throw Object.assign(new Error("invalid pool name"), { status: 400 });
    const dsName = String(input.datastore || "ceph01");
    if (!SAFE_ID_RE.test(dsName)) throw Object.assign(new Error("invalid datastore name"), { status: 400 });
    const url = (h: HostdHostRow, p: string) => `${hostdBaseUrl(h.address)}${p}`;
    const steps: Array<{ step: string; ok: boolean; results: unknown }> = [];
    const runStep = async (step: string, calls: HostCall[], timeoutMs = 600_000) => {
      const r = await this.fanOut(`hostd.ceph.${step}`, clusterId, actor, calls, timeoutMs);
      steps.push({ step, ok: r.ok, results: r.results.map((x) => ({ host: x.host_name, ok: x.ok, error: x.error, result: x.result })) });
      return r;
    };
    const defaultPoolSize = hosts.length >= 3 ? 3 : 2;
    const desiredSize = Number(pool.size ?? defaultPoolSize);
    const desiredMinSize = pool.min_size ?? (desiredSize >= 3 ? 2 : 1);
    // Multi-mon HA: promote up to 3 (or 5) odd monitors + standby mgr when >= 3 hosts exist
    const extraMonHosts = hosts.filter((h) => h.id !== mon.id).slice(0, hosts.length >= 5 ? 4 : hosts.length >= 3 ? 2 : 0);
    const monIps = (input.mon_ips || {}) as Record<string, string>;
    const extraMonIpMap = new Map<string, string>();
    for (const h of extraMonHosts) {
      const hip = String(monIps[h.id] || hostVtepIp(h.address) || "");
      if (!IPV4_RE.test(hip)) {
        throw Object.assign(
          new Error(`mon_ip required for monitor host ${h.name} (cannot derive IPv4 from ${h.address}; pass mon_ips.${h.id})`),
          { status: 400 },
        );
      }
      extraMonIpMap.set(h.id, hip);
    }
    const boot = await runStep("bootstrap", [{ host_id: mon.id, host_name: mon.name, method: "POST", url: url(mon, "/host/v1/storage/ceph/bootstrap"), body: { mon_ip: monIp, public_network: net, pool_size: desiredSize, single_node_dev: hosts.length === 1 } }]);
    if (!boot.ok) return { ok: false, failed_step: "bootstrap", steps, live_executed: this.live() };
    const rawAdminInfo = extraMonHosts.length
      ? (this.live() ? await this.rawGet(url(mon, "/host/v1/storage/ceph/join-info?include_admin=1")) : { conf: "(plan)", admin_keyring: "(plan)" })
      : undefined;
    const rawScopedInfo = this.live() ? await this.rawGet(url(mon, "/host/v1/storage/ceph/join-info")) : { conf: "(plan)", rbd_keyring: "(plan)", bootstrap_osd_keyring: "(plan)" };
    if (!rawScopedInfo) return { ok: false, failed_step: "join-info", steps, live_executed: this.live() };
    const others = hosts.filter((h) => h.id !== mon.id);
    if (others.length) {
      const extraMonIds = new Set(extraMonHosts.map((h) => h.id));
      const j = await runStep(
        "join",
        others.map((h) => ({
          host_id: h.id,
          host_name: h.name,
          method: "POST",
          url: url(h, "/host/v1/storage/ceph/join"),
          body: extraMonIds.has(h.id) && rawAdminInfo
            ? { conf: rawAdminInfo.conf, admin_keyring: rawAdminInfo.admin_keyring, rbd_keyring: rawScopedInfo.rbd_keyring, bootstrap_osd_keyring: rawScopedInfo.bootstrap_osd_keyring }
            : { conf: rawScopedInfo.conf, rbd_keyring: rawScopedInfo.rbd_keyring, bootstrap_osd_keyring: rawScopedInfo.bootstrap_osd_keyring, ...(rawScopedInfo.admin_keyring ? { admin_keyring: rawScopedInfo.admin_keyring } : {}) },
        })),
      );
      if (!j.ok) return { ok: false, failed_step: "join", steps, live_executed: this.live() };
    }
    if (extraMonHosts.length) {
      // Add monitors strictly SEQUENTIALLY so each monitor commits to monmap/quorum before the next joins
      const monResults: HostCallResult[] = [];
      for (const h of extraMonHosts) {
        const r = await this.call(
          {
            host_id: h.id,
            host_name: h.name,
            method: "POST",
            url: url(h, "/host/v1/storage/ceph/mon/add"),
            body: { mon_ip: extraMonIpMap.get(h.id)! },
          },
          600_000,
        );
        monResults.push(r);
        if (!r.ok) break;
      }
      const ok = monResults.length === extraMonHosts.length && monResults.every((r) => r.ok);
      if (!this.planning.getStore()) {
        this.sso.recordAudit(actor, "hostd.ceph.ha_mons", clusterId, ok ? "success" : "error", {
          live: this.live(),
          hosts: monResults.map((r) => ({ host: r.host_name, ok: r.ok, error: r.error })),
        });
      }
      steps.push({ step: "ha_mons", ok, results: monResults.map((x) => ({ host: x.host_name, ok: x.ok, error: x.error, result: x.result })) });
      if (!ok) return { ok: false, failed_step: "ha_mons", steps, live_executed: this.live() };
      await runStep("ha_mgr", [{ host_id: extraMonHosts[0].id, host_name: extraMonHosts[0].name, method: "POST", url: url(extraMonHosts[0], "/host/v1/storage/ceph/mgr/add"), body: {} }]);
    }
    const osdCalls: HostCall[] = [];
    for (const [hid, devs] of Object.entries(osds)) {
      const h = hosts.find((x) => x.id === hid)!;
      for (const d of devs) osdCalls.push({ host_id: h.id, host_name: h.name, method: "POST", url: url(h, "/host/v1/storage/ceph/osd"), body: { device: d, force: input.force === true, dmcrypt: input.dmcrypt === true } });
    }
    if (osdCalls.length) {
      const o = await runStep("osd", osdCalls);
      if (!o.ok) return { ok: false, failed_step: "osd", steps, live_executed: this.live() };
    }
    const p = await runStep("pool", [{ host_id: mon.id, host_name: mon.name, method: "POST", url: url(mon, "/host/v1/storage/ceph/pool"), body: { name: poolName, size: desiredSize, min_size: desiredMinSize, datastore: dsName } }]);
    if (!p.ok) return { ok: false, failed_step: "pool", steps, live_executed: this.live() };
    if (others.length) {
      const d = await runStep("datastore", others.map((h) => ({ host_id: h.id, host_name: h.name, method: "POST", url: url(h, "/host/v1/storage/datastores"), body: { name: dsName, root: `rbd:${poolName}` } })));
      if (!d.ok) return { ok: false, failed_step: "datastore", steps, live_executed: this.live() };
    }
    return {
      ok: true,
      cluster_id: clusterId,
      mon_host: mon.name,
      mon_count: 1 + extraMonHosts.length,
      ha_quorum: 1 + extraMonHosts.length >= 3,
      pool: poolName,
      pool_size: desiredSize,
      datastore: dsName,
      osds: osdCalls.length,
      steps,
      live_executed: this.live(),
      dry_run: !this.live(),
    };
  }

  /** GET without secret scrubbing (host-to-host join material only; never returned to callers). */
  private async rawGet(u: string): Promise<Record<string, unknown> | undefined> {
    const tok = this.token();
    const r = await this.fetchFn(u, { headers: tok ? { Authorization: `Bearer ${tok}` } : {}, signal: AbortSignal.timeout(30_000) });
    return r.ok ? ((await r.json()) as Record<string, unknown>) : undefined;
  }

  // ---------------- fencing ----------------
  /**
   * Power a host off through its out-of-band BMC (Redfish ForceOff / IPMI power off), confirmed by reading the
   * power state back: what the HA agent does before restarting a failed host's VMs, on demand. The fence
   * credentials are used for this call only and never stored. `confirm_host_name` must repeat the host's name.
   */
  async fenceHost(hostId: string, input: Record<string, unknown>, actor: string) {
    const h = this.hostdHost(hostId);
    if (String(input.confirm_host_name || "") !== h.name) throw Object.assign(new Error(`confirm_host_name must be exactly "${h.name}"`), { status: 400 });
    const f = (input.fence || {}) as FenceInput;
    if (f.type !== "redfish" && f.type !== "ipmi" && f.type !== "pdu") throw Object.assign(new Error("fence.type must be redfish, ipmi or pdu"), { status: 400 });
    if (f.type === "redfish" && !/^https?:\/\/\S+$/.test(String(f.url || ""))) throw Object.assign(new Error("fence.url must be the BMC's http(s) URL"), { status: 400 });
    if (f.type === "ipmi" && !String(f.host || "")) throw Object.assign(new Error("fence.host required for ipmi"), { status: 400 });
    if (f.type === "pdu" && (!/^https?:\/\/\S+$/.test(String(f.url || "")) || !String(f.outlet || "").trim())) {
      throw Object.assign(new Error("fence.url and fence.outlet required for pdu"), { status: 400 });
    }
    const target = { host_id: h.id, host_name: h.name, fence: redactFence(f) };
    if (!this.live()) return { ...target, live_executed: false, dry_run: true, would: "power the host off through its BMC and confirm PowerState=Off" };
    const cfg = f as unknown as FenceConfig;
    const before = await bmcPowerState(cfg).catch(() => "Unknown");
    const res = await bmcFence(cfg);
    this.sso.recordAudit(actor, "hostd.fence", h.id, res.fenced ? "success" : "error", { host: h.name, method: res.method, power_before: before, detail: res.detail });
    return { ...target, live_executed: true, power_before: before, ...res };
  }
}
