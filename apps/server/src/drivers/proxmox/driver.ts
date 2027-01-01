/**
 * Proxmox VE hypervisor adapter: `DriverKind` "proxmox".
 *
 * One OpenSphere `hosts` row stands for one enrolled PVE endpoint (a cluster or a single node); its guests carry
 * `external_id` `<qemu|lxc>-<vmid>.<node>`. The endpoint's URL, token id, pinned fingerprint and secret come from
 * the endpoint store that `bindProxmoxEndpointStore` installs (backed by `proxmox_endpoints` + `secret_ref`), so the
 * secret is resolved per call and never kept on the host row.
 *
 * Every PVE write is a task: the adapter waits on its UPID before reporting the result. Creating and cloning
 * guests are not implemented (they report ok:false, so a task fails cleanly instead of pretending).
 */
import net from "node:net";
import type {
  ConsoleEndpointInfo,
  DriverExecutionResult,
  FetchLike,
  HostHardware,
  HostProbeResult,
  HypervisorAdapter,
  HypervisorHost,
  HypervisorPowerAction,
  HypervisorVmSpec,
  MigrateOptions,
  RemoteVmSummary,
  VmReconfigure,
} from "../index.js";
import { SnapshotIdentityError } from "../index.js";
import { recordDriverOpMetric } from "../../observability/metrics.js";
import {
  ProxmoxClient,
  buildTargetEndpoint,
  guestExternalId,
  parseGuestRef,
  redactedTargetEndpoint,
  type ProxmoxClientOptions,
  type ProxmoxEndpointConfig,
  type ProxmoxGuestType,
  type ProxmoxStatusAction,
} from "./client.js";
import { startPveWebSocketVncProxy, startVncAuthProxy } from "./vnc-proxy.js";

const STORAGE_ID_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const BRIDGE_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,15}$/;
export interface ResolvedProxmoxEndpoint extends ProxmoxEndpointConfig {
  default_node: string | null;
}

/** How the adapter finds a host's endpoint, and where it reports reachability. */
export interface ProxmoxEndpointStore {
  resolve(hostId: string): ResolvedProxmoxEndpoint | null;
  report(hostId: string, ok: boolean, error?: string): void;
}

const MiB = 1048576;
const GiB = 1073741824;

function powerState(status: string | undefined): RemoteVmSummary["power_state"] {
  if (status === "running") return "poweredOn";
  if (status === "stopped") return "poweredOff";
  return status === "paused" || status === "suspended" ? "suspended" : "unknown";
}

export class ProxmoxAdapter implements HypervisorAdapter {
  readonly kind = "proxmox" as const;
  private store: ProxmoxEndpointStore | null = null;

  constructor(
    readonly fetchFn?: FetchLike,
    private readonly opts: ProxmoxClientOptions = {},
  ) {}

  setEndpointStore(store: ProxmoxEndpointStore): void {
    this.store = store;
  }

  /** Client for an endpoint config (enroll uses this before any host row exists). */
  clientForConfig(cfg: ProxmoxEndpointConfig): ProxmoxClient {
    return new ProxmoxClient(cfg, this.opts);
  }

  private endpoint(host: HypervisorHost): ResolvedProxmoxEndpoint {
    const ep = this.store?.resolve(host.id) ?? null;
    if (!ep) throw new Error(`No enrolled Proxmox VE endpoint for host ${host.name}; enroll it with opensphere_proxmox_enroll`);
    return ep;
  }

  clientFor(host: HypervisorHost): ProxmoxClient {
    return this.clientForConfig(this.endpoint(host));
  }

  private guest(vm: HypervisorVmSpec): { type: ProxmoxGuestType; vmid: number; node: string } {
    const ref = parseGuestRef(vm.external_id);
    if (!ref) throw new Error(`VM ${vm.name} is not a Proxmox guest (external_id ${vm.external_id ?? "missing"}); sync the host inventory first`);
    return ref;
  }

  private async track<T>(host: HypervisorHost, fn: () => Promise<T>): Promise<T> {
    try {
      const out = await fn();
      this.store?.report(host.id, true);
      return out;
    } catch (err) {
      this.store?.report(host.id, false, err instanceof Error ? err.message : String(err));
      throw err;
    }
  }

  /** Starts a PVE task, waits for its UPID, and maps the exit status to a DriverExecutionResult. */
  private async runTask(host: HypervisorHost, operation: string, node: string, label: string, start: (c: ProxmoxClient) => Promise<string>, data?: Record<string, unknown>): Promise<DriverExecutionResult> {
    const client = this.clientFor(host);
    const base = { driver: this.kind, operation, live_executed: true, dry_run: false } as const;
    try {
      const upid = await this.track(host, () => start(client));
      const st = await this.track(host, () => client.waitForTask(node, upid));
      const ok = st.exitstatus === "OK";
      recordDriverOpMetric(this.kind, operation, ok ? "success" : "error");
      const cause = ok ? null : await this.track(host, () => client.taskError(node, upid)).catch(() => null);
      return {
        ...base,
        ok,
        commands: [{ cmd: "PVE API", args: [label, upid] }],
        detail: ok ? `${label}: done (${upid})` : `${label} failed: ${st.exitstatus ?? "unknown exit status"}${cause && cause !== st.exitstatus ? ` (${cause})` : ""}`,
        data: { upid, ...(data ?? {}) },
      };
    } catch (err) {
      recordDriverOpMetric(this.kind, operation, "error");
      if (err instanceof SnapshotIdentityError) throw err;
      return { ...base, ok: false, commands: [{ cmd: "PVE API", args: [label] }], detail: `${label} failed: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  private unsupported(operation: string, detail: string): DriverExecutionResult {
    recordDriverOpMetric(this.kind, operation, "error");
    return { ok: false, driver: this.kind, operation, live_executed: false, dry_run: false, commands: [], detail };
  }

  async probe(host: HypervisorHost): Promise<HostProbeResult> {
    const t0 = Date.now();
    const base = { driver: this.kind, address: host.address } as const;
    let ep: ResolvedProxmoxEndpoint | null;
    try {
      ep = this.store?.resolve(host.id) ?? null;
    } catch (err) {
      return { ...base, reachable: false, hypervisor_version: "", latency_ms: 0, live_executed: false, detail: err instanceof Error ? err.message : String(err) };
    }
    if (!ep) {
      return { ...base, reachable: false, hypervisor_version: "", latency_ms: 0, live_executed: false, detail: `No enrolled Proxmox VE endpoint for host ${host.name}; enroll it with opensphere_proxmox_enroll` };
    }
    let client: ProxmoxClient;
    try {
      client = this.clientForConfig(ep);
    } catch (err) {
      return { ...base, reachable: false, hypervisor_version: "", latency_ms: 0, live_executed: false, detail: err instanceof Error ? err.message : String(err) };
    }
    if (!client.isLive()) {
      return { ...base, reachable: false, hypervisor_version: "", latency_ms: 0, live_executed: false, detail: "Set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to reach Proxmox VE endpoints." };
    }
    try {
      const v = await this.track(host, () => client.version());
      return { ...base, reachable: true, hypervisor_version: `Proxmox VE ${v.version}`, latency_ms: Math.max(1, Date.now() - t0), live_executed: true, detail: `Connected to ${client.apiUrl} as ${client.tokenId}` };
    } catch (err) {
      return { ...base, reachable: false, hypervisor_version: "unreachable", latency_ms: Date.now() - t0, live_executed: true, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  /** An enrolled endpoint is one host here, so a cluster counts as the sum of its nodes that are online. */
  async readHardware(host: HypervisorHost): Promise<HostHardware | null> {
    const client = this.clientFor(host);
    const nodes = (await this.track(host, () => client.listNodes())).filter((n) => n.maxcpu && n.maxmem);
    if (!nodes.length) return null;
    const cores = nodes.reduce((sum, n) => sum + (n.maxcpu ?? 0), 0);
    const busy = nodes.reduce((sum, n) => sum + (n.maxcpu ?? 0) * (n.cpu ?? 0), 0);
    return {
      cpu_cores: cores,
      cpu_usage_pct: Number(((busy / cores) * 100).toFixed(1)),
      memory_mb: Math.round(nodes.reduce((sum, n) => sum + (n.maxmem ?? 0), 0) / MiB),
      memory_used_mb: Math.round(nodes.reduce((sum, n) => sum + (n.mem ?? 0), 0) / MiB),
    };
  }

  async listHostVms(host: HypervisorHost): Promise<RemoteVmSummary[]> {
    const client = this.clientFor(host);
    const guests = await this.track(host, () => client.listGuests());
    return guests.map((g) => ({
      external_id: guestExternalId(g),
      name: g.name,
      power_state: powerState(g.status),
      vcpus: g.cpus ? Math.max(1, Math.round(g.cpus)) : undefined,
      memory_mb: g.maxmem ? Math.round(g.maxmem / MiB) : undefined,
      disk_gb: g.maxdisk ? Math.round(g.maxdisk / GiB) : undefined,
      guest_os: g.type === "lxc" ? "Proxmox LXC container" : "Proxmox QEMU guest",
      is_template: g.template === true,
    }));
  }

  async livePower(host: HypervisorHost, vm: HypervisorVmSpec): Promise<RemoteVmSummary["power_state"]> {
    const g = this.guest(vm);
    const client = this.clientFor(host);
    return powerState(await this.track(host, () => client.guestStatus(g.node, g.type, g.vmid)));
  }

  async createVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    let ep: ReturnType<ProxmoxAdapter["endpoint"]>;
    try {
      ep = this.endpoint(host);
    } catch (err) {
      return this.unsupported("createVm", err instanceof Error ? err.message : String(err));
    }
    const client = this.clientForConfig(ep);
    const node = ep.default_node ?? (await this.track(host, () => client.listNodes()))[0]?.node;
    if (!node) return this.unsupported("createVm", `No Proxmox VE node found on ${host.name}`);
    const storage = (vm.datastore_path || "local-lvm").trim();
    if (!STORAGE_ID_RE.test(storage)) {
      return this.unsupported("createVm", `Invalid Proxmox VE storage id "${storage}"`);
    }
    const bridge = (vm.network_name || "vmbr0").trim();
    if (!BRIDGE_RE.test(bridge)) {
      return this.unsupported("createVm", `Invalid Proxmox VE bridge "${bridge}"`);
    }
    const vmid = await this.track(host, () => client.nextVmid());
    const net0 = vm.mac_address ? `virtio=${vm.mac_address},bridge=${bridge}` : `virtio,bridge=${bridge}`;
    const res = await this.runTask(
      host,
      "createVm",
      node,
      `create qemu/${vmid} (${vm.name}) on ${node}`,
      (c) =>
        c.createGuest(node, "qemu", {
          vmid,
          name: vm.name,
          cores: vm.vcpus,
          memory: vm.memory_mb,
          scsihw: "virtio-scsi-pci",
          scsi0: `${storage}:${vm.disk_gb}`,
          boot: "order=scsi0",
          net0,
          ostype: /win/i.test(vm.guest_os) ? "win11" : "l26",
        }),
      { external_id: guestExternalId({ type: "qemu", vmid, node }), vmid, node },
    );
    return res;
  }

  async powerVm(host: HypervisorHost, vm: HypervisorVmSpec, action: HypervisorPowerAction): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    const map: Record<HypervisorPowerAction, ProxmoxStatusAction> = { on: "start", off: "stop", destroy: "stop", reset: "reset", reboot: "reboot", suspend: "suspend", resume: "resume" };
    const pveAction = map[action];
    if (g.type === "lxc" && (pveAction === "reset" || pveAction === "suspend" || pveAction === "resume")) {
      return this.unsupported(`powerVm.${action}`, `LXC containers do not support ${pveAction} through the PVE API`);
    }
    return this.runTask(host, `powerVm.${action}`, g.node, `${g.type}/${g.vmid} ${pveAction} on ${g.node}`, (c) => c.guestStatusAction(g.node, g.type, g.vmid, pveAction));
  }

  async guestPower(host: HypervisorHost, vm: HypervisorVmSpec, action: "shutdown" | "reboot"): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    return this.runTask(host, `guestPower.${action}`, g.node, `${g.type}/${g.vmid} ${action} on ${g.node}`, (c) => c.guestStatusAction(g.node, g.type, g.vmid, action));
  }

  async cloneVm(host: HypervisorHost, sourceVm: HypervisorVmSpec, targetVm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const g = this.guest(sourceVm);
    const client = this.clientFor(host);
    const newid = await this.track(host, () => client.nextVmid());
    return this.runTask(
      host,
      "cloneVm",
      g.node,
      `clone ${g.type}/${g.vmid} -> ${newid} (${targetVm.name}) on ${g.node}`,
      (c) => c.cloneGuest(g.node, g.type, g.vmid, { newid, name: targetVm.name, full: true }),
      { external_id: guestExternalId({ type: g.type, vmid: newid, node: g.node }), vmid: newid, node: g.node },
    );
  }

  async reconfigureVm(host: HypervisorHost, vm: HypervisorVmSpec, change: VmReconfigure): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    const supportedKeys = new Set(["vcpus", "memory_mb", "name", "notes"]);
    const unsupportedFields = Object.entries(change)
      .filter(([k, v]) => v !== undefined && !supportedKeys.has(k))
      .map(([k]) => k);
    if (unsupportedFields.length > 0) {
      return this.unsupported(
        "reconfigureVm",
        `Proxmox VE reconfigureVm does not support field(s): ${unsupportedFields.join(", ")}`,
      );
    }
    const params: Record<string, string | number | boolean> = {};
    if (change.vcpus !== undefined) params.cores = change.vcpus;
    if (change.memory_mb !== undefined) params.memory = change.memory_mb;
    if (change.name !== undefined) {
      if (g.type === "lxc") params.hostname = change.name;
      else params.name = change.name;
    }
    if (change.notes !== undefined) params.description = change.notes;
    if (Object.keys(params).length === 0) {
      return this.unsupported("reconfigureVm", "No reconfigure fields provided");
    }
    const client = this.clientFor(host);
    const method = g.type === "lxc" ? "PUT" : "POST";
    const upid = await this.track(host, () => client.reconfigureGuest(g.node, g.type, g.vmid, params));
    if (upid) {
      return this.runTask(host, "reconfigureVm", g.node, `reconfigure ${g.type}/${g.vmid}`, async () => upid, { params });
    }
    recordDriverOpMetric(this.kind, "reconfigureVm", "success");
    return {
      ok: true,
      driver: this.kind,
      operation: "reconfigureVm",
      live_executed: true,
      dry_run: false,
      commands: [{ cmd: "PVE API", args: [`${method} /nodes/${g.node}/${g.type}/${g.vmid}/config`] }],
      detail: `Reconfigured ${g.type}/${g.vmid} on ${g.node}`,
      data: { params },
    };
  }

  /**
   * Moves a guest intra-cluster (`POST /nodes/{node}/{type}/{vmid}/migrate` when same endpoint + target_node)
   * OR across two enrolled PVE endpoints with `remote_migrate`, honoring explicit target_storage/target_bridge/delete_source.
   */
  async migrateVm(sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec, opts?: MigrateOptions & { target_node?: string }): Promise<DriverExecutionResult> {
    if (targetHost.driver !== "proxmox") return this.unsupported("migrateVm", `Proxmox VE guests can only migrate to another Proxmox VE endpoint (target is ${targetHost.driver})`);
    const g = this.guest(vm);
    if (sourceHost.id === targetHost.id) {
      if (opts?.target_node && opts.target_node !== g.node) {
        const targetNode = opts.target_node;
        return this.runTask(
          sourceHost,
          "migrateVm.intra_cluster",
          g.node,
          `${g.type}/${g.vmid} intra-cluster migrate ${g.node} -> ${targetNode}`,
          (c) => c.migrateIntraCluster(g.node, g.type, g.vmid, targetNode, { online: vm.power_state === "poweredOn" && !opts.cold, targetStorage: opts.target_storage }),
          { external_id: guestExternalId({ type: g.type, vmid: g.vmid, node: targetNode }), pve_node: targetNode },
        );
      }
      return this.unsupported("migrateVm", "Source and target are the same Proxmox VE endpoint; pass target_node for intra-cluster migration");
    }
    const target = this.clientFor(targetHost);
    return this.remoteMigrate(sourceHost, targetHost, g, {
      target,
      targetStorage: opts?.target_storage || "1",
      targetBridge: opts?.target_bridge || "1",
      online: vm.power_state === "poweredOn" && !opts?.cold,
      deleteSource: opts?.delete_source === true,
      bwlimitKiB: opts?.max_bandwidth_mbps ? Math.max(1, Math.round((opts.max_bandwidth_mbps * 1000) / 8 / 1.024)) : undefined,
    });
  }

  /** Shared by migrateVm and the opensphere_proxmox_remote_migrate tool. On success `data.external_id` is the guest's new id. */
  async remoteMigrate(
    sourceHost: HypervisorHost,
    targetHost: HypervisorHost,
    g: { type: ProxmoxGuestType; vmid: number; node: string },
    p: { target: ProxmoxClient; targetStorage: string; targetBridge: string; targetVmid?: number; online: boolean; deleteSource: boolean; bwlimitKiB?: number },
  ): Promise<DriverExecutionResult> {
    const label = `${g.type}/${g.vmid} remote-migrate ${g.node} -> ${targetHost.name}`;
    const redacted = redactedTargetEndpoint(p.target);
    const res = await this.runTask(sourceHost, "migrateVm.remote", g.node, label, (c) =>
      c.remoteMigrate(g.node, g.type, g.vmid, {
        targetEndpoint: buildTargetEndpoint(p.target),
        targetStorage: p.targetStorage,
        targetBridge: p.targetBridge,
        targetVmid: p.targetVmid,
        online: p.online,
        deleteSource: p.deleteSource,
        bwlimitKiB: p.bwlimitKiB,
      }),
    );
    res.commands = [{ cmd: "PVE API", args: [`POST /nodes/${g.node}/${g.type}/${g.vmid}/remote_migrate`, `target-endpoint=${redacted}`, `target-storage=${p.targetStorage}`, `target-bridge=${p.targetBridge}`] }];
    if (!res.ok) return res;
    // Where did it land? The target endpoint decides the node; read it back (fall back to the target's first node).
    const newVmid = p.targetVmid ?? g.vmid;
    try {
      const guests = await this.track(targetHost, () => p.target.listGuests());
      const landed = guests.find((x) => x.vmid === newVmid && x.type === g.type);
      const node = landed?.node ?? this.store?.resolve(targetHost.id)?.default_node ?? (await p.target.listNodes())[0]?.node;
      if (node) res.data = { ...(res.data ?? {}), external_id: guestExternalId({ type: g.type, vmid: newVmid, node }) };
    } catch (err) {
      res.detail += ` (could not read the guest back from ${targetHost.name}: ${err instanceof Error ? err.message : String(err)}; sync that host)`;
    }
    return res;
  }

  async createSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    const result = await this.runTask(host, "createSnapshot", g.node, `${g.type}/${g.vmid} snapshot ${snapName}`, (c) => c.snapshot(g.node, g.type, g.vmid, "create", snapName));
    if (result.ok) {
      const client = this.clientFor(host);
      const external_id = await this.track(host, () => client.snapshotIdentity(g.node, g.type, g.vmid, snapName));
      if (!external_id) throw new Error("Created snapshot identity could not be read from Proxmox.");
      // Snapshots are taken without memory, so PVE always leaves the guest stopped after a rollback.
      result.data = { ...result.data, external_id, restore_power_state: "poweredOff" };
    }
    return result;
  }

  async revertSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string, expectedIdentity?: string): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    return this.runTask(host, "revertSnapshot", g.node, `${g.type}/${g.vmid} rollback ${snapName}`, async (c) => {
      if (expectedIdentity !== undefined) {
        const identity = await c.snapshotIdentity(g.node, g.type, g.vmid, snapName).catch(() => undefined);
        if (identity !== expectedIdentity) throw new SnapshotIdentityError();
      }
      return c.snapshot(g.node, g.type, g.vmid, "rollback", snapName);
    });
  }

  async deleteSnapshot(host: HypervisorHost, vm: HypervisorVmSpec, snapName: string): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    return this.runTask(host, "deleteSnapshot", g.node, `${g.type}/${g.vmid} delete snapshot ${snapName}`, (c) => c.snapshot(g.node, g.type, g.vmid, "delete", snapName));
  }

  async deleteVm(host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
    const g = this.guest(vm);
    return this.runTask(host, "deleteVm", g.node, `${g.type}/${g.vmid} destroy on ${g.node}`, (c) => c.deleteGuest(g.node, g.type, g.vmid));
  }

  /**
   * vncproxy ticket -> single-use 127.0.0.1 proxy that does the VNC-auth handshake upstream and offers security
   * type None to the console bridge. The ticket never leaves this process. The VNC port is reached at the API
   * host's address, so this works when that host is the guest's node (single-node endpoints, or the API node).
   */
  async getConsoleEndpoint(host: HypervisorHost, vm: HypervisorVmSpec, opts?: { useWebSocket?: boolean }): Promise<ConsoleEndpointInfo> {
    const g = this.guest(vm);
    const ep = this.endpoint(host);
    const client = this.clientForConfig(ep);
    if (!client.isLive()) {
      return { protocol: "vnc", host: client.hostname, port: 0, uri: "", live_executed: false, detail: "Set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to open Proxmox VE consoles." };
    }
    const t = await this.track(host, () => client.vncProxy(g.node, g.type, g.vmid));
    const isNonApiClusterNode = ep.default_node
      ? g.node !== ep.default_node
      : !net.isIP(client.hostname) &&
        client.hostname !== "localhost" &&
        g.node.toLowerCase() !== client.hostname.split(".")[0]!.toLowerCase();
    const useWs = opts?.useWebSocket === true || (opts?.useWebSocket !== false && isNonApiClusterNode);
    const proxy = useWs
      ? await startPveWebSocketVncProxy({
          apiHost: client.hostname,
          apiPort: client.port,
          wsPath: client.vncWebsocketPath(g.node, g.type, g.vmid, t.port, t.ticket),
          authHeader: `PVEAPIToken=${ep.token_id}=${ep.token_secret}`,
          tlsFingerprint: ep.tls_fingerprint,
          password: t.password ?? t.ticket,
        })
      : await startVncAuthProxy({ host: client.hostname, port: t.port, password: t.password ?? t.ticket });
    recordDriverOpMetric(this.kind, "getConsoleEndpoint", "success");
    return {
      protocol: "vnc",
      host: "127.0.0.1",
      port: proxy.port,
      uri: `vnc://127.0.0.1:${proxy.port}`,
      live_executed: true,
      detail: useWs
        ? `Proxmox VE vncwebsocket console for ${g.type}/${g.vmid} on ${g.node} (single-use loopback WebSocket proxy)`
        : `Proxmox VE vncproxy console for ${g.type}/${g.vmid} on ${g.node} (single-use loopback proxy)`,
    };
  }
}
