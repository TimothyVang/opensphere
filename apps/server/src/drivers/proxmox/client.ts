/**
 * Proxmox VE `/api2/json` REST client.
 *
 * Auth is a PVE API token sent as `Authorization: PVEAPIToken=<token_id>=<secret>`. TLS is verified against the
 * system trust store or, when `tls_fingerprint` is set, pinned to that SHA-256 certificate fingerprint: the TLS
 * handshake finishes and the peer certificate is compared before a single HTTP byte (and so the token) is written.
 * No request leaves the process unless live drivers are enabled (`isLiveDriversEnabled()`) or the caller passed
 * `live: true` (tests, against the in-process fake PVE server).
 */
import crypto from "node:crypto";
import http from "node:http";
import tls from "node:tls";
import { isLiveDriversEnabled } from "../index.js";

/** Resolved connection settings for one PVE endpoint (a `proxmox_endpoints` row with its secret resolved). */
export interface ProxmoxEndpointConfig {
  /** https://pve.example:8006 — without the /api2/json suffix. */
  api_url: string;
  /** user@realm!tokenname */
  token_id: string;
  /** Token secret UUID, resolved from `secret_ref` at call time; never persisted or logged. */
  token_secret: string;
  /** Pinned SHA-256 certificate fingerprint (AA:BB:...), or null to use the system trust store. */
  tls_fingerprint: string | null;
  timeout_ms?: number;
}

/** A row of `proxmox_endpoints`. */
export interface ProxmoxEndpointRow {
  id: string;
  name: string;
  host_id: string | null;
  api_url: string;
  token_id: string;
  secret_ref: string;
  tls_fingerprint: string | null;
  default_node: string | null;
  status: "unknown" | "connected" | "error";
  last_error: string | null;
  last_seen_at: string | null;
  created_at: string;
}

export type ProxmoxHttpMethod = "GET" | "POST" | "PUT" | "DELETE";

export interface ProxmoxNode {
  node: string;
  status: "online" | "offline" | "unknown";
  cpu?: number;
  maxcpu?: number;
  mem?: number;
  maxmem?: number;
  uptime?: number;
}

export interface ProxmoxGuest {
  vmid: number;
  node: string;
  type: "qemu" | "lxc";
  name: string;
  status: "running" | "stopped" | "paused" | string;
  cpus?: number;
  maxmem?: number;
  maxdisk?: number;
  template?: boolean;
}

/** PVE async task id (UPID) and its status from /nodes/{node}/tasks/{upid}/status. */
export interface ProxmoxTaskStatus {
  upid: string;
  node: string;
  status: "running" | "stopped";
  /** "OK" on success, otherwise the PVE error text. Present once status is "stopped". */
  exitstatus?: string;
}

export interface ProxmoxVncTicket {
  port: number;
  ticket: string;
  cert?: string;
  user?: string;
  /** PVE 8 with generate-password: the VNC password to use instead of the ticket. */
  password?: string;
}

export interface ProxmoxPbsDatastore {
  storage: string;
  node: string;
  active: boolean;
  enabled: boolean;
  shared: boolean;
  total_bytes: number | null;
  used_bytes: number | null;
  avail_bytes: number | null;
  used_fraction: number | null;
}

export type ProxmoxGuestType = "qemu" | "lxc";
export type ProxmoxStatusAction = "start" | "stop" | "shutdown" | "reboot" | "reset" | "suspend" | "resume";

export class ProxmoxNotImplementedError extends Error {
  constructor(operation: string) {
    super(`Proxmox VE driver: ${operation} is not implemented yet`);
    this.name = "ProxmoxNotImplementedError";
  }
}

/** A PVE API error: status code and PVE's own message, never the request headers. */
export class ProxmoxApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ProxmoxApiError";
  }
}

export interface ProxmoxClientOptions {
  /** Allow network I/O regardless of OPENSPHERE_ENABLE_LIVE_DRIVERS (tests against fakes). */
  live?: boolean;
  /** UPID poll interval (default 1000 ms). */
  pollIntervalMs?: number;
}

const TOKEN_ID_RE = /^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,64}![A-Za-z0-9._-]{1,64}$/;
const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
const UPID_RE = /^UPID:[A-Za-z0-9-]{1,63}:[0-9A-Fa-f]{1,16}:[0-9A-Fa-f]{1,16}:[0-9A-Fa-f]{1,16}:[A-Za-z0-9_-]{1,64}:[A-Za-z0-9._-]{0,64}:[A-Za-z0-9._@!-]{1,200}:$/;
/**
 * env:NAME where NAME starts with PVE_ or OPENSPHERE_PVE_. Without the prefix an Administrator could point an
 * endpoint at a server they control and have OpenSphere send any of its own environment secrets (hostd token,
 * OIDC client secrets, ...) there as the API token.
 */
const SECRET_REF_RE = /^env:((?:OPENSPHERE_)?PVE_[A-Za-z0-9_]{1,120})$/;

export function assertTokenId(value: string): string {
  const v = String(value ?? "").trim();
  if (!TOKEN_ID_RE.test(v)) throw new Error("Invalid token_id: expected user@realm!tokenname");
  return v;
}

export function assertNodeName(value: string): string {
  const v = String(value ?? "").trim();
  if (!NODE_RE.test(v)) throw new Error(`Invalid Proxmox node name "${v.slice(0, 64)}"`);
  return v;
}

export function assertVmid(value: number): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 100 || n > 999_999_999) throw new Error("Invalid vmid: expected an integer 100-999999999");
  return n;
}

/** https://host[:port] with no path, query or credentials; returns it without a trailing slash. */
export function assertApiUrl(value: string): string {
  const raw = String(value ?? "").trim().replace(/\/+$/, "");
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("Invalid api_url: expected https://host:8006");
  }
  if (u.protocol !== "https:" || u.username || u.password || (u.pathname !== "/" && u.pathname !== "") || u.search || u.hash) {
    throw new Error("Invalid api_url: expected https://host:8006 (no path, query or credentials)");
  }
  return `https://${u.host}`;
}

/** AA:BB:... (32 bytes, upper case) from colon-separated or bare hex; null when it is not a SHA-256 fingerprint. */
export function normalizeFingerprint(value: string | null | undefined): string | null {
  if (!value) return null;
  const hex = String(value).trim().replace(/:/g, "").toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(hex)) return null;
  return hex.match(/.{2}/g)!.join(":");
}

/** Resolves a `secret_ref` (only `env:NAME` is supported) to the secret. The value is never stored or logged. */
export function resolveSecretRef(ref: string): string {
  const m = SECRET_REF_RE.exec(String(ref ?? "").trim());
  if (!m) throw new Error("Invalid secret_ref: expected env:PVE_NAME or env:OPENSPHERE_PVE_NAME (the token secret is read from that environment variable)");
  const v = process.env[m[1]!];
  if (!v) throw new Error(`secret_ref ${m[0]}: environment variable ${m[1]} is not set`);
  return v;
}

/** OpenSphere's `external_id` for a PVE guest: `<type>-<vmid>.<node>` (passes assertSafeIdentifier). */
export function guestExternalId(g: { type: ProxmoxGuestType; vmid: number; node: string }): string {
  return `${g.type}-${g.vmid}.${g.node}`;
}

/** Stable node-independent guest key (`<endpointId>:<type>:<vmid>`) for tracking guests across intra-cluster migrations. */
export function stableGuestKey(endpointId: string, type: ProxmoxGuestType, vmid: number): string {
  return `${endpointId}:${type}:${assertVmid(vmid)}`;
}

export function parseGuestRef(
  externalId: string | null | undefined,
  fallbackNode?: string | null,
): { type: ProxmoxGuestType; vmid: number; node: string } | null {
  const raw = String(externalId ?? "");
  const m = /^(qemu|lxc)-(\d{3,9})\.([A-Za-z0-9][A-Za-z0-9-]{0,62})$/.exec(raw);
  if (m) return { type: m[1] as ProxmoxGuestType, vmid: Number(m[2]), node: m[3]! };
  const stable = /^[A-Za-z0-9._-]+:(qemu|lxc):(\d{3,9})$/.exec(raw);
  if (stable && fallbackNode && NODE_RE.test(fallbackNode)) {
    return { type: stable[1] as ProxmoxGuestType, vmid: Number(stable[2]), node: fallbackNode };
  }
  return null;
}
function scrub(text: string, secrets: string[]): string {
  let out = text;
  for (const s of secrets) if (s) out = out.split(s).join("***");
  return out;
}

/** Secrets carried inside request parameters (remote_migrate's target-endpoint apitoken) that must not leak via errors. */
function bodySecrets(body?: Record<string, string | number | boolean>): string[] {
  const out: string[] = [];
  for (const v of Object.values(body ?? {})) {
    if (typeof v !== "string") continue;
    const m = /PVEAPIToken=[^=,]+=([^,]+)/.exec(v);
    if (m) out.push(v, m[1]!, encodeURIComponent(v), encodeURIComponent(m[1]!));
  }
  return out;
}

export class ProxmoxClient {
  readonly apiUrl: string;
  readonly tokenId: string;
  readonly fingerprint: string | null;
  private readonly live: boolean;
  private readonly pollIntervalMs: number;

  constructor(
    readonly config: ProxmoxEndpointConfig,
    opts: ProxmoxClientOptions = {},
  ) {
    this.apiUrl = assertApiUrl(config.api_url);
    this.tokenId = assertTokenId(config.token_id);
    this.fingerprint = config.tls_fingerprint ? normalizeFingerprint(config.tls_fingerprint) : null;
    if (config.tls_fingerprint && !this.fingerprint) throw new Error("Invalid tls_fingerprint: expected a SHA-256 fingerprint (AA:BB:... 32 bytes)");
    this.live = opts.live ?? isLiveDriversEnabled();
    this.pollIntervalMs = opts.pollIntervalMs ?? 1000;
  }

  get hostname(): string {
    return new URL(this.apiUrl).hostname.replace(/^\[|\]$/g, "");
  }

  get port(): number {
    return Number(new URL(this.apiUrl).port || 8006);
  }

  isLive(): boolean {
    return this.live;
  }

  /** Raw call to `/api2/json<path>`; returns the response's `data` member. */
  async request<T>(method: ProxmoxHttpMethod, path: string, body?: Record<string, string | number | boolean>): Promise<T> {
    if (!this.live) throw new Error("Proxmox VE: live driver execution is off (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to reach PVE endpoints)");
    if (!path.startsWith("/") || path.includes("..")) throw new Error("Invalid PVE API path");
    const form = body
      ? new URLSearchParams(Object.entries(body).map(([k, v]) => [k, typeof v === "boolean" ? (v ? "1" : "0") : String(v)])).toString()
      : "";
    const secret = this.config.token_secret;
    if (!secret || /[\r\n]/.test(secret)) throw new Error("Proxmox VE: token secret is missing or malformed");
    const hidden = [secret, ...bodySecrets(body)];
    const socket = await this.connectTls();
    const timeout = this.config.timeout_ms ?? 30_000;
    return new Promise<T>((resolve, reject) => {
      const req = http.request(
        {
          createConnection: () => socket,
          method,
          path: `/api2/json${path}`,
          headers: {
            host: new URL(this.apiUrl).host,
            accept: "application/json",
            authorization: `PVEAPIToken=${this.tokenId}=${secret}`,
            ...(form ? { "content-type": "application/x-www-form-urlencoded", "content-length": Buffer.byteLength(form) } : {}),
            connection: "close",
          },
          timeout,
        },
        (res) => {
          let raw = "";
          res.setEncoding("utf8");
          res.on("data", (d: string) => {
            raw += d;
            if (raw.length > 16 * 1024 * 1024) req.destroy(new Error("PVE response too large"));
          });
          res.on("end", () => {
            let json: { data?: unknown; message?: string; errors?: Record<string, string> } = {};
            try {
              json = raw ? (JSON.parse(raw) as typeof json) : {};
            } catch {
              /* non-JSON error page */
            }
            const status = res.statusCode ?? 0;
            if (status < 200 || status >= 300) {
              const detail = json.message || (json.errors ? Object.entries(json.errors).map(([k, v]) => `${k}: ${v}`).join("; ") : "") || res.statusMessage || "request failed";
              reject(new ProxmoxApiError(status, scrub(`PVE API ${method} ${path}: HTTP ${status} ${String(detail).trim().slice(0, 300)}`, hidden)));
              return;
            }
            resolve(json.data as T);
          });
        },
      );
      req.on("timeout", () => req.destroy(new Error(`PVE API ${method} ${path}: timed out after ${timeout} ms`)));
      req.on("error", (err) => reject(new Error(scrub(`PVE API ${method} ${path}: ${err.message}`, hidden))));
      req.end(form || undefined);
    });
  }

  /** TLS connection whose peer certificate is verified (pinned or system trust) before it is handed to HTTP. */
  private connectTls(): Promise<tls.TLSSocket> {
    const pin = this.fingerprint;
    const host = this.hostname;
    return new Promise((resolve, reject) => {
      const socket = tls.connect({
        host,
        port: this.port,
        servername: /^[\d.]+$|:/.test(host) ? undefined : host,
        // With a pin the chain is not checked against the trust store (PVE ships self-signed certs); the pin is.
        rejectUnauthorized: !pin,
        timeout: this.config.timeout_ms ?? 30_000,
      });
      const fail = (err: Error) => {
        socket.destroy();
        reject(err);
      };
      socket.once("error", (err) => fail(new Error(`TLS connection to ${host}:${this.port} failed: ${err.message}`)));
      socket.once("timeout", () => fail(new Error(`TLS connection to ${host}:${this.port} timed out`)));
      socket.once("secureConnect", () => {
        if (pin) {
          const got = socket.getPeerCertificate()?.fingerprint256 ?? "";
          if (normalizeFingerprint(got) !== pin) {
            fail(new Error(`TLS fingerprint mismatch for ${host}:${this.port}: the server certificate is not the pinned one`));
            return;
          }
        }
        socket.removeAllListeners("timeout");
        socket.setTimeout(0);
        resolve(socket);
      });
    });
  }

  async version(): Promise<{ version: string; release: string; repoid?: string }> {
    return this.request("GET", "/version");
  }

  async listNodes(): Promise<ProxmoxNode[]> {
    const rows = await this.request<Array<Record<string, unknown>>>("GET", "/nodes");
    return (rows ?? []).map((r) => ({
      node: String(r.node),
      status: r.status === "online" || r.status === "offline" ? r.status : "unknown",
      cpu: typeof r.cpu === "number" ? r.cpu : undefined,
      maxcpu: typeof r.maxcpu === "number" ? r.maxcpu : undefined,
      mem: typeof r.mem === "number" ? r.mem : undefined,
      maxmem: typeof r.maxmem === "number" ? r.maxmem : undefined,
      uptime: typeof r.uptime === "number" ? r.uptime : undefined,
    }));
  }

  /** /cluster/resources?type=vm — QEMU and LXC guests across all nodes. */
  async listGuests(): Promise<ProxmoxGuest[]> {
    const rows = await this.request<Array<Record<string, unknown>>>("GET", "/cluster/resources?type=vm");
    return (rows ?? [])
      .filter((r) => (r.type === "qemu" || r.type === "lxc") && Number.isInteger(Number(r.vmid)) && NODE_RE.test(String(r.node)))
      .map((r) => ({
        vmid: Number(r.vmid),
        node: String(r.node),
        type: r.type as ProxmoxGuestType,
        name: String(r.name ?? `${r.type}-${r.vmid}`),
        status: String(r.status ?? "unknown"),
        cpus: typeof r.maxcpu === "number" ? r.maxcpu : undefined,
        maxmem: typeof r.maxmem === "number" ? r.maxmem : undefined,
        maxdisk: typeof r.maxdisk === "number" ? r.maxdisk : undefined,
        template: Number(r.template) === 1,
      }));
  }

  /** One guest's status from its own node. `/cluster/resources` can lag it by about ten seconds. */
  async guestStatus(node: string, type: ProxmoxGuestType, vmid: number): Promise<string> {
    const row = await this.request<{ status?: unknown }>("GET", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/status/current`);
    return String(row?.status ?? "unknown");
  }

  /** POST /nodes/{node}/{type}/{vmid}/status/{action}; returns the task UPID. */
  async guestStatusAction(node: string, type: ProxmoxGuestType, vmid: number, action: ProxmoxStatusAction): Promise<string> {
    if (type === "lxc" && (action === "reset" || action === "resume" || action === "suspend")) {
      throw new Error(`LXC containers do not support ${action} through the PVE API`);
    }
    // PVE gives up on a graceful stop after 60 s by default; guests get the same 3 minutes as on the other drivers.
    const params: Record<string, number> = action === "shutdown" || action === "reboot" ? { timeout: 180 } : {};
    return this.upid(await this.request<string>("POST", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/status/${action}`, params));
  }

  async snapshotIdentity(node: string, type: ProxmoxGuestType, vmid: number, name: string): Promise<string | undefined> {
    if (name === "current") return undefined;
    const snapshots = await this.request<Array<{ name?: unknown; snaptime?: unknown }>>("GET", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/snapshot`);
    const matches = snapshots.filter((snapshot) => snapshot.name === name);
    const rawTime = matches[0]?.snaptime;
    const snaptime = typeof rawTime === "number" || typeof rawTime === "string" ? Number(rawTime) : NaN;
    return matches.length === 1 && Number.isSafeInteger(snaptime) && snaptime > 0 ? `pve:${snaptime}` : undefined;
  }

  async snapshot(node: string, type: ProxmoxGuestType, vmid: number, op: "create" | "rollback" | "delete", name: string): Promise<string> {
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(name)) throw new Error("Invalid snapshot name for PVE: letters, digits, _ and -, starting with a letter (max 40)");
    const base = `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/snapshot`;
    if (op === "create") return this.upid(await this.request<string>("POST", base, { snapname: name }));
    if (op === "rollback") return this.upid(await this.request<string>("POST", `${base}/${name}/rollback`, {}));
    return this.upid(await this.request<string>("DELETE", `${base}/${name}`));
  }

  async deleteGuest(node: string, type: ProxmoxGuestType, vmid: number): Promise<string> {
    return this.upid(await this.request<string>("DELETE", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}?purge=1`));
  }

  /** POST .../vncproxy: a one-time VNC port on the node and the ticket that authenticates it. */
  async vncProxy(node: string, type: ProxmoxGuestType, vmid: number): Promise<ProxmoxVncTicket> {
    const d = await this.request<Record<string, unknown>>("POST", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/vncproxy`, {});
    const port = Number(d?.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || typeof d?.ticket !== "string") throw new Error("PVE vncproxy returned no usable port/ticket");
    return { port, ticket: d.ticket, cert: typeof d.cert === "string" ? d.cert : undefined, user: typeof d.user === "string" ? d.user : undefined, password: typeof d.password === "string" ? d.password : undefined };
  }

  /** POST .../remote_migrate (cross-cluster). `targetEndpoint` carries the target's API token: never log it. */
  async remoteMigrate(
    node: string,
    type: ProxmoxGuestType,
    vmid: number,
    params: { targetEndpoint: string; targetStorage: string; targetBridge: string; targetVmid?: number; online: boolean; deleteSource: boolean; bwlimitKiB?: number },
  ): Promise<string> {
    const body: Record<string, string | number | boolean> = {
      "target-endpoint": params.targetEndpoint,
      "target-storage": params.targetStorage,
      "target-bridge": params.targetBridge,
      delete: params.deleteSource,
      ...(params.targetVmid ? { "target-vmid": assertVmid(params.targetVmid) } : {}),
      ...(params.bwlimitKiB ? { bwlimit: params.bwlimitKiB } : {}),
      ...(type === "qemu" ? { online: params.online } : { restart: params.online }),
    };
    return this.upid(await this.request<string>("POST", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/remote_migrate`, body));
  }

  async nextVmid(): Promise<number> {
    return assertVmid(Number(await this.request<string | number>("GET", "/cluster/nextid")));
  }

  async createGuest(node: string, type: ProxmoxGuestType, params: Record<string, string | number | boolean>): Promise<string> {
    return this.upid(await this.request<string>("POST", `/nodes/${assertNodeName(node)}/${type}`, params));
  }

  async cloneGuest(
    node: string,
    type: ProxmoxGuestType,
    vmid: number,
    params: { newid: number; name?: string; target?: string; full?: boolean; storage?: string },
  ): Promise<string> {
    const body: Record<string, string | number | boolean> = {
      newid: assertVmid(params.newid),
      ...(params.name ? { name: params.name } : {}),
      ...(params.target ? { target: assertNodeName(params.target) } : {}),
      ...(params.full !== undefined ? { full: params.full ? 1 : 0 } : {}),
      ...(params.storage ? { storage: params.storage } : {}),
    };
    return this.upid(await this.request<string>("POST", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/clone`, body));
  }

  async convertToTemplate(node: string, type: ProxmoxGuestType, vmid: number): Promise<void> {
    await this.request("POST", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/template`, {});
  }

  async reconfigureGuest(node: string, type: ProxmoxGuestType, vmid: number, params: Record<string, string | number | boolean>): Promise<string | null> {
    const method: ProxmoxHttpMethod = type === "lxc" ? "PUT" : "POST";
    const res = await this.request<string | null>(method, `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/config`, params);
    return typeof res === "string" && UPID_RE.test(res) ? res : null;
  }

  async migrateIntraCluster(
    node: string,
    type: ProxmoxGuestType,
    vmid: number,
    targetNode: string,
    opts: { online?: boolean; withLocalDisks?: boolean; targetStorage?: string } = {},
  ): Promise<string> {
    const body: Record<string, string | number | boolean> = {
      target: assertNodeName(targetNode),
      ...(type === "qemu" ? { online: opts.online !== false ? 1 : 0 } : { restart: opts.online !== false ? 1 : 0 }),
      ...(opts.withLocalDisks ? { "with-local-disks": 1 } : {}),
      ...(opts.targetStorage ? { targetstorage: opts.targetStorage } : {}),
    };
    return this.upid(await this.request<string>("POST", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/migrate`, body));
  }

  /** Trigger an on-demand PVE vzdump backup to a PBS or local storage target. */
  async vzdump(node: string, opts: { vmid: number; storage: string; mode?: "snapshot" | "suspend" | "stop"; compress?: "zstd" | "lzo" | "gzip" | "0"; notes?: string }): Promise<string> {
    return this.upid(
      await this.request<string>("POST", `/nodes/${assertNodeName(node)}/vzdump`, {
        vmid: assertVmid(opts.vmid),
        storage: opts.storage,
        mode: opts.mode ?? "snapshot",
        compress: opts.compress ?? "zstd",
        ...(opts.notes ? { "notes-template": opts.notes } : {}),
      }),
    );
  }

  /** Restore a guest from a PBS/vzdump archive volume id (in-place force or new VMID). */
  async restoreArchive(
    node: string,
    type: ProxmoxGuestType,
    opts: { vmid: number; archive: string; storage?: string; force?: boolean; start?: boolean },
  ): Promise<string> {
    const body: Record<string, string | number | boolean> = {
      vmid: assertVmid(opts.vmid),
      ...(type === "qemu" ? { archive: opts.archive } : { ostemplate: opts.archive, restore: 1 }),
      ...(opts.storage ? { storage: opts.storage } : {}),
      ...(opts.force ? { force: 1 } : {}),
      ...(opts.start ? { start: 1 } : {}),
    };
    return this.upid(await this.request<string>("POST", `/nodes/${assertNodeName(node)}/${type}`, body));
  }

  async guestRrdData(node: string, type: ProxmoxGuestType, vmid: number, timeframe: "hour" | "day" | "week" = "hour") {
    return this.request<Array<Record<string, unknown>>>("GET", `/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/rrddata?timeframe=${timeframe}`);
  }

  async listSdn() {
    const [zones, vnets] = await Promise.all([
      this.request<Array<Record<string, unknown>>>("GET", "/cluster/sdn/zones").catch(() => []),
      this.request<Array<Record<string, unknown>>>("GET", "/cluster/sdn/vnets").catch(() => []),
    ]);
    return { zones, vnets };
  }

  async applySdn(): Promise<string> {
    return this.upid(await this.request<string>("PUT", "/cluster/sdn", {}));
  }

  async listFirewallRules(scope: "cluster" | { node: string; type?: ProxmoxGuestType; vmid?: number }) {
    const p =
      scope === "cluster"
        ? "/cluster/firewall/rules"
        : scope.type && scope.vmid
          ? `/nodes/${assertNodeName(scope.node)}/${scope.type}/${assertVmid(scope.vmid)}/firewall/rules`
          : `/nodes/${assertNodeName(scope.node)}/firewall/rules`;
    return this.request<Array<Record<string, unknown>>>("GET", p);
  }

  async addFirewallRule(
    scope: "cluster" | { node: string; type?: ProxmoxGuestType; vmid?: number },
    rule: Record<string, string | number | boolean>,
  ) {
    const p =
      scope === "cluster"
        ? "/cluster/firewall/rules"
        : scope.type && scope.vmid
          ? `/nodes/${assertNodeName(scope.node)}/${scope.type}/${assertVmid(scope.vmid)}/firewall/rules`
          : `/nodes/${assertNodeName(scope.node)}/firewall/rules`;
    return this.request("POST", p, rule);
  }

  vncWebsocketPath(node: string, type: ProxmoxGuestType, vmid: number, port: number, ticket: string): string {
    return `/api2/json/nodes/${assertNodeName(node)}/${type}/${assertVmid(vmid)}/vncwebsocket?port=${Math.floor(port)}&vncticket=${encodeURIComponent(ticket)}`;
  }

  /** PBS (Proxmox Backup Server) datastores attached to a node, with usage. */
  async pbsDatastores(node: string): Promise<ProxmoxPbsDatastore[]> {
    const rows = await this.request<Array<Record<string, unknown>>>("GET", `/nodes/${assertNodeName(node)}/storage`);
    const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
    return (rows ?? [])
      .filter((r) => r.type === "pbs")
      .map((r) => {
        const total = num(r.total);
        const used = num(r.used);
        return {
          storage: String(r.storage),
          node,
          active: Number(r.active) === 1,
          enabled: r.enabled === undefined ? true : Number(r.enabled) === 1,
          shared: Number(r.shared) === 1,
          total_bytes: total,
          used_bytes: used,
          avail_bytes: num(r.avail),
          used_fraction: total && used !== null ? Math.round((used / total) * 10_000) / 10_000 : null,
        };
      });
  }

  async taskStatus(node: string, upid: string): Promise<ProxmoxTaskStatus> {
    const d = await this.request<Record<string, unknown>>("GET", `/nodes/${assertNodeName(node)}/tasks/${encodeURIComponent(this.upid(upid))}/status`);
    return {
      upid,
      node,
      status: d?.status === "stopped" ? "stopped" : "running",
      exitstatus: typeof d?.exitstatus === "string" ? d.exitstatus : undefined,
    };
  }

  /**
   * The reason a stopped task failed, from its log: PVE's exit status is often just "migration aborted", while
   * the cause ("only root can set 'args' config", "storage 'x' does not exist") is an `ERROR:` line in the log.
   * Returns the last such line, without the timestamp, capped at 300 characters; null when there is none.
   */
  async taskError(node: string, upid: string): Promise<string | null> {
    const rows = await this.request<Array<{ n?: number; t?: string }>>("GET", `/nodes/${assertNodeName(node)}/tasks/${encodeURIComponent(this.upid(upid))}/log?limit=1000`);
    const lines = (Array.isArray(rows) ? rows : []).map((r) => String(r?.t ?? ""));
    // the last line is usually the generic "TASK ERROR: migration aborted"; prefer the specific ERROR before it
    const specific = lines.filter((l) => /\bERROR: /.test(l) && !/^TASK ERROR: /.test(l));
    const pick = specific.at(-1) ?? lines.filter((l) => /ERROR: /.test(l)).at(-1);
    if (!pick) return null;
    const msg = pick.replace(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+/, "").replace(/^ERROR:\s*/, "");
    // remote_migrate errors quote the whole guest config sent through the tunnel; keep the reason, not the dump
    const reason = msg.match(/failed - (.+)$/)?.[1] ?? msg;
    return reason.length > 300 ? `${reason.slice(0, 297)}...` : reason;
  }

  /**
   * Polls a UPID until it stops or the timeout elapses. Polling is sequential by design: each status read must
   * see the previous one's answer before deciding to wait again.
   */
  async waitForTask(node: string, upid: string, timeoutMs = 30 * 60_000): Promise<ProxmoxTaskStatus> {
    const until = Date.now() + timeoutMs;
    for (;;) {
      // Ordered UPID polling: each read decides whether to wait again.
      const st = await this.taskStatus(node, upid);
      if (st.status === "stopped") return st;
      if (Date.now() >= until) throw new Error(`PVE task ${upid} still running after ${Math.round(timeoutMs / 1000)} s`);
      await new Promise((r) => setTimeout(r, this.pollIntervalMs));
    }
  }

  private upid(value: unknown): string {
    const s = String(value ?? "");
    if (!UPID_RE.test(s)) throw new Error("PVE returned an unexpected task id");
    return s;
  }
}

/** PVE `target-endpoint` property string for remote_migrate. Contains the token secret: never log or return it. */
export function buildTargetEndpoint(target: ProxmoxClient): string {
  const parts = [`apitoken=PVEAPIToken=${target.tokenId}=${target.config.token_secret}`, `host=${target.hostname}`, `port=${target.port}`];
  if (target.fingerprint) parts.push(`fingerprint=${target.fingerprint}`);
  return parts.join(",");
}

/** The same string with the secret replaced, for plans and audit records. */
export function redactedTargetEndpoint(target: { tokenId: string; hostname: string; port: number; fingerprint: string | null }): string {
  const parts = [`apitoken=PVEAPIToken=${target.tokenId}=***`, `host=${target.hostname}`, `port=${target.port}`];
  if (target.fingerprint) parts.push(`fingerprint=${target.fingerprint}`);
  return parts.join(",");
}

/** Random hex id used for single-use resources. */
export function shortId(): string {
  return crypto.randomBytes(4).toString("hex");
}
