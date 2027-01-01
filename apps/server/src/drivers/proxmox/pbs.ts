/**
 * Proxmox Backup Server (PBS :8007) Native Integration + PVE vzdump/qmrestore Bridge (SPEC-09) — Clean-Room MIT.
 * - Direct PBS `/api2/json` REST client (`Authorization: PBSAPIToken=<token_id>:<secret>` + pinned SHA-256 TLS)
 * - Cluster-wide PBS datastore discovery across ALL online PVE nodes (fixes first-node-only blind spot)
 * - On-demand `vzdump` backup + `qmrestore`/`pct restore` (in-place or new VMID/node/storage)
 * - Snapshot catalog, protect/unprotect, forget, verify, prune, garbage collection & pxar File-Level Restore (FLR)
 */
import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import type { McpToolDef } from "../../mcp/mcp-server.js";
import { isLiveDriversEnabled } from "../index.js";
import { assertApiUrl, assertNodeName, assertVmid, normalizeFingerprint, ProxmoxClient, type ProxmoxPbsDatastore } from "./client.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "../../virtualization/parity-context.js";

export interface PbsEndpointConfig {
  api_url: string; // https://pbs.lab:8007
  token_id: string; // user@pbs!tokenname
  token_secret: string;
  tls_fingerprint: string | null;
  timeout_ms?: number;
}

export interface PbsEndpointRow {
  id: string;
  name: string;
  api_url: string;
  token_id: string;
  secret_ref: string;
  tls_fingerprint: string | null;
  datastore: string;
  namespace: string;
  pve_endpoint_id: string | null;
  status: string;
  last_seen_at: string | null;
  created_at: string;
}

export interface PbsSnapshotEntry {
  "backup-type": "vm" | "ct" | "host";
  "backup-id": string;
  "backup-time": number;
  size?: number;
  protected?: boolean;
  verification?: { state?: "ok" | "failed"; upid?: string };
  files?: Array<{ filename: string; size?: number; "crypt-mode"?: string }>;
}

const PBS_TOKEN_RE = /^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,64}![A-Za-z0-9._-]{1,64}$/;
const PBS_SECRET_REF_RE = /^env:((?:OPENSPHERE_)?PBS_[A-Za-z0-9_]{1,120})$/;
const DS_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const NS_RE = /^[A-Za-z0-9._/-]{1,128}$/;

class PbsRequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function validateNs(ns?: string | null): string | undefined {
  if (!ns) return undefined;
  const trimmed = String(ns).trim();
  if (!trimmed) return undefined;
  if (!NS_RE.test(trimmed) || trimmed.includes("..")) {
    throw new PbsRequestError(400, "Invalid PBS namespace");
  }
  return trimmed;
}
export function resolvePbsSecretRef(ref: string): string {
  const m = PBS_SECRET_REF_RE.exec(String(ref || "").trim());
  if (!m) throw new Error("Invalid secret_ref: expected env:PBS_NAME or env:OPENSPHERE_PBS_NAME");
  const val = process.env[m[1]!];
  if (!val) throw new Error(`secret_ref ${m[0]}: environment variable ${m[1]} is not set`);
  return val;
}

export class PbsClient {
  readonly apiUrl: string;
  readonly tokenId: string;
  readonly fingerprint: string | null;
  private readonly live: boolean;

  constructor(
    readonly config: PbsEndpointConfig,
    opts: { live?: boolean } = {},
  ) {
    this.apiUrl = assertApiUrl(config.api_url);
    if (!PBS_TOKEN_RE.test(config.token_id)) throw new Error("Invalid PBS token_id (expected user@pbs!tokenname)");
    this.tokenId = config.token_id;
    this.fingerprint = config.tls_fingerprint ? normalizeFingerprint(config.tls_fingerprint) : null;
    if (config.tls_fingerprint && !this.fingerprint) throw new Error("Invalid PBS tls_fingerprint");
    this.live = opts.live ?? isLiveDriversEnabled();
  }

  async request<T>(method: "GET" | "POST" | "PUT" | "DELETE", apiPath: string, body?: Record<string, string | number | boolean>): Promise<T> {
    if (!this.live) throw new Error("Live driver execution is disabled (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1)");
    const u = new URL(`/api2/json${apiPath.startsWith("/") ? apiPath : `/${apiPath}`}`, this.apiUrl);
    const payload = body && method !== "GET" ? JSON.stringify(body) : undefined;
    const headers: Record<string, string> = {
      Authorization: `PBSAPIToken=${this.tokenId}:${this.config.token_secret}`,
      Accept: "application/json",
      ...(payload ? { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(payload)) } : {}),
    };
    const timeoutMs = this.config.timeout_ms ?? 20_000;

    return new Promise<T>((resolve, reject) => {
      const sock = tls.connect(
        {
          host: u.hostname,
          port: Number(u.port || 8007),
          ...(net.isIP(u.hostname) ? {} : { servername: u.hostname }),
          rejectUnauthorized: !this.fingerprint,
          timeout: timeoutMs,
        },
        () => {
          if (this.fingerprint) {
            const cert = sock.getPeerCertificate();
            const actual = normalizeFingerprint(cert?.fingerprint256);
            if (!actual || actual !== this.fingerprint) {
              sock.destroy(new Error(`PBS TLS fingerprint mismatch: expected ${this.fingerprint}, got ${actual || "none"}`));
              return;
            }
          }
          const req = http.request(
            {
              createConnection: () => sock,
              host: u.hostname,
              port: Number(u.port || 8007),
              method,
              path: `${u.pathname}${u.search}`,
              headers: { Host: u.host, Connection: "close", ...headers },
            },
            (res) => {
              let raw = "";
              res.setEncoding("utf8");
              res.on("data", (c) => (raw += c));
              res.on("end", () => {
                if ((res.statusCode || 0) < 200 || (res.statusCode || 0) >= 300) {
                  reject(new Error(`PBS ${method} ${apiPath} failed (HTTP ${res.statusCode}): ${raw.slice(0, 300)}`));
                  return;
                }
                try {
                  const parsed = JSON.parse(raw || "{}") as { data?: T };
                  resolve((parsed.data ?? parsed) as T);
                } catch {
                  resolve(raw as unknown as T);
                }
              });
            },
          );
          req.on("error", reject);
          if (payload) req.write(payload);
          req.end();
        },
      );
      sock.on("timeout", () => sock.destroy(new Error(`PBS ${method} ${apiPath} timed out`)));
      sock.on("error", reject);
    });
  }

  async requestRaw(method: "GET", apiPath: string): Promise<{ status: number; contentType: string; bytes: Buffer }> {
    if (!this.live) throw new Error("Live driver execution is disabled (set OPENSPHERE_ENABLE_LIVE_DRIVERS=1)");
    const u = new URL(`/api2/json${apiPath.startsWith("/") ? apiPath : `/${apiPath}`}`, this.apiUrl);
    const headers: Record<string, string> = {
      Authorization: `PBSAPIToken=${this.tokenId}:${this.config.token_secret}`,
      Accept: "*/*",
    };
    const timeoutMs = this.config.timeout_ms ?? 30_000;

    return new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host: u.hostname,
          port: Number(u.port || 8007),
          ...(net.isIP(u.hostname) ? {} : { servername: u.hostname }),
          rejectUnauthorized: !this.fingerprint,
          timeout: timeoutMs,
        },
        () => {
          if (this.fingerprint) {
            const cert = sock.getPeerCertificate();
            const actual = normalizeFingerprint(cert?.fingerprint256);
            if (!actual || actual !== this.fingerprint) {
              sock.destroy(new Error(`PBS TLS fingerprint mismatch: expected ${this.fingerprint}, got ${actual || "none"}`));
              return;
            }
          }
          const req = http.request(
            {
              createConnection: () => sock,
              host: u.hostname,
              port: Number(u.port || 8007),
              method,
              path: `${u.pathname}${u.search}`,
              headers: { Host: u.host, Connection: "close", ...headers },
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on("data", (c: Buffer) => chunks.push(c));
              res.on("end", () => {
                const bytes = Buffer.concat(chunks);
                const status = res.statusCode || 0;
                if (status < 200 || status >= 300) {
                  reject(new Error(`PBS ${method} ${apiPath} failed (HTTP ${status}): ${bytes.toString("utf8").slice(0, 300)}`));
                  return;
                }
                resolve({ status, contentType: String(res.headers["content-type"] || "application/octet-stream"), bytes });
              });
            },
          );
          req.on("error", reject);
          req.end();
        },
      );
      sock.on("timeout", () => sock.destroy(new Error(`PBS ${method} ${apiPath} timed out`)));
      sock.on("error", reject);
    });
  }

  async version(): Promise<{ version: string; release?: string }> {
    return this.request("GET", "/version");
  }

  async listDatastores(): Promise<Array<{ store: string; total?: number; used?: number; avail?: number; "gc-status"?: Record<string, unknown> }>> {
    return this.request("GET", "/status/datastore-usage");
  }

  async listSnapshots(datastore: string, ns?: string): Promise<PbsSnapshotEntry[]> {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(ns);
    const q = validNs ? `?ns=${encodeURIComponent(validNs)}` : "";
    return this.request("GET", `/admin/datastore/${encodeURIComponent(datastore)}/snapshots${q}`);
  }

  async setProtection(datastore: string, backupType: "vm" | "ct" | "host", backupId: string, backupTime: number, protect: boolean, ns?: string) {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(ns);
    return this.request("PUT", `/admin/datastore/${encodeURIComponent(datastore)}/protected`, {
      "backup-type": backupType,
      "backup-id": backupId,
      "backup-time": backupTime,
      protected: protect,
      ...(validNs ? { ns: validNs } : {}),
    });
  }

  async forgetSnapshot(datastore: string, backupType: "vm" | "ct" | "host", backupId: string, backupTime: number, ns?: string) {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(ns);
    const params = new URLSearchParams({
      "backup-type": backupType,
      "backup-id": backupId,
      "backup-time": String(Math.floor(backupTime)),
      ...(validNs ? { ns: validNs } : {}),
    });
    return this.request("DELETE", `/admin/datastore/${encodeURIComponent(datastore)}/snapshots?${params.toString()}`);
  }

  async verifyDatastore(datastore: string, opts: { backupType?: string; backupId?: string; backupTime?: number; ns?: string } = {}): Promise<string> {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(opts.ns);
    return this.request("POST", `/admin/datastore/${encodeURIComponent(datastore)}/verify`, {
      ...(opts.backupType ? { "backup-type": opts.backupType } : {}),
      ...(opts.backupId ? { "backup-id": opts.backupId } : {}),
      ...(opts.backupTime ? { "backup-time": Math.floor(opts.backupTime) } : {}),
      ...(validNs ? { ns: validNs } : {}),
    });
  }

  async pruneDatastore(
    datastore: string,
    opts: {
      backupType: "vm" | "ct" | "host";
      backupId: string;
      keepLast?: number;
      keepHourly?: number;
      keepDaily?: number;
      keepWeekly?: number;
      keepMonthly?: number;
      keepYearly?: number;
      dryRun?: boolean;
      ns?: string;
    },
  ) {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(opts.ns);
    return this.request("POST", `/admin/datastore/${encodeURIComponent(datastore)}/prune`, {
      "backup-type": opts.backupType,
      "backup-id": opts.backupId,
      ...(opts.keepLast !== undefined ? { "keep-last": opts.keepLast } : {}),
      ...(opts.keepHourly !== undefined ? { "keep-hourly": opts.keepHourly } : {}),
      ...(opts.keepDaily !== undefined ? { "keep-daily": opts.keepDaily } : {}),
      ...(opts.keepWeekly !== undefined ? { "keep-weekly": opts.keepWeekly } : {}),
      ...(opts.keepMonthly !== undefined ? { "keep-monthly": opts.keepMonthly } : {}),
      ...(opts.keepYearly !== undefined ? { "keep-yearly": opts.keepYearly } : {}),
      ...(opts.dryRun ? { "dry-run": true } : {}),
      ...(validNs ? { ns: validNs } : {}),
    });
  }

  async garbageCollect(datastore: string): Promise<string> {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    return this.request("POST", `/admin/datastore/${encodeURIComponent(datastore)}/gc`, {});
  }

  /** File-Level Restore (FLR): browse directory entries inside a PBS pxar snapshot archive. */
  async listCatalog(datastore: string, backupType: "vm" | "ct" | "host", backupId: string, backupTime: number, filePath = "/", ns?: string) {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(ns);
    const params = new URLSearchParams({
      "backup-type": backupType,
      "backup-id": backupId,
      "backup-time": String(Math.floor(backupTime)),
      path: Buffer.from(filePath, "utf-8").toString("base64"),
      ...(validNs ? { ns: validNs } : {}),
    });
    return this.request<Array<{ filepath: string; text: string; type: string; size?: number }>>(
      "GET",
      `/admin/datastore/${encodeURIComponent(datastore)}/catalog?${params.toString()}`,
    );
  }

  /** File-Level Restore (FLR): download an individual file from a PBS pxar snapshot archive. */
  async downloadCatalogFile(
    datastore: string,
    backupType: "vm" | "ct" | "host",
    backupId: string,
    backupTime: number,
    filePath: string,
    ns?: string,
  ): Promise<{ filepath: string; content_type: string; bytes: Buffer }> {
    if (!DS_NAME_RE.test(datastore)) throw new PbsRequestError(400, "Invalid PBS datastore name");
    const validNs = validateNs(ns);
    const params = new URLSearchParams({
      "backup-type": backupType,
      "backup-id": backupId,
      "backup-time": String(Math.floor(backupTime)),
      filepath: Buffer.from(filePath, "utf-8").toString("base64"),
      ...(validNs ? { ns: validNs } : {}),
    });
    const res = await this.requestRaw("GET", `/admin/datastore/${encodeURIComponent(datastore)}/pxar-file-download?${params.toString()}`);
    return { filepath: filePath, content_type: res.contentType, bytes: res.bytes };
  }
}

/** Discover PBS datastores across EVERY online node in a Proxmox VE cluster (deduplicating shared storages). */
export async function discoverClusterPbsDatastores(pveClient: ProxmoxClient) {
  const nodes = await pveClient.listNodes();
  const online = nodes.filter((n) => n.status === "online");
  const all = await Promise.all(
    online.map(async (n) => ({
      node: n.node,
      datastores: await pveClient.pbsDatastores(n.node).catch(() => []),
    })),
  );
  const seen = new Set<string>();
  const items: ProxmoxPbsDatastore[] = [];
  for (const entry of all) {
    for (const ds of entry.datastores) {
      const key = ds.shared ? `shared:${ds.storage}` : `local:${ds.node}:${ds.storage}`;
      if (seen.has(key)) continue;
      seen.add(key);
      items.push(ds);
    }
  }
  return { nodes_scanned: online.map((n) => n.node), items };
}
export async function enrollPbsEndpoint(
  ctx: ParityServerContext,
  input: {
    name: string;
    api_url: string;
    token_id: string;
    secret_ref: string;
    tls_fingerprint?: string | null;
    default_datastore?: string | null;
    namespace?: string | null;
  },
  actor: string,
  opts: { live?: boolean } = {},
) {
  const name = String(input.name || "").trim();
  if (!SAFE_ID_RE.test(name)) throw new PbsRequestError(400, "Invalid PBS endpoint name");
  const apiUrl = assertApiUrl(input.api_url);
  if (!PBS_TOKEN_RE.test(input.token_id)) throw new PbsRequestError(400, "Invalid PBS token_id");
  const secret = resolvePbsSecretRef(input.secret_ref);
  const fp = input.tls_fingerprint ? normalizeFingerprint(input.tls_fingerprint) : null;
  if (input.tls_fingerprint && !fp) throw new PbsRequestError(400, "Invalid tls_fingerprint");
  const ns = validateNs(input.namespace) ?? "";

  const client = new PbsClient({ api_url: apiUrl, token_id: input.token_id, token_secret: secret, tls_fingerprint: fp }, opts);
  const ver = await client.version();
  const stores = await client.listDatastores().catch(() => []);
  const id = `pbs-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const defDs = input.default_datastore || stores[0]?.store || "default";
  ctx.db
    .prepare(
      `INSERT INTO pbs_endpoints (id, name, api_url, token_id, secret_ref, tls_fingerprint, datastore, namespace, pve_endpoint_id, status, last_seen_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 'connected', ?, ?)`,
    )
    .run(id, name, apiUrl, input.token_id, input.secret_ref, fp, defDs, ns, now, now);
  ctx.sso.recordAudit(actor, "proxmox.pbs.enroll", id, "success", { name, api_url: apiUrl, version: ver.version, namespace: ns });
  return { endpoint: ctx.db.prepare("SELECT * FROM pbs_endpoints WHERE id = ?").get(id), version: ver, datastores: stores };
}

function getPbsClient(ctx: ParityServerContext, pbsId: string, opts: { live?: boolean } = {}): { row: PbsEndpointRow; client: PbsClient } {
  const row = ctx.db.prepare("SELECT * FROM pbs_endpoints WHERE id = ? OR name = ?").get(pbsId, pbsId) as unknown as PbsEndpointRow | undefined;
  if (!row) throw new PbsRequestError(404, `PBS endpoint ${pbsId} not found`);
  const client = new PbsClient(
    { api_url: row.api_url, token_id: row.token_id, token_secret: resolvePbsSecretRef(row.secret_ref), tls_fingerprint: row.tls_fingerprint },
    opts,
  );
  return { row, client };
}

function mapPbsErrorStatus(err: unknown): { status: number; message: string } {
  const message = err instanceof Error ? err.message : String(err);
  if (err instanceof PbsRequestError) return { status: err.status, message };
  if (/not found/i.test(message)) return { status: 404, message };
  if (/PBS (GET|POST|PUT|DELETE) .* failed|timed out|TLS fingerprint|ECONN|ENOTFOUND|EHOSTUNREACH/i.test(message)) {
    return { status: 502, message };
  }
  return { status: 400, message };
}

export const pbsRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;
  if (!pathname.startsWith("/api/v1/proxmox/pbs")) return false;

  try {
    if (pathname === "/api/v1/proxmox/pbs/endpoints" && method === "GET") {
      if (!http.requireAuth("ReadOnly")) return true;
      http.sendJson(200, { items: ctx.db.prepare("SELECT * FROM pbs_endpoints ORDER BY created_at DESC").all() });
      return true;
    }
    if (pathname === "/api/v1/proxmox/pbs/endpoints" && method === "POST") {
      const auth = http.requireAuth("Administrator");
      if (!auth) return true;
      const b = await http.readJsonBody();
      http.sendJson(201, await enrollPbsEndpoint(ctx, b as never, auth.username));
      return true;
    }

    const epOp = pathname.match(/^\/api\/v1\/proxmox\/pbs\/endpoints\/([^/]+)\/(datastores|snapshots|verify|prune|gc|catalog|pxar-file-download|protect|forget)$/);
    if (epOp) {
      const pbsId = decodeURIComponent(epOp[1]!);
      const op = epOp[2]!;
      const isRead = method === "GET" && ["datastores", "snapshots", "catalog", "pxar-file-download"].includes(op);
      const auth = http.requireAuth(isRead ? "ReadOnly" : "Operator");
      if (!auth) return true;
      const { row, client } = getPbsClient(ctx, pbsId);
      const body = isRead ? {} : await http.readJsonBody();
      const ds = String(http.url.searchParams.get("datastore") || body.datastore || row.datastore || "");
      const ns = (http.url.searchParams.get("ns") || (typeof body.ns === "string" ? body.ns : "") || row.namespace || undefined) || undefined;
      if (op === "datastores" && method === "GET") {
        http.sendJson(200, { endpoint_id: row.id, items: await client.listDatastores() });
        return true;
      }
      if (op === "snapshots" && method === "GET") {
        http.sendJson(200, { endpoint_id: row.id, datastore: ds, ns: ns ?? "", items: await client.listSnapshots(ds, ns) });
        return true;
      }
      if (op === "catalog" && method === "GET") {
        const catalogPath = http.url.searchParams.get("path") || http.url.searchParams.get("filepath") || "/";
        const items = await client.listCatalog(
          ds,
          (http.url.searchParams.get("backup_type") as "vm" | "ct" | "host") || "vm",
          String(http.url.searchParams.get("backup_id") || ""),
          Number(http.url.searchParams.get("backup_time") || 0),
          catalogPath,
          ns,
        );
        http.sendJson(200, { endpoint_id: row.id, datastore: ds, ns: ns ?? "", items });
        return true;
      }
      if (op === "pxar-file-download" && method === "GET") {
        const filePath = http.url.searchParams.get("filepath") || http.url.searchParams.get("path") || "";
        if (!filePath) throw new PbsRequestError(400, "filepath is required");
        const dl = await client.downloadCatalogFile(
          ds,
          (http.url.searchParams.get("backup_type") as "vm" | "ct" | "host") || "vm",
          String(http.url.searchParams.get("backup_id") || ""),
          Number(http.url.searchParams.get("backup_time") || 0),
          filePath,
          ns,
        );
        http.sendJson(200, {
          endpoint_id: row.id,
          datastore: ds,
          filepath: dl.filepath,
          content_type: dl.content_type,
          size_bytes: dl.bytes.length,
          content_base64: dl.bytes.toString("base64"),
        });
        return true;
      }
      if (op === "verify" && method === "POST") {
        http.sendJson(200, {
          upid: await client.verifyDatastore(ds, {
            backupType: typeof body.backup_type === "string" ? body.backup_type : typeof body.backupType === "string" ? body.backupType : undefined,
            backupId: typeof body.backup_id === "string" ? body.backup_id : typeof body.backupId === "string" ? body.backupId : undefined,
            backupTime: body.backup_time !== undefined ? Number(body.backup_time) : body.backupTime !== undefined ? Number(body.backupTime) : undefined,
            ns,
          }),
        });
        return true;
      }
      if (op === "prune" && method === "POST") {
        http.sendJson(200, {
          result: await client.pruneDatastore(ds, {
            backupType: ((body.backup_type || body.backupType) as "vm" | "ct" | "host") || "vm",
            backupId: String(body.backup_id ?? body.backupId ?? ""),
            keepLast: body.keep_last !== undefined ? Number(body.keep_last) : body.keepLast !== undefined ? Number(body.keepLast) : undefined,
            keepHourly: body.keep_hourly !== undefined ? Number(body.keep_hourly) : body.keepHourly !== undefined ? Number(body.keepHourly) : undefined,
            keepDaily: body.keep_daily !== undefined ? Number(body.keep_daily) : body.keepDaily !== undefined ? Number(body.keepDaily) : undefined,
            keepWeekly: body.keep_weekly !== undefined ? Number(body.keep_weekly) : body.keepWeekly !== undefined ? Number(body.keepWeekly) : undefined,
            keepMonthly: body.keep_monthly !== undefined ? Number(body.keep_monthly) : body.keepMonthly !== undefined ? Number(body.keepMonthly) : undefined,
            keepYearly: body.keep_yearly !== undefined ? Number(body.keep_yearly) : body.keepYearly !== undefined ? Number(body.keepYearly) : undefined,
            dryRun: body.dry_run === true || body.dryRun === true,
            ns,
          }),
        });
        return true;
      }
      if (op === "gc" && method === "POST") {
        http.sendJson(200, { upid: await client.garbageCollect(ds) });
        return true;
      }
      if (op === "protect" && method === "POST") {
        http.sendJson(200, {
          result: await client.setProtection(ds, body.backup_type as "vm" | "ct" | "host", String(body.backup_id), Number(body.backup_time), body.protected !== false, ns),
        });
        return true;
      }
      if (op === "forget" && method === "POST") {
        http.sendJson(200, {
          result: await client.forgetSnapshot(ds, body.backup_type as "vm" | "ct" | "host", String(body.backup_id), Number(body.backup_time), ns),
        });
        return true;
      }
      http.sendJson(405, { error: `Method ${method} not allowed on ${pathname}` });
      return true;
    }
    return false;
  } catch (err) {
    const { status, message } = mapPbsErrorStatus(err);
    http.sendJson(status, { error: message });
    return true;
  }
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_proxmox_pbs_manage",
    title: "Manage Proxmox Backup Server (PBS)",
    description: "Work with Proxmox Backup Server: add a server, list datastores and snapshots, protect or forget a snapshot, run verify, prune or garbage collection, or browse and download single files. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    tags: ["proxmox", "pbs", "backup"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["operation"],
      properties: {
        operation: {
          type: "string",
          enum: ["enroll", "list_endpoints", "list_datastores", "list_snapshots", "protect", "forget", "verify", "prune", "gc", "catalog", "download_file"],
        },
        endpoint_id: SAFE_ID_PROP,
        name: SAFE_ID_PROP,
        api_url: { type: "string", maxLength: 256 },
        token_id: { type: "string", maxLength: 194 },
        secret_ref: { type: "string", maxLength: 135 },
        tls_fingerprint: { type: "string", maxLength: 95 },
        datastore: { type: "string", maxLength: 64 },
        namespace: { type: "string", maxLength: 128 },
        ns: { type: "string", maxLength: 128 },
        backup_type: { type: "string", enum: ["vm", "ct", "host"] },
        backup_id: { type: "string", maxLength: 64 },
        backup_time: { type: "integer", minimum: 0 },
        protected: { type: "boolean" },
        keep_last: { type: "integer", minimum: 0, maximum: 10000 },
        keep_hourly: { type: "integer", minimum: 0, maximum: 10000 },
        keep_daily: { type: "integer", minimum: 0, maximum: 10000 },
        keep_weekly: { type: "integer", minimum: 0, maximum: 10000 },
        keep_monthly: { type: "integer", minimum: 0, maximum: 10000 },
        keep_yearly: { type: "integer", minimum: 0, maximum: 10000 },
        path: { type: "string", maxLength: 256 },
        filepath: { type: "string", maxLength: 256 },
        dry_run: DRY_RUN_PROP,
      },
    },
  },
];

export const pbsMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(name, args): DryRunEnvelope | undefined {
    if (name !== "opensphere_proxmox_pbs_manage") return undefined;
    return { valid: true, errors: [], warnings: [], plan: { tool: name, args } };
  },
  async execute(name, args, ctx, principal) {
    if (name !== "opensphere_proxmox_pbs_manage") return undefined;
    const op = String(args.operation);
    if (op === "list_endpoints") return { items: ctx.db.prepare("SELECT * FROM pbs_endpoints ORDER BY created_at DESC").all() };
    if (op === "enroll") {
      return enrollPbsEndpoint(
        ctx,
        {
          name: String(args.name || ""),
          api_url: String(args.api_url || ""),
          token_id: String(args.token_id || ""),
          secret_ref: String(args.secret_ref || ""),
          tls_fingerprint: args.tls_fingerprint ? String(args.tls_fingerprint) : null,
          default_datastore: args.datastore ? String(args.datastore) : null,
          namespace: args.namespace ? String(args.namespace) : args.ns ? String(args.ns) : null,
        },
        `agent:${principal.username}`,
      );
    }
    const { row, client } = getPbsClient(ctx, String(args.endpoint_id));
    const ds = String(args.datastore || row.datastore || "");
    const ns = (typeof args.ns === "string" && args.ns ? args.ns : typeof args.namespace === "string" && args.namespace ? args.namespace : row.namespace) || undefined;
    if (op === "list_datastores") return { items: await client.listDatastores() };
    if (op === "list_snapshots") return { items: await client.listSnapshots(ds, ns) };
    if (op === "protect") return client.setProtection(ds, (args.backup_type as "vm" | "ct" | "host") || "vm", String(args.backup_id), Number(args.backup_time), args.protected !== false, ns);
    if (op === "forget") return client.forgetSnapshot(ds, (args.backup_type as "vm" | "ct" | "host") || "vm", String(args.backup_id), Number(args.backup_time), ns);
    if (op === "verify") {
      return {
        upid: await client.verifyDatastore(ds, {
          backupType: typeof args.backup_type === "string" ? args.backup_type : undefined,
          backupId: typeof args.backup_id === "string" ? args.backup_id : undefined,
          backupTime: args.backup_time !== undefined ? Number(args.backup_time) : undefined,
          ns,
        }),
      };
    }
    if (op === "gc") return { upid: await client.garbageCollect(ds) };
    if (op === "catalog") {
      return {
        items: await client.listCatalog(
          ds,
          (args.backup_type as "vm" | "ct" | "host") || "vm",
          String(args.backup_id),
          Number(args.backup_time),
          String(args.path || args.filepath || "/"),
          ns,
        ),
      };
    }
    if (op === "download_file") {
      const dl = await client.downloadCatalogFile(
        ds,
        (args.backup_type as "vm" | "ct" | "host") || "vm",
        String(args.backup_id),
        Number(args.backup_time),
        String(args.filepath || args.path || ""),
        ns,
      );
      return { filepath: dl.filepath, content_type: dl.content_type, size_bytes: dl.bytes.length, content_base64: dl.bytes.toString("base64") };
    }
    return {
      result: await client.pruneDatastore(ds, {
        backupType: (args.backup_type as "vm" | "ct" | "host") || "vm",
        backupId: String(args.backup_id),
        keepLast: args.keep_last !== undefined ? Number(args.keep_last) : 7,
        keepHourly: args.keep_hourly !== undefined ? Number(args.keep_hourly) : undefined,
        keepDaily: args.keep_daily !== undefined ? Number(args.keep_daily) : undefined,
        keepWeekly: args.keep_weekly !== undefined ? Number(args.keep_weekly) : undefined,
        keepMonthly: args.keep_monthly !== undefined ? Number(args.keep_monthly) : undefined,
        keepYearly: args.keep_yearly !== undefined ? Number(args.keep_yearly) : undefined,
        dryRun: args.dry_run === true,
        ns,
      }),
    };
  },
};
