import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { getEmbeddedSkillMd, getEmbeddedWebAsset, isCompiledSingleBinary, isEntrypointModule } from "./embedded-vfs.js";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { WebSocketServer, type WebSocket } from "ws";
import { OpenSphereDB } from "./db/database.js";
import { HostServices } from "./virtualization/host-services.js";
import { McpSignIn, signInErrorPage, signInPage, signInPageHeaders, type SignInAccess } from "./sso/mcp-signin.js";
import { SsoService, hasRole, audienceAllows, OAuthTokenError, type AuthPrincipal, type ProtectedResource, type Role } from "./sso/oidc.js";
import { PkiService } from "./sso/pki.js";
import { getHttp01ChallengeResponse, registerTlsReloader } from "./sso/acme.js";
import { FleetEngine, type ConsoleBackend, type PowerAction } from "./virtualization/engine.js";
import { ClusterScheduler, type DrsRecommendation } from "./virtualization/scheduler.js";
import { startOpenDrsLoop } from "./virtualization/drs-loop.js";
import { SdnAndDataProtection } from "./virtualization/sdn.js";
import { tryHandleVapiCompat } from "./virtualization/vapi-compat.js";
import { HypervisorDriverRegistry, isLiveDriversEnabled, listDriverCapabilities } from "./drivers/index.js";
import { ConsoleTicketBroker } from "./console/ticket-broker.js";
import { attachRfbConsoleSession } from "./console/rfb-server.js";
import { ServiceSupervisor } from "./supervisor/vmon.js";
import { HaLeaderElector } from "./supervisor/ha-leader.js";
import { SqliteDbAdapter } from "./db/adapter.js";
import { CONSOLE_PERMISSIONS, CONSOLE_VIEW_PERMISSIONS, EnterpriseRbacService, configureSecretKeyContext, formatAuditCef, isConsoleOnlyAllowedPath, roleAllowsSensitiveRead, vmAccess, type ResourceRef } from "./sso/rbac.js";
import { MetricsTsdb } from "./observability/tsdb.js";
import { AlertingEngine } from "./observability/alerting.js";
import { OpenSphereMcpHandler, buildAgentCard, ALL_PROTOCOL_VERSIONS, MCP_TOOLS, type McpToolProfile } from "./mcp/mcp-server.js";
import { OpenSphereA2aHandler, CARD_JWKS_PATH } from "./a2a/a2a-server.js";
import { startA2aGrpcServer, type A2aGrpcServer } from "./a2a/a2a-grpc.js";
import { ARAZZO_MEDIA_TYPE, SERVER_CARD_MEDIA_TYPE, buildArazzo, buildArdManifest, buildMcpServerCard, buildRobotsTxt } from "./discovery/agent-discovery.js";
import { buildLlmsTxt } from "./discovery/llms-txt.js";
import { AiAssistant } from "./ai/assistant.js";
import { handleAguiRun } from "./ai/agui.js";
import { buildOpenApiSpec, renderPrometheusMetrics } from "./observability/metrics.js";
import { buildParityServerContext, type ParityHttpHelpers, type ParityRestHandler, type ParityServerContext } from "./virtualization/parity-context.js";
import { bindProxmoxEndpointStore } from "./drivers/proxmox/index.js";
import { parseEsxiMigrationOptions } from "./drivers/esxi-to-kvm.js";
import { PARITY_REST_HANDLERS } from "./virtualization/parity-registry.js";
import { runScheduledHygieneScan, startHygieneScheduler } from "./virtualization/hygiene.js";
import { acquireConsoleLease, getConsolePolicy, isReadOnlyViewOnlyAllowed, releaseConsoleLease, runDueScheduledTasks } from "./virtualization/vcenter-scheduled-tasks.js";
import { getGuestExec, startGuestExec, visibleTaskRow, visibleTaskStatus } from "./virtualization/guest-exec.js";
import { autoResumeEvacuations } from "./virtualization/evacuation.js";
import { attachFleetOperator } from "./virtualization/fleet-operator.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIST = path.resolve(__dirname, "../../web/dist");
const OPENSPHERE_VERSION = "3.1.0";

async function runParityHandlers(
  handlers: readonly ParityRestHandler[],
  index: number,
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> {
  if (index >= handlers.length) return false;
  if (await handlers[index](ctx, http)) return true;
  return runParityHandlers(handlers, index + 1, ctx, http);
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json",
  ".woff2": "font/woff2",
};

const COMPRESS_MIN_BYTES = 1024;
const FAST_BROTLI_OPTS: zlib.BrotliOptions = {
  params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 2 },
};
const STATIC_BROTLI_OPTS: zlib.BrotliOptions = {
  params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 6 },
};

function negotiateEncoding(req: IncomingMessage | undefined): "br" | "gzip" | null {
  const ae = req?.headers["accept-encoding"];
  if (typeof ae !== "string" || !ae) return null;
  if (/\bbr\b/.test(ae)) return "br";
  if (/\bgzip\b/.test(ae)) return "gzip";
  return null;
}

function compressDynamicBuffer(raw: Buffer, enc: "br" | "gzip" | null): { body: Buffer; encoding: "br" | "gzip" | null } {
  if (!enc || raw.byteLength < COMPRESS_MIN_BYTES) return { body: raw, encoding: null };
  if (enc === "br") return { body: zlib.brotliCompressSync(raw, FAST_BROTLI_OPTS), encoding: "br" };
  return { body: zlib.gzipSync(raw, { level: 1 }), encoding: "gzip" };
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const raw = Buffer.from(JSON.stringify(body), "utf-8");
  const { body: out, encoding } = compressDynamicBuffer(raw, negotiateEncoding(res.req));
  const headers: Record<string, string | number> = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Content-Length": out.byteLength,
  };
  if (encoding) headers["Content-Encoding"] = encoding;
  res.writeHead(status, headers);
  res.end(res.req?.method === "HEAD" ? undefined : out);
}

const PUBLIC_DISCOVERY_PATHS = new Set([
  "/mcp/server-card",
  "/.well-known/ard.json",
  "/.well-known/agent-card.json",
  "/.well-known/a2a-card-jwks.json",
  "/llms.txt",
  "/robots.txt",
  "/api/v1/arazzo.json",
  "/skills/opensphere/SKILL.md",
]);
const PUBLIC_CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET",
  "Access-Control-Allow-Headers": "Content-Type, If-None-Match",
  "Access-Control-Expose-Headers": "ETag",
};
const SKILL_FILE = path.resolve(__dirname, "../../../skills/opensphere/SKILL.md");
let skillFileCache: string | null | undefined;
const openApiCacheByIssuer = new Map<string, Record<string, unknown>>();
const discoveryDocCache = new Map<string, string>();

interface StaticAssetEntry {
  mtimeMs: number;
  etag: string;
  contentType: string;
  immutable: boolean;
  raw: Buffer;
  br: Buffer | null;
  gzip: Buffer | null;
}
const staticAssetCache = new Map<string, StaticAssetEntry>();
const COMPRESSIBLE_STATIC_EXT: Record<string, true> = { ".html": true, ".js": true, ".css": true, ".svg": true, ".json": true };

async function loadStaticAsset(filePath: string, relHint?: string): Promise<StaticAssetEntry | null> {
  try {
    if (isCompiledSingleBinary(__dirname) && relHint) {
      const embedded = getEmbeddedWebAsset(relHint);
      if (embedded) return embedded;
    }
    const st = await fs.promises.stat(filePath);
    if (!st.isFile()) return null;
    const hit = staticAssetCache.get(filePath);
    if (hit && hit.mtimeMs === st.mtimeMs) return hit;
    const raw = await fs.promises.readFile(filePath);
    const ext = path.extname(filePath).toLowerCase();
    const rel = path.relative(WEB_DIST, filePath).replace(/\\/g, "/");
    const immutable = rel.startsWith("assets/");
    const etag = `"${crypto.createHash("sha256").update(raw).digest("base64url").slice(0, 27)}"`;
    const shouldCompress = Boolean(COMPRESSIBLE_STATIC_EXT[ext]) && raw.byteLength >= 512;
    const entry: StaticAssetEntry = {
      mtimeMs: st.mtimeMs,
      etag,
      contentType: MIME[ext] || "application/octet-stream",
      immutable,
      raw,
      br: shouldCompress ? zlib.brotliCompressSync(raw, STATIC_BROTLI_OPTS) : null,
      gzip: shouldCompress ? zlib.gzipSync(raw, { level: 6 }) : null,
    };
    staticAssetCache.set(filePath, entry);
    return entry;
  } catch {
    if (relHint) {
      return getEmbeddedWebAsset(relHint);
    }
    return null;
  }
}

/** Public, cacheable discovery document with a strong ETag and 304 support. */
function sendPublicDocument(req: IncomingMessage, res: ServerResponse, body: string, contentType: string, maxAgeSec: number): void {
  const etag = `"${crypto.createHash("sha256").update(body).digest("base64url").slice(0, 27)}"`;
  const baseHeaders: Record<string, string | number> = {
    ...PUBLIC_CORS_HEADERS,
    Vary: "Accept-Encoding",
    ETag: etag,
    "Cache-Control": `public, max-age=${maxAgeSec}`,
  };
  if (req.headers["if-none-match"] === etag) {
    res.writeHead(304, baseHeaders);
    res.end();
    return;
  }
  const raw = Buffer.from(body, "utf-8");
  const { body: out, encoding } = compressDynamicBuffer(raw, negotiateEncoding(req));
  if (encoding) baseHeaders["Content-Encoding"] = encoding;
  baseHeaders["Content-Type"] = contentType;
  baseHeaders["Content-Length"] = out.byteLength;
  res.writeHead(200, baseHeaders);
  res.end(req.method === "HEAD" ? undefined : out);
}

function sendProblem(res: ServerResponse, status: number, title: string, detail: string, code?: string): void {
  res.writeHead(status, { "Content-Type": "application/problem+json", "Cache-Control": "no-store" });
  res.end(JSON.stringify({ type: `urn:opensphere:error:${code || status}`, title, status, detail, code }));
}

async function readRawBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += b.length;
    if (total > 2_097_152) throw new Error("Request body exceeds 2 MiB limit");
    chunks.push(b);
  }
  return Buffer.concat(chunks).toString("utf-8").trim();
}

async function readRawBuffer(req: IncomingMessage, maxBytes = Number(process.env.OPENSPHERE_MAX_UPLOAD_BYTES || 2 * 1024 * 1024 * 1024)): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += b.length;
    if (total > maxBytes) throw new Error(`Request body exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB limit`);
    chunks.push(b);
  }
  return Buffer.concat(chunks);
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readRawBody(req);
  if (!raw) return {};
  const ct = String(req.headers["content-type"] || "");
  if (ct.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(raw).entries());
  }
  return JSON.parse(raw) as Record<string, unknown>;
}

function normalizeRemoteIp(raw: string | undefined): string {
  if (!raw) return "127.0.0.1";
  const trimmed = raw.trim();
  if (trimmed.startsWith("::ffff:")) return trimmed.slice(7);
  if (trimmed === "::1") return "127.0.0.1";
  return trimmed || "127.0.0.1";
}

function extractClientIp(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) {
      const first = xff.split(",")[0]?.trim();
      if (first) return normalizeRemoteIp(first);
    }
    const xRealIp = req.headers["x-real-ip"];
    if (typeof xRealIp === "string" && xRealIp.trim()) {
      return normalizeRemoteIp(xRealIp);
    }
  }
  return normalizeRemoteIp(req.socket?.remoteAddress);
}

function isLocalhostOrigin(origin: string): boolean {
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    return parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]" || parsed.hostname === "::1";
  } catch {
    return false;
  }
}

export interface OpenSphereAppOptions {
  port?: number;
  host?: string;
  dbPath?: string;
  enableTelemetryTimer?: boolean;
  issuer?: string;
  corsOrigins?: string[];
  tlsCertPath?: string;
  tlsKeyPath?: string;
  trustProxy?: boolean;
  drivers?: HypervisorDriverRegistry;
  sampleExercise?: { vm_id: string; baseline: string };
  mcpToolProfile?: McpToolProfile;
  /** Port for the A2A gRPC binding (0 = random). Omit to disable; env OPENSPHERE_A2A_GRPC_PORT. */
  grpcPort?: number;
}

export function createOpenSphereApp(opts: OpenSphereAppOptions = {}) {
  const fallbackDataDir = isCompiledSingleBinary(__dirname)
    ? process.platform === "linux" && typeof process.getuid === "function" && process.getuid() === 0
      ? "/var/lib/opensphere"
      : path.join(os.homedir(), ".local", "share", "opensphere")
    : path.resolve(__dirname, "../../../data");
  const defaultDbPath = process.env.OPENSPHERE_DB
    ? path.resolve(process.env.OPENSPHERE_DB)
    : process.env.OPENSPHERE_DATA_DIR
      ? path.join(path.resolve(process.env.OPENSPHERE_DATA_DIR), "opensphere.sqlite")
      : path.join(fallbackDataDir, "opensphere.sqlite");
  const dbPath = opts.dbPath ?? defaultDbPath;
  configureSecretKeyContext(dbPath);
  const db = new OpenSphereDB(dbPath);
  const sso = new SsoService(db.sqlite);
  const mcpSignIn = new McpSignIn(db.sqlite, sso);
  const rbac = new EnterpriseRbacService(db.sqlite);
  const pki = new PkiService(db.sqlite);
  const driverRegistry = opts.drivers ?? new HypervisorDriverRegistry();
  bindProxmoxEndpointStore(driverRegistry, db.sqlite);
  const fleet = new FleetEngine(db.sqlite, sso, driverRegistry);
  const scheduler = new ClusterScheduler(db.sqlite, fleet, sso);
  const sdn = new SdnAndDataProtection(db.sqlite, fleet, sso);
  const hostServices = new HostServices(db.sqlite, sso, () => sdn.compileNftablesRuleset());
  const tickets = new ConsoleTicketBroker(db.sqlite);
  // Console backends resolved ahead of the WebSocket, keyed by OpenSphere console ticket (dropped after 60 s, the ticket TTL).
  const prefetchedConsoles = new Map<string, { vmId: string; backend: Promise<ConsoleBackend> }>();
  const prefetchConsoleBackend = (ticket: string, vmId: string): void => {
    const backend = fleet.resolveConsoleBackend(vmId).catch((): ConsoleBackend => ({ kind: "unavailable", reason: "console backend lookup failed" }));
    prefetchedConsoles.set(ticket, { vmId, backend });
    setTimeout(() => prefetchedConsoles.delete(ticket), 60_000).unref();
  };
  const takeConsoleBackend = (ticket: string, vmId: string): Promise<ConsoleBackend> => {
    const hit = prefetchedConsoles.get(ticket);
    prefetchedConsoles.delete(ticket);
    return hit && hit.vmId === vmId ? hit.backend : fleet.resolveConsoleBackend(vmId);
  };
  const supervisor = new ServiceSupervisor();
  const haLeader = new HaLeaderElector(db.sqlite);
  const tsdb = new MetricsTsdb(db.sqlite);
  const alertingEngine = new AlertingEngine(db.sqlite);
  const dbAdapter = new SqliteDbAdapter(db.sqlite, dbPath);
  const inventorySyncState = new Map<string, { ok: boolean; at: string; detail: string }>();
  const count = (sql: string, ...args: unknown[]) => Number((db.sqlite.prepare(sql).get(...(args as never[])) as { c: number }).c);
  supervisor.setProbes({
    "storage-sqlite": () => {
      db.sqlite.prepare("SELECT 1").get();
      return { state: "ok", detail: `${count("SELECT COUNT(*) AS c FROM vms")} VMs, ${count("SELECT COUNT(*) AS c FROM audit_events")} audit events` };
    },
    "pki-ca": () => {
      const n = count("SELECT COUNT(*) AS c FROM signing_keys WHERE purpose = 'pki_root_ca' AND status = 'active'");
      return n > 0 ? { state: "ok", detail: `root CA key loaded, ${count("SELECT COUNT(*) AS c FROM certificates WHERE revoked = 0")} valid certificates` } : { state: "down", detail: "no active root CA key" };
    },
    "sso-idp": () => {
      const n = count("SELECT COUNT(*) AS c FROM signing_keys WHERE purpose = 'oidc_rs256' AND status = 'active'");
      return n > 0 ? { state: "ok", detail: `${n} active token signing key(s), ${count("SELECT COUNT(*) AS c FROM users WHERE status = 'active'")} active users` } : { state: "down", detail: "no active token signing key" };
    },
    "fleet-core": () => {
      const hosts = count("SELECT COUNT(*) AS c FROM hosts");
      const up = count("SELECT COUNT(*) AS c FROM hosts WHERE status = 'connected'");
      const detail = `${up}/${hosts} hosts connected, ${count("SELECT COUNT(*) AS c FROM vms")} VMs`;
      return { state: hosts > 0 && up < hosts ? "degraded" : "ok", detail };
    },
    "inventory-sync": () => {
      const vcHosts = db.sqlite.prepare("SELECT id, name FROM hosts WHERE driver = 'esxi-bridge'").all() as Array<{ id: string; name: string }>;
      if (vcHosts.length === 0) return { state: "ok", detail: "no vCenter hosts enrolled" };
      if (!isLiveDriversEnabled()) return { state: "degraded", detail: "live drivers are off (OPENSPHERE_ENABLE_LIVE_DRIVERS); vCenter is not being synced" };
      const parts = vcHosts.map((h) => {
        const s = inventorySyncState.get(h.id);
        return { name: h.name, ok: s?.ok, text: s ? `${h.name}: ${s.ok ? "ok" : "failed"} ${s.at.slice(11, 19)} UTC${s.ok ? "" : ` (${s.detail})`}` : `${h.name}: waiting for first sync` };
      });
      const bad = parts.some((p) => p.ok === false);
      return { state: bad ? "degraded" : "ok", detail: parts.map((p) => p.text).join("; ").slice(0, 300) };
    },
    "console-broker": () => ({ state: "ok", detail: `${count("SELECT COUNT(*) AS c FROM console_tickets WHERE used = 1")} consoles opened` }),
    "content-library": () => ({ state: "ok", detail: `${count("SELECT COUNT(*) AS c FROM content_items")} items` }),
    "telemetry-engine": () => {
      const hosts = db.sqlite.prepare("SELECT id, driver FROM hosts").all() as Array<{ id: string; driver: Parameters<FleetEngine["isSimulatedTelemetry"]>[0] }>;
      let live = 0;
      let real = 0;
      for (const h of hosts) {
        const src = fleet.telemetrySourceForDriver(h.id, h.driver);
        if (src !== "simulated") {
          real++;
          if (src === "live") live++;
        }
      }
      return { state: real > live && real > 0 ? "degraded" : "ok", detail: `${live}/${real} real hosts report live CPU/memory` };
    },
    "open-sdn-dfw": () => ({ state: "ok", detail: `${count("SELECT COUNT(*) AS c FROM firewall_rules WHERE enabled = 1")} enabled rules` }),
    "ai-mcp-gateway": () => ({ state: "ok", detail: `${MCP_TOOLS.length} tools` }),
    "api-gateway": () => ({ state: "ok", detail: "serving this request" }),
  });
  const parityCtx = buildParityServerContext({ db: db.sqlite, dbPath, rbac, sso, fleet, sdn, drivers: driverRegistry, hostServices });
  const drainFleetOperator = attachFleetOperator(parityCtx, haLeader);
  const mcpToolProfile = opts.mcpToolProfile ?? (process.env.OPENSPHERE_MCP_TOOL_PROFILE === "full" ? "full" : "core");
  const mcp = new OpenSphereMcpHandler(sso, pki, fleet, scheduler, sdn, tickets, supervisor, undefined, undefined, hostServices, parityCtx, prefetchConsoleBackend, mcpToolProfile);
  const ai = new AiAssistant(db.sqlite, dbPath, mcp);
  const a2a = new OpenSphereA2aHandler(db.sqlite, mcp);
  // ID-JAG (enterprise-managed auth) is opt-in per confidential client.
  for (const clientId of (process.env.OPENSPHERE_ID_JAG_CLIENTS ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
    try {
      sso.allowClientGrant(clientId, "urn:ietf:params:oauth:grant-type:jwt-bearer");
    } catch (err) {
      console.error(`[opensphere] OPENSPHERE_ID_JAG_CLIENTS: cannot enable ID-JAG for ${clientId}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  const grpcPort = opts.grpcPort ?? (process.env.OPENSPHERE_A2A_GRPC_PORT ? Number(process.env.OPENSPHERE_A2A_GRPC_PORT) : undefined);
  let grpcServer: A2aGrpcServer | undefined;

  const tlsCertPath = opts.tlsCertPath ?? process.env.OPENSPHERE_TLS_CERT ?? "";
  const tlsKeyPath = opts.tlsKeyPath ?? process.env.OPENSPHERE_TLS_KEY ?? "";
  const useTls = Boolean(tlsCertPath && tlsKeyPath);
  const scheme = useTls ? "https" : "http";

  const configuredHost = opts.host ?? process.env.OPENSPHERE_HOST ?? process.env.HOST ?? "127.0.0.1";
  const configuredPort = opts.port ?? Number(process.env.OPENSPHERE_PORT || process.env.PORT || 8443);
  const explicitIssuer = (opts.issuer ?? process.env.OPENSPHERE_ISSUER ?? "").replace(/\/+$/, "");
  let boundHost = configuredHost;
  let boundPort = configuredPort;

  const getIssuer = (): string => {
    if (explicitIssuer) return explicitIssuer;
    return `${scheme}://${boundHost}:${boundPort}`;
  };

  const explicitCorsOrigins =
    opts.corsOrigins ??
    (process.env.OPENSPHERE_CORS_ORIGINS
      ? process.env.OPENSPHERE_CORS_ORIGINS.split(",")
          .map((s) => s.trim().replace(/\/+$/, ""))
          .filter(Boolean)
      : null);

  const isAllowedOrigin = (origin: string): boolean => {
    const clean = origin.replace(/\/+$/, "");
    if (explicitCorsOrigins && explicitCorsOrigins.length > 0) {
      return explicitCorsOrigins.includes(clean);
    }
    return clean === getIssuer() || isLocalhostOrigin(clean);
  };

  const trustProxy = opts.trustProxy ?? process.env.OPENSPHERE_TRUST_PROXY === "1";

  const eventSockets = new Map<WebSocket, string | undefined>();
  fleet.onEvent((ev) => {
    if (ev.type === "telemetry.tick" && haLeader.isLeader()) {
      try {
        tsdb.snapshotFleet((hostId) => {
          const src = fleet.telemetrySourceForHost(hostId);
          return src === "simulated" ? "simulator" : src;
        });
      } catch { /* ignore on close */ }
    }
    if (ev.type === "telemetry.tick" && Number(ev.powered_on ?? 0) === 0) return;
    if (eventSockets.size === 0) return;
    let full: string | undefined;
    for (const [sock, auth] of eventSockets) {
      if (sock.readyState !== sock.OPEN) continue;
      const p = sso.verifyBearer(auth);
      if (!p || !audienceAllows(p, "api", getIssuer()) || !hasRole(p, "ReadOnly")) {
        sock.close(1008, "Session expired");
        continue;
      }
      if (p.role === "Administrator") {
        sock.send(full ??= JSON.stringify(ev));
        continue;
      }
      if (ev.type === "vm.changed") {
        const vm = ev.vm;
        if (!vm || typeof vm !== "object" || !("id" in vm) || typeof vm.id !== "string" || !vmAccess(parityCtx, p)(vm.id)) continue;
      } else if (ev.type === "task.updated") {
        const task = visibleTaskRow(ev.task as Record<string, unknown>, p, vmAccess(parityCtx, p));
        if (task) sock.send(JSON.stringify({ ...ev, task }));
        continue;
      } else if (ev.type === "vm.deleted" || ev.type === "inventory.changed" || ev.type === "telemetry.tick") {
        // A deleted VM no longer has a scope to check. These events only need to invalidate the UI's inventory.
        sock.send('{"type":"inventory.changed"}');
        continue;
      }
      sock.send(full ??= JSON.stringify(ev));
    }
  });

  const telemetryTimer =
    opts.enableTelemetryTimer !== false
      ? setInterval(() => {
          if (!haLeader.isLeader()) return;
          fleet.tickTelemetry();
        }, 5000).unref()
      : null;

  // Keep hosts whose VMs change outside this control plane (vCenter, hostd HA restarts) in step with reality:
  // import, refresh and drop VMs every minute.
  const syncRemoteInventories = async () => {
    if (!haLeader.isLeader() || !db.sqlite.isOpen) return;
    const hosts = db.sqlite.prepare("SELECT id FROM hosts WHERE driver IN ('esxi-bridge', 'hostd')").all() as Array<{ id: string }>;
    await Promise.all(hosts.map(async (h) => {
      await fleet
        .syncHostInventory(h.id, "system")
        .then((r) => inventorySyncState.set(h.id, { ok: true, at: new Date().toISOString(), detail: `${r.total} VMs` }))
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          inventorySyncState.set(h.id, { ok: false, at: new Date().toISOString(), detail: msg.slice(0, 120) });
          console.error(`[inventory-sync] ${h.id}: ${msg}`);
        });
      await fleet.refreshLiveStats(h.id).catch((err) => console.error(`[live-stats] ${h.id}: ${err instanceof Error ? err.message : err}`));
    }));
  };
  const inventoryTimer =
    opts.enableTelemetryTimer !== false && isLiveDriversEnabled()
      ? setInterval(() => {
          if (!haLeader.isLeader()) return;
          void syncRemoteInventories();
        }, Number(process.env.OPENSPHERE_INVENTORY_SYNC_MS || 60_000)).unref()
      : null;
  // Live OpenDRS: always available for status; runs on a timer only on the active HA leader when OPENSPHERE_DRS_LOOP=1.
  const drsLoop = startOpenDrsLoop({ db: db.sqlite, fleet, sso, isLeader: () => haLeader.isLeader() }, { enabled: false });
  const scheduledTasksTimer =
    opts.enableTelemetryTimer !== false
      ? setInterval(
          () => {
            if (!haLeader.isLeader()) return;
            void runDueScheduledTasks(parityCtx).catch((err) => console.error(`[scheduled-tasks] ${err instanceof Error ? err.message : err}`));
          },
          Number(process.env.OPENSPHERE_SCHEDULED_TASKS_TICK_MS || 15_000),
        ).unref()
      : null;
  // Day-2 hygiene scan (snapshot sprawl, orphan disks, expiring certificates); OPENSPHERE_HYGIENE_SCAN_MS=0 disables.
  const hygieneScanMs = Number(process.env.OPENSPHERE_HYGIENE_SCAN_MS ?? 6 * 3_600_000);
  const stopHygieneScan =
    opts.enableTelemetryTimer !== false && hygieneScanMs > 0
      ? startHygieneScheduler(async () => {
          if (!haLeader.isLeader()) return;
          return runScheduledHygieneScan(parityCtx);
        }, hygieneScanMs)
      : null;
  // Leader-only native multi-hypervisor alerting evaluation (default 30s) and TSDB raw retention pruning (default 1h).
  const alertingTimer =
    opts.enableTelemetryTimer !== false
      ? setInterval(() => {
          if (!haLeader.isLeader() || !db.sqlite.isOpen) return;
          void alertingEngine.evaluate().catch((err) => console.error(`[alerting] ${err instanceof Error ? err.message : err}`));
        }, Number(process.env.OPENSPHERE_ALERT_EVAL_MS || 30_000)).unref()
      : null;
  const tsdbPruneTimer =
    opts.enableTelemetryTimer !== false
      ? setInterval(() => {
          if (!haLeader.isLeader() || !db.sqlite.isOpen) return;
          try {
            tsdb.prune(Number(process.env.OPENSPHERE_TSDB_RETENTION_HOURS || 24));
          } catch { /* ignore on close */ }
        }, Number(process.env.OPENSPHERE_TSDB_PRUNE_MS || 3_600_000)).unref()
      : null;

  // Hook HA leadership transitions before acquiring the initial lease so failover resumes evacuations and toggles OpenDRS cleanly.
  haLeader.onGainLeadership(() => {
    try {
      autoResumeEvacuations(parityCtx);
    } catch { /* ignore */ }
    if (opts.enableTelemetryTimer !== false && process.env.OPENSPHERE_DRS_LOOP === "1") {
      drsLoop.start(Math.max(10, Number(process.env.OPENSPHERE_DRS_INTERVAL_SEC || 300)) * 1000);
    }
    if (opts.enableTelemetryTimer !== false && isLiveDriversEnabled()) {
      void syncRemoteInventories();
    }
  });
  haLeader.onLoseLeadership(() => {
    drsLoop.stop();
  });
  haLeader.start();

  const requireAuth = (
    req: IncomingMessage,
    res: ServerResponse,
    minRole: Role = "ReadOnly",
    clientIp = "127.0.0.1",
  ): AuthPrincipal | null => {
    const verified = sso.verifyBearer(req.headers.authorization);
    // Classify from the normalized path the router uses, so "/a2a/../api/..." cannot borrow /a2a's audience.
    const reqPath = new URL(req.url || "/", getIssuer()).pathname;
    const reqMethod = (req.method || "GET").toUpperCase();
    const resource: ProtectedResource = reqPath === "/mcp" || reqPath === "/api/v1/mcp" ? "mcp" : reqPath === "/a2a" || reqPath.startsWith("/a2a/") ? "a2a" : "api";
    // A token audience-restricted to another resource (e.g. an ID-JAG token for /mcp) is not valid here.
    const wrongAudience = verified !== null && !audienceAllows(verified, resource, getIssuer());
    const p = wrongAudience ? null : verified;
    if (!p) {
      // RFC 6750 + RFC 9728: point clients at the protected-resource metadata for discovery.
      const metadataPath = resource === "api" ? "" : `/${resource}`;
      res.setHeader(
        "WWW-Authenticate",
        `Bearer realm="opensphere", resource_metadata="${getIssuer()}/.well-known/oauth-protected-resource${metadataPath}"` +
          (wrongAudience ? ', error="invalid_token", error_description="The token audience does not include this resource"' : ""),
      );
      sendProblem(res, 401, "Unauthorized", "Provide a valid Bearer JWT, OAuth2 client_credentials token, or Personal API Token.", "unauthorized");
      return null;
    }
    const roleOk =
      p.role === "ConsoleOnly"
        ? (minRole === "ConsoleOnly" || minRole === "ReadOnly") && isConsoleOnlyAllowedPath(reqPath, reqMethod)
        : hasRole(p, minRole);
    if (!roleOk || !roleAllowsSensitiveRead(p.role, reqPath, reqMethod)) {
      sso.recordAudit(p.username, "rbac.denied", req.url || "/", "denied", { required: minRole, actual: p.role }, clientIp);
      sendProblem(res, 403, "Forbidden", `Role '${p.role}' lacks required permission level '${minRole}'.`, "forbidden");
      return null;
    }
    return p;
  };

  const enforceObjectRbac = (
    p: AuthPrincipal,
    res: ServerResponse,
    permissions: string | string[],
    resource: ResourceRef,
    reqUrl: string,
    clientIp: string,
  ): boolean => {
    if (p.role === "Administrator") return true;
    const perms = Array.isArray(permissions) ? permissions : [permissions];
    if (rbac.hasScopedBindings(p)) {
      const allowed = perms.some((perm) => rbac.authorize(p, perm, resource));
      if (!allowed) {
        sso.recordAudit(p.username, "rbac.denied", reqUrl, "denied", { required_permissions: perms, resource, actual: p.role }, clientIp);
        sendProblem(res, 403, "Forbidden", `Principal '${p.username}' lacks scoped permission (${perms.join(" or ")}) on ${resource.scopeType}:${resource.scopeId ?? "*"}.`, "forbidden");
        return false;
      }
      return true;
    }
    if (resource.tenantId && resource.tenantId !== "default") {
      const allowed = perms.some((perm) => rbac.authorize(p, perm, resource));
      if (!allowed) {
        sso.recordAudit(p.username, "rbac.denied", reqUrl, "denied", { required_permissions: perms, resource, actual: p.role }, clientIp);
        sendProblem(res, 403, "Forbidden", `Cross-tenant access denied for tenant '${resource.tenantId}'.`, "forbidden");
        return false;
      }
    }
    return true;
  };
  const requestHandler = async (req: IncomingMessage, res: ServerResponse) => {
    const clientIp = extractClientIp(req, trustProxy);
    const issuer = getIssuer();

    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    if (useTls) {
      res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }

    // Strict CORS allowlist (never reflects arbitrary origins or sends '*')
    res.setHeader("Vary", "Origin, Accept-Encoding");
    const reqOrigin = typeof req.headers.origin === "string" ? req.headers.origin : "";
    if (reqOrigin && isAllowedOrigin(reqOrigin)) {
      res.setHeader("Access-Control-Allow-Origin", reqOrigin);
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, vmware-api-session-id");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    }

    if (req.method === "OPTIONS") {
      // Public discovery documents are readable from any origin (MCP Server Card spec requires it).
      if (PUBLIC_DISCOVERY_PATHS.has((req.url || "/").split("?")[0])) {
        res.writeHead(204, PUBLIC_CORS_HEADERS);
        res.end();
        return;
      }
      if (reqOrigin && !isAllowedOrigin(reqOrigin)) {
        res.writeHead(403);
        res.end();
        return;
      }
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url || "/", issuer);
    const pathname = url.pathname;
    const issuerHost = new URL(issuer).hostname;

    // SQLite-persisted Idempotency-Key replay for mutating API calls (survives restart)
    const rawIdemHeader = typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"].trim() : "";
    const idemKey = rawIdemHeader ? `${req.method}:${pathname}:${rawIdemHeader}` : null;
    if (idemKey) {
      const hit = db.getIdempotencyRecord(idemKey);
      if (hit) {
        res.setHeader("X-Idempotency-Replayed", "true");
        let parsed: unknown = {};
        try {
          parsed = JSON.parse(hit.response_json);
        } catch {
          parsed = hit.response_json;
        }
        return sendJson(res, hit.status, parsed);
      }
    }

    const replyIdem = (status: number, body: unknown) => {
      if (idemKey) {
        db.saveIdempotencyRecord(idemKey, req.method || "POST", pathname, status, body);
      }
      return sendJson(res, status, body);
    };

    try {
      // ---- Health, Readiness, OpenAPI 3.1, Agent Card, Prometheus ----
      if (pathname === "/healthz" && req.method === "GET") {
        return sendJson(res, 200, {
          status: "ok",
          product: "OpenSphere",
          version: OPENSPHERE_VERSION,
          tls: useTls,
          issuer,
          time: new Date().toISOString(),
        });
      }
      if (pathname === "/readyz" && req.method === "GET") {
        const services = supervisor.list();
        return sendJson(res, 200, { ready: services.every((s) => s.status === "RUNNING"), services: services.length });
      }
      if (pathname === "/.well-known/agent.json" && req.method === "GET") {
        // Legacy path (Copilot Studio still looks here): the A2A card plus OpenSphere's own fields.
        // OpenSphere fields first so they can never overwrite signed card fields. The extra fields sit
        // outside the A2A 1.0 schema, so the spec's canonical form (§8.4.1) drops them and the signature
        // still verifies (tests/a2a-rest-signing.test.ts checks this with the SDK verifier).
        return sendJson(res, 200, { ...buildAgentCard(issuer), ...a2a.publicCard(issuer) });
      }
      if (pathname === "/api/v1/openapi.json" && req.method === "GET") {
        let spec = openApiCacheByIssuer.get(issuer);
        if (!spec) {
          spec = buildOpenApiSpec(issuer) as Record<string, unknown>;
          openApiCacheByIssuer.set(issuer, spec);
        }
        return sendJson(res, 200, spec);
      }
      if (pathname === "/metrics" && req.method === "GET") {
        if (process.env.OPENSPHERE_METRICS_AUTH === "1") {
          const p = requireAuth(req, res, "ReadOnly", clientIp);
          if (!p) return;
        }
        res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
        res.end(renderPrometheusMetrics(db.sqlite));
        return;
      }

      // ---- AI-Native MCP JSON-RPC 2.0 Endpoint (/mcp and /api/v1/mcp alias) ----
      if (pathname === "/mcp" || pathname === "/api/v1/mcp") {
        // Streamable HTTP: servers MUST validate Origin to stop DNS-rebinding attacks.
        if (reqOrigin && !isAllowedOrigin(reqOrigin)) return sendProblem(res, 403, "Forbidden", "Origin not allowed", "origin_forbidden");
        if (req.method !== "POST") {
          // Stateless server: no GET notification stream and no session to DELETE.
          res.writeHead(405, { Allow: "POST" });
          res.end();
          return;
        }
        const versionHeader = typeof req.headers["mcp-protocol-version"] === "string" ? req.headers["mcp-protocol-version"] : "";
        if (versionHeader && !ALL_PROTOCOL_VERSIONS.includes(versionHeader)) {
          // -32022 UnsupportedProtocolVersion (2026-07-28); also what stateless clients probe for.
          return sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32022, message: `Unsupported MCP-Protocol-Version ${versionHeader}`, data: { supported: ALL_PROTOCOL_VERSIONS } },
          });
        }
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        let message: unknown;
        try {
          message = JSON.parse(await readRawBody(req));
        } catch {
          return sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
        }
        // 2026-07-28 clients mirror the method in Mcp-Method; a mismatch means a confused or tampered request.
        const methodHeader = req.headers["mcp-method"];
        if (typeof methodHeader === "string" && methodHeader && !Array.isArray(message) && (message as { method?: unknown })?.method !== methodHeader) {
          return sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Mcp-Method header does not match the request body" } });
        }
        const reply = await mcp.handle(message, p, { clientAddress: clientIp, protocolVersionHeader: versionHeader || undefined });
        if (reply === null) {
          res.writeHead(202);
          res.end();
          return;
        }
        return sendJson(res, 200, reply);
      }

      if (pathname === "/a2a" || pathname.startsWith("/a2a/rest/")) {
        if (reqOrigin && !isAllowedOrigin(reqOrigin)) return sendProblem(res, 403, "Forbidden", "Origin not allowed", "origin_forbidden");
        const isRest = pathname !== "/a2a";
        if (!isRest && req.method !== "POST") {
          res.writeHead(405, { Allow: "POST" });
          res.end();
          return;
        }
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const raw = req.method === "GET" || req.method === "DELETE" ? "" : await readRawBody(req);
        return isRest ? a2a.handleRest(req, res, url, p, raw, issuer, pathname.slice("/a2a/rest".length)) : a2a.handleHttp(req, res, url, p, raw, issuer);
      }

      // ---- Agent discovery: A2A card, OAuth metadata (RFC 9728 / RFC 8414) ----
      if (req.method === "GET" && PUBLIC_DISCOVERY_PATHS.has(pathname)) {
        switch (pathname) {
          case CARD_JWKS_PATH:
            return sendPublicDocument(req, res, JSON.stringify(a2a.cardJwks()), "application/jwk-set+json", 3600);
          case "/.well-known/agent-card.json":
            // Signed A2A card (spec §8.4, §8.6).
            return sendPublicDocument(req, res, JSON.stringify(a2a.publicCard(issuer)), "application/json", 300);
          case "/mcp/server-card": {
            const key = `card:${issuer}`;
            let doc = discoveryDocCache.get(key);
            if (!doc) {
              doc = JSON.stringify(buildMcpServerCard(issuer));
              discoveryDocCache.set(key, doc);
            }
            return sendPublicDocument(req, res, doc, SERVER_CARD_MEDIA_TYPE, 3600);
          }
          case "/.well-known/ard.json": {
            const key = `ard:${issuer}`;
            let doc = discoveryDocCache.get(key);
            if (!doc) {
              doc = JSON.stringify(buildArdManifest(issuer));
              discoveryDocCache.set(key, doc);
            }
            return sendPublicDocument(req, res, doc, "application/json", 3600);
          }
          case "/api/v1/arazzo.json": {
            const key = `arazzo:${issuer}`;
            let doc = discoveryDocCache.get(key);
            if (!doc) {
              doc = JSON.stringify(buildArazzo(issuer));
              discoveryDocCache.set(key, doc);
            }
            return sendPublicDocument(req, res, doc, ARAZZO_MEDIA_TYPE, 3600);
          }
          case "/llms.txt": {
            const key = `llms:${issuer}`;
            let doc = discoveryDocCache.get(key);
            if (!doc) {
              doc = buildLlmsTxt(issuer);
              discoveryDocCache.set(key, doc);
            }
            return sendPublicDocument(req, res, doc, "text/markdown; charset=utf-8", 3600);
          }
          case "/robots.txt": {
            const key = `robots:${issuer}`;
            let doc = discoveryDocCache.get(key);
            if (!doc) {
              doc = buildRobotsTxt(issuer);
              discoveryDocCache.set(key, doc);
            }
            return sendPublicDocument(req, res, doc, "text/plain; charset=utf-8", 3600);
          }
          case "/skills/opensphere/SKILL.md": {
            if (skillFileCache === undefined) {
              skillFileCache = await fs.promises.readFile(SKILL_FILE, "utf-8").catch(() => getEmbeddedSkillMd());
            }
            if (skillFileCache === null) return sendProblem(res, 404, "Not found", "Agent skill is not bundled with this build");
            return sendPublicDocument(req, res, skillFileCache, "text/markdown; charset=utf-8", 3600);
          }
        }
      }
      if (
        (pathname === "/.well-known/oauth-protected-resource" ||
          pathname === "/.well-known/oauth-protected-resource/mcp" ||
          pathname === "/.well-known/oauth-protected-resource/a2a") &&
        req.method === "GET"
      ) {
        const suffix = pathname.slice("/.well-known/oauth-protected-resource".length);
        return sendJson(res, 200, {
          resource: `${issuer}${suffix}`,
          authorization_servers: [issuer],
          bearer_methods_supported: ["header"],
          scopes_supported: ["opensphere:api", "opensphere:mcp"],
          resource_name: suffix === "/mcp" ? "OpenSphere MCP server" : suffix === "/a2a" ? "OpenSphere A2A agent" : "OpenSphere API",
          resource_documentation: `${issuer}/api/v1/openapi.json`,
        });
      }
      if (pathname === "/.well-known/oauth-authorization-server" && req.method === "GET") {
        return sendJson(res, 200, sso.discoveryDocument(issuer));
      }

      // ---- OIDC 1.0 / OAuth 2.0 Standard Discovery & Endpoints ----
      if (pathname === "/.well-known/openid-configuration" && req.method === "GET") {
        return sendJson(res, 200, sso.discoveryDocument(issuer));
      }
      if (pathname === "/.well-known/jwks.json" && req.method === "GET") {
        return sendJson(res, 200, sso.jwksDocument());
      }
      // RFC 8555 §8.3: serve ACME HTTP-01 challenge responses as raw text/plain key authorization.
      const acmeChallengeMatch = /^\/\.well-known\/acme-challenge\/([A-Za-z0-9_-]{8,128})$/.exec(pathname);
      if (acmeChallengeMatch && req.method === "GET") {
        const keyAuth = getHttp01ChallengeResponse(acmeChallengeMatch[1]!);
        if (!keyAuth) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
          res.end("Challenge not found");
          return;
        }
        res.writeHead(200, {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Length": String(Buffer.byteLength(keyAuth, "utf-8")),
          "Cache-Control": "no-store",
        });
        res.end(keyAuth);
        return;
      }
      const isFormPost = req.method === "POST" && /^application\/x-www-form-urlencoded\b/i.test(String(req.headers["content-type"] || ""));
      if (pathname === "/oauth2/authorize" && (req.method === "GET" || isFormPost)) {
        const params = isFormPost ? await readBody(req) : Object.fromEntries(url.searchParams);
        const sendPage = (status: number, html: string, formTarget?: string) => {
          res.writeHead(status, signInPageHeaders(formTarget));
          res.end(html);
        };
        const sendBrowserTo = (location: string) => {
          res.writeHead(303, { Location: location, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
          res.end();
        };
        const check = mcpSignIn.check(params, issuer);
        if (check.kind === "reject") return sendPage(400, signInErrorPage(check.message));
        if (check.kind === "redirect") return sendBrowserTo(check.location);
        const { request } = check;
        if (!isFormPost) return sendPage(200, signInPage(request), request.redirectUri);
        if (params.decision === "deny") return sendBrowserTo(mcpSignIn.deny(request, issuer));
        const username = String(params.username || "");
        const access: SignInAccess = params.access === "operate" ? "operate" : "view";
        const auth = sso.authenticateCredentials(username, String(params.password || ""), params.totp_code ? String(params.totp_code) : undefined, clientIp);
        if (!auth.ok) {
          return sendPage(auth.code === "too_many_attempts" ? 429 : 401, signInPage(request, { username, access, error: auth.detail }), request.redirectUri);
        }
        const location = mcpSignIn.approve(request, auth.user, access, issuer, clientIp);
        if (!location) return sendPage(403, signInPage(request, { username, access, error: "This account cannot be used by connected apps." }), request.redirectUri);
        return sendBrowserTo(location);
      }
      if (pathname === "/oauth2/register" && req.method === "POST") {
        const body = await readBody(req);
        try {
          return sendJson(res, 201, mcpSignIn.register(body, clientIp));
        } catch (err) {
          if (!(err instanceof OAuthTokenError)) throw err;
          return sendJson(res, err.status, { error: err.error, error_description: err.description });
        }
      }
      if (pathname === "/oauth2/authorize" && req.method === "POST") {
        const body = await readBody(req);
        const auth = sso.authenticateCredentials(
          String(body.username || ""),
          String(body.password || ""),
          body.totp_code ? String(body.totp_code) : undefined,
          clientIp,
        );
        if (!auth.ok) return sendProblem(res, auth.code === "too_many_attempts" ? 429 : 401, "Authentication failed", auth.detail, auth.code);
        const { code } = sso.createAuthCode({
          client_id: String(body.client_id || "opensphere-web"),
          user_id: auth.user.id,
          redirect_uri: String(body.redirect_uri || ""),
          scope: String(body.scope || "openid profile email"),
          code_challenge: body.code_challenge ? String(body.code_challenge) : undefined,
          code_challenge_method: body.code_challenge_method ? String(body.code_challenge_method) : undefined,
          nonce: body.nonce ? String(body.nonce) : undefined,
        });
        return sendJson(res, 200, { code, state: body.state ?? null });
      }
      if (pathname === "/oauth2/token" && req.method === "POST") {
        const body = await readBody(req);
        const grant = String(body.grant_type || "");
        if (grant === "refresh_token" || (grant === "authorization_code" && mcpSignIn.owns(body.code))) {
          try {
            return sendJson(res, 200, mcpSignIn.redeem(grant === "refresh_token" ? "refresh" : "code", body, issuer, clientIp));
          } catch (err) {
            if (!(err instanceof OAuthTokenError)) throw err;
            return sendJson(res, err.status, { error: err.error, error_description: err.description });
          }
        }
        if (grant === "authorization_code") {
          const tokens = sso.exchangeAuthCode(
            {
              code: String(body.code || ""),
              client_id: String(body.client_id || ""),
              redirect_uri: String(body.redirect_uri || ""),
              code_verifier: body.code_verifier ? String(body.code_verifier) : undefined,
            },
            issuer,
            clientIp,
          );
          return sendJson(res, 200, tokens);
        }
        if (grant === "client_credentials") {
          const tokens = sso.issueClientCredentialsToken(
            String(body.client_id || ""),
            String(body.client_secret || ""),
            body.scope ? String(body.scope) : undefined,
            issuer,
            clientIp,
          );
          return sendJson(res, 200, tokens);
        }
        if (grant === "urn:ietf:params:oauth:grant-type:jwt-bearer") {
          // ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant-06 4.4) over RFC 7523; RFC 6749 5.2 JSON errors only.
          const oauthError = (status: number, error: string, description: string, basic = false) => {
            const headers: Record<string, string> = { "Content-Type": "application/json", "Cache-Control": "no-store", Pragma: "no-cache" };
            if (basic) headers["WWW-Authenticate"] = 'Basic realm="opensphere-token"';
            res.writeHead(status, headers);
            res.end(JSON.stringify({ error, error_description: description }));
          };
          const authz = String(req.headers.authorization || "");
          const usedBasic = /^Basic\s+/i.test(authz);
          let clientId = "";
          let clientSecret = "";
          if (usedBasic) {
            if (body.client_secret !== undefined) return oauthError(400, "invalid_request", "Use only one client authentication method.");
            const decoded = Buffer.from(authz.replace(/^Basic\s+/i, "").trim(), "base64").toString("utf-8");
            const sep = decoded.indexOf(":");
            try {
              // RFC 6749 2.3.1: client_id and client_secret are form-urlencoded before Basic encoding.
              clientId = sep >= 0 ? decodeURIComponent(decoded.slice(0, sep).replace(/\+/g, " ")) : "";
              clientSecret = sep >= 0 ? decodeURIComponent(decoded.slice(sep + 1).replace(/\+/g, " ")) : "";
            } catch {
              return oauthError(401, "invalid_client", "Client authentication failed.", true);
            }
            if (body.client_id !== undefined && String(body.client_id) !== clientId) {
              return oauthError(400, "invalid_request", "client_id does not match the authenticated client.");
            }
          } else {
            clientId = typeof body.client_id === "string" ? body.client_id : "";
            clientSecret = typeof body.client_secret === "string" ? body.client_secret : "";
          }
          if (typeof body.assertion !== "string" || !body.assertion) {
            return oauthError(400, "invalid_request", "The assertion parameter is required.");
          }
          try {
            const tokens = await sso.exchangeIdJag(
              { assertion: body.assertion, clientId, clientSecret, scope: typeof body.scope === "string" ? body.scope : undefined },
              issuer,
              clientIp,
            );
            return sendJson(res, 200, tokens);
          } catch (err) {
            const e = err as { name?: string; error?: string; status?: number; description?: string };
            if (err instanceof Error && e.name === "OAuthTokenError" && e.error && e.status && e.description) {
              return oauthError(e.status, e.error, e.description, e.status === 401 && usedBasic);
            }
            return oauthError(400, "invalid_grant", "The identity assertion could not be validated.");
          }
        }
        // RFC 6749 5.2 error shape; the grant value is not echoed back.
        return sendJson(res, 400, { error: "unsupported_grant_type", error_description: "The grant_type is not supported." });
      }
      if (pathname === "/oauth2/revoke" && req.method === "POST") {
        const body = await readBody(req);
        if (mcpSignIn.owns(body.token)) {
          mcpSignIn.revoke(body.token, clientIp);
          return sendJson(res, 200, {});
        }
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const tok = body.token ? String(body.token) : String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
        return sendJson(res, 200, { revoked: sso.revokeJwt(tok, p.username, clientIp) });
      }
      if (pathname === "/oauth2/userinfo" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { sub: p.sub, preferred_username: p.username, email: p.email, name: p.display_name, role: p.role });
      }

      // ---- External OIDC Federation (/oauth2/federation/:idpId/* and /api/v1/auth/federation/:idpId/*) ----
      const fedMatch = pathname.match(/^\/(?:oauth2|api\/v1\/auth)\/federation\/([^/]+)\/(start|callback)$/);
      if (fedMatch && (req.method === "GET" || req.method === "POST")) {
        const idpId = decodeURIComponent(fedMatch[1]);
        const op = fedMatch[2];
        const body = req.method === "POST" ? await readBody(req) : {};
        const defaultRedirectUri = `${issuer}/oauth2/federation/${encodeURIComponent(idpId)}/callback`;

        if (op === "start") {
          const redirectUri = String(url.searchParams.get("redirect_uri") || body.redirect_uri || defaultRedirectUri);
          const started = await sso.startExternalFederation(idpId, redirectUri);
          if (req.method === "GET" && url.searchParams.get("redirect") === "1") {
            res.writeHead(302, { Location: started.authorizeUrl, "Cache-Control": "no-store" });
            res.end();
            return;
          }
          return sendJson(res, 200, started);
        }

        if (op === "callback") {
          const code = String(url.searchParams.get("code") || body.code || "");
          const state = String(url.searchParams.get("state") || body.state || "");
          const redirectUri = String(url.searchParams.get("redirect_uri") || body.redirect_uri || defaultRedirectUri);
          if (!code || !state) {
            return sendProblem(res, 400, "Missing OIDC callback parameters", "Provide both 'code' and 'state'.", "invalid_federation_callback");
          }
          // A browser arriving from the provider gets redirected to the console with a one-time code, never a token.
          const browser = req.method === "GET" && String(req.headers.accept ?? "").includes("text/html");
          try {
            const result = await sso.completeExternalFederation({ idpId, code, state, redirectUri }, issuer, clientIp);
            if (browser) {
              res.writeHead(302, { Location: `/?fedlogin=${encodeURIComponent(sso.createLoginHandoff(result as Record<string, unknown>))}`, "Cache-Control": "no-store" });
              res.end();
              return;
            }
            return sendJson(res, 200, result);
          } catch (err) {
            if (browser) {
              const why = err instanceof OAuthTokenError ? err.description : "Sign-in failed";
              res.writeHead(302, { Location: `/?fedlogin_error=${encodeURIComponent(why)}`, "Cache-Control": "no-store" });
              res.end();
              return;
            }
            // A federated identity may not take over a local or other-IdP account with the same email.
            if (err instanceof OAuthTokenError && err.error === "access_denied") return sendProblem(res, 403, "Federation denied", err.description, "account_not_federated");
            throw err;
          }
        }
      }

      // ---- Browser for AI models (setup card in the AI & MCP tab) ----
      if (pathname === "/api/v1/browser/status" && req.method === "GET") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        return sendJson(res, 200, await mcp.browser.status());
      }
      if (pathname === "/api/v1/browser/connect" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = (await readBody(req)) as { mode?: string };
        const mode = body?.mode === "user" || body?.mode === "separate" ? body.mode : "auto";
        try {
          await mcp.browser.ensure(mode);
          sso.recordAudit(p.username, "browser.connect", mode, "success", {}, clientIp);
        } catch (err) {
          sso.recordAudit(p.username, "browser.connect", mode, "error", { error: err instanceof Error ? err.message : String(err) }, clientIp);
        }
        return sendJson(res, 200, await mcp.browser.status());
      }
      if (pathname === "/api/v1/browser/disconnect" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        mcp.browser.disconnect();
        sso.recordAudit(p.username, "browser.disconnect", "browser", "success", {}, clientIp);
        return sendJson(res, 200, await mcp.browser.status());
      }

      // ---- AI assistant: model providers and chat ----
      if (pathname === "/api/v1/ai/providers" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: ai.list() });
      }
      if (pathname === "/api/v1/ai/providers/openrouter/callback" && req.method === "GET") {
        // Browser return from OpenRouter; bound to the pending flow by its state.
        try {
          await ai.finishOpenRouter(String(url.searchParams.get("s") || ""), String(url.searchParams.get("code") || ""));
          res.writeHead(302, { Location: "/?ai_connected=openrouter", "Cache-Control": "no-store" });
        } catch (err) {
          res.writeHead(302, { Location: `/?ai_error=${encodeURIComponent(err instanceof Error ? err.message : "OpenRouter sign-in failed")}`, "Cache-Control": "no-store" });
        }
        res.end();
        return;
      }
      if (pathname === "/api/v1/ai/agui" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return handleAguiRun(ai, p, body, req.headers.accept, res);
      }
      if (pathname === "/api/v1/ai/chat" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(res, 200, await ai.chat(p, body as never));
      }
      const aiProv = pathname.match(/^\/api\/v1\/ai\/providers\/([a-z0-9-]+)(?:\/(key|model|models|start|device\/start|device\/poll))?$/);
      if (aiProv) {
        const provider = aiProv[1];
        const op = aiProv[2] ?? "";
        if (op === "models" && req.method === "GET") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          return sendJson(res, 200, { items: await ai.listModels(provider) });
        }
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = req.method === "POST" ? await readBody(req) : {};
        if (op === "key" && req.method === "POST") return sendJson(res, 200, await ai.connectWithKey(provider, String(body.api_key ?? ""), body.model ? String(body.model) : undefined, p.username));
        if (op === "model" && req.method === "POST") return sendJson(res, 200, ai.setModel(provider, String(body.model ?? "")));
        if (op === "start" && req.method === "POST" && provider === "openrouter") return sendJson(res, 200, ai.startOpenRouter(issuer, p.username));
        if (op === "device/start" && req.method === "POST" && provider === "github") return sendJson(res, 200, await ai.startGithubDevice(p.username));
        if (op === "device/poll" && req.method === "POST" && provider === "github") return sendJson(res, 200, await ai.pollGithubDevice(String(body.flow ?? "")));
        if (op === "device/start" && req.method === "POST" && provider === "chatgpt") return sendJson(res, 200, await ai.startChatgptDevice(p.username));
        if (op === "device/poll" && req.method === "POST" && provider === "chatgpt") return sendJson(res, 200, await ai.pollChatgptDevice(String(body.flow ?? "")));
        if (!op && req.method === "DELETE") return sendJson(res, 200, ai.disconnect(provider));
      }

      if (pathname === "/api/v1/auth/providers" && req.method === "GET") {
        return sendJson(res, 200, { items: sso.listSignInProviders() });
      }
      if (pathname === "/api/v1/auth/federation/handoff" && req.method === "POST") {
        const body = await readBody(req);
        const session = sso.redeemLoginHandoff(String(body.code || ""));
        return session ? sendJson(res, 200, session) : sendProblem(res, 400, "Sign-in expired", "The sign-in code is invalid, used or expired. Sign in again.", "invalid_handoff");
      }

      // ---- OpenSphere Direct Auth, TOTP MFA & WebAuthn Passkeys ----
      if (pathname === "/api/v1/auth/login" && req.method === "POST") {
        const body = await readBody(req);
        const auth = sso.authenticateCredentials(
          String(body.username || ""),
          String(body.password || ""),
          body.totp_code ? String(body.totp_code) : undefined,
          clientIp,
        );
        if (!auth.ok) return sendProblem(res, auth.code === "too_many_attempts" ? 429 : 401, "Authentication failed", auth.detail, auth.code);
        return sendJson(res, 200, sso.issueTokensForUser(auth.user, issuer));
      }
      if (pathname === "/api/v1/auth/me" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { user: p });
      }
      if (pathname === "/api/v1/auth/mfa/enroll" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, sso.beginTotpEnrollment(p.sub));
      }
      if (pathname === "/api/v1/auth/mfa/confirm" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const ok = sso.confirmTotpEnrollment(p.sub, String(body.code || ""), clientIp);
        if (!ok) return sendProblem(res, 400, "Invalid TOTP code", "Verify your authenticator time and re-enter the 6-digit code.", "invalid_totp");
        return sendJson(res, 200, { totp_enabled: true });
      }
      if (pathname === "/api/v1/auth/webauthn/challenge" && req.method === "POST") {
        const body = await readBody(req);
        const bearer = sso.verifyBearer(req.headers.authorization);
        const principal = bearer && audienceAllows(bearer, "api", issuer) ? bearer : null;
        const requestedType = body.type === "registration" || body.type === "authentication"
          ? body.type
          : principal
            ? "registration"
            : "authentication";

        if (requestedType === "registration") {
          const p = principal ?? requireAuth(req, res, "ReadOnly", clientIp);
          if (!p) return;
          const ch = sso.createWebAuthnChallenge("registration", p.sub);
          return sendJson(res, 200, {
            ...ch,
            rp: { name: "OpenSphere", id: issuerHost },
            user: { id: p.sub, name: p.username, displayName: p.display_name },
          });
        }

        const userId = body.user_id ? String(body.user_id) : principal?.sub;
        const ch = sso.createWebAuthnChallenge("authentication", userId);
        return sendJson(res, 200, {
          ...ch,
          rp: { name: "OpenSphere", id: issuerHost },
        });
      }
      if (pathname === "/api/v1/auth/webauthn/register" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const cred = sso.registerPasskey(
          p.sub,
          String(body.label || "Hardware Security Key"),
          String(body.credential_id || body.credentialId || `cred_${crypto.randomBytes(12).toString("base64url")}`),
          String(body.public_key_spki || body.publicKeySpki || "COSE_EC2_ES256"),
          p.username,
          {
            challenge: body.challenge ? String(body.challenge) : undefined,
            signCount: typeof body.sign_count === "number" ? body.sign_count : typeof body.signCount === "number" ? body.signCount : undefined,
            transports: Array.isArray(body.transports) ? body.transports.map(String) : undefined,
            sourceIp: clientIp,
          },
        );
        return sendJson(res, 201, cred);
      }
      if (
        (pathname === "/api/v1/auth/webauthn/authenticate" || pathname === "/api/v1/auth/webauthn/verify") &&
        req.method === "POST"
      ) {
        const body = await readBody(req);
        try {
          const issuerOrigin = new URL(issuer).origin;
          const assertion = sso.verifyWebAuthnAssertion(
            {
              challenge: String(body.challenge || ""),
              credentialId: String(body.credentialId || body.credential_id || ""),
              authenticatorDataB64Url: String(body.authenticatorDataB64Url || body.authenticator_data || ""),
              clientDataJsonB64Url: String(body.clientDataJsonB64Url || body.client_data_json || ""),
              signatureB64Url: String(body.signatureB64Url || body.signature || ""),
              expectedOrigin: issuerOrigin,
              expectedRpId: issuerHost,
            },
            issuer,
            clientIp,
          );
          return sendJson(res, 200, assertion);
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          return sendProblem(res, 401, "WebAuthn authentication failed", detail, "webauthn_failed");
        }
      }
      if (pathname === "/api/v1/auth/webauthn/credentials" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: sso.listPasskeys(p.sub) });
      }

      // ---- vSphere vAPI Compatibility Shim ----
      if (tryHandleVapiCompat(req, res, url, sso, fleet, issuer, clientIp)) return;

      // ---- Drivers & Dynamic Multi-Hypervisor Hosts ----
      if (pathname === "/api/v1/drivers" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: listDriverCapabilities() });
      }
      if (PARITY_REST_HANDLERS.length > 0 && (pathname.startsWith("/api/v1/") || pathname.startsWith("/scim/") || pathname.startsWith("/.well-known/acme-challenge/"))) {
        const parityHttp: ParityHttpHelpers = {
          req,
          res,
          url,
          pathname,
          method: req.method || "GET",
          clientIp,
          requireAuth: (minRole) => requireAuth(req, res, minRole, clientIp),
          readJsonBody: () => readBody(req),
          readRawBuffer: (maxBytes) => readRawBuffer(req, maxBytes),
          sendJson: (status, payload) => sendJson(res, status, payload),
          sendProblem: (status, title, detail, code) => sendProblem(res, status, title, detail, code),
          replyIdem,
        };
        if (await runParityHandlers(PARITY_REST_HANDLERS, 0, parityCtx, parityHttp)) return;
      }
      if (pathname === "/api/v1/hosts" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return replyIdem(201, fleet.registerHost(body as Parameters<FleetEngine["registerHost"]>[0], p.username));
      }
      const hostAction = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/(maintenance|fingerprint|probe|sync|failover-ha|recover|migrate-from-esxi)$/);
      if (hostAction && req.method === "POST") {
        const hostId = decodeURIComponent(hostAction[1]);
        const op = hostAction[2];
        const minRole: Role = op === "probe" || op === "sync" || op === "migrate-from-esxi" ? "Operator" : "Administrator";
        const p = requireAuth(req, res, minRole, clientIp);
        if (!p) return;
        if (op === "fingerprint") {
          const { tls_fingerprint: pin } = await readBody(req);
          if (pin !== null && typeof pin !== "string") {
            return sendJson(res, 400, { error: "tls_fingerprint must be a SHA-256 fingerprint, or null to remove it" });
          }
          return sendJson(res, 200, fleet.setHostFingerprint(hostId, pin, p.username));
        }
        if (op === "maintenance") {
          const body = await readBody(req);
          return sendJson(res, 200, fleet.toggleHostMaintenance(hostId, Boolean(body.enabled), p.username));
        }
        if (op === "probe") {
          return sendJson(res, 200, await fleet.probeHost(hostId));
        }
        if (op === "sync") {
          return sendJson(res, 200, await fleet.syncHostInventory(hostId, p.username));
        }
        if (op === "failover-ha") {
          return sendJson(res, 200, scheduler.simulateHostFailureHa(hostId, p.username));
        }
        if (op === "recover") {
          return sendJson(res, 200, scheduler.recoverHost(hostId, p.username));
        }
        if (op === "migrate-from-esxi") {
          const body = await readBody(req);
          const hostRow = db.sqlite.prepare("SELECT id, driver FROM hosts WHERE id = ?").get(hostId) as { id: string; driver: string } | undefined;
          if (!hostRow) return sendProblem(res, 404, "Not found", `Host ${hostId} not found`);
          const isEsxi = hostRow.driver === "esxi-bridge";
          const esxiHostId = String(body.esxi_host_id || (isEsxi ? hostId : ""));
          const targetKvmHostId = String(body.target_kvm_host_id || (!isEsxi ? hostId : ""));
          if (!esxiHostId || !targetKvmHostId) {
            return sendProblem(res, 400, "Missing migration host", "Provide both esxi_host_id and target_kvm_host_id.");
          }
          const migInput = {
            esxi_host_id: esxiHostId,
            target_kvm_host_id: targetKvmHostId,
            vm_id: body.vm_id ? String(body.vm_id) : undefined,
            vm_name: body.vm_name ? String(body.vm_name) : undefined,
            datastore_id: body.datastore_id ? String(body.datastore_id) : undefined,
            network_id: body.network_id ? String(body.network_id) : undefined,
            guest_os: body.guest_os ? String(body.guest_os) : undefined,
            vcpus: typeof body.vcpus === "number" ? body.vcpus : undefined,
            memory_mb: typeof body.memory_mb === "number" ? body.memory_mb : undefined,
            disk_gb: typeof body.disk_gb === "number" ? body.disk_gb : undefined,
            start_on_target: typeof body.start_on_target === "boolean" ? body.start_on_target : undefined,
            dry_run: typeof body.dry_run === "boolean" ? body.dry_run : undefined,
            migration: parseEsxiMigrationOptions(body),
          };
          // wait: false -> 202 with a task id at once (a conversion outlasts any HTTP client's patience)
          if (body.wait === false && !migInput.dry_run) return sendJson(res, 202, fleet.startMigrateFromEsxi(migInput, p.username));
          const resMig = await fleet.migrateFromEsxi(migInput, p.username);
          return sendJson(res, 200, resMig);
        }
      }

      // ---- opensphere-hostd host services: overlays, DFW push, HA agents, replication ----
      const hsReply = async (minRole: Role, fn: (actor: string) => Promise<unknown>) => {
        const p = requireAuth(req, res, minRole, clientIp);
        if (!p) return;
        try {
          return sendJson(res, 200, await fn(p.username));
        } catch (e) {
          const status = (e as { status?: number }).status || 400;
          return sendProblem(res, status, status === 404 ? "Not found" : "Host services request failed", e instanceof Error ? e.message : String(e));
        }
      };
      if (pathname === "/api/v1/host-services/hosts" && req.method === "GET") {
        const cid = url.searchParams.get("cluster_id") || undefined;
        return hsReply("ReadOnly", async () => ({
          live_executed: hostServices.live(),
          items: await Promise.all(hostServices.hostdHosts(cid).map((h) => hostServices.hostStatus(h.id))),
        }));
      }
      const hsHost = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/host-services$/);
      if (hsHost && req.method === "GET") {
        return hsReply("ReadOnly", () => hostServices.hostStatus(decodeURIComponent(hsHost[1])));
      }
      const hsCluster = pathname.match(/^\/api\/v1\/clusters\/([^/]+)\/(host-services|overlays|dfw\/apply|ha\/agents)(?:\/([^/]+))?$/);
      if (hsCluster) {
        const cid = decodeURIComponent(hsCluster[1]);
        const what = hsCluster[2];
        const sub = hsCluster[3] ? decodeURIComponent(hsCluster[3]) : "";
        if (what === "host-services" && !sub && req.method === "GET") return hsReply("ReadOnly", () => hostServices.clusterStatus(cid));
        if (what === "overlays" && !sub && req.method === "POST") {
          const body = await readBody(req);
          return hsReply("Administrator", (actor) => hostServices.deployOverlay(cid, body, actor));
        }
        if (what === "overlays" && sub && req.method === "DELETE") return hsReply("Administrator", (actor) => hostServices.removeOverlay(cid, sub, actor));
        if (what === "dfw/apply" && !sub && req.method === "POST") {
          const body = await readBody(req);
          return hsReply("Administrator", (actor) => hostServices.applyDfw(cid, body, actor));
        }
        if (what === "dfw/apply" && !sub && req.method === "DELETE") {
          return hsReply("Administrator", (actor) => hostServices.removeDfw(cid, url.searchParams.get("family") || "bridge", actor));
        }
        if (what === "ha/agents" && !sub && req.method === "GET") return hsReply("ReadOnly", () => hostServices.haStatus(cid));
        if (what === "ha/agents" && !sub && req.method === "PUT") {
          const body = await readBody(req);
          return hsReply("Administrator", (actor) => hostServices.configureHa(cid, body, actor));
        }
        if (what === "ha/agents" && !sub && req.method === "DELETE") return hsReply("Administrator", (actor) => hostServices.disableHa(cid, actor));
      }
      const hsRepl = pathname.match(/^\/api\/v1\/vms\/([^/]+)\/replication$/);
      if (hsRepl) {
        const vmId = decodeURIComponent(hsRepl[1]);
        if (req.method === "GET") return hsReply("ReadOnly", () => hostServices.replicationStatus(vmId));
        if (req.method === "POST") {
          const body = await readBody(req);
          return hsReply("Operator", (actor) => hostServices.startReplication(vmId, String(body.target_host_id || ""), actor));
        }
        if (req.method === "DELETE") return hsReply("Operator", (actor) => hostServices.stopReplication(vmId, actor));
      }

      // ---- OpenDRS, Resource Pools & Affinity Rules ----
      const clusterDrs = pathname.match(/^\/api\/v1\/clusters\/([^/]+)\/drs(\/rebalance)?$/);
      if (clusterDrs) {
        const clusterId = decodeURIComponent(clusterDrs[1]);
        if (!clusterDrs[2] && req.method === "GET") {
          const p = requireAuth(req, res, "ReadOnly", clientIp);
          if (!p) return;
          return sendJson(res, 200, scheduler.analyzeCluster(clusterId));
        }
        if (clusterDrs[2] === "/rebalance" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          const reviewed = (await readBody(req)).expected_moves;
          if (reviewed !== undefined) {
            if (!Array.isArray(reviewed)) return sendProblem(res, 400, "Invalid rebalance request", "expected_moves must be a list of { vm_id, from_host_id, to_host_id }.", "invalid_request");
            const plan = (moves: ReadonlyArray<Partial<DrsRecommendation> | null>) => JSON.stringify(moves.map((m) => [m?.vm_id, m?.from_host_id, m?.to_host_id]));
            if (plan(reviewed) !== plan(scheduler.analyzeCluster(clusterId).recommendations)) {
              return sendProblem(res, 409, "Rebalance plan changed", "The recommended moves changed since you reviewed them. No VM was moved. Review the new moves.", "plan_changed");
            }
          }
          return sendJson(res, 200, scheduler.executeDrsRebalance(clusterId, p.username));
        }
      }
      if (pathname === "/api/v1/resource-pools" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: scheduler.listResourcePools() });
      }
      if (pathname === "/api/v1/resource-pools" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(res, 201, scheduler.createResourcePool(body as Parameters<ClusterScheduler["createResourcePool"]>[0], p.username));
      }
      if (pathname === "/api/v1/affinity-rules" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: scheduler.listAffinityRules() });
      }
      if (pathname === "/api/v1/affinity-rules" && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(res, 201, scheduler.createAffinityRule(body as Parameters<ClusterScheduler["createAffinityRule"]>[0], p.username));
      }

      // ---- OpenSDN Distributed Firewall, nftables/OVS Compilers, Backups & OVF Import ----
      if (pathname === "/api/v1/firewall/rules" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: sdn.listFirewallRules() });
      }
      if (pathname === "/api/v1/firewall/rules" && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(res, 201, sdn.createFirewallRule(body as Parameters<SdnAndDataProtection["createFirewallRule"]>[0], p.username));
      }
      const dfwDel = pathname.match(/^\/api\/v1\/firewall\/rules\/([^/]+)$/);
      if (dfwDel && req.method === "DELETE") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        sdn.deleteFirewallRule(decodeURIComponent(dfwDel[1]), p.username);
        return sendJson(res, 200, { deleted: dfwDel[1] });
      }
      if (pathname === "/api/v1/firewall/evaluate" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(res, 200, sdn.evaluatePacket(body as Parameters<SdnAndDataProtection["evaluatePacket"]>[0]));
      }
      if (pathname === "/api/v1/firewall/export/nftables" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const compiled = sdn.compileNftablesRuleset();
        if (url.searchParams.get("format") === "text") {
          res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
          res.end(compiled.ruleset);
          return;
        }
        return sendJson(res, 200, compiled);
      }
      if (pathname === "/api/v1/firewall/export/ovs" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const compiled = sdn.compileOvsFlows();
        if (url.searchParams.get("format") === "text") {
          res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
          res.end(compiled.script);
          return;
        }
        return sendJson(res, 200, compiled);
      }
      if (pathname === "/api/v1/backups" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: sdn.listBackups(url.searchParams.get("vm_id") || undefined) });
      }
      if (pathname === "/api/v1/ovf/import" && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const ct = String(req.headers["content-type"] || "");
        const xml = ct.includes("xml") ? await readRawBody(req) : String((await readBody(req)).xml || "");
        return sendJson(res, 201, sdn.importOvfXml(xml, p.username));
      }

      // ---- Fleet Inventory, VMs, Snapshots, Storage vMotion, OVF/OVA Export, Content Library ----
      if (pathname === "/api/v1/inventory" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const inventory = fleet.getInventory();
        const canRead = vmAccess(parityCtx, p);
        if (p.role !== "Administrator") {
          inventory.vms = inventory.vms.filter((vm: Record<string, unknown>) => canRead(String(vm.id)));
          inventory.summary.vms_total = inventory.vms.length;
          inventory.summary.vms_powered_on = inventory.vms.reduce((count, vm: Record<string, unknown>) => count + Number(vm.power_state === "poweredOn"), 0);
        }
        const sample = opts.sampleExercise;
        return sendJson(res, 200, sample && canRead(sample.vm_id) ? { ...inventory, sample_exercise: sample } : inventory);
      }
      if (pathname === "/api/v1/vms" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const vms = fleet.listVms();
        const canRead = vmAccess(parityCtx, p);
        return sendJson(res, 200, { items: p.role === "Administrator" ? vms : vms.filter((vm) => canRead(String(vm.id))) });
      }
      if (pathname === "/api/v1/vms" && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const hostId = typeof body.host_id === "string" ? body.host_id.trim() : "";
        const tenantId = typeof body.tenant_id === "string" && body.tenant_id.trim() ? body.tenant_id.trim() : undefined;
        if (!enforceObjectRbac(p, res, "vm.create", { scopeType: hostId ? "host" : "global", scopeId: hostId || "*", ...(hostId ? { hostId } : {}), ...(tenantId ? { tenantId } : {}) }, req.url || pathname, clientIp)) {
          return;
        }
        const vm = fleet.createVm(body as Parameters<FleetEngine["createVm"]>[0], p.username);
        return replyIdem(201, vm);
      }

      if (pathname === "/api/v1/sort-rules" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: fleet.listSortRules() });
      }
      if (pathname === "/api/v1/sort-rules" && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(res, 201, fleet.addSortRule(body as never, p.username));
      }
      const sortRuleMatch = pathname.match(/^\/api\/v1\/sort-rules\/([^/]+)$/);
      if (sortRuleMatch && req.method === "DELETE") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        return sendJson(res, 200, fleet.removeSortRule(decodeURIComponent(sortRuleMatch[1]), p.username));
      }

      const vmMatch = pathname.match(/^\/api\/v1\/vms\/([^/]+)(?:\/(.+))?$/);
      if (vmMatch) {
        const vmId = decodeURIComponent(vmMatch[1]);
        const sub = vmMatch[2] || "";

        if (!sub && req.method === "GET") {
          const p = requireAuth(req, res, "ReadOnly", clientIp);
          if (!p) return;
          const vm = fleet.getVm(vmId);
          if (!vm) return sendProblem(res, 404, "Not found", `VM ${vmId} does not exist.`);
          if (!vmAccess(parityCtx, p)(vmId, ["vm.read", "vm.read.minimal"])) return sendProblem(res, 403, "Forbidden", "VM access denied.");
          return sendJson(res, 200, vm);
        }
        if (!sub && req.method === "DELETE") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.delete", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          fleet.deleteVm(vmId, p.username);
          return sendJson(res, 200, { deleted: vmId });
        }
        if (sub === "organize" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.reconfigure", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          return sendJson(res, 200, fleet.organizeVms([vmId], { owner: body.owner as string | null | undefined, group: body.group as string | null | undefined }, p.username));
        }
        if (sub === "power" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.power", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          const action = String(body.action || "") as PowerAction;
          if (!["on", "off", "reset", "suspend", "shutdown", "reboot"].includes(action)) {
            return sendProblem(res, 400, "Invalid power action", "Use one of: on, off, reset, suspend, shutdown, reboot.");
          }
          return sendJson(res, 200, fleet.powerVm(vmId, action, p.username));
        }
        if (!sub && req.method === "PATCH") {
          // Edit Settings / Rename / Edit Notes. Fields left out are unchanged; cdrom_iso null ejects.
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.reconfigure", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          const allowed = ["name", "vcpus", "memory_mb", "add_disk_gb", "cdrom_iso", "notes"];
          const unknown = Object.keys(body).filter((k) => !allowed.includes(k));
          if (unknown.length) return sendProblem(res, 400, "Unknown fields", `Not editable: ${unknown.join(", ")}. Editable: ${allowed.join(", ")}.`);
          const change: Record<string, unknown> = {};
          if (body.name !== undefined) change.name = String(body.name);
          if (body.vcpus !== undefined) change.vcpus = Number(body.vcpus);
          if (body.memory_mb !== undefined) change.memory_mb = Number(body.memory_mb);
          if (body.add_disk_gb !== undefined) change.add_disk_gb = Number(body.add_disk_gb);
          if (body.cdrom_iso !== undefined) change.cdrom_iso = body.cdrom_iso === null ? null : String(body.cdrom_iso);
          if (body.notes !== undefined) change.notes = String(body.notes);
          if (Object.keys(change).length === 0) return sendProblem(res, 400, "Nothing to change", `Send at least one of: ${allowed.join(", ")}.`);
          return sendJson(res, 200, fleet.reconfigureVm(vmId, change, p.username));
        }
        if (sub === "clone" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.clone", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          return replyIdem(201, fleet.cloneVm(vmId, String(body.name || `${vmId}-clone`), body.host_id ? String(body.host_id) : undefined, p.username));
        }
        if (sub === "migrate" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.migrate", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          return sendJson(res, 200, fleet.migrateVm(vmId, String(body.host_id || ""), p.username));
        }
        if (sub === "storage-migrate" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.migrate", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          return sendJson(res, 200, sdn.storageMigrateVm(vmId, String(body.datastore_id || ""), p.username));
        }
        if (sub === "ovf" && req.method === "GET") {
          const p = requireAuth(req, res, "ReadOnly", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.read", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          if (!fleet.getVm(vmId)) return sendProblem(res, 404, "Not found", `VM ${vmId} does not exist.`);
          const xml = sdn.exportVmOvf(vmId);
          res.writeHead(200, { "Content-Type": "application/xml; charset=utf-8" });
          res.end(xml);
          return;
        }
        if (sub === "ova" && req.method === "GET") {
          const p = requireAuth(req, res, "ReadOnly", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.read", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          if (!fleet.getVm(vmId)) return sendProblem(res, 404, "Not found", `VM ${vmId} does not exist.`);
          const ova = fleet.exportVmOva(vmId, p.username);
          res.writeHead(200, {
            "Content-Type": "application/x-tar",
            "Content-Disposition": `attachment; filename="${ova.filename}"`,
            "Content-Length": String(ova.buffer.length),
            "Cache-Control": "no-store",
            "X-OpenSphere-Manifest-Sha256": ova.manifestSha256,
            "X-OpenSphere-Archive-Sha256": ova.archiveSha256,
          });
          res.end(ova.buffer);
          return;
        }
        if (sub === "snapshots" && req.method === "POST") {
          const p = requireAuth(req, res, "Operator", clientIp);
          if (!p) return;
          if (!enforceObjectRbac(p, res, "vm.snapshot", { scopeType: "vm", scopeId: vmId, vmId }, req.url || pathname, clientIp)) return;
          const body = await readBody(req);
          return sendJson(res, 201, fleet.createSnapshot(vmId, String(body.name || "snapshot"), String(body.description || ""), p.username));
        }
        if (sub === "console-ticket" && req.method === "POST") {
          const body = await readBody(req).catch(() => ({} as Record<string, unknown>));
          const requestedViewOnly = body.view_only === true || new URL(req.url || "/", "http://local").searchParams.get("view_only") === "1";
          const minRole: Role = requestedViewOnly && isReadOnlyViewOnlyAllowed(parityCtx) ? "ReadOnly" : "ConsoleOnly";
          const p = requireAuth(req, res, minRole, clientIp);
          if (!p) return;
          const viewOnly = requestedViewOnly || p.role === "ReadOnly";
          const vm = fleet.getVm(vmId);
          if (!vm) return sendProblem(res, 404, "Not found", `VM ${vmId} does not exist.`);
          if (!vmAccess(parityCtx, p)(vmId, viewOnly ? CONSOLE_VIEW_PERMISSIONS : CONSOLE_PERMISSIONS)) {
            sso.recordAudit(p.username, "rbac.denied", pathname, "denied", { actual: p.role }, clientIp);
            return sendProblem(res, 403, "Forbidden", "VM access denied.");
          }
          const ticket = tickets.issue(vmId, p.sub, p.username, 60, { viewOnly });
          prefetchConsoleBackend(ticket.ticket, vmId);
          const prewarm = new URL(req.url || "/", "http://local").searchParams.get("prefetch") === "1";
          sso.recordAudit(p.username, prewarm ? "console.ticket_prewarmed" : "console.ticket_issued", vmId, "success", { vm_name: vm.name, view_only: viewOnly }, clientIp);
          return sendJson(res, 201, ticket);
        }
      }

      if (pathname === "/api/v1/content-library/deploy" && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const vm = fleet.deployFromContentItem(
          String(body.item_id || ""),
          String(body.name || "deployed-vm"),
          String(body.host_id || "host-01"),
          String(body.datastore_id || "ds-nvme-01"),
          String(body.network_id || "net-prod"),
          p.username,
        );
        return replyIdem(201, vm);
      }

      // ---- SSO Admin, Keys Rotation, Users, API Tokens, External IdPs, OpenCA PKI, Audit, Services ----
      if (pathname === "/api/v1/sso/keys/rotate" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        return sendJson(res, 200, sso.rotateSigningKey(p.username, clientIp));
      }
      if (pathname === "/api/v1/sso/users" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: sso.listUsers() });
      }
      if (pathname === "/api/v1/sso/users" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        // The caller picks the new password, so a borrowed session or API token could otherwise mint an approver.
        if (p.auth_method !== "jwt" || p.sub.startsWith("client:")) {
          return sendProblem(res, 403, "Confirm your identity", "Create accounts from an administrator sign-in, not an API token.", "interactive_session_required");
        }
        const { confirm_password, confirm_totp_code, ...input } = await readBody(req);
        const refused = sso.confirmIdentity(p.sub, { confirm_password, confirm_totp_code }, clientIp);
        if (refused) return sendProblem(res, refused.code === "too_many_attempts" ? 429 : 403, "Confirm your identity", refused.detail, refused.code);
        return sendJson(res, 201, sso.createUser(input as Parameters<SsoService["createUser"]>[0], p.username, clientIp));
      }
      if (pathname === "/api/v1/sso/idps" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: sso.listIdps() });
      }
      if (pathname === "/api/v1/sso/idps" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        return sendJson(
          res,
          200,
          sso.upsertIdp(
            {
              ...(body as Parameters<SsoService["upsertIdp"]>[0]),
              provider_type: String(body.provider_type || "oidc"),
            },
            p.username,
            clientIp,
          ),
        );
      }
      if (pathname === "/api/v1/sso/tokens" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: sso.listApiTokens(p.sub) });
      }
      if (pathname === "/api/v1/sso/tokens" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const requestedRole = (body.role ? String(body.role) : p.role) as Role;
        if (!hasRole(p, requestedRole)) {
          return sendProblem(res, 403, "Forbidden", "Cannot mint token with higher privilege than your own role.");
        }
        return sendJson(
          res,
          201,
          sso.createApiToken(p.sub, String(body.name || "cli-token"), requestedRole, p.username, Number(body.ttl_days || 90), clientIp),
        );
      }

      // ---- OpenCA X.509v3 PKI ----
      if (pathname === "/api/v1/pki/ca.pem" && req.method === "GET") {
        const caPem = pki.getRootCaPem();
        res.writeHead(200, {
          "Content-Type": "application/x-pem-file; charset=utf-8",
          "Content-Disposition": 'inline; filename="opensphere-root-ca.pem"',
          "Cache-Control": "public, max-age=300",
        });
        res.end(caPem);
        return;
      }
      if (pathname === "/api/v1/pki/crl" && req.method === "GET") {
        return sendJson(res, 200, pki.getCrlJson());
      }
      if (pathname === "/api/v1/pki/verify" && req.method === "POST") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const pem = String(body.pem || body.pem_cert || body.certificate_pem || body.cert_pem || "");
        if (!pem) return sendProblem(res, 400, "Missing certificate PEM", "Provide 'pem' in the JSON body.");
        return sendJson(res, 200, pki.verifyCertificateAgainstCa(pem));
      }
      if (pathname === "/api/v1/pki/certificates" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: pki.listCertificates() });
      }
      if (pathname === "/api/v1/pki/certificates" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = await readBody(req);
        const cert = pki.issue(
          String(body.common_name || "node.opensphere.local"),
          (String(body.cert_type || "host_mtls") as "root_ca" | "host_mtls" | "service_tls" | "oidc_signing"),
          Array.isArray(body.sans) ? body.sans.map(String) : [String(body.common_name || "node.opensphere.local")],
          Number(body.validity_days || 365),
        );
        sso.recordAudit(p.username, "pki.issue", cert.id, "success", { cn: cert.common_name, type: cert.cert_type }, clientIp);
        return sendJson(res, 201, cert);
      }
      const pkiChain = pathname.match(/^\/api\/v1\/pki\/certificates\/([^/]+)\/chain\.pem$/);
      if (pkiChain && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const certId = decodeURIComponent(pkiChain[1]);
        const chainPem = pki.getCertificateChainPem(certId);
        if (!chainPem) return sendProblem(res, 404, "Not found", `Certificate ${certId} does not exist.`);
        res.writeHead(200, {
          "Content-Type": "application/x-pem-file; charset=utf-8",
          "Content-Disposition": `attachment; filename="${certId}-chain.pem"`,
          "Cache-Control": "no-store",
        });
        res.end(chainPem);
        return;
      }
      const pkiRevoke = pathname.match(/^\/api\/v1\/pki\/certificates\/([^/]+)\/revoke$/);
      if (pkiRevoke && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const certId = decodeURIComponent(pkiRevoke[1]);
        const revoked = pki.revoke(certId);
        if (!revoked) return sendProblem(res, 404, "Not found", `Certificate ${certId} does not exist.`);
        sso.recordAudit(p.username, "pki.revoke", certId, "success", {}, clientIp);
        return sendJson(res, 200, { id: certId, revoked: true });
      }

      if (pathname === "/api/v1/services" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { items: supervisor.list() });
      }
      const svcRestart = pathname.match(/^\/api\/v1\/services\/([^/]+)\/restart$/);
      if (svcRestart && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const svc = supervisor.restart(decodeURIComponent(svcRestart[1]));
        if (!svc) return sendProblem(res, 404, "Service not found", `Unknown service ${svcRestart[1]}`);
        sso.recordAudit(p.username, "service.restart", svc.name, "success", {}, clientIp);
        return sendJson(res, 200, svc);
      }

      if (pathname === "/api/v1/ha/leader" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        return sendJson(res, 200, { node_id: haLeader.nodeId, is_leader: haLeader.isLeader(), epoch: haLeader.epoch(), lease: haLeader.status() });
      }
      if (pathname === "/api/v1/admin/db/backup" && req.method === "POST") {
        const p = requireAuth(req, res, "Administrator", clientIp);
        if (!p) return;
        const body = await readBody(req).catch(() => ({} as Record<string, unknown>));
        const outPath = typeof body.path === "string" && body.path.trim() ? body.path.trim() : path.resolve(".scratch/tmp/db-backup.sqlite");
        const result = await dbAdapter.backupToFile(outPath);
        sso.recordAudit(p.username, "admin.db.backup", result.path, "success", { bytes: result.bytes, dialect: result.dialect }, clientIp);
        return sendJson(res, 200, result);
      }

      if (pathname === "/api/v1/tasks" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        if (p.role === "Administrator") return sendJson(res, 200, { items: fleet.listTasks(60) });
        const canRead = vmAccess(parityCtx, p);
        const items: Record<string, unknown>[] = [];
        for (const row of db.sqlite.prepare("SELECT * FROM tasks ORDER BY started_at DESC").iterate()) {
          const task = visibleTaskRow(row, p, canRead);
          if (!task) continue;
          items.push(task);
          if (items.length === 60) break;
        }
        return sendJson(res, 200, { items });
      }
      const taskAction = pathname.match(/^\/api\/v1\/tasks\/([A-Za-z0-9._-]{1,64})\/(cancel|retry)$/);
      if (taskAction && req.method === "POST") {
        const p = requireAuth(req, res, "Operator", clientIp);
        if (!p) return;
        const canRead = vmAccess(parityCtx, p);
        const taskId = taskAction[1]!;
        if (p.role !== "Administrator") {
          const existing = db.sqlite.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId);
          if (!existing || !visibleTaskRow(existing, p, canRead)) return sendProblem(res, 404, "Task not found", "Task not found.");
        }
        try {
          const updated = taskAction[2] === "cancel" ? fleet.cancelTask(taskId, p.username) : fleet.retryTask(taskId, p.username);
          return sendJson(res, 200, visibleTaskRow(updated, p, canRead));
        } catch (e) {
          const status = typeof (e as { status?: unknown })?.status === "number" ? (e as { status: number }).status : 409;
          const title = status === 501 ? "Task not replayable" : status === 404 ? "Task not found" : "Task state conflict";
          return sendProblem(res, status, title, e instanceof Error ? e.message : String(e));
        }
      }
      const oneTask = pathname.match(/^\/api\/v1\/tasks\/([A-Za-z0-9._-]{1,64})$/);
      if (oneTask && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        try {
          return sendJson(res, 200, visibleTaskStatus(parityCtx, oneTask[1]!, p));
        } catch (e) {
          return sendProblem(res, 404, "Not found", e instanceof Error ? e.message : String(e));
        }
      }
      if (pathname === "/api/v1/audit" && req.method === "GET") {
        const p = requireAuth(req, res, "ReadOnly", clientIp);
        if (!p) return;
        const sp = url.searchParams;
        const limit = sp.get("limit") ? Number(sp.get("limit")) : 100;
        const offset = sp.get("offset") ? Number(sp.get("offset")) : 0;
        const canRead = vmAccess(parityCtx, p);
        const guestVmIds = p.role === "Administrator" ? undefined : db.sqlite.prepare("SELECT id FROM vms").all().map((vm) => String(vm.id)).filter((id) => canRead(id));
        const queried = sso.queryAudit({
          guestVmIds,
          actor: sp.get("actor") || undefined,
          action: sp.get("action") || undefined,
          tenantId: sp.get("tenant_id") || undefined,
          from: sp.get("from") || undefined,
          to: sp.get("to") || undefined,
          limit: Number.isFinite(limit) ? limit : 100,
          offset: Number.isFinite(offset) ? offset : 0,
        });
        if (sp.get("format") === "cef") {
          res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
          res.end(queried.items.map(formatAuditCef).join("\n") + "\n");
          return;
        }
        return sendJson(res, 200, { chain: sso.verifyAuditChain(true), total: queried.total, items: queried.items });
      }

      // ---- Static Web UI SPA fallback ----
      // Machine discovery paths must 404, never return the SPA's HTML with a 200.
      if (!pathname.startsWith("/api/") && !pathname.startsWith("/oauth2/") && !pathname.startsWith("/.well-known/") && (req.method === "GET" || req.method === "HEAD")) {
        const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        const safeRel = !rel.includes("..") && !path.isAbsolute(rel);
        const candidate = path.resolve(WEB_DIST, rel);
        let asset = safeRel && (isCompiledSingleBinary(__dirname) || candidate.startsWith(WEB_DIST))
          ? await loadStaticAsset(candidate, rel)
          : null;
        if (!asset && !path.extname(rel)) {
          asset = await loadStaticAsset(path.join(WEB_DIST, "index.html"), "index.html");
        }
        if (asset) {
          const cacheControl = asset.immutable ? "public, max-age=31536000, immutable" : "no-cache";
          if (req.headers["if-none-match"] === asset.etag) {
            res.writeHead(304, { ETag: asset.etag, "Cache-Control": cacheControl });
            res.end();
            return;
          }
          const enc = negotiateEncoding(req);
          const bodyBuf = enc === "br" && asset.br ? asset.br : enc === "gzip" && asset.gzip ? asset.gzip : asset.raw;
          const appliedEnc = bodyBuf === asset.br ? "br" : bodyBuf === asset.gzip ? "gzip" : null;
          const headers: Record<string, string | number> = {
            "Content-Type": asset.contentType,
            "Cache-Control": cacheControl,
            ETag: asset.etag,
            "Content-Length": bodyBuf.byteLength,
          };
          if (appliedEnc) headers["Content-Encoding"] = appliedEnc;
          res.writeHead(200, headers);
          res.end(req.method === "HEAD" ? undefined : bodyBuf);
          return;
        }
      }

      sendProblem(res, 404, "Not found", `No route for ${req.method} ${pathname}`);
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      // Policy refusals are for the caller (403); internal SQLite/OpenSSL/Node codes are not.
      if (raw.startsWith("ERR_PROTECTED_VM:")) return sendProblem(res, 403, "Protected VM", raw);
      if (raw.startsWith("ERR_MANAGED_VM:")) return sendProblem(res, 403, "Externally managed VM", raw);
      if (raw.startsWith("ERR_TENANT_QUOTA:")) return sendProblem(res, 403, "Tenant quota exceeded", raw.replace(/^ERR_TENANT_QUOTA:\s*/, ""));
      const redacted = /SQLite|error:[0-9a-f]{8}:|(?<![A-Za-z_])ERR_[A-Z]/i.test(raw);
      // The caller gets the generic text; the operator still needs the cause, so it goes to the server log.
      if (redacted) console.error(`[api] ${req.method} ${pathname} failed (redacted for the caller): ${raw.slice(0, 500)}`);
      sendProblem(res, 400, "Request failed", redacted ? "Invalid request parameters." : raw);
    }
  };

  const tlsMaterial = useTls ? { cert: fs.readFileSync(tlsCertPath), key: fs.readFileSync(tlsKeyPath) } : undefined;
  const server = tlsMaterial
    ? https.createServer(
        {
          ...tlsMaterial,
          minVersion: "TLSv1.3",
        },
        requestHandler,
      )
    : http.createServer(requestHandler);

  const atomicWriteTlsFile = (filePath: string, content: string, mode: number): void => {
    const resolved = path.resolve(filePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const tmpPath = `${resolved}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
    fs.writeFileSync(tmpPath, content, { encoding: "utf-8", mode });
    try { fs.chmodSync(tmpPath, mode); } catch { /* best-effort on Windows */ }
    fs.renameSync(tmpPath, resolved);
  };

  const reloadTlsContext = (material: { key: string; cert: string; ca?: string }): { reloaded: boolean; serial?: string; persisted?: boolean } => {
    if (!useTls || typeof (server as https.Server).setSecureContext !== "function") {
      return { reloaded: false };
    }
    const x509 = new crypto.X509Certificate(material.cert);
    (server as https.Server).setSecureContext({ key: material.key, cert: material.cert, ...(material.ca ? { ca: material.ca } : {}), minVersion: "TLSv1.3" });
    let persisted = false;
    if (tlsCertPath && tlsKeyPath) {
      atomicWriteTlsFile(tlsCertPath, material.cert, 0o644);
      atomicWriteTlsFile(tlsKeyPath, material.key, 0o600);
      persisted = true;
    }
    return { reloaded: true, serial: x509.serialNumber, persisted };
  };
  registerTlsReloader(reloadTlsContext);
  // WebSocket Upgrade Router: /ws/console/:ticket (binary RFB 3.8) & /ws/events (JSON live stream)
  const wss = new WebSocketServer({ noServer: true });
  server.on("upgrade", (req, socket, head) => {
    const u = new URL(req.url || "/", getIssuer());
    const consoleMatch = u.pathname.match(/^\/ws\/console\/([^/]+)$/);
    if (consoleMatch) {
      const ticket = decodeURIComponent(consoleMatch[1]);
      const claimed = tickets.consume(ticket);
      if (!claimed) {
        socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        let leaseId: string;
        try {
          leaseId = acquireConsoleLease(parityCtx, claimed.vm_id, { username: claimed.username, viewOnly: claimed.view_only });
        } catch {
          ws.close(1013, "Concurrent console session limit reached");
          return;
        }
        attachRfbConsoleSession(ws, () => fleet.getVm(claimed.vm_id) ?? undefined, claimed.username, takeConsoleBackend(ticket, claimed.vm_id), () =>
          fleet.resolveConsoleBackend(claimed.vm_id),
        ({ isLiveGuest, sendKey }) => {
          if (claimed.view_only || !db.sqlite.isOpen || !getConsolePolicy(parityCtx).lock_guest_on_disconnect) return;
          const vmRow = fleet.getVm(claimed.vm_id);
          const hostRow = vmRow ? parityCtx.getHost(vmRow.host_id) : null;
          if (vmRow && hostRow && hostRow.driver === "hostd" && isLiveDriversEnabled()) {
            const isWin = /win/i.test(String(vmRow.guest_os ?? ""));
            const lockArgv = isWin ? ["rundll32.exe", "user32.dll,LockWorkStation"] : ["loginctl", "lock-sessions"];
            const started = startGuestExec(parityCtx, { vm_id: claimed.vm_id, command: lockArgv, timeout_sec: 5 }, claimed.username);
            const waitLock = started.task_id ? fleet.waitForTask(started.task_id) : Promise.resolve(null);
            void waitLock
              .then(() => {
                const res = getGuestExec(parityCtx, started.exec.id);
                if (res && res.status === "exited" && res.exit_code === 0) {
                  sso.recordAudit(claimed.username, "console.disconnect.lock_verified", claimed.vm_id, "success", { method: "guest_agent", argc: lockArgv.length, guest_lock_verified: true });
                } else if (isLiveGuest && sendKey) {
                  sendKey(0xffeb, true);
                  sendKey(0x006c, true);
                  sendKey(0x006c, false);
                  sendKey(0xffeb, false);
                  sso.recordAudit(claimed.username, "console.disconnect.lock_chord_sent", claimed.vm_id, "success", { method: "rfb_super_l", guest_lock_verified: false, fallback_reason: res?.status ?? "failed" });
                }
              })
              .catch(() => {
                if (isLiveGuest && sendKey) {
                  sendKey(0xffeb, true);
                  sendKey(0x006c, true);
                  sendKey(0x006c, false);
                  sendKey(0xffeb, false);
                  sso.recordAudit(claimed.username, "console.disconnect.lock_chord_sent", claimed.vm_id, "success", { method: "rfb_super_l", guest_lock_verified: false });
                }
              });
            return;
          }
          if (isLiveGuest && sendKey) {
            sendKey(0xffeb, true);
            sendKey(0x006c, true);
            sendKey(0x006c, false);
            sendKey(0xffeb, false);
            sso.recordAudit(claimed.username, "console.disconnect.lock_chord_sent", claimed.vm_id, "success", { method: "rfb_super_l", guest_lock_verified: false });
          } else {
            sso.recordAudit(claimed.username, "console.disconnect.lock_chord_skipped", claimed.vm_id, "error", { skipped: true, reason: "no_live_guest_upstream" });
          }
        }, { viewOnly: claimed.view_only });
        ws.once("close", () => releaseConsoleLease(parityCtx, claimed.vm_id, leaseId));
      });
      return;
    }

    if (u.pathname === "/ws/events") {
      const token = u.searchParams.get("token");
      const auth = token ? `Bearer ${token}` : req.headers.authorization;
      const bearer = sso.verifyBearer(auth);
      const principal = bearer && audienceAllows(bearer, "api", getIssuer()) ? bearer : null;
      if (!principal) {
        socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
        socket.destroy();
        return;
      }
      if (principal.role === "ConsoleOnly") {
        sso.recordAudit(principal.username, "rbac.denied", "/ws/events", "denied", { required: "ReadOnly", actual: principal.role });
        socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        eventSockets.set(ws, auth);
        ws.on("close", () => eventSockets.delete(ws));
        ws.send(JSON.stringify({ type: "connected", user: principal.username }));
      });
      return;
    }

    socket.destroy();
  });

  return {
    server,
    db,
    sso,
    rbac,
    pki,
    fleet,
    scheduler,
    sdn,
    hostServices,
    tickets,
    supervisor,
    haLeader,
    drsLoop,
    mcp,
    a2a,
    getIssuer,
    reloadTlsContext,
    getGrpcTarget: () => grpcServer?.target,
    async listen(port = configuredPort, host = configuredHost): Promise<number> {
      boundHost = host;
      await new Promise<void>((resolve) => server.listen(port, host, resolve));
      const addr = server.address();
      boundPort = typeof addr === "object" && addr ? addr.port : port;
      if (grpcPort !== undefined) {
        grpcServer = await startA2aGrpcServer({
          a2a,
          sso,
          issuer: getIssuer,
          host,
          port: grpcPort,
          tls: tlsMaterial,
        });
        a2a.setGrpcTarget(grpcServer.target);
      }
      return boundPort;
    },
    async close(): Promise<void> {
      registerTlsReloader(null, reloadTlsContext);
      await drainFleetOperator();
      haLeader.release();
      if (telemetryTimer) clearInterval(telemetryTimer);
      if (inventoryTimer) clearInterval(inventoryTimer);
      clearInterval(scheduledTasksTimer ?? undefined);
      if (alertingTimer) clearInterval(alertingTimer);
      if (tsdbPruneTimer) clearInterval(tsdbPruneTimer);
      drsLoop.stop();
      stopHygieneScan?.();
      for (const s of eventSockets.keys()) s.close();
      wss.close();
      // End open A2A streams first, or server.close() would wait on them forever.
      a2a.closeStreams();
      await grpcServer?.close();
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeIdleConnections?.();
      setTimeout(() => server.closeAllConnections?.(), 1000).unref();
      await closed;
      await a2a.drain();
      await fleet.flushDriverOps();
      mcp.browser.disconnect();
      db.close();
    },
  };
}

function notifySystemd(status: string): void {
  if (process.platform !== "linux" || !process.env.NOTIFY_SOCKET) return;
  execFile("systemd-notify", ["--ready", `--status=${status}`], () => undefined);
}

const isMain = isEntrypointModule(import.meta, process.argv[1] ? path.resolve(process.argv[1]) : "") &&
  (("main" in import.meta && import.meta.main === true) ||
    Boolean(process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)));
if (isMain) {
  void (async () => {
    const app = createOpenSphereApp();
    await app.listen();
    const base = app.getIssuer();
    notifySystemd(`OpenSphere v${OPENSPHERE_VERSION} listening on ${base}`);
    console.log(`OpenSphere v${OPENSPHERE_VERSION} AI-Native Control Plane listening on ${base}`);
    console.log(`MCP JSON-RPC:   ${base}/mcp`);
    console.log(`Agent Card:     ${base}/.well-known/agent.json`);
    console.log(`OIDC Discovery: ${base}/.well-known/openid-configuration`);
    console.log(`OpenCA Root CA: ${base}/api/v1/pki/ca.pem`);
    console.log(`Prometheus:     ${base}/metrics`);
    if (os.getPriority() > os.constants.priority.PRIORITY_NORMAL) {
      console.warn(
        "[opensphere] running below normal process priority (Windows Task Scheduler starts tasks at priority 7: low I/O and memory priority). Database writes will stall the API on a busy machine; start the server at normal priority (task priority 4).",
      );
    }
    const graceful = (sig: string) => {
      console.log(`[opensphere] received ${sig}, draining connections and releasing HA lease...`);
      void app.close().then(() => {
        process.exitCode = 0;
      });
    };
    process.once("SIGINT", () => graceful("SIGINT"));
    process.once("SIGTERM", () => graceful("SIGTERM"));
  })();
}
