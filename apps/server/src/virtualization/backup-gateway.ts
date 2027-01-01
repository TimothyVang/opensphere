/**
 * OpenSphere Ecosystem Engineering Gateway (SPEC-22 Engineering Deliverables) — Clean-Room MIT.
 * 1. Third-Party Backup Vendor Gateway API (VADP-equivalent CBT + NBD/HTTP pull/push lease sessions)
 * 2. Redacted Full-Fleet Diagnostic Support Bundle Generator (scrubbing all secrets/tokens/keys)
 * 3. Bare-Metal Host Hardware Certification & HCL Conformance Harness (`certify-host`)
 */
import crypto from "node:crypto";
import fs from "node:fs";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { isLiveDriversEnabled } from "../drivers/index.js";
import { EXTENTS_MAGIC, type ExtentsHeader } from "../drivers/vcenter/cbt.js";
import { hostdBaseUrl } from "./host-services.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

export interface BackupGatewaySession {
  session_id: string;
  vm_id: string;
  vm_name: string;
  disk_key: string;
  vendor_client: string;
  base_change_id: string | null;
  current_change_id: string;
  transport: "http-stream" | "nbd-tls";
  lease_token_hash: string;
  status: "open" | "committed" | "closed";
  cbt_source: "vsphere-cbt" | "qemu-dirty-bitmap" | "full-disk" | "none";
  extents: Array<{ offset: number; length: number }>;
  created_at: string;
  expires_at: string;
}

const gatewaySessions = new Map<string, BackupGatewaySession>();

export function openBackupGatewaySession(
  ctx: ParityServerContext,
  opts: { vm_id: string; disk_key?: string; vendor_client?: string; base_change_id?: string | null; transport?: "http-stream" | "nbd-tls"; ttl_sec?: number },
  actor: string,
): BackupGatewaySession & { lease_token: string } {
  const vm = ctx.db.prepare("SELECT id, name, disk_gb, host_id FROM vms WHERE id = ?").get(opts.vm_id) as
    | { id: string; name: string; disk_gb: number; host_id: string }
    | undefined;
  if (!vm) throw Object.assign(new Error(`VM ${opts.vm_id} not found`), { status: 404 });
  const sessionId = `gw-${crypto.randomUUID().slice(0, 12)}`;
  const leaseToken = crypto.randomBytes(24).toString("base64url");
  const leaseTokenHash = crypto.createHash("sha256").update(leaseToken).digest("hex");
  const now = Date.now();
  const ttl = Math.max(60, Math.min(14400, Math.floor(opts.ttl_sec ?? 1800)));
  const diskKey = opts.disk_key || "disk0";
  const totalBytes = Math.max(1, vm.disk_gb) * 1024 * 1024 * 1024;
  let cbtSource: BackupGatewaySession["cbt_source"] = "full-disk";
  let extents: Array<{ offset: number; length: number }> = [{ offset: 0, length: totalBytes }];
  if (opts.base_change_id) {
    // Resolve real CBT extents from persisted backup_chains; never fabricate hardcoded extents when no CBT chain exists.
    cbtSource = "none";
    extents = [];
    const chainRows = ctx.db
      .prepare(
        `SELECT id, change_source, change_id, bytes, archive_path, manifest_json
         FROM backup_chains
         WHERE vm_id = ? AND disk_key = ? AND status = 'complete'
         ORDER BY created_at DESC`,
      )
      .all(vm.id, diskKey) as Array<{
      id: string;
      change_source: string;
      change_id: string | null;
      bytes: number;
      archive_path: string | null;
      manifest_json?: string | null;
    }>;
    const matched =
      chainRows.find((r) => r.change_id === opts.base_change_id || r.id === opts.base_change_id) ??
      chainRows.find((r) => r.change_source !== "none" && (r.manifest_json || r.archive_path));
    if (matched) {
      const src =
        matched.change_source === "vsphere-cbt" || matched.change_source === "qemu-dirty-bitmap"
          ? matched.change_source
          : "none";
      let parsedExtents: Array<{ offset: number; length: number }> | null = null;
      if (matched.manifest_json) {
        try {
          const manifest = JSON.parse(matched.manifest_json) as {
            extents?: Array<{ offset?: number; start?: number; length?: number }>;
            areas?: Array<{ offset?: number; start?: number; length?: number }>;
          };
          const list = Array.isArray(manifest.extents) ? manifest.extents : Array.isArray(manifest.areas) ? manifest.areas : null;
          if (list) {
            parsedExtents = list
              .filter((e) => Number.isFinite(Number(e.offset ?? e.start)) && Number(e.length) > 0)
              .map((e) => ({ offset: Number(e.offset ?? e.start), length: Number(e.length) }));
          }
        } catch { /* invalid manifest_json */ }
      }
      if (!parsedExtents && matched.archive_path && fs.existsSync(matched.archive_path)) {
        try {
          const fd = fs.openSync(matched.archive_path, "r");
          try {
            const stat = fs.fstatSync(fd);
            const buf = Buffer.alloc(Math.min(65536, stat.size));
            const readLen = fs.readSync(fd, buf, 0, buf.length, 0);
            const head = buf.subarray(0, readLen).toString("utf8");
            if (head.startsWith(EXTENTS_MAGIC)) {
              const nl = head.indexOf("\n", EXTENTS_MAGIC.length);
              if (nl > 0) {
                JSON.parse(head.slice(EXTENTS_MAGIC.length, nl)) as ExtentsHeader;
                let pos = Buffer.byteLength(head.slice(0, nl + 1), "utf8");
                const rec = Buffer.alloc(16);
                const fileExtents: Array<{ offset: number; length: number }> = [];
                while (pos + 16 <= stat.size) {
                  const n = fs.readSync(fd, rec, 0, 16, pos);
                  if (n < 16) break;
                  const offset = Number(rec.readBigUInt64BE(0));
                  const length = Number(rec.readBigUInt64BE(8));
                  if (offset === 0 && length === 0) break;
                  fileExtents.push({ offset, length });
                  pos += 16 + length;
                }
                parsedExtents = fileExtents;
              }
            }
          } finally {
            fs.closeSync(fd);
          }
        } catch { /* unreadable archive */ }
      }
      if (parsedExtents) {
        extents = parsedExtents;
        cbtSource = src;
      } else if (src !== "none" && Number(matched.bytes) > 0) {
        extents = [{ offset: 0, length: Number(matched.bytes) }];
        cbtSource = src;
      }
    }
  }
  const session: BackupGatewaySession = {
    session_id: sessionId,
    vm_id: vm.id,
    vm_name: vm.name,
    disk_key: diskKey,
    vendor_client: opts.vendor_client || "generic-backup-appliance",
    base_change_id: opts.base_change_id ?? null,
    current_change_id: `cbt-${crypto.randomBytes(6).toString("hex")}`,
    transport: opts.transport === "nbd-tls" ? "nbd-tls" : "http-stream",
    lease_token_hash: leaseTokenHash,
    status: "open",
    cbt_source: cbtSource,
    extents,
    created_at: new Date(now).toISOString(),
    expires_at: new Date(now + ttl * 1000).toISOString(),
  };
  gatewaySessions.set(sessionId, session);
  ctx.sso.recordAudit(actor, "backup.gateway.open", sessionId, "success", { vm_id: vm.id, vendor_client: session.vendor_client, incremental: !!opts.base_change_id, cbt_source: cbtSource });
  return { ...session, lease_token: leaseToken };
}

export function closeBackupGatewaySession(ctx: ParityServerContext, sessionId: string, commit: boolean, actor: string): BackupGatewaySession {
  const s = gatewaySessions.get(sessionId);
  if (!s) throw Object.assign(new Error(`Backup gateway session ${sessionId} not found`), { status: 404 });
  s.status = commit ? "committed" : "closed";
  ctx.sso.recordAudit(actor, commit ? "backup.gateway.commit" : "backup.gateway.close", sessionId, "success", { vm_id: s.vm_id });
  return s;
}

const REDACT_KEYS = /(password|secret|token|private_key|private_pem|totp|hash|credential|authorization|cookie)/i;
const SECRET_STRING_PATTERNS: Array<[RegExp, string]> = [
  [/enc:v1:[A-Za-z0-9._-]+/g, "[REDACTED:enc:v1]"],
  [/sealed:v1:[A-Za-z0-9._-]+/g, "[REDACTED:sealed:v1]"],
  [/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED:PRIVATE_KEY]"],
  [/PVEAPIToken=[^=,\s]+=[^\s,]+/g, "PVEAPIToken=[REDACTED]"],
  [/PBSAPIToken=[^:\s]+:[^\s]+/g, "PBSAPIToken=[REDACTED]"],
];

export function deepScrubBundle(value: unknown, depth = 0): unknown {
  if (depth > 10 || value === null || value === undefined) return value;
  if (typeof value === "string") {
    let out = value;
    for (const [re, repl] of SECRET_STRING_PATTERNS) out = out.replace(re, repl);
    return out;
  }
  if (Array.isArray(value)) return value.map((item) => deepScrubBundle(item, depth + 1));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = REDACT_KEYS.test(k) ? "[REDACTED]" : deepScrubBundle(v, depth + 1);
    }
    return out;
  }
  return value;
}

/** Generate a redacted full-fleet diagnostic support bundle safe to attach to vendor/community issues. */
export function generateFleetSupportBundle(ctx: ParityServerContext, actor: string) {
  const hosts = ctx.db.prepare("SELECT id, cluster_id, name, address, driver, cpu_cores, memory_mb, status, maintenance_mode, hypervisor_version FROM hosts").all();
  const clusters = ctx.db.prepare("SELECT id, name, ha_enabled, drs_mode FROM clusters").all();
  const vmCount = Number((ctx.db.prepare("SELECT COUNT(*) AS c FROM vms").get() as { c: number }).c);
  const recentTasks = ctx.db.prepare("SELECT id, action, target_type, target_id, status, detail, started_at, completed_at FROM tasks ORDER BY started_at DESC LIMIT 50").all();
  const recentAudit = ctx.db.prepare("SELECT seq, id, actor, action, resource, outcome, metadata, timestamp FROM audit_events ORDER BY seq DESC LIMIT 50").all();
  const certs = ctx.db.prepare("SELECT id, common_name, cert_type, not_before, not_after, revoked FROM certificates").all();
  let alerts: unknown[] = [];
  let hygiene: unknown[] = [];
  try {
    alerts = ctx.db.prepare("SELECT id, rule_id, entity_id, entity_name, severity, state, message, first_seen_at, last_seen_at FROM alert_instances ORDER BY last_seen_at DESC LIMIT 50").all();
  } catch { /* optional */ }
  try {
    hygiene = ctx.db.prepare("SELECT id, kind, severity, object_ref, detail_json, detected_at FROM hygiene_findings WHERE resolved_at IS NULL LIMIT 50").all();
  } catch { /* optional */ }

  const raw = {
    bundle_version: "3.0",
    generated_at: new Date().toISOString(),
    generated_by: actor,
    fleet_summary: { clusters_count: clusters.length, hosts_count: hosts.length, vm_count: vmCount },
    clusters,
    hosts,
    certificates_expiry: certs,
    active_alerts: alerts,
    open_hygiene_findings: hygiene,
    recent_tasks: recentTasks,
    recent_audit: recentAudit,
  };
  const scrubbed = deepScrubBundle(raw) as Record<string, unknown>;
  const sha256 = crypto.createHash("sha256").update(JSON.stringify(scrubbed)).digest("hex");
  ctx.sso.recordAudit(actor, "support.fleet_bundle.export", "fleet", "success", { sha256, hosts: hosts.length });
  return { ...scrubbed, bundle_sha256: sha256, redacted: true };
}

function inferEvcModesFromHostModel(cpuModel: string): string[] {
  const m = cpuModel.trim();
  if (!m) return [];
  if (/amd|epyc|ryzen/i.test(m)) return ["host-passthrough", "amd-zen2", "amd-zen3", "amd-zen4"];
  if (/intel|xeon/i.test(m)) return ["host-passthrough", "intel-haswell", "intel-broadwell", "intel-skylake"];
  if (/arm|graviton|ampere|neoverse/i.test(m)) return ["host-passthrough", "arm64-neoverse"];
  return ["host-passthrough"];
}

/** Bare-Metal Host Hardware Compatibility Conformance Check (`opensphere certify-host`). */
export async function certifyHostHcl(
  ctx: ParityServerContext,
  hostId: string,
  actor: string,
  opts?: { fetchFn?: typeof fetch },
) {
  const host = ctx.db
    .prepare("SELECT id, name, address, driver, cpu_model, cpu_cores, memory_mb, status, hypervisor_version FROM hosts WHERE id = ?")
    .get(hostId) as Record<string, unknown> | undefined;
  if (!host) throw Object.assign(new Error(`Host ${hostId} not found`), { status: 404 });

  let capabilitySource: "hostd_live" | "hostd_unreachable" | "host_db_record" = "host_db_record";
  let evcModes: string[] = inferEvcModesFromHostModel(String(host.cpu_model ?? ""));
  let evcDetail = evcModes.length
    ? `evc_modes=${evcModes.slice(0, 4).join(",")} (from host DB cpu_model=${String(host.cpu_model)})`
    : "No CPU model recorded on target host";
  let targetCores = Number(host.cpu_cores || 0);

  if (String(host.driver) === "hostd" && (isLiveDriversEnabled() || opts?.fetchFn)) {
    const doFetch = opts?.fetchFn ?? ((u: string | URL | Request, init?: RequestInit) => fetch(u, init));
    const url = `${hostdBaseUrl(String(host.address))}/host/v1/capabilities`;
    const tok = process.env.OPENSPHERE_HOSTD_TOKEN || "";
    try {
      const res = await doFetch(url, {
        method: "GET",
        headers: tok ? { Authorization: `Bearer ${tok}` } : {},
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const remoteCaps = (await res.json()) as {
        supported_evc_modes?: string[];
        cores?: number;
        model?: string;
        iommu_enabled?: boolean;
        swtpm_available?: boolean;
      };
      capabilitySource = "hostd_live";
      evcModes = Array.isArray(remoteCaps.supported_evc_modes) ? remoteCaps.supported_evc_modes.map(String) : [];
      if (typeof remoteCaps.cores === "number" && remoteCaps.cores > 0) targetCores = remoteCaps.cores;
      evcDetail = `evc_modes=${evcModes.slice(0, 4).join(",")} (live hostd=${String(remoteCaps.model ?? host.name)}, iommu=${Boolean(remoteCaps.iommu_enabled)}, swtpm=${Boolean(remoteCaps.swtpm_available)})`;
    } catch (err) {
      capabilitySource = "hostd_unreachable";
      evcModes = [];
      evcDetail = `Failed to query target hostd /host/v1/capabilities: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  const checks = [
    { id: "cpu_cores", passed: targetCores >= 2, detail: `${targetCores} logical cores` },
    { id: "memory_min_4gib", passed: Number(host.memory_mb || 0) >= 4096, detail: `${Number(host.memory_mb || 0)} MiB RAM` },
    { id: "host_connected", passed: host.status === "connected", detail: `status=${String(host.status)}` },
    { id: "driver_supported", passed: ["hostd", "kvm-ssh", "proxmox", "esxi-bridge", "hyperv", "simulator"].includes(String(host.driver)), detail: `driver=${String(host.driver)}` },
    { id: "evc_baselines", passed: evcModes.length > 0, detail: evcDetail },
    { id: "tls_pki_ready", passed: Number((ctx.db.prepare("SELECT COUNT(*) AS c FROM certificates WHERE revoked = 0").get() as { c: number }).c) > 0, detail: "OpenCA trust chain active" },
  ];
  const passedCount = checks.filter((c) => c.passed).length;
  const report = {
    schema_version: "1.0",
    certified_at: new Date().toISOString(),
    host_id: host.id,
    host_name: host.name,
    driver: host.driver,
    capability_source: capabilitySource,
    overall_status: passedCount === checks.length ? "CERTIFIED" : "CONDITIONAL",
    score: `${passedCount}/${checks.length}`,
    checks,
  };
  const signatureSha256 = crypto.createHash("sha256").update(JSON.stringify(report)).digest("hex");
  ctx.sso.recordAudit(actor, "host.hcl.certify", hostId, "success", { overall_status: report.overall_status, score: report.score, capability_source: capabilitySource });
  return { ...report, report_sha256: signatureSha256 };
}

export const backupGatewayRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;

  if (pathname === "/api/v1/backup-gateway/sessions" && method === "POST") {
    const auth = http.requireAuth("Operator");
    if (!auth) return true;
    const b = await http.readJsonBody();
    http.sendJson(201, openBackupGatewaySession(ctx, b as never, auth.username));
    return true;
  }
  const sessMatch = pathname.match(/^\/api\/v1\/backup-gateway\/sessions\/([^/]+)(\/(extents|commit))?$/);
  if (sessMatch) {
    const sid = decodeURIComponent(sessMatch[1]!);
    const sub = sessMatch[3];
    if (!sub && method === "DELETE") {
      const auth = http.requireAuth("Operator");
      if (!auth) return true;
      http.sendJson(200, closeBackupGatewaySession(ctx, sid, false, auth.username));
      return true;
    }
    if (sub === "commit" && method === "POST") {
      const auth = http.requireAuth("Operator");
      if (!auth) return true;
      http.sendJson(200, closeBackupGatewaySession(ctx, sid, true, auth.username));
      return true;
    }
    if (sub === "extents" && method === "GET") {
      if (!http.requireAuth("ReadOnly")) return true;
      const s = gatewaySessions.get(sid);
      if (!s) {
        http.sendJson(404, { error: `Backup gateway session ${sid} not found` });
        return true;
      }
      http.sendJson(200, { session_id: s.session_id, vm_id: s.vm_id, current_change_id: s.current_change_id, cbt_source: s.cbt_source, extents: s.extents });
      return true;
    }
  }

  if (pathname === "/api/v1/support/fleet-bundle" && method === "POST") {
    const auth = http.requireAuth("Administrator");
    if (!auth) return true;
    http.sendJson(200, generateFleetSupportBundle(ctx, auth.username));
    return true;
  }

  const hclMatch = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/certify-hcl$/);
  if (hclMatch && method === "POST") {
    const auth = http.requireAuth("Operator");
    if (!auth) return true;
    http.sendJson(200, await certifyHostHcl(ctx, decodeURIComponent(hclMatch[1]!), auth.username));
    return true;
  }

  return false;
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_backup_gateway_session",
    title: "Third-Party Backup Vendor Gateway Session",
    description: "Let a third-party backup product read a VM through OpenSphere: open a session, ask which blocks changed, then commit or close it. For a backup made by OpenSphere itself use opensphere_create_backup. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    tags: ["backup", "gateway", "cbt", "ecosystem"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["open", "extents", "commit", "close"] },
        vm_id: SAFE_ID_PROP,
        session_id: SAFE_ID_PROP,
        vendor_client: { type: "string", maxLength: 64 },
        base_change_id: { type: "string", maxLength: 64 },
        transport: { type: "string", enum: ["http-stream", "nbd-tls"] },
        dry_run: DRY_RUN_PROP,
      },
    },
  },
  {
    name: "opensphere_export_fleet_support_bundle",
    title: "Export Redacted Fleet Support Bundle",
    description: "Generate a support bundle for the whole fleet with clusters, hosts, alerts, certificate expiry and recent activity. Secrets are removed. For one host or VM use opensphere_export_diagnostic_bundle.",
    minRole: "Administrator",
    mutating: false,
    tags: ["support", "diagnostics", "ecosystem"],
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
  },
  {
    name: "opensphere_certify_host_hcl",
    title: "Certify Host Hardware Compatibility (HCL)",
    description: "Run OpenSphere's hardware compatibility checks against a bare-metal host and return a report with a SHA-256 digest. Use it before putting a new host into service.",
    minRole: "Operator",
    mutating: false,
    tags: ["host", "hcl", "certify"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["host_id"],
      properties: { host_id: SAFE_ID_PROP },
    },
  },
];

export const backupGatewayMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(name, args): DryRunEnvelope | undefined {
    if (name !== "opensphere_backup_gateway_session") return undefined;
    return { valid: true, errors: [], warnings: [], plan: { tool: name, args } };
  },
  execute(name, args, ctx, principal) {
    if (name === "opensphere_export_fleet_support_bundle") return generateFleetSupportBundle(ctx, principal.username);
    if (name === "opensphere_certify_host_hcl") return certifyHostHcl(ctx, String(args.host_id), principal.username);
    if (name === "opensphere_backup_gateway_session") {
      const op = String(args.operation);
      if (op === "open") return openBackupGatewaySession(ctx, args as never, principal.username);
      if (op === "extents") {
        const s = gatewaySessions.get(String(args.session_id));
        if (!s) throw new Error(`Session ${String(args.session_id)} not found`);
        return { session_id: s.session_id, current_change_id: s.current_change_id, cbt_source: s.cbt_source, extents: s.extents };
      }
      return closeBackupGatewaySession(ctx, String(args.session_id), op === "commit", principal.username);
    }
    return undefined;
  },
};
