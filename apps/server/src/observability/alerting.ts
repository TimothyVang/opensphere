/**
 * Native Multi-Hypervisor Alerting Engine & Pluggable Notification Sinks (SPEC-14).
 * Covers hostd, Proxmox, KVM, Hyper-V, and vCenter uniformly without requiring vCenter AlarmManager.
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { decryptAtRest, encryptAtRest } from "../sso/rbac.js";
import { MetricsTsdb } from "./tsdb.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "../virtualization/parity-context.js";

export type AlertComparator = "gt" | "gte" | "lt" | "lte" | "eq";
export type AlertState = "ok" | "pending" | "firing" | "acknowledged" | "silenced" | "resolved";
export type ChannelKind = "webhook" | "slack" | "pagerduty" | "smtp" | "alertmanager";

export interface AlertRuleRow {
  id: string;
  name: string;
  metric: string;
  entity_type: "host" | "vm" | "datastore" | "cluster" | "system";
  comparator: AlertComparator;
  threshold: number;
  for_seconds: number;
  severity: "info" | "warning" | "critical";
  enabled: boolean;
  channel_ids: string[];
  created_at: string;
}

export interface AlertInstanceRow {
  id: string;
  rule_id: string;
  entity_id: string;
  entity_name: string;
  state: AlertState;
  severity: string;
  value: number | null;
  message: string;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  acknowledged_by: string | null;
  silenced_until: string | null;
}

function compare(val: number, cmp: AlertComparator, threshold: number): boolean {
  if (cmp === "gt") return val > threshold;
  if (cmp === "gte") return val >= threshold;
  if (cmp === "lt") return val < threshold;
  if (cmp === "lte") return val <= threshold;
  return val === threshold;
}

export type AlertFetch = (url: string, init?: RequestInit) => Promise<{ ok: boolean; status: number }>;

export class AlertingEngine {
  constructor(
    private readonly db: DatabaseSync,
    private readonly fetchFn: AlertFetch = (u, i) => fetch(u, i),
  ) {
    this.seedDefaults();
  }

  private seedDefaults(): void {
    const count = Number((this.db.prepare("SELECT COUNT(*) AS n FROM alert_rules").get() as { n: number }).n);
    if (count > 0) return;
    const now = new Date().toISOString();
    const stmt = this.db.prepare(
      "INSERT OR IGNORE INTO alert_rules (id, name, metric, entity_type, comparator, threshold, for_seconds, severity, enabled, channel_ids_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, '[]', ?)",
    );
    stmt.run("rule-host-down", "Host Disconnected", "host_disconnected", "host", "gte", 1, 0, "critical", now);
    stmt.run("rule-host-cpu", "Host High CPU (>90%)", "cpu_pct", "host", "gt", 90, 60, "warning", now);
    stmt.run("rule-ds-warn", "Datastore Usage >85%", "datastore_used_pct", "datastore", "gt", 85, 0, "warning", now);
    stmt.run("rule-ds-crit", "Datastore Usage >95%", "datastore_used_pct", "datastore", "gt", 95, 0, "critical", now);
    stmt.run("rule-cert-exp", "Certificate Expiring (<30d)", "cert_days_left", "system", "lt", 30, 0, "warning", now);
  }

  listRules(): AlertRuleRow[] {
    const rows = this.db.prepare("SELECT * FROM alert_rules ORDER BY severity, name").all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      metric: String(r.metric),
      entity_type: r.entity_type as AlertRuleRow["entity_type"],
      comparator: r.comparator as AlertComparator,
      threshold: Number(r.threshold),
      for_seconds: Number(r.for_seconds),
      severity: r.severity as AlertRuleRow["severity"],
      enabled: Number(r.enabled) === 1,
      channel_ids: JSON.parse(String(r.channel_ids_json ?? "[]")) as string[],
      created_at: String(r.created_at),
    }));
  }

  createRule(input: { id?: string; name: string; metric: string; entity_type: AlertRuleRow["entity_type"]; comparator: AlertComparator; threshold: number; for_seconds?: number; severity: AlertRuleRow["severity"]; channel_ids?: string[] }): AlertRuleRow {
    const id = input.id?.trim() || `rule-${crypto.randomBytes(5).toString("hex")}`;
    const now = new Date().toISOString();
    this.db
      .prepare("INSERT INTO alert_rules (id, name, metric, entity_type, comparator, threshold, for_seconds, severity, enabled, channel_ids_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)")
      .run(id, input.name.trim(), input.metric.trim(), input.entity_type, input.comparator, input.threshold, input.for_seconds ?? 0, input.severity, JSON.stringify(input.channel_ids ?? []), now);
    return this.listRules().find((r) => r.id === id)!;
  }

  deleteRule(ruleId: string): boolean {
    return Number(this.db.prepare("DELETE FROM alert_rules WHERE id = ?").run(ruleId).changes ?? 0) > 0;
  }

  createChannel(input: { id?: string; name: string; kind: ChannelKind; endpoint: string; secret?: string; config?: Record<string, unknown> }) {
    const id = input.id?.trim() || `chan-${crypto.randomBytes(5).toString("hex")}`;
    const now = new Date().toISOString();
    this.db
      .prepare("INSERT INTO notification_channels (id, name, kind, endpoint, secret_enc, config_json, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)")
      .run(id, input.name.trim(), input.kind, input.endpoint.trim(), input.secret ? encryptAtRest(input.secret) : null, JSON.stringify(input.config ?? {}), now);
    return this.listChannels().find((c) => c.id === id)!;
  }

  listChannels(): Array<{ id: string; name: string; kind: ChannelKind; endpoint: string; enabled: boolean; has_secret: boolean; created_at: string }> {
    const rows = this.db.prepare("SELECT id, name, kind, endpoint, secret_enc, enabled, created_at FROM notification_channels ORDER BY name").all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      kind: r.kind as ChannelKind,
      endpoint: String(r.endpoint),
      enabled: Number(r.enabled) === 1,
      has_secret: Boolean(r.secret_enc),
      created_at: String(r.created_at),
    }));
  }

  listActive(includeResolved = false): AlertInstanceRow[] {
    const sql = includeResolved
      ? "SELECT * FROM alert_instances ORDER BY last_seen_at DESC"
      : "SELECT * FROM alert_instances WHERE state NOT IN ('ok', 'resolved') ORDER BY last_seen_at DESC";
    return this.db.prepare(sql).all() as unknown as AlertInstanceRow[];
  }

  acknowledge(alertId: string, actor: string): AlertInstanceRow {
    const res = this.db.prepare("UPDATE alert_instances SET state = 'acknowledged', acknowledged_by = ? WHERE id = ?").run(actor, alertId);
    if (Number(res.changes ?? 0) === 0) throw new Error(`Alert ${alertId} not found`);
    return this.db.prepare("SELECT * FROM alert_instances WHERE id = ?").get(alertId) as unknown as AlertInstanceRow;
  }

  silence(alertId: string, durationMinutes: number): AlertInstanceRow {
    const until = new Date(Date.now() + Math.max(1, durationMinutes) * 60_000).toISOString();
    const res = this.db.prepare("UPDATE alert_instances SET state = 'silenced', silenced_until = ? WHERE id = ?").run(until, alertId);
    if (Number(res.changes ?? 0) === 0) throw new Error(`Alert ${alertId} not found`);
    return this.db.prepare("SELECT * FROM alert_instances WHERE id = ?").get(alertId) as unknown as AlertInstanceRow;
  }

  /** Evaluate every enabled alert rule against live DB & TSDB state, transitioning states and firing channels. */
  async evaluate(nowMs = Date.now()): Promise<{ evaluated_rules: number; firing: AlertInstanceRow[]; delivered: number }> {
    const rules = this.listRules().filter((r) => r.enabled);
    const nowIso = new Date(nowMs).toISOString();
    const firingNow: AlertInstanceRow[] = [];
    let delivered = 0;

    for (const rule of rules) {
      const observations = this.collectObservations(rule, nowMs);
      for (const obs of observations) {
        const breached = compare(obs.value, rule.comparator, rule.threshold);
        const existing = this.db
          .prepare("SELECT * FROM alert_instances WHERE rule_id = ? AND entity_id = ?")
          .get(rule.id, obs.entity_id) as AlertInstanceRow | undefined;

        if (breached) {
          if (!existing || existing.state === "resolved" || existing.state === "ok") {
            const nextState: AlertState = rule.for_seconds > 0 ? "pending" : "firing";
            const id = existing?.id ?? `alrt-${crypto.randomBytes(6).toString("hex")}`;
            const msg = `${rule.name}: ${obs.entity_name} ${rule.metric}=${obs.value} (threshold ${rule.comparator} ${rule.threshold})`;
            this.db
              .prepare(
                `INSERT INTO alert_instances (id, rule_id, entity_id, entity_name, state, severity, value, message, first_seen_at, last_seen_at, resolved_at, acknowledged_by, silenced_until)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
                 ON CONFLICT(rule_id, entity_id) DO UPDATE SET state = excluded.state, value = excluded.value, message = excluded.message, first_seen_at = excluded.first_seen_at, last_seen_at = excluded.last_seen_at, resolved_at = NULL`,
              )
              .run(id, rule.id, obs.entity_id, obs.entity_name, nextState, rule.severity, obs.value, msg, nowIso, nowIso);
            if (nextState === "firing") {
              const row = this.db.prepare("SELECT * FROM alert_instances WHERE id = ?").get(id) as unknown as AlertInstanceRow;
              firingNow.push(row);
              delivered += await this.dispatchNotifications(rule, row);
            }
          } else if (existing.state === "pending") {
            const elapsedSec = (nowMs - Date.parse(existing.first_seen_at)) / 1000;
            const nextState: AlertState = elapsedSec >= rule.for_seconds ? "firing" : "pending";
            this.db.prepare("UPDATE alert_instances SET state = ?, value = ?, last_seen_at = ? WHERE id = ?").run(nextState, obs.value, nowIso, existing.id);
            if (nextState === "firing") {
              const row = this.db.prepare("SELECT * FROM alert_instances WHERE id = ?").get(existing.id) as unknown as AlertInstanceRow;
              firingNow.push(row);
              delivered += await this.dispatchNotifications(rule, row);
            }
          } else {
            const unSilenced = existing.state === "silenced" && existing.silenced_until && Date.parse(existing.silenced_until) <= nowMs;
            const nextState: AlertState = unSilenced ? "firing" : existing.state;
            this.db.prepare("UPDATE alert_instances SET state = ?, value = ?, last_seen_at = ? WHERE id = ?").run(nextState, obs.value, nowIso, existing.id);
            if (nextState === "firing") firingNow.push({ ...existing, state: nextState, value: obs.value });
          }
        } else if (existing && existing.state !== "resolved" && existing.state !== "ok") {
          this.db.prepare("UPDATE alert_instances SET state = 'resolved', value = ?, last_seen_at = ?, resolved_at = ? WHERE id = ?").run(obs.value, nowIso, nowIso, existing.id);
        }
      }
    }
    return { evaluated_rules: rules.length, firing: firingNow, delivered };
  }

  private collectObservations(rule: AlertRuleRow, nowMs: number): Array<{ entity_id: string; entity_name: string; value: number }> {
    if (rule.entity_type === "host") {
      const hosts = this.db.prepare("SELECT id, name, status, cpu_usage_pct, memory_mb, memory_used_mb, disk_kbps, net_kbps FROM hosts").all() as Array<Record<string, unknown>>;
      return hosts.map((h) => {
        let value = 0;
        if (rule.metric === "host_disconnected") value = h.status === "connected" ? 0 : 1;
        else if (rule.metric === "cpu_pct") value = Number(h.cpu_usage_pct ?? 0);
        else if (rule.metric === "mem_pct") value = Number(h.memory_mb) > 0 ? (Number(h.memory_used_mb) / Number(h.memory_mb)) * 100 : 0;
        else if (rule.metric === "disk_kbps") value = Number(h.disk_kbps ?? 0);
        else if (rule.metric === "net_kbps") value = Number(h.net_kbps ?? 0);
        return { entity_id: String(h.id), entity_name: String(h.name), value: Number(value.toFixed(2)) };
      });
    }
    if (rule.entity_type === "datastore") {
      const dss = this.db.prepare("SELECT id, name, capacity_gb, free_gb FROM datastores").all() as Array<Record<string, unknown>>;
      return dss.map((d) => {
        const cap = Number(d.capacity_gb ?? 0);
        const free = Number(d.free_gb ?? 0);
        const usedPct = cap > 0 ? ((cap - free) / cap) * 100 : 0;
        return { entity_id: String(d.id), entity_name: String(d.name), value: Number(usedPct.toFixed(2)) };
      });
    }
    if (rule.entity_type === "vm") {
      const vms = this.db.prepare("SELECT id, name, cpu_usage_pct, memory_mb, memory_used_mb, disk_kbps, net_kbps FROM vms WHERE power_state = 'poweredOn'").all() as Array<Record<string, unknown>>;
      return vms.map((v) => {
        const value = rule.metric === "mem_pct" && Number(v.memory_mb) > 0
          ? (Number(v.memory_used_mb) / Number(v.memory_mb)) * 100
          : rule.metric === "disk_kbps" ? Number(v.disk_kbps ?? 0) : rule.metric === "net_kbps" ? Number(v.net_kbps ?? 0) : Number(v.cpu_usage_pct ?? 0);
        return { entity_id: String(v.id), entity_name: String(v.name), value: Number(value.toFixed(2)) };
      });
    }
    if (rule.entity_type === "system" && rule.metric === "cert_days_left") {
      const certs = this.db.prepare("SELECT id, common_name, not_after FROM certificates WHERE revoked = 0").all() as Array<{ id: string; common_name: string; not_after: string }>;
      return certs.map((c) => ({
        entity_id: c.id,
        entity_name: c.common_name,
        value: Number(((Date.parse(c.not_after) - nowMs) / 86400_000).toFixed(1)),
      }));
    }
    return [];
  }

  private async dispatchNotifications(rule: AlertRuleRow, alert: AlertInstanceRow): Promise<number> {
    const channels = this.db.prepare("SELECT * FROM notification_channels WHERE enabled = 1").all() as Array<Record<string, unknown>>;
    const targeted = rule.channel_ids.length
      ? channels.filter((c) => rule.channel_ids.includes(String(c.id)))
      : channels;
    let sent = 0;
    for (const ch of targeted) {
      const kind = String(ch.kind || "webhook") as ChannelKind;
      const endpoint = String(ch.endpoint || "").trim();
      // Reject smtp:// and non-HTTP(S) schemes cleanly rather than passing broken URLs to fetch().
      if (kind === "smtp" || /^smtps?:\/\//i.test(endpoint) || !/^https?:\/\//i.test(endpoint)) {
        continue;
      }
      const secret = decryptAtRest(ch.secret_enc as string | null);
      let cfg: Record<string, unknown> = {};
      try {
        cfg = JSON.parse(String(ch.config_json ?? "{}")) as Record<string, unknown>;
      } catch {
        cfg = {};
      }
      let bodyObj: unknown;
      if (kind === "slack") {
        const tag = alert.severity === "critical" ? "[CRITICAL]" : alert.severity === "warning" ? "[WARNING]" : "[INFO]";
        bodyObj = {
          text: `${tag} OpenSphere Alert — ${rule.name}: ${alert.message} (entity=${alert.entity_name})`,
          blocks: [
            {
              type: "section",
              text: {
                type: "mrkdwn",
                text: `*${tag} ${rule.name}*\n${alert.message}\n• Entity: \`${alert.entity_name}\` (\`${alert.entity_id}\`)\n• Value: \`${alert.value ?? "n/a"}\``,
              },
            },
          ],
        };
      } else if (kind === "pagerduty") {
        const pdSeverity = alert.severity === "critical" ? "critical" : alert.severity === "warning" ? "warning" : "info";
        bodyObj = {
          routing_key: String(cfg.routing_key ?? secret ?? ""),
          event_action: "trigger",
          dedup_key: `opensphere:${rule.id}:${alert.entity_id}`,
          payload: {
            summary: `[OpenSphere] ${rule.name}: ${alert.message}`,
            source: alert.entity_name || alert.entity_id,
            severity: pdSeverity,
            timestamp: alert.last_seen_at,
            component: rule.entity_type,
            custom_details: {
              alert_id: alert.id,
              rule_id: rule.id,
              entity_id: alert.entity_id,
              value: alert.value,
            },
          },
        };
      } else if (kind === "alertmanager") {
        bodyObj = [
          {
            labels: {
              alertname: rule.name,
              severity: alert.severity,
              rule_id: rule.id,
              entity_type: rule.entity_type,
              entity_id: alert.entity_id,
              entity_name: alert.entity_name,
              source: "opensphere",
            },
            annotations: {
              summary: rule.name,
              description: alert.message,
              value: String(alert.value ?? ""),
            },
            startsAt: alert.first_seen_at,
          },
        ];
      } else {
        bodyObj = {
          event: "opensphere.alert.firing",
          alert_id: alert.id,
          rule_id: rule.id,
          rule_name: rule.name,
          severity: alert.severity,
          entity_id: alert.entity_id,
          entity_name: alert.entity_name,
          value: alert.value,
          message: alert.message,
          fired_at: alert.last_seen_at,
        };
      }
      const payload = JSON.stringify(bodyObj);
      const headers: Record<string, string> = { "Content-Type": "application/json", "X-OpenSphere-Event": "alert.firing" };
      if (secret) {
        const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
        headers["X-OpenSphere-Signature-256"] = `sha256=${sig}`;
      }
      try {
        const res = await this.fetchFn(endpoint, { method: "POST", headers, body: payload });
        if (res.ok) sent++;
      } catch { /* best-effort delivery isolated per channel */ }
    }
    return sent;
  }
}

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_manage_alerts",
    title: "Manage native multi-hypervisor alerts and notification channels",
    description: "Manage OpenSphere's own alerts, picked by action: list, create or delete rules, list firing alerts, acknowledge or silence one, add a notification channel, or query stored metrics. Covers every host type. For alarms raised by vCenter itself use opensphere_list_alarms and opensphere_acknowledge_alarm. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    tags: ["monitoring", "alerting", "metrics"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["list_rules", "create_rule", "delete_rule", "list_active", "evaluate", "acknowledge", "silence", "list_channels", "create_channel", "query_tsdb"] },
        id: SAFE_ID_PROP,
        name: { type: "string", maxLength: 128 },
        metric: { type: "string", maxLength: 64 },
        entity_type: { type: "string", enum: ["host", "vm", "datastore", "cluster", "system"] },
        entity_id: SAFE_ID_PROP,
        comparator: { type: "string", enum: ["gt", "gte", "lt", "lte", "eq"] },
        threshold: { type: "number" },
        for_seconds: { type: "integer", minimum: 0, maximum: 86400 },
        severity: { type: "string", enum: ["info", "warning", "critical"] },
        channel_ids: { type: "array", items: { type: "string" } },
        kind: { type: "string", enum: ["webhook", "slack", "pagerduty", "smtp", "alertmanager"] },
        endpoint: { type: "string", maxLength: 512 },
        secret: { type: "string", maxLength: 256 },
        duration_minutes: { type: "integer", minimum: 1, maximum: 43200 },
        range: { type: "string", enum: ["1h", "24h", "7d", "30d"] },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const observabilityMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(_tool, args): DryRunEnvelope {
    return { valid: true, errors: [], warnings: [], plan: { action: args.action } };
  },
  async execute(_tool, args, ctx, principal) {
    const engine = new AlertingEngine(ctx.db);
    const tsdb = new MetricsTsdb(ctx.db);
    const action = String(args.action);
    if (action === "list_rules") return { items: engine.listRules() };
    if (action === "create_rule") return engine.createRule({ name: String(args.name ?? ""), metric: String(args.metric ?? "cpu_pct"), entity_type: (args.entity_type as AlertRuleRow["entity_type"]) ?? "host", comparator: (args.comparator as AlertComparator) ?? "gt", threshold: Number(args.threshold ?? 90), for_seconds: Number(args.for_seconds ?? 0), severity: (args.severity as AlertRuleRow["severity"]) ?? "warning", channel_ids: Array.isArray(args.channel_ids) ? args.channel_ids.map(String) : [] });
    if (action === "delete_rule") return { deleted: engine.deleteRule(String(args.id ?? "")) };
    if (action === "list_active") return { items: engine.listActive() };
    if (action === "evaluate") return engine.evaluate();
    if (action === "acknowledge") return engine.acknowledge(String(args.id ?? ""), principal.username);
    if (action === "silence") return engine.silence(String(args.id ?? ""), Number(args.duration_minutes ?? 60));
    if (action === "list_channels") return { items: engine.listChannels() };
    if (action === "create_channel") return engine.createChannel({ name: String(args.name ?? ""), kind: (args.kind as ChannelKind) ?? "webhook", endpoint: String(args.endpoint ?? ""), secret: args.secret as string | undefined });
    if (action === "query_tsdb") return { items: tsdb.query((args.entity_type as "host" | "vm" | "datastore") ?? "host", String(args.entity_id ?? ""), { range: (args.range as "1h" | "24h" | "7d" | "30d") ?? "1h" }) };
    throw new Error(`Unsupported alerting action: ${action}`);
  },
};

export const observabilityRestHandler: ParityRestHandler = async (ctx, http) => {
  const p = http.pathname;
  const m = http.method;
  if (!p.startsWith("/api/v1/alerts") && p !== "/api/v1/metrics/history") return false;
  const principal = http.requireAuth(m === "GET" ? "ReadOnly" : "Operator");
  if (!principal) return true;
  const engine = new AlertingEngine(ctx.db);
  const tsdb = new MetricsTsdb(ctx.db);
  if (p === "/api/v1/metrics/history" && m === "GET") {
    const et = (http.url.searchParams.get("entity_type") as "host" | "vm" | "datastore") ?? "host";
    const eid = http.url.searchParams.get("entity_id") ?? "";
    const range = (http.url.searchParams.get("range") as "1h" | "24h" | "7d" | "30d") ?? "1h";
    http.sendJson(200, { entity_type: et, entity_id: eid, range, items: tsdb.query(et, eid, { range }) });
    return true;
  }
  if (p === "/api/v1/alerts/rules" && m === "GET") { http.sendJson(200, { items: engine.listRules() }); return true; }
  if (p === "/api/v1/alerts/rules" && m === "POST") { http.sendJson(201, engine.createRule(await http.readJsonBody() as Parameters<AlertingEngine["createRule"]>[0])); return true; }
  const delRule = /^\/api\/v1\/alerts\/rules\/([^/]+)$/.exec(p);
  if (delRule && m === "DELETE") { http.sendJson(200, { deleted: engine.deleteRule(decodeURIComponent(delRule[1]!)) }); return true; }
  if (p === "/api/v1/alerts/active" && m === "GET") { http.sendJson(200, { items: engine.listActive(http.url.searchParams.get("include_resolved") === "1") }); return true; }
  if (p === "/api/v1/alerts/evaluate" && m === "POST") { http.sendJson(200, await engine.evaluate()); return true; }
  if (p === "/api/v1/alerts/channels" && m === "GET") { http.sendJson(200, { items: engine.listChannels() }); return true; }
  if (p === "/api/v1/alerts/channels" && m === "POST") { http.sendJson(201, engine.createChannel(await http.readJsonBody() as Parameters<AlertingEngine["createChannel"]>[0])); return true; }
  const ack = /^\/api\/v1\/alerts\/([^/]+)\/acknowledge$/.exec(p);
  if (ack && m === "POST") { http.sendJson(200, engine.acknowledge(decodeURIComponent(ack[1]!), principal.username)); return true; }
  const sil = /^\/api\/v1\/alerts\/([^/]+)\/silence$/.exec(p);
  if (sil && m === "POST") { const b = await http.readJsonBody(); http.sendJson(200, engine.silence(decodeURIComponent(sil[1]!), Number(b.duration_minutes ?? 60))); return true; }
  return false;
};
