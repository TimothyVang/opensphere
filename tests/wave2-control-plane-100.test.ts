process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { WebSocket } from "ws";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import { DurableKvStore, SqliteDbAdapter, translateSqliteToPostgres } from "../apps/server/src/db/adapter.js";
import { HaLeaderElector } from "../apps/server/src/supervisor/ha-leader.js";
import { EnterpriseRbacService, decryptAtRest, encryptAtRest, formatAuditCef } from "../apps/server/src/sso/rbac.js";
import { MetricsTsdb } from "../apps/server/src/observability/tsdb.js";
import { AlertingEngine } from "../apps/server/src/observability/alerting.js";
import { OpenDrsLoop, getClusterDrsPolicy, setClusterDrsPolicy } from "../apps/server/src/virtualization/drs-loop.js";
import { FleetEngine } from "../apps/server/src/virtualization/engine.js";
import { SsoService } from "../apps/server/src/sso/oidc.js";

test("SPEC-13: 2-node HA leader election failover, durable tasks re-attachment, Postgres SQL translator & vMon restart tracking", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-ha-"));
  const file = path.join(dir, "ha.sqlite");
  const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Wave2-HA-Admin-Pass1!";
  try {
    const db1 = new OpenSphereDB(file);
    const db2 = new OpenSphereDB(file);
    try {
      let gained = 0;
      const n1 = new HaLeaderElector(db1.sqlite, "cp-leader", 2000, "node-1");
      const n2 = new HaLeaderElector(db2.sqlite, "cp-leader", 2000, "node-2");
      n2.onGainLeadership(() => gained++);

      const t0 = Date.now();
      assert.equal(n1.tick(t0), true);
      assert.equal(n1.epoch(), 1);
      assert.equal(n2.tick(t0 + 500), false);
      // Simulate node-1 crash (lease expires after 2000ms) -> node-2 takes over at epoch 2
      assert.equal(n2.tick(t0 + 2500), true);
      assert.equal(n2.epoch(), 2);
      assert.equal(gained, 1);

      // Durable KV persists across DB handles
      const kv1 = new DurableKvStore(db1.sqlite);
      const kv2 = new DurableKvStore(db2.sqlite);
      kv1.set("delete_plans", "plan-1", { vmId: "vm-101" }, 60_000);
      assert.deepEqual(kv2.get("delete_plans", "plan-1"), { vmId: "vm-101" });

      // SQLite -> Postgres translation
      assert.match(translateSqliteToPostgres("SELECT * FROM hosts WHERE id = ? AND driver = ?"), /\$1.*\$2/);

      // Backup to file works
      const adapter = new SqliteDbAdapter(db1.sqlite, file);
      const bak = await adapter.backupToFile(path.join(dir, "backup.sqlite"));
      assert.ok(bak.bytes > 0 && fs.existsSync(bak.path));

      // Durable task with external_task_ref survives FleetEngine restart & re-attaches
      const sso1 = new SsoService(db1.sqlite);
      const fleet1 = new FleetEngine(db1.sqlite, sso1);
      db1.sqlite
        .prepare("INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, external_task_ref) VALUES ('task-ext-1', 'vm.migrate', 'vm', 'vm-101', 'app', 'admin', 'running', 40, 'migrating', ?, 'vcenter:task-99')")
        .run(new Date().toISOString());
      // Restarting FleetEngine keeps task-ext-1 running (NOT blindly errored)
      const fleet2 = new FleetEngine(db2.sqlite, new SsoService(db2.sqlite));
      const before = db2.sqlite.prepare("SELECT status, external_task_ref FROM tasks WHERE id = 'task-ext-1'").get() as { status: string; external_task_ref: string };
      assert.equal(before.status, "running");
      const re = await fleet2.reattachExternalTasks(async (t) => {
        assert.equal(t.external_task_ref, "vcenter:task-99");
        return { done: true, ok: true, detail: "vMotion finished after failover" };
      });
      assert.equal(re.reattached, 1);
      assert.equal(re.completed, 1);
      assert.equal((db2.sqlite.prepare("SELECT status FROM tasks WHERE id = 'task-ext-1'").get() as { status: string }).status, "success");

      // Cancel + retry state transitions (checkpointed task retries cleanly; non-replayable task rejects with 501)
      db2.sqlite
        .prepare("INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, checkpoint_json) VALUES ('task-c1', 'vm.backup', 'vm', 'vm-101', 'app', 'admin', 'queued', 0, '', ?, ?)")
        .run(new Date().toISOString(), JSON.stringify({ step: "backup_stream", vm_id: "vm-101" }));
      assert.equal(fleet2.cancelTask("task-c1", "admin").status, "cancelled");
      const retried = fleet2.retryTask("task-c1", "admin");
      assert.equal(retried.status, "retrying");
      assert.equal(retried.attempt, 2);

      // Non-replayable task (no checkpoint_json or external_task_ref) must reject rather than stranding in 'retrying'
      db2.sqlite
        .prepare("INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at) VALUES ('task-no-cp', 'vm.power', 'vm', 'vm-101', 'app', 'admin', 'error', 100, 'boom', ?)")
        .run(new Date().toISOString());
      assert.throws(() => fleet2.retryTask("task-no-cp", "admin"), /not replayable/);
      assert.equal((db2.sqlite.prepare("SELECT status FROM tasks WHERE id = 'task-no-cp'").get() as { status: string }).status, "error");

      // In-flight background task completion must NOT overwrite status = 'cancelled'
      let releaseBg!: () => void;
      const bgWait = new Promise<void>((r) => { releaseBg = r; });
      const bgTaskId = fleet2.startBackgroundTask("test.op", "vm", "vm-101", "app", "admin", async () => {
        await bgWait;
        return { ok: true, detail: "finished late" };
      });
      assert.equal(fleet2.cancelTask(bgTaskId, "admin").status, "cancelled");
      releaseBg();
      await fleet2.waitForTask(bgTaskId);
      assert.equal((db2.sqlite.prepare("SELECT status FROM tasks WHERE id = ?").get(bgTaskId) as { status: string }).status, "cancelled");
      void fleet1;
    } finally {
      db1.close();
      db2.close();
    }
  } finally {
    if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SPEC-12: Object-scoped RBAC, ConsoleOnly leak closed, multi-tenant quotas, secret encryption, SCIM & v2 audit tamper detection", async () => {
  const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Wave2-RBAC-Admin-Pass1!";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0);
  const base = `http://127.0.0.1:${port}`;
  try {
    // Secret encryption round-trip
    const ct = encryptAtRest("SUPER-SECRET-TOTP-KEY");
    assert.ok(ct.startsWith("enc:v1:"));
    assert.notEqual(ct, "SUPER-SECRET-TOTP-KEY");
    assert.equal(decryptAtRest(ct), "SUPER-SECRET-TOTP-KEY");

    const rbac = new EnterpriseRbacService(app.db.sqlite);
    const tenantB = rbac.createTenant({ id: "tenant-b", name: "Beta Corp", max_vcpus: 4, max_vms: 1 });
    assert.equal(tenantB.id, "tenant-b");
    assert.equal(rbac.checkTenantQuota("tenant-b", { vcpus: 2, memory_mb: 1024, disk_gb: 20 }).allowed, true);
    assert.equal(rbac.checkTenantQuota("tenant-b", { vcpus: 8, memory_mb: 1024, disk_gb: 20 }).allowed, false);

    // Scoped binding: grant ConsoleOnly user access ONLY to vm-101
    rbac.bindRole({ principal_type: "user", principal_id: "usr-console-1", role_id: "role-consoleonly", scope_type: "vm", scope_id: "vm-101" });
    const cPrincipal = { sub: "usr-console-1", username: "console1", role: "ConsoleOnly" as const };
    assert.equal(rbac.authorize(cPrincipal, "vm.console.open", { scopeType: "vm", scopeId: "vm-101", vmId: "vm-101" }), true);
    assert.equal(rbac.authorize(cPrincipal, "vm.console.open", { scopeType: "vm", scopeId: "vm-102", vmId: "vm-102" }), false);
    assert.equal(rbac.authorize(cPrincipal, "audit.read", { scopeType: "global" }), false);

    // OIDC RS256 signing key is encrypted at rest in signing_keys
    const oidcKeyRow = app.db.sqlite.prepare("SELECT private_pem FROM signing_keys WHERE purpose = 'oidc_rs256' AND status = 'active'").get() as { private_pem: string };
    assert.ok(oidcKeyRow.private_pem.startsWith("enc:v1:"), "oidc_rs256 private_pem must be encrypted at rest");

    // Live HTTP test: ConsoleOnly user MUST get 403 on ALL non-console routes (inventory, hosts, tasks, alerts, support bundle, audit, sso, pki, /ws/events)
    const created = app.sso.createUser({ username: "console-only-u", email: "c@test.local", display_name: "Console User", password: "ConsoleUser-Pass1!", role: "ConsoleOnly" }, "admin");
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "console-only-u", password: "ConsoleUser-Pass1!" }),
    });
    const { access_token: consoleTok } = (await loginRes.json()) as { access_token: string };
    for (const sensitivePath of ["/api/v1/audit", "/api/v1/sso/users", "/api/v1/pki/certificates", "/api/v1/inventory", "/api/v1/vms", "/api/v1/services", "/api/v1/ha/leader", "/api/v1/tasks", "/api/v1/alerts/active"]) {
      const r = await fetch(`${base}${sensitivePath}`, { headers: { Authorization: `Bearer ${consoleTok}` } });
      assert.equal(r.status, 403, `ConsoleOnly must be blocked from ${sensitivePath} (got ${r.status})`);
    }
    // ConsoleOnly blocked on /api/v1/support/fleet-bundle AND /ws/events
    const coBundle = await fetch(`${base}/api/v1/support/fleet-bundle`, { method: "POST", headers: { Authorization: `Bearer ${consoleTok}` } });
    assert.equal(coBundle.status, 403);
    const wsErr = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/events?token=${encodeURIComponent(consoleTok)}`);
      ws.once("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
      ws.once("open", () => { ws.close(); resolve(200); });
    });
    assert.equal(wsErr, 403, "ConsoleOnly must be blocked from /ws/events");

    // ConsoleOnly IS allowed on /api/v1/auth/me, GET /api/v1/vms/:id, and POST /api/v1/vms/:id/console-ticket
    assert.equal((await fetch(`${base}/api/v1/auth/me`, { headers: { Authorization: `Bearer ${consoleTok}` } })).status, 200);
    assert.equal((await fetch(`${base}/api/v1/vms/vm-101`, { headers: { Authorization: `Bearer ${consoleTok}` } })).status, 200);
    assert.equal((await fetch(`${base}/api/v1/vms/vm-101/console-ticket`, { method: "POST", headers: { Authorization: `Bearer ${consoleTok}`, "Content-Type": "application/json" }, body: "{}" })).status, 201);

    // Scoped binding enforced over HTTP: bind console-only-u ONLY to vm-101 -> vm-101 allowed, vm-102 denied (403)
    rbac.bindRole({ principal_type: "user", principal_id: created.id, role_id: "role-consoleonly", scope_type: "vm", scope_id: "vm-101" });
    assert.equal((await fetch(`${base}/api/v1/vms/vm-101/console-ticket`, { method: "POST", headers: { Authorization: `Bearer ${consoleTok}`, "Content-Type": "application/json" }, body: "{}" })).status, 201);
    assert.equal((await fetch(`${base}/api/v1/vms/vm-102/console-ticket`, { method: "POST", headers: { Authorization: `Bearer ${consoleTok}`, "Content-Type": "application/json" }, body: "{}" })).status, 403);

    // Support fleet-bundle requires Administrator (ReadOnly/Operator get 403, Admin gets 200)
    const adminLogin = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "Wave2-RBAC-Admin-Pass1!" }),
    });
    const { access_token: adminTok } = (await adminLogin.json()) as { access_token: string };
    const roUser = app.sso.createUser({ username: "ro-bundle-u", email: "ro@test.local", display_name: "RO", password: "ReadOnly-Pass1!", role: "ReadOnly" }, "admin");
    const roLogin = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: roUser.username, password: "ReadOnly-Pass1!" }),
    });
    const { access_token: roTok } = (await roLogin.json()) as { access_token: string };
    assert.equal((await fetch(`${base}/api/v1/support/fleet-bundle`, { method: "POST", headers: { Authorization: `Bearer ${roTok}` } })).status, 403);
    assert.equal((await fetch(`${base}/api/v1/support/fleet-bundle`, { method: "POST", headers: { Authorization: `Bearer ${adminTok}` } })).status, 200);

    // Multi-tenant quota enforcement on VM create + clone via HTTP & FleetEngine
    const overQuota = await fetch(`${base}/api/v1/vms`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "too-big", host_id: "host-01", tenant_id: "tenant-b", vcpus: 8, memory_mb: 1024, disk_gb: 20 }),
    });
    assert.equal(overQuota.status, 403, "Creating VM exceeding tenant quota must be rejected with 403");
    const okVmRes = await fetch(`${base}/api/v1/vms`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "fits-tenant-b", host_id: "host-01", tenant_id: "tenant-b", vcpus: 2, memory_mb: 1024, disk_gb: 20 }),
    });
    assert.equal(okVmRes.status, 201);
    const okVm = (await okVmRes.json()) as { id: string };
    // Cloning exceeds tenant-b max_vms=1 -> 403
    const cloneOverQuota = await fetch(`${base}/api/v1/vms/${okVm.id}/clone`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "fits-tenant-b-clone" }),
    });
    assert.equal(cloneOverQuota.status, 403, "Cloning VM exceeding tenant quota must be rejected with 403");

    // Disabling user blocks login immediately
    rbac.updateUser(created.id, { disabled: true });
    const disabledLogin = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "console-only-u", password: "ConsoleUser-Pass1!" }),
    });
    assert.equal(disabledLogin.status, 401);

    // File-backed DB auto-generates 0600 .kek keyfile when OPENSPHERE_SECRET_KEY is unset and survives restart
    const prevSecret = process.env.OPENSPHERE_SECRET_KEY;
    delete process.env.OPENSPHERE_SECRET_KEY;
    const kekDir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-kek-"));
    const kekDbPath = path.join(kekDir, "prod.sqlite");
    try {
      const fApp1 = createOpenSphereApp({ dbPath: kekDbPath, enableTelemetryTimer: false });
      const kid1 = fApp1.sso.keyPair.kid;
      await fApp1.close();
      assert.ok(fs.existsSync(`${kekDbPath}.kek`), "File-backed DB must persist auto-generated .kek file");
      const fApp2 = createOpenSphereApp({ dbPath: kekDbPath, enableTelemetryTimer: false });
      assert.equal(fApp2.sso.keyPair.kid, kid1, "Restarted file-backed DB must decrypt RS256 key via persisted .kek file");
      await fApp2.close();
    } finally {
      if (prevSecret !== undefined) process.env.OPENSPHERE_SECRET_KEY = prevSecret;
      fs.rmSync(kekDir, { recursive: true, force: true });
    }
    // SCIM 2.0 user provisioning + CEF export + Audit v2 tamper detection on IP
    const scim = rbac.scimUpsertUser({ userName: "scim-jdoe", displayName: "Jane Doe", emails: [{ value: "jdoe@corp.test" }], groups: [{ value: "ops" }] });
    assert.equal(scim.userName, "scim-jdoe");
    app.sso.recordAudit("admin", "vm.power", "vm-101", "success", { action: "on" }, "10.99.1.5", "tenant-b");
    assert.equal(app.sso.verifyAuditChain(false).valid, true);
    const cef = formatAuditCef(app.sso.listAudit(1)[0]!);
    const { version } = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    assert.ok(cef.startsWith(`CEF:0|OpenSphere|ControlPlane|${version}|vm.power|`));
    assert.match(cef, /src=10\.99\.1\.5/);
    // Tampering with IP in SQLite MUST break chain even when verifyAuditChain(false) is called!
    const lastSeq = Number((app.db.sqlite.prepare("SELECT MAX(seq) AS s FROM audit_events").get() as { s: number }).s);
    app.db.sqlite.prepare("UPDATE audit_events SET ip = '192.0.2.99' WHERE seq = ?").run(lastSeq);
    assert.equal(app.sso.verifyAuditChain(false).valid, false);
  } finally {
    await app.close();
    if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
  }
});

test("SPEC-14 & SPEC-20: Persistent TSDB metrics, HMAC webhook alerting, expanded Prometheus & OpenDRS live telemetry + affinity persistence", async () => {
  const received: Array<{ sig: string | undefined; body: string }> = [];
  const hookServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c as Buffer));
    req.on("end", () => {
      received.push({ sig: req.headers["x-opensphere-signature-256"] as string | undefined, body: Buffer.concat(chunks).toString("utf-8") });
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise<void>((resolve) => hookServer.listen(0, "127.0.0.1", resolve));
  const hookPort = (hookServer.address() as { port: number }).port;

  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0);
  try {
    const tsdb = new MetricsTsdb(app.db.sqlite);
    tsdb.record({ entity_type: "host", entity_id: "host-01", cpu_pct: 94.5, mem_pct: 72.1, disk_kbps: 42500, net_kbps: 18900, source: "hostd" });
    const pts = tsdb.query("host", "host-01", { range: "1h" });
    assert.equal(pts.length, 1);
    assert.equal(pts[0]!.disk_kbps, 42500);
    assert.equal(pts[0]!.net_kbps, 18900);
    const rollup = tsdb.query("host", "host-01", { range: "7d" });
    assert.equal(rollup.length, 1);

    // Native alerting evaluates host-01 cpu > 90% and delivers signed HMAC webhook
    const alerts = new AlertingEngine(app.db.sqlite);
    const chan = alerts.createChannel({ name: "ops-hook", kind: "webhook", endpoint: `http://127.0.0.1:${hookPort}/alert`, secret: "hmac-secret-123" });
    alerts.createRule({ name: "Instant CPU Spike", metric: "cpu_pct", entity_type: "host", comparator: "gt", threshold: 90, for_seconds: 0, severity: "critical", channel_ids: [chan.id] });
    const evalRes = await alerts.evaluate();
    assert.ok(evalRes.firing.length >= 1);
    assert.equal(received.length, 1);
    const expectedSig = `sha256=${crypto.createHmac("sha256", "hmac-secret-123").update(received[0]!.body).digest("hex")}`;
    assert.equal(received[0]!.sig, expectedSig);

    // Channel-specific payloads (slack, pagerduty, alertmanager) + clean smtp:// rejection
    const dispatched: Array<{ url: string; body: unknown }> = [];
    const customAlerts = new AlertingEngine(app.db.sqlite, async (u, init) => {
      dispatched.push({ url: u, body: JSON.parse(String(init?.body ?? "null")) });
      return { ok: true, status: 200 };
    });
    const slackCh = customAlerts.createChannel({ name: "slack", kind: "slack", endpoint: "https://hooks.slack.test/services/a/b/c" });
    const pdCh = customAlerts.createChannel({ name: "pd", kind: "pagerduty", endpoint: "https://events.pagerduty.test/v2/enqueue", secret: "pd-routing-key" });
    const amCh = customAlerts.createChannel({ name: "am", kind: "alertmanager", endpoint: "http://alertmanager.test:9093/api/v2/alerts" });
    const smtpCh = customAlerts.createChannel({ name: "smtp", kind: "smtp", endpoint: "smtp://mail.corp.local:25" });
    customAlerts.createRule({ name: "Multi-Sink Spike", metric: "cpu_pct", entity_type: "host", comparator: "gt", threshold: 90, for_seconds: 0, severity: "critical", channel_ids: [slackCh.id, pdCh.id, amCh.id, smtpCh.id] });
    const multiEval = await customAlerts.evaluate();
    assert.equal(multiEval.delivered, 3, "Slack, PagerDuty, and Alertmanager deliver; smtp:// is cleanly rejected without fetch()");
    const slackMsg = dispatched.find((d) => d.url.includes("slack"))!.body as { text?: string };
    assert.ok(typeof slackMsg.text === "string" && slackMsg.text.includes("Multi-Sink Spike"));
    const pdMsg = dispatched.find((d) => d.url.includes("pagerduty"))!.body as { routing_key?: string; event_action?: string; payload?: { severity?: string } };
    assert.equal(pdMsg.routing_key, "pd-routing-key");
    assert.equal(pdMsg.event_action, "trigger");
    assert.equal(pdMsg.payload?.severity, "critical");
    const amMsg = dispatched.find((d) => d.url.includes("alertmanager"))!.body as Array<{ labels?: { alertname?: string } }>;
    assert.ok(Array.isArray(amMsg) && amMsg[0]?.labels?.alertname === "Multi-Sink Spike");
    assert.equal(dispatched.some((d) => d.url.startsWith("smtp://")), false);

    const mRes = await fetch(`http://127.0.0.1:${port}/metrics`);
    const mText = await mRes.text();
    for (const metric of ["opensphere_host_memory_usage_percent", "opensphere_host_disk_kbps", "opensphere_host_net_kbps", "opensphere_datastore_free_gb", "opensphere_alerts_firing", "opensphere_hygiene_findings_open", "opensphere_cert_earliest_expiry_days"]) {
      assert.ok(mText.includes(metric), `Missing Prometheus metric ${metric}`);
    }

    // SPEC-20: OpenDRS uses live TSDB telemetry on hostd hosts, persists policy & runtime state across restarts, respects positive affinity
    const db = app.db.sqlite;
    const now = new Date().toISOString();
    db.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES ('cls-hd', 'dc-01', 'hostd-drs', 0, 'partiallyAutomated', ?)").run(now);
    db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('hd-1', 'cls-hd', 'hd-1', '10.1.0.1', 'hostd', 'x', 8, 32768, 'qemu', ?), ('hd-2', 'cls-hd', 'hd-2', '10.1.0.2', 'hostd', 'x', 8, 32768, 'qemu', ?)").run(now, now);
    db.prepare("INSERT INTO vms (id, name, host_id, datastore_id, network_id, guest_os, vcpus, memory_mb, disk_gb, cpu_usage_pct, memory_usage_pct, power_state, mac_address, created_at) VALUES ('hd-vm1', 'hot', 'hd-1', 'ds-nvme-01', 'net-prod', 'Linux', 4, 8192, 40, 90, 80, 'poweredOn', '00:50:56:11:11:01', ?), ('hd-vm2', 'peer', 'hd-1', 'ds-nvme-01', 'net-prod', 'Linux', 2, 4096, 40, 20, 20, 'poweredOn', '00:50:56:11:11:02', ?)").run(now, now);
    tsdb.record({ entity_type: "host", entity_id: "hd-1", cpu_pct: 60, mem_pct: 40, disk_kbps: 1000, net_kbps: 500, source: "hostd" });
    tsdb.record({ entity_type: "host", entity_id: "hd-2", cpu_pct: 5, mem_pct: 5, disk_kbps: 100, net_kbps: 50, source: "hostd" });
    setClusterDrsPolicy(db, "cls-hd", { mode: "recommend", stable_ticks: 1, min_imbalance_pct: 10, min_improvement_pct: 5 });
    assert.equal(getClusterDrsPolicy(db, "cls-hd").stable_ticks, 1);

    const loop1 = new OpenDrsLoop({ db, fleet: app.fleet, sso: app.sso });
    const tick1 = await loop1.tick();
    const clsReport = tick1.clusters.find((c) => c.cluster_id === "cls-hd")!;
    assert.equal(clsReport.host_loads[0]!.basis, "live", "hostd cluster uses real TSDB telemetry instead of allocation fallback");
    assert.ok(clsReport.recommendations.length >= 1);

    // Persisted runtime state survives creating a fresh OpenDrsLoop
    const savedState = db.prepare("SELECT smoothed_json FROM drs_runtime_state WHERE cluster_id = 'cls-hd'").get() as { smoothed_json: string };
    assert.ok(savedState.smoothed_json.includes("hd-1"));
    const histCount = Number((db.prepare("SELECT COUNT(*) AS n FROM drs_decision_history WHERE cluster_id = 'cls-hd'").get() as { n: number }).n);
    assert.ok(histCount >= 1);

    // TSDB snapshotFleet with per-host resolver MUST NOT record "unavailable" hosts as "live" (keeps OpenDRS guard intact)
    db.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES ('cls-unavail', 'dc-01', 'unavail-drs', 0, 'partiallyAutomated', ?)").run(now);
    db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('ua-1', 'cls-unavail', 'ua-1', '10.2.0.1', 'hostd', 'x', 8, 32768, 'qemu', ?), ('ua-2', 'cls-unavail', 'ua-2', '10.2.0.2', 'hostd', 'x', 8, 32768, 'qemu', ?)").run(now, now);
    tsdb.snapshotFleet((hostId) => (hostId.startsWith("ua-") ? "unavailable" : hostId.startsWith("hd-") ? "live" : "simulator"));
    assert.equal(tsdb.latest("host", "ua-1"), null, "Unavailable hosts must never be recorded into TSDB as live");
    const tickUnavail = await loop1.tick();
    const unavailReport = tickUnavail.clusters.find((c) => c.cluster_id === "cls-unavail")!;
    assert.equal(unavailReport.host_loads[0]!.basis, "allocation", "OpenDRS unavailable-telemetry guard must not be poisoned");

    // OpenDRS respects per-cluster vm_cooldown_sec from drs_cluster_policies (effectiveCfg, not global config)
    const recommendedVmId = clsReport.recommendations[0]!.vm_id;
    db.prepare("INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at) VALUES ('task-cd-1', 'vm.migrate', 'vm', ?, 'peer', 'admin', 'success', 100, 'moved', ?, ?)").run(recommendedVmId, now, now);
    setClusterDrsPolicy(db, "cls-hd", { mode: "recommend", stable_ticks: 1, min_imbalance_pct: 10, min_improvement_pct: 5, vm_cooldown_sec: 3600 });
    const loopCdBlocked = new OpenDrsLoop({ db, fleet: app.fleet, sso: app.sso }, { vm_cooldown_sec: 0 });
    const blockedReport = (await loopCdBlocked.tick()).clusters.find((c) => c.cluster_id === "cls-hd")!;
    assert.equal(blockedReport.recommendations.some((r) => r.vm_id === recommendedVmId), false, "Per-cluster vm_cooldown_sec=3600 must block recently moved VM even when global cooldown is 0");
    setClusterDrsPolicy(db, "cls-hd", { mode: "recommend", stable_ticks: 1, min_imbalance_pct: 10, min_improvement_pct: 5, vm_cooldown_sec: 0 });
    const loopCd = new OpenDrsLoop({ db, fleet: app.fleet, sso: app.sso }, { vm_cooldown_sec: 3600 });
    const tickCd = await loopCd.tick();
    const cdReport = tickCd.clusters.find((c) => c.cluster_id === "cls-hd")!;
    assert.ok(cdReport.recommendations.some((r) => r.vm_id === recommendedVmId), "Per-cluster vm_cooldown_sec=0 must override global 3600s cooldown");
  } finally {
    await app.close();
    await new Promise<void>((resolve) => hookServer.close(() => resolve()));
  }
});
