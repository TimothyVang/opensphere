import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { WebSocket } from "ws";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { generateTotpCode } from "../apps/server/src/sso/crypto.js";
import { EnterpriseRbacService } from "../apps/server/src/sso/rbac.js";

const control = "/api/v1/fleet-operator/control";
const password = "OpenSphere!2026";
const resume = { action: "resume", confirm_password: password };
const mcp = (name: string, args: Record<string, unknown>) => ({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } });

type Json = Record<string, unknown>;
async function setup(t: TestContext) {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, sampleExercise: { vm_id: "vm-102", baseline: "baseline" } });
  t.after(() => app.close());
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const send = (path: string, token = "", body?: unknown) => fetch(`${base}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { accept: "application/json", "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  async function request<T = Json>(path: string, token = "", body?: unknown, status = 200): Promise<T> {
    const response = await send(path, token, body);
    const text = await response.text();
    assert.equal(response.status, status, text);
    return JSON.parse(text) as T;
  }
  const login = async (username: string, password: string) => (await request<{ access_token: string }>("/api/v1/auth/login", "", { username, password })).access_token;
  const admin = await login("admin", "OpenSphere!2026");
  const operator = await login("operator", "Operator!2026");
  const sql = app.db.sqlite;
  const bind = () => new EnterpriseRbacService(sql).bindRole({ principal_type: "user", principal_id: "operator", role_id: "Operator", scope_type: "vm", scope_id: "vm-101" });
  return { app, base, send, request, login, admin, operator, sql, bind };
}

test("a demoted, disabled or deleted Administrator cannot reuse a web session for fleet control", async (t) => {
  const { login, admin, request, sql } = await setup(t);
  await request(control, admin, { action: "pause" });
  sql.exec("UPDATE users SET role = 'Operator' WHERE id = 'usr-admin'");
  await request(control, admin, { action: "resume" }, 401);
  sql.exec("UPDATE users SET role = 'Administrator' WHERE id = 'usr-admin'");
  await request(control, admin, { action: "resume" }, 401);
  const second = await login("admin", "OpenSphere!2026");
  sql.exec("UPDATE users SET disabled = 1 WHERE id = 'usr-admin'");
  await request(control, second, { action: "resume" }, 401);
  sql.exec("UPDATE users SET disabled = 0 WHERE id = 'usr-admin'");
  await request(control, second, { action: "resume" }, 401);
  const third = await login("admin", "OpenSphere!2026");
  await request(control, third, resume);
  sql.exec("DELETE FROM users WHERE id = 'usr-admin'");
  await request(control, third, { action: "pause" }, 401);
});

test("starting agent work and creating accounts need the administrator's password, not just their session", async (t) => {
  const { app, login, admin, request, sql } = await setup(t);
  await request(control, admin, { action: "pause" });
  const paused = async () => (await request<{ paused: boolean }>("/api/v1/fleet-operator", admin)).paused;
  const code = async (path: string, token: string, body: unknown, status = 403) => (await request<{ code: string }>(path, token, body, status)).code;

  assert.equal(await code(control, admin, { action: "resume" }), "confirmation_required");
  assert.equal(await code(control, admin, { action: "resume", confirm_password: [password] }), "confirmation_required");
  assert.equal(await code(control, admin, { action: "resume", confirm_password: "guess-4711" }), "invalid_credentials");
  for (const action of ["approve", "release", "resolve"]) assert.equal(await code(control, admin, { action, mission_id: "m", vm_id: "vm-101" }), "confirmation_required");
  assert.equal(await paused(), true);

  const users = "/api/v1/sso/users";
  const account = { username: "minted", email: "minted@example.test", display_name: "Minted", password: "Minted!2026", role: "Administrator" };
  assert.equal(await code(users, admin, account), "confirmation_required");
  const apiToken = app.sso.createApiToken("usr-admin", "automation", "Administrator", "admin").token;
  assert.equal(await code(users, apiToken, { ...account, confirm_password: password }), "interactive_session_required");
  assert.equal(sql.prepare("SELECT count(*) n FROM users WHERE username = 'minted'").get()!.n, 0);
  await request(users, admin, { ...account, confirm_password: password }, 201);
  await login("minted", "Minted!2026");

  // an enrolled authenticator is required as well
  const { secret } = app.sso.beginTotpEnrollment("usr-admin");
  assert.ok(app.sso.confirmTotpEnrollment("usr-admin", generateTotpCode(secret), "127.0.0.1"));
  assert.equal(await code(control, admin, resume), "mfa_required");
  const valid = generateTotpCode(secret);
  const wrong = valid === "000000" ? "111111" : "000000";
  assert.equal(await code(control, admin, { ...resume, confirm_totp_code: wrong }), "invalid_mfa");
  assert.equal(await paused(), true);
  await request(control, admin, { ...resume, confirm_totp_code: generateTotpCode(secret) });
  assert.equal(await paused(), false);

  const audit = JSON.stringify(sql.prepare("SELECT * FROM audit_events").all());
  assert.match(audit, /auth\.confirm/);
  for (const typed of [password, "guess-4711"]) assert.ok(!audit.includes(typed), "a typed password must not reach the audit log");
});

test("repeated wrong passwords lock confirmation and sign-in together, for that account only", async (t) => {
  const { admin, login, request } = await setup(t);
  await request(control, admin, { action: "pause" });
  const guess = { action: "resume", confirm_password: "wrong" };
  const signIn = { username: "admin", password: "wrong" };
  // success clears the count
  for (let i = 0; i < 9; i++) await request(control, admin, guess, 403);
  await request(control, admin, resume);
  for (let i = 0; i < 5; i++) await request(control, admin, guess, 403);
  for (let i = 0; i < 5; i++) await request("/api/v1/auth/login", "", signIn, 401);
  assert.equal((await request<{ code: string }>(control, admin, resume, 429)).code, "too_many_attempts");
  await request("/api/v1/auth/login", "", { username: "ADMIN", password: "wrong" }, 401);
  await request("/api/v1/auth/login", "", { username: "admin", password }, 429);
  await request(control, admin, { action: "pause" });
  await login("operator", "Operator!2026");
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() + 15 * 60_000 + 1000 });
  await login("admin", password);
});

test("Operator guest history, audits, task results and events include only scoped metadata", { timeout: 5000 }, async (t) => {
  const { app, base, request, admin, operator, bind, sql } = await setup(t);
  bind();
  const secret = "guest-only-payload";
  const start = (vm: string) => request<{ exec: { id: string; stdout: string } }>(`/api/v1/vms/${vm}/guest/exec`, admin, { argv: ["echo", secret] });
  const run = await start("vm-101");
  const hidden = await start("vm-103");
  assert.match(run.exec.stdout, /guest-only-payload/);
  const assertRedacted = (data: unknown) => assert.doesNotMatch(JSON.stringify(data), /guest-only-payload|"(?:argv|stdout|stderr)"/);
  const one = await request(`/api/v1/guest-exec/${run.exec.id}`, operator);
  assert.equal(one.id, run.exec.id);
  assert.equal(one.status, "exited");
  assertRedacted(one);
  assertRedacted(await request("/api/v1/vms/vm-101/guest/exec", operator));
  await request("/api/v1/vms/vm-103/guest/exec", operator, undefined, 403);
  await request(`/api/v1/guest-exec/${hidden.exec.id}`, operator, undefined, 404);
  const history = await request<{ result: { structuredContent: { items: Json[] } } }>("/mcp", operator, mcp("opensphere_guest_exec_status", {}));
  assert.deepEqual(history.result.structuredContent.items.map((item) => item.id), [run.exec.id]);
  assertRedacted(history);

  const socket = new WebSocket(`${base.replace("http:", "ws:")}/ws/events?token=${operator}`);
  t.after(() => socket.terminate());
  const events = Promise.withResolvers<Json>();
  const ready = Promise.withResolvers<void>();
  socket.once("error", ready.reject);
  const eventTargets: unknown[] = [];
  socket.on("message", (message) => {
    const event = JSON.parse(String(message)) as { type: string; task?: Json; vm?: Json };
    if (event.type === "connected") ready.resolve();
    if (event.type === "vm.changed") eventTargets.push(event.vm?.id);
    if (event.type === "task.updated") {
      eventTargets.push(event.task?.target_id);
      if (event.task?.status === "success" && event.task.target_id === "vm-101") events.resolve(event.task);
    }
  });
  await ready.promise;
  // Use the real task manager for the asynchronous result envelope used by live guest agents.
  const enqueue = (vm: string) => app.fleet.startBackgroundTask("guest.exec", "vm", vm, vm, "admin", async () => ({
    ok: true, detail: secret, data: { exec: { argv: ["echo", secret], stdout: secret, stderr: secret } },
  }));
  const hiddenTaskId = enqueue("vm-103");
  await app.fleet.waitForTask(hiddenTaskId);
  const visibleTaskId = enqueue("vm-101");
  await app.fleet.waitForTask(visibleTaskId);
  const taskRoute = `/api/v1/tasks/${visibleTaskId}`;
  assert.match(JSON.stringify(await request(taskRoute, admin)), /guest-only-payload/);
  assertRedacted(await request(taskRoute, operator));
  await request(`/api/v1/tasks/${hiddenTaskId}`, operator, undefined, 404);
  const deletedBy = async (actor: string) => {
    const id = app.fleet.startBackgroundTask("vm.delete", "vm", "vm-gone", "gone", actor, async () => ({ ok: true, detail: "deleted" }));
    await app.fleet.waitForTask(id);
    return id;
  };
  await request(`/api/v1/tasks/${await deletedBy("operator")}`, operator);
  await request(`/api/v1/tasks/${await deletedBy("agent:operator")}`, operator);
  await request(`/api/v1/tasks/${await deletedBy("admin")}`, operator, undefined, 404);
  const taskList = await request<{ items: Json[] }>("/api/v1/tasks", operator);
  assert.deepEqual(taskList.items.filter((item) => item.action === "guest.exec").map((item) => item.id), [visibleTaskId]);
  assertRedacted(taskList);
  assertRedacted(await request("/mcp", operator, mcp("opensphere_task_status", { task_id: visibleTaskId })));
  const taskEvent = await events.promise;
  assert.equal(taskEvent.id, visibleTaskId);
  assertRedacted(taskEvent);
  assert.ok(!eventTargets.includes("vm-103"));

  const auditRoute = "/api/v1/audit?action=guest.exec";
  const freshAudit = await request<{ items: Json[] }>(auditRoute, admin);
  assertRedacted(freshAudit.items);
  // A row written by a version that kept raw guest details must be safe to read too.
  sql.prepare("UPDATE audit_events SET metadata = ? WHERE json_extract(metadata, '$.exec_id') = ?")
    .run(JSON.stringify({ exec_id: run.exec.id, argv: [secret], stdout: secret, stderr: secret }), run.exec.id);
  const scopedAudit = await request<{ items: Json[] }>(auditRoute, operator);
  assert.deepEqual(scopedAudit.items.map((item) => item.resource), ["vm-101", "vm-101"]);
  assertRedacted(scopedAudit.items);
});

test("A2A artifacts and task history require the creating role even for the same owner", async (t) => {
  const { app, admin, request, sql } = await setup(t);
  const lower = app.sso.createApiToken("usr-admin", "read-only client", "ReadOnly", "admin").token;
  const namespace = "/a2a/rest";
  const message = { message: { messageId: randomUUID(), role: "ROLE_USER", parts: [{ text: 'opensphere_list_vms {"limit":1}' }] } };
  const { task } = await request<{ task: { id: string; artifacts: unknown[] } }>(`${namespace}/message:send`, admin, message);
  assert.ok(task.artifacts.length);
  const route = `${namespace}/tasks/${task.id}`;
  const full = await request<{ history: unknown[]; artifacts: unknown[] }>(`${route}?historyLength=5`, admin);
  assert.ok(full.history.length);
  assert.ok(full.artifacts.length);
  await request(route, lower, undefined, 404);
  await request(`${route}?historyLength=5`, lower, undefined, 404);
  await request(`${route}:subscribe`, lower, undefined, 404);
  const list = await request<{ tasks: Json[] }>(`${namespace}/tasks?includeArtifacts=true`, lower);
  assert.deepEqual(list.tasks, []);
  const own = await request<{ task: { id: string } }>(`${namespace}/message:send`, lower, { message: { ...message.message, messageId: randomUUID() } });
  await request(`${namespace}/tasks/${own.task.id}`, lower);
  sql.prepare("UPDATE a2a_tasks SET owner_role = NULL WHERE id = ?").run(own.task.id);
  await request(`${namespace}/tasks/${own.task.id}`, lower, undefined, 404);
  await request(`${namespace}/tasks/${own.task.id}`, admin);
});

test("Operator inventory and all console ticket routes enforce the same VM scope and tenant", async (t) => {
  const { request, sql, operator, bind } = await setup(t);
  const inventory = () => request<{ vms: Array<{ id: string; power_state: string }>; summary: { vms_total: number; vms_powered_on: number }; sample_exercise?: Json }>("/api/v1/inventory", operator);
  const consoleTicket = (vm: string, status: number) => request(`/api/v1/vms/${vm}/console-ticket?prefetch=1`, operator, {}, status);
  const mcpTicket = (vm: string) => request<{ result: { isError?: boolean; structuredContent?: { ticket?: string } } }>("/mcp", operator, mcp("opensphere_acquire_console_ticket", { vm_id: vm }));
  const before = await inventory();
  assert.ok(before.vms.length > 1);
  assert.equal(before.sample_exercise?.vm_id, "vm-102");
  await consoleTicket("vm-102", 201);
  new EnterpriseRbacService(sql).createTenant({ id: "another-tenant", name: "Another tenant" });
  sql.exec("UPDATE vms SET tenant_id = 'another-tenant' WHERE id = 'vm-102'");
  assert.ok(!(await inventory()).vms.some((item) => item.id === "vm-102"));
  await consoleTicket("vm-102", 403);
  assert.equal((await mcpTicket("vm-102")).result.isError, true);
  bind();
  const scoped = await inventory();
  assert.deepEqual(scoped.vms.map((item) => item.id), ["vm-101"]);
  assert.equal(scoped.summary.vms_total, 1);
  assert.equal(scoped.summary.vms_powered_on, Number(scoped.vms[0]?.power_state === "poweredOn"));
  assert.equal(scoped.sample_exercise, undefined);
  const vms = await request<{ items: Json[] }>("/api/v1/vms", operator);
  assert.deepEqual(vms.items.map((item) => item.id), ["vm-101"]);
  await request("/api/v1/vms/vm-103", operator, undefined, 403);
  await request("/api/v1/vms/vm-103/vmrc-link", operator, undefined, 403);
  await consoleTicket("vm-103", 403);
  assert.equal((await mcpTicket("vm-103")).result.isError, true);
  await consoleTicket("vm-101", 201);
  assert.ok((await mcpTicket("vm-101")).result.structuredContent?.ticket);
});
