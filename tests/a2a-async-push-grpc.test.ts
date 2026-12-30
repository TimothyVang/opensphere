/**
 * Live-hypervisor task lifecycle (driver work keeps tasks WORKING until it really finishes), A2A push
 * notifications with SSRF protection, and the A2A gRPC binding via the official @a2a-js/sdk client.
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { HypervisorDriverRegistry, type HypervisorAdapter, type DriverExecutionResult } from "../apps/server/src/drivers/index.js";
import { isPublicAddress, validatePushUrl } from "../apps/server/src/a2a/a2a-push.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { ClientFactory } from "@a2a-js/sdk/client";
import { GrpcTransportFactory } from "@a2a-js/sdk/client/grpc";
import { Role, TaskState } from "@a2a-js/sdk";

type Json = Record<string, any>;

/** kvm-ssh adapter whose powerVm results are released (or failed) by the test. */
function controllableDriver() {
  const waiting: Array<{ resolve: (r: DriverExecutionResult) => void }> = [];
  let failNext = false;
  const result = (ok: boolean): DriverExecutionResult => ({
    ok,
    driver: "kvm-ssh",
    operation: "vm.power",
    live_executed: true,
    dry_run: false,
    commands: [{ cmd: "virsh", args: ["start", "vm"] }],
    detail: ok ? "virsh start succeeded" : "virsh: domain is already active",
  });
  const base = new HypervisorDriverRegistry().get("kvm-ssh");
  const adapter = Object.create(base) as HypervisorAdapter;
  Object.defineProperty(adapter, "kind", { value: "kvm-ssh" });
  (adapter as { powerVm: HypervisorAdapter["powerVm"] }).powerVm = () =>
    new Promise<DriverExecutionResult>((resolve) => {
      const ok = !failNext;
      failNext = false;
      waiting.push({ resolve: () => resolve(result(ok)) } as never);
      waiting[waiting.length - 1].resolve = () => resolve(result(ok));
    });
  const registry = new HypervisorDriverRegistry();
  registry.register(adapter);
  return {
    registry,
    pending: () => waiting.length,
    releaseAll: () => waiting.splice(0).forEach((w) => w.resolve(undefined as never)),
    failNextCall: () => {
      failNext = true;
    },
  };
}

async function startApp(extra: Record<string, unknown> = {}) {
  const driver = controllableDriver();
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: driver.registry, ...extra });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = async (username: string, password: string) =>
    ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, password }) })).json()) as Json)
      .access_token as string;
  return { app, base, driver, admin: await login("admin", "OpenSphere!2026"), operator: await login("operator", "Operator!2026") };
}

const waitFor = async (pred: () => boolean | Promise<boolean>, ms = 3000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await pred()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error("timed out waiting for condition");
};

const rpc = (base: string, token: string, path = "/a2a") => async (method: string, params: unknown, headers: Record<string, string> = { "A2A-Version": "1.0" }) =>
  (await (
    await fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}`, ...headers },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    })
  ).json()) as Json;

const msg = (data: Json, extra: Json = {}) => ({ message: { messageId: crypto.randomUUID(), role: "ROLE_USER", parts: [{ data }], ...extra } });

test("Live driver work: tasks stay running until the hypervisor answers; MCP waits and reports failures", async () => {
  const { app, base, driver, admin } = await startApp();
  const mcp = rpc(base, admin, "/mcp");
  try {
    // MCP: power on a VM on the kvm-ssh host; the call returns only after the driver finishes.
    const call = mcp("tools/call", { name: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "on" } }, {});
    await waitFor(() => driver.pending() === 1);
    const tasks = (await (await fetch(`${base}/api/v1/tasks`, { headers: { authorization: `Bearer ${admin}` } })).json()) as Json;
    const running = (tasks.items ?? tasks).find((t: Json) => t.action === "vm.power.on");
    assert.equal(running.status, "running", "the engine no longer reports success before the driver ran");
    driver.releaseAll();
    const done = (await call).result;
    assert.equal(done.isError, undefined);
    assert.equal(done.structuredContent.driver_tasks[0].status, "success");

    // A failing driver turns the MCP call into a tool error.
    driver.failNextCall();
    const failing = mcp("tools/call", { name: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "reset" } }, {});
    await waitFor(() => driver.pending() === 1);
    driver.releaseAll();
    const failed = (await failing).result;
    assert.equal(failed.isError, true);
    assert.match(failed.content[0].text, /Hypervisor operation failed: vm\.power\.reset/);
  } finally {
    driver.releaseAll();
    await app.close();
  }
});

test("A2A: returnImmediately keeps the task WORKING; blocking waits; working tasks are not cancelable; streams follow to completion", async () => {
  const { app, base, driver, admin } = await startApp();
  const a2a = rpc(base, admin);
  try {
    const immediate = await a2a("SendMessage", { ...msg({ skill: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "on" }, confirm: true }), configuration: { returnImmediately: true } });
    const working = immediate.result.task;
    assert.equal(working.status.state, "TASK_STATE_WORKING");
    assert.equal((await a2a("CancelTask", { id: working.id })).error.code, -32002, "a running hypervisor operation cannot be interrupted");
    assert.equal((await a2a("GetTask", { id: working.id })).result.status.state, "TASK_STATE_WORKING");
    driver.releaseAll();
    await waitFor(async () => (await a2a("GetTask", { id: working.id })).result.status.state === "TASK_STATE_COMPLETED");
    const finished = (await a2a("GetTask", { id: working.id })).result;
    assert.equal(finished.artifacts.at(-1).parts[0].data.driver_tasks[0].status, "success");

    // Blocking (default): the response is the final state.
    const blocking = a2a("SendMessage", msg({ skill: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "reset" }, confirm: true }));
    await waitFor(() => driver.pending() === 1);
    driver.releaseAll();
    assert.equal((await blocking).result.task.status.state, "TASK_STATE_COMPLETED");

    // Streaming: task snapshot, WORKING, then the artifact and COMPLETED after the driver answers.
    const streamRes = fetch(`${base}/a2a`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${admin}`, "A2A-Version": "1.0" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "SendStreamingMessage", params: msg({ skill: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "reset" }, confirm: true }) }),
    });
    await waitFor(() => driver.pending() === 1);
    driver.releaseAll();
    const events = (await (await streamRes).text()).split("\n\n").filter(Boolean).map((e) => JSON.parse(e.replace(/^data: /, "")).result as Json);
    const kinds = events.map((e) => Object.keys(e)[0]);
    assert.deepEqual(kinds, ["task", "statusUpdate", "artifactUpdate", "statusUpdate"]);
    assert.equal(events[1].statusUpdate.status.state, "TASK_STATE_WORKING");
    assert.equal(events[3].statusUpdate.status.state, "TASK_STATE_COMPLETED");
  } finally {
    driver.releaseAll();
    await app.close();
  }
});

test("A2A push notifications: SSRF guard, CRUD in 1.0 and 0.3, webhook delivery with auth headers", async () => {
  const received: Array<{ headers: http.IncomingHttpHeaders; body: Json }> = [];
  const hook = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      received.push({ headers: req.headers, body: JSON.parse(raw) });
      res.writeHead(200).end();
    });
  });
  await new Promise<void>((r) => hook.listen(0, "127.0.0.1", r));
  const hookPort = (hook.address() as AddressInfo).port;
  const hookUrl = `http://127.0.0.1:${hookPort}/hook`;
  const savedAllow = process.env.OPENSPHERE_A2A_PUSH_ALLOW_HOSTS;
  const { app, base, driver, admin, operator } = await startApp();
  const a2a = rpc(base, admin);
  try {
    // SSRF guard (unit level): public-only addresses, https-only, no credentials in URLs.
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"]) assert.equal(isPublicAddress(ip), false, ip);
    for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]) assert.equal(isPublicAddress(ip), true, ip);
    assert.throws(() => validatePushUrl("http://example.com/x"), /https/);
    assert.throws(() => validatePushUrl("https://169.254.169.254/latest/meta-data"), /non-public/);
    assert.throws(() => validatePushUrl("https://localhost/x"), /non-public/);
    assert.throws(() => validatePushUrl("https://user:pw@example.com/x"), /credentials/);
    assert.doesNotThrow(() => validatePushUrl("https://hooks.example.com/a2a"));

    const pending = (await a2a("SendMessage", msg({ skill: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "on" } }))).result.task;
    assert.equal((await a2a("CreateTaskPushNotificationConfig", { taskId: pending.id, url: hookUrl })).error.code, -32602, "private webhook refused unless allowlisted");

    process.env.OPENSPHERE_A2A_PUSH_ALLOW_HOSTS = `127.0.0.1:${hookPort}`;
    const created = (await a2a("CreateTaskPushNotificationConfig", { taskId: pending.id, url: hookUrl, token: "tok-1", authentication: { scheme: "Bearer", credentials: "hook-secret" } })).result;
    assert.ok(created.id && created.url === hookUrl);
    const got = (await a2a("GetTaskPushNotificationConfig", { taskId: pending.id, id: created.id })).result;
    assert.equal(got.authentication.credentials, "********", "stored credentials are redacted on read");
    assert.equal((await a2a("ListTaskPushNotificationConfigs", { taskId: pending.id })).result.configs.length, 1);
    assert.equal((await rpc(base, operator)("GetTaskPushNotificationConfig", { taskId: pending.id, id: created.id })).error.code, -32001, "other principals cannot see configs");

    // Confirm -> WORKING (driver pending) -> COMPLETED; each transition is POSTed.
    const confirmed = a2a("SendMessage", { ...msg({ confirm: true }, { taskId: pending.id }), configuration: { returnImmediately: true } });
    assert.equal((await confirmed).result.task.status.state, "TASK_STATE_WORKING");
    await waitFor(() => driver.pending() === 1);
    driver.releaseAll();
    await waitFor(() => received.some((r) => r.body.statusUpdate?.status.state === "TASK_STATE_COMPLETED"));
    await app.a2a.drain();
    const states = received.filter((r) => r.body.statusUpdate).map((r) => r.body.statusUpdate.status.state);
    assert.deepEqual(states, ["TASK_STATE_WORKING", "TASK_STATE_COMPLETED"]);
    assert.ok(received.some((r) => r.body.artifactUpdate), "artifact delivered");
    const first = received[0];
    assert.equal(first.headers.authorization, "Bearer hook-secret");
    assert.equal(first.headers["x-a2a-notification-token"], "tok-1");
    assert.match(String(first.headers["content-type"]), /application\/a2a\+json/);
    assert.equal((await a2a("ListTaskPushNotificationConfigs", { taskId: pending.id })).result.configs.length, 0, "configs end with the task");

    // 0.3 JSON-RPC: nested config, Task payload with kind.
    received.length = 0;
    const legacyTask = (await rpc(base, admin)("message/send", { message: { kind: "message", messageId: "l", role: "user", parts: [{ kind: "data", data: { skill: "opensphere_prune_backups", arguments: {} } }] } }, {})).result;
    const set = (await rpc(base, admin)("tasks/pushNotificationConfig/set", { taskId: legacyTask.id, pushNotificationConfig: { url: hookUrl, authentication: { schemes: ["Bearer"], credentials: "legacy" } } }, {})).result;
    assert.ok(set.pushNotificationConfig.id && set.taskId === legacyTask.id);
    await rpc(base, admin)("message/send", { message: { kind: "message", messageId: "l2", role: "user", taskId: legacyTask.id, parts: [{ kind: "text", text: "cancel" }] } }, {});
    await app.a2a.drain();
    assert.equal(received.at(-1)!.body.kind, "task");
    assert.equal(received.at(-1)!.body.status.state, "canceled");
    assert.equal(received.at(-1)!.headers.authorization, "Bearer legacy");
  } finally {
    if (savedAllow === undefined) delete process.env.OPENSPHERE_A2A_PUSH_ALLOW_HOSTS;
    else process.env.OPENSPHERE_A2A_PUSH_ALLOW_HOSTS = savedAllow;
    driver.releaseAll();
    await app.close();
    hook.closeAllConnections();
    await new Promise<void>((r) => hook.close(() => r()));
  }
});

test("A2A gRPC binding: official @a2a-js/sdk gRPC client end to end, with auth enforced", async () => {
  const { app, base, driver, admin } = await startApp({ grpcPort: 0 });
  try {
    const target = app.getGrpcTarget()!;
    assert.match(target, /^127\.0\.0\.1:\d+$/);
    const card = (await (await fetch(`${base}/.well-known/agent-card.json`)).json()) as Json;
    const grpcIface = card.supportedInterfaces.find((i: Json) => i.protocolBinding === "GRPC");
    assert.deepEqual(grpcIface, { url: target, protocolBinding: "GRPC", protocolVersion: "1.0" });
    card.supportedInterfaces = [grpcIface];
    const client = await new ClientFactory({ transports: [new GrpcTransportFactory()] }).createFromAgentCard(card as never);
    const auth = { serviceParameters: { authorization: `Bearer ${admin}` } };
    const userText = (text: string, taskId = "", returnImmediately = false) => ({
      message: {
        messageId: crypto.randomUUID(),
        role: Role.ROLE_USER,
        parts: [{ content: { $case: "text" as const, value: text }, metadata: undefined, filename: "", mediaType: "text/plain" }],
        taskId,
        contextId: "",
        metadata: undefined,
        extensions: [],
        referenceTaskIds: [],
      },
      configuration: returnImmediately ? { acceptedOutputModes: [], historyLength: undefined, returnImmediately: true, taskPushNotificationConfig: undefined } : undefined,
      metadata: undefined,
      tenant: "",
    });

    await assert.rejects(client.sendMessage(userText("opensphere_inventory") as never), /UNAUTHENTICATED|bearer|token/i, "calls without a token are rejected");

    const listed = (await client.sendMessage(userText('opensphere_list_vms {"limit":2}') as never, auth)) as Json;
    assert.equal(listed.status.state, TaskState.TASK_STATE_COMPLETED);
    assert.equal(listed.artifacts[0].parts[0].content.value.items.length, 2);

    const pending = (await client.sendMessage(userText('opensphere_power_vm {"vm_id":"vm-104","action":"on"}') as never, auth)) as Json;
    assert.equal(pending.status.state, TaskState.TASK_STATE_INPUT_REQUIRED);
    const working = (await client.sendMessage(userText("confirm", pending.id, true) as never, auth)) as Json;
    assert.equal(working.status.state, TaskState.TASK_STATE_WORKING, "returnImmediately over gRPC");
    await assert.rejects(client.cancelTask({ id: pending.id, tenant: "", metadata: undefined } as never, auth), /cancel/i);
    await waitFor(() => driver.pending() === 1);
    driver.releaseAll();
    await waitFor(async () => ((await client.getTask({ id: pending.id, tenant: "" } as never, auth)) as Json).status.state === TaskState.TASK_STATE_COMPLETED);

    const kinds: string[] = [];
    for await (const ev of client.sendMessageStream(userText("opensphere_inventory") as never, auth)) kinds.push((ev as Json).payload?.$case);
    assert.deepEqual(kinds, ["task", "artifactUpdate", "statusUpdate"]);

    const lt = (await client.listTasks({ pageSize: 10, status: 0, tenant: "", contextId: "", pageToken: "", includeArtifacts: false } as never, auth)) as Json;
    assert.ok(lt.tasks.length >= 3);
    const ext = (await client.getAgentCard(auth)) as Json;
    assert.ok(MCP_TOOLS.length >= 48);
    assert.equal(ext.skills.length, MCP_TOOLS.length, "extended card over gRPC");

    const another = (await client.sendMessage(userText('opensphere_power_vm {"vm_id":"vm-104","action":"off"}') as never, auth)) as Json;
    const cfg = (await client.createTaskPushNotificationConfig(
      { tenant: "", id: "", taskId: another.id, url: "https://hooks.example.com/a2a", token: "t-1", authentication: { scheme: "Bearer", credentials: "c-1" } } as never,
      auth,
    )) as Json;
    assert.ok(cfg.id, "push config created through the SDK gRPC client");
    const listedCfg = (await client.listTaskPushNotificationConfig({ tenant: "", taskId: another.id, pageSize: 10, pageToken: "" } as never, auth)) as Json;
    assert.equal(listedCfg.configs[0].url, "https://hooks.example.com/a2a");
    assert.equal(listedCfg.configs[0].authentication.credentials, "********");
    await client.deleteTaskPushNotificationConfig({ tenant: "", taskId: another.id, id: cfg.id } as never, auth);
    assert.equal(((await client.listTaskPushNotificationConfig({ tenant: "", taskId: another.id, pageSize: 10, pageToken: "" } as never, auth)) as Json).configs.length, 0);
  } finally {
    driver.releaseAll();
    await app.close();
  }
});

test("Telemetry: simulated figures only on simulated hosts; live hosts report 'unavailable' instead of invented numbers", async () => {
  const saved = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  const { app, base, driver, admin } = await startApp();
  const mcp = rpc(base, admin, "/mcp");
  const vms = async () => (await mcp("tools/call", { name: "opensphere_list_vms", arguments: { fields: ["id", "host_id", "cpu_usage_pct", "telemetry_source"] } }, {})).result.structuredContent.items as Json[];
  try {
    const before = await vms();
    assert.equal(before.find((v) => v.id === "vm-101")!.telemetry_source, "simulated", "simulator host");
    assert.equal(before.find((v) => v.id === "vm-104")!.telemetry_source, "unavailable", "kvm-ssh host with live drivers on");
    const call = mcp("tools/call", { name: "opensphere_power_vm", arguments: { vm_id: "vm-104", action: "on" } }, {});
    await waitFor(() => driver.pending() === 1);
    driver.releaseAll();
    await call;
    app.fleet.tickTelemetry();
    assert.equal((await vms()).find((v) => v.id === "vm-104")!.cpu_usage_pct, 0, "no synthetic utilisation for a live VM");
  } finally {
    if (saved === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = saved;
    driver.releaseAll();
    await app.close();
  }
});

test("Engine review regressions: SSRF IPv6 forms, push-config hijack, terminal configs, shutdown with open streams, gRPC cancel, restart recovery", async () => {
  // SSRF: every textual form of a non-public address is refused; real public addresses still pass.
  for (const u of ["https://[::ffff:127.0.0.1]/x", "https://[::127.0.0.1]/x", "https://[::ffff:a9fe:a9fe]/x", "https://[64:ff9b::a00:1]/x", "https://[2002:7f00:1::]/x", "https://[fec0::1]/x", "https://0x7f.1/x", "https://2130706433/x"]) {
    assert.throws(() => validatePushUrl(u), /non-public/, u);
  }
  for (const ip of ["8.8.8.8", "93.184.216.34", "2001:4860:4860::8888"]) assert.equal(isPublicAddress(ip), true, ip);

  const { app, base, admin, operator } = await startApp({ grpcPort: 0 });
  const asAdmin = rpc(base, admin);
  const asOperator = rpc(base, operator);
  try {
    const victimTask = (await asAdmin("SendMessage", msg({ skill: "opensphere_power_vm", arguments: { vm_id: "vm-101", action: "off" } }))).result.task;
    assert.ok((await asAdmin("CreateTaskPushNotificationConfig", { taskId: victimTask.id, id: "hook", url: "https://hooks.example.com/victim" })).result);
    const attackerTask = (await asOperator("SendMessage", msg({ skill: "opensphere_power_vm", arguments: { vm_id: "vm-102", action: "off" } }))).result.task;
    const hijack = await asOperator("CreateTaskPushNotificationConfig", { taskId: attackerTask.id, id: "hook", url: "https://evil.example.com/steal" });
    assert.equal(hijack.error.code, -32602, "a config id owned by someone else cannot be taken over");
    assert.equal((await asAdmin("GetTaskPushNotificationConfig", { taskId: victimTask.id, id: "hook" })).result.url, "https://hooks.example.com/victim");

    const done = (await asAdmin("SendMessage", msg({ skill: "opensphere_inventory", arguments: {} }))).result.task;
    assert.equal((await asAdmin("CreateTaskPushNotificationConfig", { taskId: done.id, url: "https://hooks.example.com/late" })).error.code, -32004, "no configs on finished tasks");

    // gRPC: a client-cancelled subscription releases its server-side stream.
    const grpcCard = (await (await fetch(`${base}/.well-known/agent-card.json`)).json()) as Json;
    grpcCard.supportedInterfaces = grpcCard.supportedInterfaces.filter((i: Json) => i.protocolBinding === "GRPC");
    const client = await new ClientFactory({ transports: [new GrpcTransportFactory()] }).createFromAgentCard(grpcCard as never);
    const streams = (app.a2a as unknown as { activeStreams: Set<unknown> }).activeStreams;
    const ac = new AbortController();
    const sub = (async () => {
      try {
        for await (const _ of client.resubscribeTask({ id: victimTask.id, tenant: "" } as never, { serviceParameters: { authorization: `Bearer ${admin}` }, signal: ac.signal })) {
          /* first event is the task snapshot */
        }
      } catch {
        /* cancelled */
      }
    })();
    await waitFor(() => streams.size === 1);
    ac.abort();
    await sub;
    await waitFor(() => streams.size === 0);

    // An open SSE subscription must not block shutdown.
    void fetch(`${base}/a2a/rest/tasks/${victimTask.id}:subscribe`, { headers: { authorization: `Bearer ${admin}` } }).then((r) => r.text()).catch(() => undefined);
    await waitFor(() => streams.size === 1);
    const t0 = Date.now();
    await app.close();
    assert.ok(Date.now() - t0 < 5000, "app.close() returns while a subscription is open");
  } finally {
    await app.close().catch(() => undefined);
  }

  // Restart recovery: work that was waiting on a hypervisor when the process died is failed, not stuck.
  const fs = await import("node:fs");
  fs.mkdirSync(`${process.cwd()}/.scratch/tmp`, { recursive: true });
  const dir = fs.mkdtempSync(`${process.cwd()}/.scratch/tmp/restart-`);
  const savedPw = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Restart-Test-1";
  try {
    const app1 = createOpenSphereApp({ dbPath: `${dir}/os.sqlite`, enableTelemetryTimer: false });
    const now = new Date().toISOString();
    const stuck = { id: "t-stuck", contextId: "c", status: { state: "working", timestamp: now }, artifacts: [], history: [], metadata: {}, driverTasks: ["task-zzz"] };
    app1.db.sqlite.prepare("INSERT INTO a2a_tasks (id, context_id, owner_sub, state, status_timestamp, task_json) VALUES (?, 'c', 'usr-admin', 'working', ?, ?)").run("t-stuck", now, JSON.stringify(stuck));
    app1.db.sqlite
      .prepare("INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at) VALUES ('task-zzz', 'vm.power.on', 'vm', 'vm-104', 'x', 'admin', 'running', 0, 'virsh start', ?)")
      .run(now);
    await app1.close();
    const app2 = createOpenSphereApp({ dbPath: `${dir}/os.sqlite`, enableTelemetryTimer: false });
    const a2aRow = JSON.parse((app2.db.sqlite.prepare("SELECT task_json FROM a2a_tasks WHERE id = 't-stuck'").get() as { task_json: string }).task_json) as Json;
    assert.equal(a2aRow.status.state, "failed");
    assert.match(a2aRow.status.message.parts[0].text, /restarted/);
    assert.equal((app2.db.sqlite.prepare("SELECT status FROM tasks WHERE id = 'task-zzz'").get() as { status: string }).status, "error");
    await app2.close();
  } finally {
    if (savedPw === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = savedPw;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Failed hypervisor create: MCP reports the error and no phantom VM stays in the inventory", async () => {
  const base = new HypervisorDriverRegistry().get("kvm-ssh");
  const adapter = Object.create(base) as HypervisorAdapter;
  Object.defineProperty(adapter, "kind", { value: "kvm-ssh" });
  (adapter as { createVm: HypervisorAdapter["createVm"] }).createVm = async () => ({
    ok: false,
    driver: "kvm-ssh",
    operation: "vm.create",
    live_executed: true,
    dry_run: false,
    commands: [],
    detail: "QEMU exited immediately: qemu: could not load PC BIOS",
  });
  const registry = new HypervisorDriverRegistry();
  registry.register(adapter);
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const url = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${url}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const inv = (await (await fetch(`${url}/api/v1/inventory`, { headers: { authorization: `Bearer ${admin}` } })).json()) as Json;
    const host = inv.hosts.find((h: Json) => h.driver === "kvm-ssh");
    assert.ok(host, "seed data has a kvm-ssh host");
    const res = await rpc(url, admin, "/mcp")(
      "tools/call",
      { name: "opensphere_create_vm", arguments: { name: "phantom-check", host_id: host.id, datastore_id: inv.datastores[0].id, network_id: inv.networks[0].id, vcpus: 1, memory_mb: 512, disk_gb: 1, power_on: true } },
      {},
    );
    assert.equal(res.result.isError, true, "the failure is reported to the agent");
    const after = (await (await fetch(`${url}/api/v1/inventory`, { headers: { authorization: `Bearer ${admin}` } })).json()) as Json;
    assert.equal(after.vms.filter((v: Json) => v.name === "phantom-check").length, 0, "no VM row survives a failed hypervisor create");
  } finally {
    await app.close();
  }
});
