import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { HypervisorDriverRegistry } from "../apps/server/src/drivers/index.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { EnterpriseRbacService } from "../apps/server/src/sso/rbac.js";
import type { FleetMission, FleetRequest, FleetStatus } from "../apps/server/src/virtualization/fleet-contract.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { runDueScheduledTasks } from "../apps/server/src/virtualization/vcenter-scheduled-tasks.js";

const root = "/api/v1/fleet-operator";
async function setup(t: TestContext, drivers?: HypervisorDriverRegistry) {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers });
  t.after(() => app.close());
  const port = await app.listen(0, "127.0.0.1");
  async function request(path: string, token: string, body?: unknown, expected = 200) {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method: body ? "POST" : "GET",
      headers: { "content-type": "application/json", accept: "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
    });
    const data = await res.json() as Record<string, any>;
    assert.equal(res.status, expected, JSON.stringify(data));
    return data;
  }
  const login = async (username: string, password: string): Promise<string> => (await request("/api/v1/auth/login", "", { username, password })).access_token;
  const admin = await login("admin", "OpenSphere!2026");
  const status = (token = admin) => request(root, token) as Promise<FleetStatus>;
  const propose = (body: FleetRequest) => request(`${root}/propose`, admin, body, 201) as Promise<FleetMission>;
  const proof = { confirm_password: "OpenSphere!2026" };
  const control = (action: string, target: Record<string, string> = {}, expected = 200) =>
    request(`${root}/control`, admin, { action, ...target, ...(["approve", "resume", "release", "resolve"].includes(action) ? proof : {}) }, expected);
  const mcp = async (name: string, args: unknown, token = admin) => (await request("/mcp", token, {
    jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args },
  })).result;
  async function until(id: string, ready: (m: FleetMission) => boolean) {
    const end = Date.now() + 5000;
    for (;;) {
      const mission = (await status()).missions.find(m => m.id === id)!;
      assert.ok(mission);
      if (ready(mission)) return mission;
      assert.ok(mission.state === "active" && Date.now() < end, JSON.stringify(mission));
      await delay(10);
    }
  }
  async function execute(body: FleetRequest, state = "completed") {
    const { id } = await propose(body);
    await control("approve", { mission_id: id });
    return until(id, m => m.state === state);
  }
  return { app, sql: app.db.sqlite, admin, login, request, mcp, status, propose, control, until, execute };
}

test("agent pages the fleet and proposes once; web approval, pause and takeover gate actual work", async t => {
  const { app, sql, login, request, mcp, status, control, until } = await setup(t);
  const operator = await login("operator", "Operator!2026");
  const auditor = await login("auditor", "Auditor!2026");
  await request(root, auditor, undefined, 403);
  const ids: string[] = [];
  let cursor: string | null = null;
  do {
    const page: { items: {vm_id: string; report: string}[]; next_cursor: string | null } = (await mcp("opensphere_fleet_health", { limit: 2, ...(cursor ? { cursor } : {}) }, operator)).structuredContent;
    assert.ok(page.items.length <= 2 && page.items.every(row => row.report));
    ids.push(...page.items.map(row => row.vm_id));
    cursor = page.next_cursor;
  } while (cursor && ids.length <= 5);
  assert.deepEqual(ids, ["vm-101", "vm-102", "vm-103", "vm-104", "vm-105"]);
  const plan = { action: "inspect", vm_ids: ids, concurrency: 2 };
  const tool = "opensphere_propose_fleet_mission";
  assert.equal((await mcp(tool, { ...plan, dry_run: true }, operator)).structuredContent.valid, true);
  assert.equal((await status()).missions.length, 0);
  const { id, state } = (await mcp(tool, plan, operator)).structuredContent;
  assert.equal(state, "pending");
  const approval = { mission_id: id };
  const token = app.sso.createApiToken("usr-admin", "automation", "Administrator", "admin").token;
  for (const caller of [operator, token]) await request(`${root}/control`, caller, { action: "approve", ...approval }, 403);
  await control("approve", { ...approval, command: "unexpected" }, 400);
  await control("pause");
  await control("approve", approval);
  await control("approve", approval, 400);
  assert.ok((await status()).missions[0].workers.every(w => w.state === "queued"));
  const power = { vm_id: "vm-101", action: "off" };
  assert.equal((await mcp("opensphere_power_vm", power)).isError, true);
  assert.equal((await mcp("opensphere_power_vm", { ...power, dry_run: true })).structuredContent.valid, true);
  await control("hold", { vm_id: "vm-101" });
  await control("resume");
  const partial = await until(id, m => m.workers.slice(1).every(w => w.state === "verified"));
  assert.equal(partial.workers[0].state, "queued");
  assert.equal((await mcp("opensphere_power_vm", power)).isError, true);
  assert.equal(app.fleet.getVm("vm-101")?.power_state, "poweredOn");
  await control("release", { vm_id: "vm-101" });
  await until(id, m => m.state === "completed");
  const completed = (await mcp("opensphere_fleet_status", approval, operator)).structuredContent;
  assert.deepEqual(completed.items.map((w: {vm_id: string}) => w.vm_id), ids);
  assert.ok(completed.items.every((w: {state: string; evidence: string[]}) => w.state === "verified" && w.evidence.length));
  assert.equal(sql.prepare("SELECT actor FROM audit_events WHERE action='fleet.approve' AND resource=?").get(id)?.actor, "admin");
});

test("scoped operators see only authorized health, holds and complete plans", async t => {
  const { sql, login, mcp, propose, status, request, control } = await setup(t);
  const operator = await login("operator", "Operator!2026");
  new EnterpriseRbacService(sql).bindRole({
    principal_type: "user", principal_id: "operator", role_id: "ReadOnly", scope_type: "vm", scope_id: "vm-103",
  });
  const health = (await mcp("opensphere_fleet_health", { limit: 1 }, operator)).structuredContent;
  assert.deepEqual(health.items.map((v: {vm_id: string}) => v.vm_id), ["vm-103"]);
  assert.equal(health.next_cursor, null);
  await control("hold", { vm_id: "vm-101" });
  await propose({ action: "inspect", vm_ids: ["vm-101", "vm-103"] });
  const allowed = { action: "inspect", vm_ids: ["vm-103"] };
  await request(`${root}/propose`, operator, allowed, 201);
  await request(`${root}/propose`, operator, { ...allowed, action: "shutdown" }, 403);
  const plan = await mcp("opensphere_propose_fleet_mission", { ...allowed, vm_ids: ["vm-101"], dry_run: true }, operator);
  assert.equal(plan.structuredContent.valid, false);
  const view = await status(operator);
  assert.deepEqual(view.held_vm_ids, []);
  assert.deepEqual(view.missions.map(m => m.request.vm_ids), [["vm-103"]]);
});

test("guest assignments checkpoint, execute and verify independently; failure stops a serial rollout", async t => {
  const { sql, login, request, status, execute, admin } = await setup(t);
  const operator = await login("operator", "Operator!2026");
  const vm_ids = ["vm-101", "vm-103"];
  const assignments = vm_ids.map(vm_id => ({ vm_id, command: ["echo", `task-${vm_id}`] }));
  const plan: FleetRequest = { action: "guest", vm_ids, assignments, checkpoint: true, verify_command: ["hostname"], concurrency: 1 };
  await request(`${root}/propose`, operator, plan, 403);
  for (const invalid of [{ assignments: [assignments[0], assignments[0]] }, { command: ["true"] }, { concurrency: 5 }, { vm_ids: [] }, { vm_ids: ["vm-101", "vm-101"] }]) {
    await request(`${root}/propose`, admin, { ...plan, ...invalid }, 400);
  }
  const mission = await execute(plan);
  assert.deepEqual(mission.workers.map(w => w.evidence.length), [3, 3]);
  const results = sql.prepare("SELECT vm_id, stdout, exit_code FROM guest_exec_results ORDER BY rowid");
  assert.deepEqual(results.all().map(row => String(row.stdout).trim()), ["task-vm-101", "ubuntu-app-01", "task-vm-103", "k8s-worker-01"]);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM snapshots WHERE vm_id IN ('vm-101','vm-103')").get()?.n, 3);
  assert.doesNotMatch(JSON.stringify(await status(operator)), /task-vm|hostname|assignments/);
  const failed = await execute({ action: "guest", vm_ids, command: ["true"], verify_command: ["false"], concurrency: 1 }, "failed");
  assert.deepEqual(failed.workers.map(w => w.state), ["failed", "cancelled"]);
  assert.deepEqual(results.all().slice(4).map(row => [row.vm_id, row.exit_code]), [["vm-101", 0], ["vm-101", 1]]);
});

test("snapshot recovery and power transitions change actual simulator state; stale plans cannot run", async t => {
  const { app, sql, execute, propose, control, until } = await setup(t);
  const vm_ids = ["vm-101"];
  const power = () => app.fleet.getVm(vm_ids[0])?.power_state;
  await execute({ action: "snapshot", vm_ids, snapshot_name: "recovery" });
  await execute({ action: "shutdown", vm_ids });
  assert.equal(power(), "poweredOff");
  await execute({ action: "restore", vm_ids, snapshot_name: "recovery" });
  assert.equal(power(), "poweredOn");
  await execute({ action: "shutdown", vm_ids });
  await execute({ action: "start", vm_ids });
  assert.equal(power(), "poweredOn");
  const stale = await propose({ action: "shutdown", vm_ids });
  const approved = await propose({ action: "shutdown", vm_ids });
  await control("pause");
  await control("approve", { mission_id: approved.id });
  sql.prepare("UPDATE vms SET name='replacement' WHERE id=?").run(vm_ids[0]);
  await control("approve", { mission_id: stale.id }, 400);
  await control("cancel", { mission_id: stale.id });
  await control("resume");
  await until(approved.id, m => m.state === "failed");
  assert.equal(power(), "poweredOn");
});

test("leadership changes preserve holds and pause without replaying approved work", async t => {
  const { app, control, propose, status, sql } = await setup(t);
  await control("pause");
  await control("hold", { vm_id: "vm-101" });
  const { id } = await propose({ action: "guest", vm_ids: ["vm-101"], command: ["hostname"] });
  await control("approve", { mission_id: id });
  app.haLeader.release();
  app.haLeader.start();
  const after = await status();
  assert.equal(after.paused, true);
  assert.deepEqual(after.held_vm_ids, ["vm-101"]);
  assert.equal(after.missions[0].state, "interrupted");
  await control("resume");
  await control("release", { vm_id: "vm-101" });
  await control("approve", { mission_id: id }, 400);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM guest_exec_results").get()?.n, 0);
});

/** Snapshot calls wait until the test lets them go, so a step can be observed while its driver call is in flight. */
function stallSnapshots(t: TestContext, fleet: Awaited<ReturnType<typeof setup>>["app"]["fleet"]) {
  const real = fleet.createSnapshotAsync.bind(fleet);
  const calls: { vm: string; name: string; finish: (error?: Error) => void }[] = [];
  t.mock.method(fleet, "createSnapshotAsync", async (...args: Parameters<typeof real>) => {
    await new Promise<void>((resolve, reject) => calls.push({ vm: args[0], name: args[1], finish: error => error ? reject(error) : resolve() }));
    return real(...args);
  });
  return calls;
}

async function eventually(ready: () => boolean | Promise<boolean>, what: string) {
  const end = Date.now() + 5000;
  while (!await ready()) {
    assert.ok(Date.now() < end, `Timed out waiting for ${what}`);
    await delay(10);
  }
}

const HELD = /held for manual control/;
const snapshotPlan = (snapshot_name: string, ...vm_ids: string[]): FleetRequest => ({ action: "snapshot", vm_ids, snapshot_name, concurrency: 4 });

test("a hold covers VMs an agent names indirectly", async t => {
  const { app, sql, mcp, control } = await setup(t);
  const schedule = { name: "nightly", action: "vm.power", target_id: "vm-101", schedule_type: "interval", schedule_config: { interval_minutes: 5 }, action_config: { action: "off" } };
  const task = (await mcp("opensphere_create_scheduled_task", schedule)).structuredContent;
  const now = new Date().toISOString();
  sql.prepare("INSERT INTO hygiene_findings (id, kind, object_ref, host_id, severity, detail_json, detected_at) VALUES ('f-1', 'snapshot_sprawl', 'snapshot:s-1', NULL, 'info', ?, ?)")
    .run(JSON.stringify({ vm_id: "vm-101" }), now);
  await control("hold", { vm_id: "vm-101" });
  const blocked: [string, Record<string, unknown>][] = [
    ["opensphere_create_scheduled_task", schedule],
    ["opensphere_run_scheduled_task", { task_id: task.id }],
    ["opensphere_delete_scheduled_task", { task_id: task.id }],
    ["opensphere_hygiene_remediate", { finding_id: "f-1", confirm_token: "x".repeat(64) }],
    ["opensphere_organize_vms", { name_pattern: "^ubuntu-app-01$", group: "moved" }],
  ];
  for (const [tool, args] of blocked) {
    const result = await mcp(tool, args);
    assert.equal(result.isError, true, tool);
    assert.match(JSON.stringify(result), HELD, tool);
  }
  assert.equal(app.fleet.getVm("vm-101")?.power_state, "poweredOn");
  assert.notEqual((await mcp("opensphere_organize_vms", { name_pattern: "^win2022-dc-01$", group: "moved" })).isError, true);
});

test("a hold on one record of a Proxmox guest covers its other records", async t => {
  const { sql, mcp, control } = await setup(t);
  sql.exec("UPDATE hosts SET driver = 'proxmox' WHERE id IN (SELECT host_id FROM vms WHERE id IN ('vm-101', 'vm-102'))");
  const alias = sql.prepare("UPDATE vms SET name = 'shared', external_id = ? WHERE id = ?");
  alias.run("qemu-101.node1", "vm-101");
  alias.run("qemu-101.node2", "vm-102");
  await control("hold", { vm_id: "vm-101" });
  assert.match(JSON.stringify(await mcp("opensphere_power_vm", { vm_id: "vm-102", action: "off" })), HELD);
  await control("release", { vm_id: "vm-102" });
  assert.doesNotMatch(JSON.stringify(await mcp("opensphere_power_vm", { vm_id: "vm-101", action: "off" })), HELD);
});

test("schedules and leases that come due on a held VM wait for its release", async t => {
  const { app, sql, mcp, control } = await setup(t);
  const ctx = buildParityServerContext({ db: sql, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
  const { id } = (await mcp("opensphere_create_scheduled_task", {
    name: "due", action: "vm.snapshot", target_id: "vm-101", schedule_type: "interval", schedule_config: { interval_minutes: 5 }, action_config: { name: "scheduled" },
  })).structuredContent;
  const past = new Date(Date.now() - 1000).toISOString();
  sql.prepare("UPDATE scheduled_tasks SET next_run_at = ? WHERE id = ?").run(past, id);
  sql.prepare("UPDATE vms SET lease_expires_at = ?, lease_action = 'power_off' WHERE id = 'vm-101'").run(past);
  const snapshots = () => sql.prepare("SELECT count(*) AS n FROM snapshots WHERE name = 'scheduled'").get()?.n;
  await control("hold", { vm_id: "vm-101" });
  await runDueScheduledTasks(ctx);
  assert.equal(snapshots(), 0);
  assert.equal(app.fleet.getVm("vm-101")?.power_state, "poweredOn");
  assert.equal(sql.prepare("SELECT lease_expires_at FROM vms WHERE id = 'vm-101'").get()?.lease_expires_at, past);
  const waiting = sql.prepare("SELECT next_run_at, last_error FROM scheduled_tasks WHERE id = ?").get(id);
  assert.equal(waiting?.next_run_at, past);
  assert.match(String(waiting?.last_error), HELD);
  await control("release", { vm_id: "vm-101" });
  await runDueScheduledTasks(ctx);
  assert.equal(snapshots(), 1);
  assert.equal(app.fleet.getVm("vm-101")?.power_state, "poweredOff");
});

test("a call in flight across a leadership change stays reserved until its outcome is known or released", async t => {
  const { app, control, propose, status, until } = await setup(t);
  const calls = stallSnapshots(t, app.fleet);
  const worker = async (id: string) => (await status()).missions.find(m => m.id === id)!.workers[0];
  const start = async (name: string) => {
    const { id } = await propose(snapshotPlan(name, "vm-101"));
    await control("approve", { mission_id: id });
    await eventually(() => calls.some(call => call.name === name), name);
    app.haLeader.release();
    app.haLeader.start();
    assert.equal((await worker(id)).state, "unknown");
    return { target: { mission_id: id, vm_id: "vm-101" }, call: calls.find(call => call.name === name)! };
  };

  const confirmed = await start("late-answer");
  confirmed.call.finish();
  await eventually(async () => (await worker(confirmed.target.mission_id)).state === "verified", "the late answer");

  const lost = await start("lost-answer");
  const next = await propose({ action: "inspect", vm_ids: ["vm-101"] });
  await control("approve", { mission_id: next.id });
  await control("resolve", lost.target, 400);
  lost.call.finish(new Error("socket hang up"));
  await eventually(async () => /No final answer/.test((await worker(lost.target.mission_id)).error ?? ""), "the lost answer");
  assert.equal((await worker(lost.target.mission_id)).state, "unknown");
  assert.equal((await worker(next.id)).state, "queued");
  await control("resolve", lost.target);
  assert.match((await worker(lost.target.mission_id)).error ?? "", /Reservation released by admin/);
  await until(next.id, m => m.state === "completed");
  await control("resolve", lost.target, 400);
  assert.equal(calls.length, 2);
});

test("a lapsed lease stops dispatch and an in-place renewal continues without replay", async t => {
  const { app, sql, control, propose, until } = await setup(t);
  const calls = stallSnapshots(t, app.fleet);
  const { id } = await propose({ ...snapshotPlan("renewed", "vm-101", "vm-103"), concurrency: 1 });
  await control("approve", { mission_id: id });
  await eventually(() => calls.length === 1, "the first snapshot");
  sql.prepare("UPDATE control_plane_leases SET expires_at = ?").run(new Date(Date.now() - 1000).toISOString());
  calls[0].finish();
  await delay(50);
  app.haLeader.tick();
  await eventually(() => calls.length === 2, "the second snapshot");
  calls[1].finish();
  const done = await until(id, m => m.state === "completed");
  assert.deepEqual(done.workers.map(w => w.evidence.length), [1, 1]);
  assert.deepEqual(calls.map(call => call.vm), ["vm-101", "vm-103"]);
});

test("pause, hold and cancel during the live preflight stop the driver call", async t => {
  const previous = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  t.after(() => {
    if (previous === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = previous;
  });
  const uuid = "591f0305-3747-4be5-a521-4a0d51b46473";
  let preflight: (() => void) | undefined;
  let stall = true;
  let changes = 0;
  const drivers = new HypervisorDriverRegistry(async (_cmd, args) => {
    if (args.some(arg => arg.startsWith("snapshot-create"))) changes++;
    if (args.includes("list") && stall) await new Promise<void>(resolve => { preflight = resolve; });
    const stdout = args.includes("list") ? " Id   Name              State\n--------------------------------------\n  -   native-fixture   shut off\n"
      : args.includes("domuuid") ? uuid
      : args.includes("snapshot-dumpxml") ? "<domainsnapshot><creationTime>100</creationTime></domainsnapshot>" : "";
    return { code: 0, stderr: "", stdout };
  });
  const { sql, control, propose, status, until } = await setup(t, drivers);
  sql.exec("UPDATE hosts SET driver = 'kvm-ssh', address = 'native.invalid' WHERE id = (SELECT host_id FROM vms WHERE id = 'vm-101')");
  sql.prepare("UPDATE vms SET name = 'native-fixture', external_id = ?, power_state = 'poweredOff' WHERE id = 'vm-101'").run(uuid);
  const { id } = await propose(snapshotPlan("gated", "vm-101"));
  await control("approve", { mission_id: id });
  const state = async () => (await status()).missions.find(m => m.id === id)!.workers[0].state;
  const inPreflight = async () => {
    await eventually(() => preflight !== undefined, "the live preflight");
    assert.equal(await state(), "running");
  };
  const release = () => { const go = preflight!; preflight = undefined; go(); };
  for (const [stop, resume, target] of [["pause", "resume", {}], ["hold", "release", { vm_id: "vm-101" }]] as const) {
    await inPreflight();
    await control(stop, target);
    release();
    await eventually(async () => await state() === "queued", `${stop} to requeue the VM`);
    assert.equal(changes, 0);
    await control(resume, target);
  }
  await inPreflight();
  await control("cancel", { mission_id: id });
  release();
  await eventually(async () => await state() === "cancelled", "the cancelled VM");
  assert.equal(changes, 0);
  stall = false;
  const retry = await propose(snapshotPlan("gated", "vm-101"));
  await control("approve", { mission_id: retry.id });
  await until(retry.id, m => m.state === "completed");
  assert.equal(changes, 1);
});

test("at most four VMs run at once and missions reach a shared VM in approval order", async t => {
  const { app, sql, control, propose, until } = await setup(t);
  sql.exec("UPDATE hosts SET driver = 'simulator'");
  const calls = stallSnapshots(t, app.fleet);
  const wide = await propose(snapshotPlan("wide", "vm-101", "vm-102", "vm-103", "vm-104"));
  const second = await propose(snapshotPlan("second", "vm-101"));
  const first = await propose(snapshotPlan("first", "vm-101", "vm-105"));
  for (const { id } of [wide, first, second]) await control("approve", { mission_id: id });
  await eventually(() => calls.length === 4, "four snapshots");
  await delay(50);
  assert.deepEqual(calls.map(call => call.name), ["wide", "wide", "wide", "wide"]);
  for (let done = 0; done < 7; done++) {
    await eventually(() => calls.length > done, `snapshot ${done + 1}`);
    calls[done].finish();
  }
  for (const { id } of [wide, first, second]) await until(id, m => m.state === "completed");
  assert.deepEqual(calls.filter(call => call.vm === "vm-101").map(call => call.name), ["wide", "first", "second"]);
});

test("a proposal older than fifteen minutes cannot be approved", async t => {
  const { sql, control, propose, status } = await setup(t);
  const mission = await propose(snapshotPlan("late", "vm-101"));
  assert.equal(Date.parse(mission.expires_at) - Date.parse(mission.created_at), 15 * 60_000);
  sql.prepare("UPDATE durable_kv SET value_json = json_set(value_json, '$.mission.expires_at', ?) WHERE namespace = 'fleet.missions'").run(new Date(Date.now() - 1).toISOString());
  await control("approve", { mission_id: mission.id }, 400);
  assert.equal((await status()).missions[0].state, "expired");
});
