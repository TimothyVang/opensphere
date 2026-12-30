import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { FleetEngine } from "../apps/server/src/virtualization/engine.js";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import type { ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { acquireConsoleLease, computeNextRunAt, createScheduledTask, deleteScheduledTask, getConsolePolicy, listScheduledTasks, releaseConsoleLease, runDueScheduledTasks, scheduledTasksRestHandler, setConsolePolicy, updateScheduledTask } from "../apps/server/src/virtualization/vcenter-scheduled-tasks.js";
import { scheduledTasksMcpModule } from "../apps/server/src/mcp/tools-scheduled-tasks.js";
import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import type { HypervisorHost, HypervisorVmSpec } from "../apps/server/src/drivers/index.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { acquireVmrcClientLink, createVcenterScheduledTask, listVcenterScheduledTasks, removeVcenterScheduledTask, runVcenterScheduledTask } from "../apps/server/src/drivers/vcenter/scheduled-tasks-vmrc.js";
import { translateKeyboardLayoutText } from "../apps/web/src/components/ConsolePanel.js";

const host: HypervisorHost = { id: "h1", name: "vc", address: "vc.example", driver: "esxi-bridge", cpu_cores: 4, memory_mb: 8192 };
const vm: HypervisorVmSpec = { id: "v1", external_id: "vm-42", name: "vm", guest_os: "Linux", vcpus: 2, memory_mb: 1024, disk_gb: 10, power_state: "poweredOn" };

test("persistent tasks run once, update and delete with console leases", async () => {
  const db = new OpenSphereDB(":memory:");
  const snapshots: string[] = [], pruned: string[] = [];
  const ctx = { db: db.sqlite, dataDir: ".", getVmAndHost: () => ({ host, spec: vm, vm: {} }), fleet: { getVm: () => ({ id: "v1" }), vmGuardReason: () => null, createSnapshotAsync: async (id: string) => { snapshots.push(id); }, pruneBackups: (id: string) => { pruned.push(id); return {}; } } } as unknown as ParityServerContext;
  try {
    assert.equal(listScheduledTasks(ctx).length, 0);
    const task = createScheduledTask(ctx, { name: "snapshot", action: "vm.snapshot", target_id: "v1", schedule_type: "once", schedule_config: { at: "2020-01-01T00:00:00Z" }, action_config: {} });
    createScheduledTask(ctx, { name: "prune", action: "backups.prune", target_id: "v1", schedule_type: "once", schedule_config: { at: "2020-01-01T00:00:00Z" }, action_config: { retention_count: 2 } });
    await runDueScheduledTasks(ctx, new Date("2020-01-02T00:00:00Z"));
    assert.deepEqual(snapshots, ["v1"]); assert.deepEqual(pruned, ["v1"]);
    assert.equal(listScheduledTasks(ctx).find((item) => item.id === task.id)?.enabled, false);
    updateScheduledTask(ctx, task.id, { name: "renamed" });
    assert.equal(listScheduledTasks(ctx).find((item) => item.id === task.id)?.name, "renamed");
    deleteScheduledTask(ctx, task.id); assert.equal(listScheduledTasks(ctx).length, 1);
    assert.equal(computeNextRunAt("weekly", { weekday: 1, hour: 9, minute: 0 }, new Date("2026-11-23T09:00:00Z")), "2026-11-30T09:00:00.000Z");
    setConsolePolicy(ctx, { max_concurrent_per_vm: 1, lock_guest_on_disconnect: true });
    assert.deepEqual(getConsolePolicy(ctx), { max_concurrent_per_vm: 1, lock_guest_on_disconnect: true });
    const lease = acquireConsoleLease(ctx, "v1"); assert.throws(() => acquireConsoleLease(ctx, "v1"), /limit/);
    assert.equal(releaseConsoleLease(ctx, "v1", lease), true); assert.ok(acquireConsoleLease(ctx, "v1"));
  } finally { db.close(); }
});

test("scheduled snapshots reject protected VMs at creation, update, and execution", async () => {
  const db = new OpenSphereDB(":memory:");
  const inventory = new DatabaseSync(":memory:");
  inventory.exec("CREATE TABLE tasks (status TEXT, detail TEXT, completed_at TEXT); CREATE TABLE vms (id TEXT, name TEXT, external_id TEXT, managed_by TEXT); CREATE TABLE snapshots (vm_id TEXT, created_at TEXT); INSERT INTO vms VALUES ('v1', 'protected-guest', NULL, NULL)");
  const fleet = new FleetEngine(inventory, {} as ConstructorParameters<typeof FleetEngine>[1]);
  const ctx = { db: db.sqlite, fleet } as ParityServerContext;
  const previous = process.env.OPENSPHERE_PROTECTED_VMS;
  try {
    delete process.env.OPENSPHERE_PROTECTED_VMS;
    const input = { name: "snapshot", action: "vm.snapshot", target_id: "v1", schedule_type: "once", schedule_config: { at: "2020-01-01T00:00:00Z" }, action_config: {} };
    const task = createScheduledTask(ctx, input);
    process.env.OPENSPHERE_PROTECTED_VMS = "protected-guest";
    assert.throws(() => createScheduledTask(ctx, input), /ERR_PROTECTED_VM/);
    assert.throws(() => updateScheduledTask(ctx, task.id, { name: "renamed" }), /ERR_PROTECTED_VM/);
    const results = await runDueScheduledTasks(ctx, new Date("2020-01-02T00:00:00Z"));
    assert.match(results[0]?.error ?? "", /ERR_PROTECTED_VM/);
  } finally {
    if (previous === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = previous;
    inventory.close();
    db.close();
  }
});

test("vCenter scheduled tasks and VMRC use live SOAP and REST boundaries", async () => {
  const calls: string[] = []; let restFails = false, emptyTicket = false;
  const soap = { serviceContent: { sessionManager: "SessionManager" }, call: async (xml: string) => { calls.push(xml); if (xml.includes("RetrieveServiceContent")) return "<scheduledTaskManager>ScheduledTaskManager</scheduledTaskManager>"; if (xml.includes("AcquireTicket")) return emptyTicket ? "<returnval/>" : "<returnval><ticket>mks-ticket</ticket></returnval>"; if (xml.includes("CreateScheduledTask")) return "<returnval>task-1</returnval>"; return ""; }, retrieveProps: async (type: string) => type === "ScheduledTaskManager" ? [{ props: new Map([["scheduledTask", "<ManagedObjectReference>task-1</ManagedObjectReference>"]]) }] : [{ ref: "task-1", props: new Map([["info", "<name>test</name><enabled>true</enabled><entity>vm-42</entity><action><name>PowerOnVM_Task</name></action><scheduler xsi:type=\"OnceTaskScheduler\"><runAt>2030-01-01T00:00:00Z</runAt></scheduler>"]]) }] };
  const transport = { canExecuteLiveHttp: () => true, vmRef: (value: string | HypervisorVmSpec) => typeof value === "string" ? value : value.external_id, baseUrl: () => "https://vc.example", withSoap: async (_host: unknown, fn: (s: typeof soap) => unknown) => fn(soap), withRest: async (_host: unknown, fn: (call: unknown) => unknown) => fn(null), restJson: async () => { if (restFails) throw new Error("unsupported"); return { ticket: "rest-ticket" }; }, okResult: (_op: string, _cmd: unknown, _msg: string, data: unknown) => ({ success: true, data }), failResult: (_op: string, _cmd: unknown, error: unknown) => { throw error; } } as unknown as VcenterTransport;
  const items = await listVcenterScheduledTasks(transport, host); assert.equal(items[0]?.id, "task-1");
  for (const scheduler of [{ type: "once" as const, runAt: "2030-01-01T00:00:00Z" }, { type: "hourly" as const, minute: 5 }, { type: "daily" as const, hour: 8, minute: 5 }]) await createVcenterScheduledTask(transport, host, { name: "task", entityRef: "vm-42", method: "PowerOnVM_Task", scheduler });
  await runVcenterScheduledTask(transport, host, "task-1"); await removeVcenterScheduledTask(transport, host, "task-1");
  assert.ok(calls.some((x) => x.includes("OnceTaskScheduler"))); assert.ok(calls.some((x) => x.includes("HourlyTaskScheduler"))); assert.ok(calls.some((x) => x.includes("DailyTaskScheduler"))); assert.ok(calls.some((x) => x.includes("RunScheduledTask"))); assert.ok(calls.some((x) => x.includes("RemoveScheduledTask")));
  assert.equal((await acquireVmrcClientLink(transport, host, vm)).source, "rest"); restFails = true;
  assert.match((await acquireVmrcClientLink(transport, host, vm)).uri, /^vmrc:\/\/clone:mks-ticket@vc\.example\/\?moid=vm-42$/);
  assert.ok(calls.some((xml) => xml.includes('<vim25:AcquireTicket><vim25:_this type="VirtualMachine">vm-42</vim25:_this><vim25:ticketType>mks</vim25:ticketType>')));
  assert.ok(calls.every((xml) => !xml.includes("AcquireCloneTicket")));
  emptyTicket = true;
  await assert.rejects(acquireVmrcClientLink(transport, host, vm), /no VM console ticket/);
});
test("vCenter task REST creates, runs, and removes tasks with operator authorization", async () => {
  const calls: string[] = [];
  const soap = {
    call: async (xml: string) => { calls.push(xml); return xml.includes("RetrieveServiceContent") ? "<scheduledTaskManager>ScheduledTaskManager</scheduledTaskManager>" : xml.includes("CreateScheduledTask") ? "<returnval>task-1</returnval>" : ""; },
    retrieveProps: async () => [{ props: new Map([["info", "<entity>vm-42</entity>"]]) }],
  };
  const transport = {
    canExecuteLiveHttp: () => true, vmRef: (value: string) => value, baseUrl: () => "https://vc.example",
    withSoap: async (_host: unknown, fn: (session: typeof soap) => unknown) => fn(soap),
    okResult: (_op: string, _cmd: unknown, detail: string, data: unknown) => ({ ok: true, live_executed: true, detail, data }),
    failResult: (_op: string, _cmd: unknown, error: unknown) => { throw error; },
  } as unknown as VcenterTransport;
  const ctx = {
    db: { prepare: () => ({ get: () => ({ id: "v1" }), all: () => [{ id: "v1" }] }) },
    getHost: (id: string) => { assert.equal(id, "h1"); return host; },
    getVmAndHost: (id: string) => { assert.equal(id, "v1"); return { host, spec: vm }; },
    vcenterFor: () => transport,
    fleet: { getVm: () => ({ id: "v1" }), vmGuardReason: () => null },
  } as unknown as ParityServerContext;
  let role = "", status = 0, payload: unknown;
  let body: Record<string, unknown> = { host_id: "h1", vm_id: "v1", name: "start", action: "power", action_config: { action: "on" }, schedule_type: "once", schedule_config: { at: "2030-01-01T00:00:00Z" } };
  const http = {
    pathname: "/api/v1/scheduled-tasks/vcenter", method: "POST",
    requireAuth: (required: string) => { role = required; return { username: "operator" }; },
    readJsonBody: async () => body,
    sendJson: (code: number, value: unknown) => { status = code; payload = value; },
  };
  assert.equal(await scheduledTasksRestHandler(ctx, http as unknown as Parameters<typeof scheduledTasksRestHandler>[1]), true);
  assert.equal(role, "Operator"); assert.equal(status, 201); assert.deepEqual(payload, { vcenter_task_ref: "task-1" });
  assert.ok(calls.some((xml) => xml.includes("CreateScheduledTask") && xml.includes("vm-42") && xml.includes("PowerOnVM_Task")));
  body = { ...body, action: "snapshot", action_config: { name: "snap & test", description: "before <update>", memory: true, quiesce: false } };
  assert.equal(await scheduledTasksRestHandler(ctx, http as unknown as Parameters<typeof scheduledTasksRestHandler>[1]), true);
  const snapshotXml = calls.find((xml) => xml.includes("CreateSnapshot_Task"));
  assert.ok(snapshotXml);
  assert.equal((snapshotXml.match(/<vim25:argument>/g) ?? []).length, 4);
  assert.match(snapshotXml, /snap &amp; test/); assert.match(snapshotXml, /before &lt;update&gt;/);
  assert.match(snapshotXml, /xsi:type="xsd:boolean">true/); assert.match(snapshotXml, /xsi:type="xsd:boolean">false/);
  http.pathname = "/api/v1/scheduled-tasks/vcenter/h1/task-1/run";
  assert.equal(await scheduledTasksRestHandler(ctx, http as unknown as Parameters<typeof scheduledTasksRestHandler>[1]), true);
  assert.equal(role, "Operator"); assert.equal(status, 200);
  assert.ok(calls.some((xml) => xml.includes("RunScheduledTask") && xml.includes("task-1")));
  http.pathname = "/api/v1/scheduled-tasks/vcenter/h1/task-1"; http.method = "DELETE";
  assert.equal(await scheduledTasksRestHandler(ctx, http as unknown as Parameters<typeof scheduledTasksRestHandler>[1]), true);
  assert.equal(role, "Operator"); assert.equal(status, 200);
  assert.ok(calls.some((xml) => xml.includes("RemoveScheduledTask") && xml.includes("task-1")));
  const protectedCtx = { ...ctx, fleet: { getVm: () => ({ id: "v1" }), vmGuardReason: () => "ERR_PROTECTED_VM" } } as unknown as ParityServerContext;
  http.pathname = "/api/v1/scheduled-tasks/vcenter/h1/task-1/run"; http.method = "POST";
  const before = calls.length;
  await assert.rejects(scheduledTasksRestHandler(protectedCtx, http as unknown as Parameters<typeof scheduledTasksRestHandler>[1]), /ERR_PROTECTED_VM/);
  assert.equal(calls.length, before);
  const unsyncedCtx = { ...ctx, db: { prepare: () => ({ all: () => [] }) } } as unknown as ParityServerContext;
  await assert.rejects(scheduledTasksRestHandler(unsyncedCtx, http as unknown as Parameters<typeof scheduledTasksRestHandler>[1]), /not synced in OpenSphere inventory/);
  const args = { vcenter_host_id: "h1", vcenter_task_ref: "task-1", dry_run: true };
  const principal = { username: "operator" } as AuthPrincipal;
  const createArgs = { name: "hourly", action: "vm.power", target_id: "v1", vcenter_host_id: "h1", schedule_type: "hourly", schedule_config: { minute: 5 }, action_config: { action: "on" } };
  assert.equal((await scheduledTasksMcpModule.planDryRun?.("opensphere_create_scheduled_task", createArgs, ctx, principal))?.valid, true);
  assert.equal((await scheduledTasksMcpModule.planDryRun?.("opensphere_create_scheduled_task", { ...createArgs, vcenter_host_id: undefined }, ctx, principal))?.valid, false);
  assert.deepEqual(await scheduledTasksMcpModule.execute("opensphere_create_scheduled_task", createArgs, ctx, principal), { vcenter_task_ref: "task-1" });
  for (const tool of ["opensphere_run_scheduled_task", "opensphere_delete_scheduled_task"]) {
    const count = calls.length;
    const plan = await scheduledTasksMcpModule.planDryRun?.(tool, args, ctx, principal);
    assert.equal(plan?.valid, true); assert.equal(calls.length, count);
    assert.equal((await scheduledTasksMcpModule.planDryRun?.(tool, { vcenter_host_id: "h1" }, ctx, principal))?.valid, false);
    await scheduledTasksMcpModule.execute(tool, args, ctx, principal);
    assert.ok(calls.slice(count).some((xml) => xml.includes(tool.includes("_run_") ? "RunScheduledTask" : "RemoveScheduledTask")));
  }
});


test("console policy REST enforces roles and persists updates", async () => {
  const db = new OpenSphereDB(":memory:");
  try {
    const ctx = { db: db.sqlite } as ParityServerContext;
    let role = "", payload: unknown;
    const http = {
      pathname: "/api/v1/console/policy", method: "PATCH",
      requireAuth: (required: string) => { role = required; return { username: "admin" }; },
      readJsonBody: async () => ({ max_concurrent_per_vm: 2, lock_guest_on_disconnect: true }),
      sendJson: (_status: number, value: unknown) => { payload = value; },
    } as unknown as Parameters<typeof scheduledTasksRestHandler>[1];
    assert.equal(await scheduledTasksRestHandler(ctx, http), true);
    assert.equal(role, "Administrator");
    assert.deepEqual(payload, { max_concurrent_per_vm: 2, lock_guest_on_disconnect: true });
  } finally { db.close(); }
});

test("keyboard layouts and MCP dry run", async () => {
  assert.equal(translateKeyboardLayoutText("abc", "us"), "abc");
  assert.equal(translateKeyboardLayoutText("yz", "de"), "zy");
  assert.equal(translateKeyboardLayoutText("az", "fr"), "qw");
  assert.equal(translateKeyboardLayoutText("[", "jp"), "@");
  assert.equal(translateKeyboardLayoutText("#", "uk"), "£");
  const db = new OpenSphereDB(":memory:");
  try {
    const ctx = { db: db.sqlite } as ParityServerContext;
    const result = await scheduledTasksMcpModule.planDryRun?.("opensphere_create_scheduled_task", { name: "snapshot", action: "vm.snapshot", target_id: "v1", schedule_type: "once", schedule_config: { at: "2030-01-01T00:00:00Z" }, action_config: {}, dry_run: true }, ctx, { username: "admin" } as AuthPrincipal);
    assert.equal(result?.valid, true); assert.equal(listScheduledTasks(ctx).length, 0);
  } finally { db.close(); }
});
