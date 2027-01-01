/**
 * MCP + A2A conformance and interoperability tests.
 * Raw-wire assertions pin the protocol shapes; the official @modelcontextprotocol/sdk
 * and @a2a-js/sdk clients prove real-client interop (1.0 and 0.3 legacy).
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ClientFactory, JsonRpcTransportFactory, RestTransportFactory } from "@a2a-js/sdk/client";
import { Role, TaskState, verifyAgentCardSignature } from "@a2a-js/sdk";

type Json = Record<string, any>;

async function startApp(options: Parameters<typeof createOpenSphereApp>[0] = {}) {
  const app = createOpenSphereApp({ ...options, dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = async (username: string, password: string) =>
    ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, password }) })).json()) as Json)
      .access_token as string;
  return { app, base, admin: await login("admin", "OpenSphere!2026"), auditor: await login("auditor", "Auditor!2026"), operator: await login("operator", "Operator!2026") };
}

function poster(base: string, path: string, token: string) {
  return async (body: unknown, headers: Record<string, string> = {}) => {
    const res = await fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}`, ...headers },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, headers: res.headers, text, json: text ? (JSON.parse(text) as Json) : null };
  };
}

test("MCP: handshake, stateless 2026-07-28 discovery, and Streamable HTTP rules", async () => {
  const { app, base, admin } = await startApp();
  const mcp = poster(base, "/mcp", admin);
  try {
    const init = await mcp({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
    assert.equal(init.json!.result.protocolVersion, "2025-03-26", "negotiates down to a supported client version");
    const initUnknown = await mcp({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } });
    assert.equal(initUnknown.json!.result.protocolVersion, "2025-11-25", "offers latest for unknown versions");
    assert.ok(init.json!.result.instructions.includes("dry_run"));
    assert.match(init.json!.result.instructions, /tools\/list advertises core VM tools/);

    const notif = await mcp({ jsonrpc: "2.0", method: "notifications/initialized" });
    assert.equal(notif.status, 202);
    assert.equal(notif.text, "");

    assert.deepEqual((await mcp({ jsonrpc: "2.0", id: 3, method: "ping" })).json!.result, {});

    const discover = await mcp({ jsonrpc: "2.0", id: 4, method: "server/discover", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } } }, { "MCP-Protocol-Version": "2026-07-28" });
    assert.equal(discover.json!.result.resultType, "complete");
    assert.equal(discover.json!.result.cacheScope, "private");
    assert.equal(discover.json!.result._meta["io.modelcontextprotocol/serverInfo"].name, "opensphere-mcp");

    assert.equal((await mcp({ jsonrpc: "2.0", id: 5, method: "ping" }, { "MCP-Protocol-Version": "2024-01-01" })).status, 400);
    assert.equal((await mcp({ jsonrpc: "2.0", id: 6, method: "ping" }, { Origin: "https://evil.example" })).status, 403);
    const parse = await mcp("{not json");
    assert.equal(parse.status, 400);
    assert.equal(parse.json!.error.code, -32700);
    const batch = await mcp([{ jsonrpc: "2.0", id: 7, method: "ping" }, { jsonrpc: "2.0", method: "notifications/cancelled" }]);
    assert.equal(batch.json!.length, 1);
    assert.equal((await fetch(`${base}/mcp`, { headers: { authorization: `Bearer ${admin}` } })).status, 405);

    const unauth = await fetch(`${base}/mcp`, { method: "POST", body: "{}" });
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get("www-authenticate") ?? "", /resource_metadata=".*\/\.well-known\/oauth-protected-resource\/mcp"/);
    const prm = (await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json()) as Json;
    assert.equal(prm.resource, `${base}/mcp`);
    assert.deepEqual(prm.authorization_servers, [base]);
    assert.equal(((await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json()) as Json).issuer, base);
    const unknownWk = await fetch(`${base}/.well-known/does-not-exist`);
    assert.equal(unknownWk.status, 404);
    assert.match(unknownWk.headers.get("content-type") ?? "", /json/);
  } finally {
    await app.close();
  }
});

test("MCP: annotations, structured output, validation, paging, and real dry_run plans", async () => {
  const { app, base, admin, auditor } = await startApp();
  const mcp = poster(base, "/mcp", admin);
  const call = async (name: string, args: unknown) => (await mcp({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })).json!.result as Json;
  try {
    const tools = (await mcp({ jsonrpc: "2.0", id: 1, method: "tools/list" })).json!.result.tools as Json[];
    const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
    assert.equal(byName.opensphere_list_vms.annotations.readOnlyHint, true);
    assert.equal(byName.opensphere_power_vm.annotations.destructiveHint, true);
    assert.equal(byName.opensphere_create_vm.annotations.destructiveHint, false);
    assert.ok(tools.every((t) => t.outputSchema?.type === "object" && t.title));
    assert.deepEqual(tools.map((t) => t.name).sort(), [
      "opensphere_acquire_console_ticket",
      "opensphere_clone_vm",
      "opensphere_create_vm",
      "opensphere_create_vm_snapshot",
      "opensphere_delete_vm",
      "opensphere_delete_vm_snapshot",
      "opensphere_inventory",
      "opensphere_list_datastores",
      "opensphere_list_networks",
      "opensphere_list_vm_snapshots",
      "opensphere_list_vms",
      "opensphere_power_vm",
      "opensphere_reconfigure_vm",
      "opensphere_revert_vm_snapshot",
      "opensphere_task_status",
    ]);
    const auditorMcp = poster(base, "/mcp", auditor);
    const auditorTools = (await auditorMcp({ jsonrpc: "2.0", id: 1, method: "tools/list" })).json!.result.tools as Json[];
    assert.ok(auditorTools.every((t) => t.annotations.readOnlyHint), "ReadOnly role sees only read-only tools");
    assert.ok(auditorTools.some((t) => t.name === "opensphere_list_vms"));

    const hiddenRead = await auditorMcp({
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: "opensphere_export_nftables", arguments: {} },
    });
    assert.ok(hiddenRead.json!.result?.structuredContent, "a hidden tool can still be called by name");
    const hiddenWrite = await auditorMcp({
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: "opensphere_create_backup", arguments: { vm_id: "vm-101", dry_run: true } },
    });
    assert.equal(hiddenWrite.json!.error.code, -32003, "hiding a write tool does not bypass RBAC");

    const page1 = await call("opensphere_list_vms", { limit: 2 });
    assert.equal(page1.structuredContent.items.length, 2);
    assert.equal(page1.structuredContent.total, 5);
    assert.ok(page1.structuredContent.next_cursor);
    assert.deepEqual(JSON.parse(page1.content[0].text), page1.structuredContent, "text mirrors structuredContent compactly");
    assert.ok(!page1.content[0].text.includes("\n"));
    const page3 = await call("opensphere_list_vms", { limit: 2, cursor: (await call("opensphere_list_vms", { limit: 2, cursor: page1.structuredContent.next_cursor })).structuredContent.next_cursor });
    assert.equal(page3.structuredContent.items.length, 1);
    assert.equal(page3.structuredContent.next_cursor, null);
    const filtered = await call("opensphere_list_vms", { power_state: "poweredOff", fields: ["id"] });
    assert.deepEqual(filtered.structuredContent.items, [{ id: "vm-104" }]);

    const summary = await call("opensphere_inventory", {});
    const full = await call("opensphere_inventory", { detail: "full" });
    assert.ok(summary.content[0].text.length * 2 < full.content[0].text.length, "summary inventory is less than half the size of full");

    const bad = await call("opensphere_power_vm", { vm_id: 5, bogus: true });
    assert.equal(bad.isError, true);
    assert.match(bad.content[0].text, /action is required.*vm_id must be string.*bogus is not a recognized argument/);
    const protoKey = await call("opensphere_power_vm", JSON.parse('{"vm_id":"vm-101","action":"on","constructor":{"x":1},"__proto__":{"y":1}}'));
    assert.equal(protoKey.isError, true, "inherited/prototype keys are not treated as declared arguments");
    assert.match(protoKey.content[0].text, /constructor is not a recognized argument/);
    const huge = await call("opensphere_create_vm", { name: "x", host_id: "host-01", datastore_id: "ds-nvme-01", network_id: "net-prod", vcpus: 1e15, dry_run: true });
    assert.match(huge.content[0].text, /vcpus must be <= 256/);
    const missingVm = await call("opensphere_create_backup", { vm_id: "vm-nope" });
    assert.equal(missingVm.isError, true, "tool failures are isError results, not HTTP errors");

    const invalidPlan = await call("opensphere_power_vm", { vm_id: "vm-nope", action: "off", dry_run: true });
    assert.equal(invalidPlan.structuredContent.valid, false);
    assert.deepEqual(invalidPlan.structuredContent.errors, ["VM vm-nope not found"]);
    const plan = await call("opensphere_power_vm", { vm_id: "vm-101", action: "off", dry_run: true });
    assert.equal(plan.structuredContent.valid, true);
    assert.deepEqual([plan.structuredContent.plan.from, plan.structuredContent.plan.to], ["poweredOn", "poweredOff"]);
    const vmAfterPlan = (await call("opensphere_list_vms", { fields: ["id", "power_state"] })).structuredContent.items.find((v: Json) => v.id === "vm-101");
    assert.equal(vmAfterPlan.power_state, "poweredOn", "dry_run changes nothing");
    const haPlan = await call("opensphere_ha_failover", { host_id: "host-01", dry_run: true });
    assert.deepEqual(haPlan.structuredContent.plan.affected_vms.map((v: Json) => v.id).sort(), ["vm-101", "vm-102"]);
    const migrateSame = await call("opensphere_migrate_vm", { vm_id: "vm-101", host_id: "host-01", dry_run: true });
    assert.equal(migrateSame.structuredContent.valid, false);
  } finally {
    await app.close();
  }
});

test("MCP: full list and official @modelcontextprotocol/sdk client interop", async () => {
  const previousProfile = process.env.OPENSPHERE_MCP_TOOL_PROFILE;
  process.env.OPENSPHERE_MCP_TOOL_PROFILE = "full";
  const { app, base, admin, auditor } = await startApp().finally(() => {
    if (previousProfile === undefined) delete process.env.OPENSPHERE_MCP_TOOL_PROFILE;
    else process.env.OPENSPHERE_MCP_TOOL_PROFILE = previousProfile;
  });
  const client = new McpClient({ name: "opensphere-interop", version: "1.0.0" });
  try {
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${admin}` } } }));
    assert.equal(client.getServerVersion()?.name, "opensphere-mcp");
    const { tools } = await client.listTools();
    assert.ok(MCP_TOOLS.length >= 48);
    assert.equal(tools.length, MCP_TOOLS.length);
    const auditorTools = (await poster(base, "/mcp", auditor)({ jsonrpc: "2.0", id: 1, method: "tools/list" })).json!.result.tools as Json[];
    assert.ok(auditorTools.some((t) => t.name === "opensphere_list_vcenter_events"));
    assert.ok(auditorTools.every((t) => t.annotations.readOnlyHint), "full discovery does not reveal mutations to ReadOnly");
    // The SDK validates structuredContent against each tool's outputSchema and throws on mismatch.
    for (const [name, args] of [
      ["opensphere_list_vms", { limit: 1 }],
      ["opensphere_inventory", {}],
      ["opensphere_export_nftables", {}],
      ["opensphere_power_vm", { vm_id: "vm-101", action: "suspend", dry_run: true }],
    ] as const) {
      const res = await client.callTool({ name, arguments: args });
      assert.ok(res.structuredContent, `${name} returns structuredContent`);
    }
    const bad = await client.callTool({ name: "opensphere_power_vm", arguments: {} });
    assert.equal(bad.isError, true);
    await client.ping();
  } finally {
    await client.close();
    await app.close();
  }
});

test("A2A: agent card for 1.0 and 0.3, public vs extended skills, caching", async () => {
  const { app, base, auditor } = await startApp();
  try {
    const res = await fetch(`${base}/.well-known/agent-card.json`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("cache-control") ?? "", /max-age/);
    const etag = res.headers.get("etag")!;
    assert.equal((await fetch(`${base}/.well-known/agent-card.json`, { headers: { "If-None-Match": etag } })).status, 304);
    const card = (await res.json()) as Json;
    for (const f of ["name", "description", "supportedInterfaces", "version", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"]) assert.ok(card[f], `1.0 field ${f}`);
    assert.deepEqual(
      card.supportedInterfaces.map((i: Json) => `${i.protocolBinding}@${i.protocolVersion}`),
      ["JSONRPC@1.0", "HTTP+JSON@1.0", "JSONRPC@0.3", "HTTP+JSON@0.3"],
    );
    assert.deepEqual(card.additionalInterfaces.map((i: Json) => i.transport), ["JSONRPC", "HTTP+JSON"], "0.3 clients see both transports");
    assert.equal(card.url, `${base}/a2a`, "0.3 url field");
    assert.equal(card.preferredTransport, "JSONRPC");
    assert.ok(card.securitySchemes.bearer.httpAuthSecurityScheme && card.securitySchemes.bearer.type === "http");
    assert.ok(card.skills.every((s: Json) => s.id && s.name && s.description && s.tags.length && s.examples.length));
    assert.ok(!card.skills.some((s: Json) => s.id === "opensphere_ha_failover"), "privileged skills are not on the public card");

    const ext = (await poster(base, "/a2a", auditor)({ jsonrpc: "2.0", id: 1, method: "GetExtendedAgentCard", params: {} }, { "A2A-Version": "1.0" })).json!.result as Json;
    assert.ok(ext.skills.every((s: Json) => !/Requires role (Operator|Administrator)/.test(s.description)), "extended card is filtered by caller role");
    const legacy = (await (await fetch(`${base}/.well-known/agent.json`)).json()) as Json;
    assert.ok(legacy.supportedInterfaces && legacy.tools_count === MCP_TOOLS.length, "legacy agent.json carries the A2A card and OpenSphere fields");
  } finally {
    await app.close();
  }
});

test("A2A 1.0 wire: tasks, destructive confirmation, isolation, versions, streaming", async () => {
  const { app, base, admin, operator } = await startApp();
  const a2a = poster(base, "/a2a", admin);
  const v1 = (method: string, params: unknown) => a2a({ jsonrpc: "2.0", id: 1, method, params }, { "A2A-Version": "1.0" });
  const msg = (parts: unknown[], extra: Json = {}) => ({ message: { messageId: crypto.randomUUID(), role: "ROLE_USER", parts, ...extra } });
  try {
    const done = (await v1("SendMessage", msg([{ data: { skill: "opensphere_list_vms", arguments: { limit: 1 } }, mediaType: "application/json" }]))).json!.result.task;
    assert.equal(done.status.state, "TASK_STATE_COMPLETED");
    assert.equal(done.artifacts[0].parts[0].data.total, 5);
    assert.equal(done.artifacts[0].parts[0].mediaType, "application/json");
    assert.match(done.artifacts[0].parts[1].text, /1 item\(s\) of 5/);
    assert.equal(done.kind, undefined, "no kind discriminator in 1.0");

    const textOnly = (await v1("SendMessage", { ...msg([{ text: "opensphere_list_vms {\"limit\":1}" }]), configuration: { acceptedOutputModes: ["text/plain"] } })).json!.result.task;
    assert.equal(textOnly.artifacts[0].parts.length, 1);
    assert.equal(JSON.parse(textOnly.artifacts[0].parts[0].text).total, 5);

    const help = (await v1("SendMessage", msg([{ text: "what can you do?" }]))).json!.result;
    assert.ok(help.message && help.message.role === "ROLE_AGENT", "unstructured text gets a help Message, not a task");

    const pending = (await v1("SendMessage", msg([{ data: { skill: "opensphere_power_vm", arguments: { vm_id: "vm-101", action: "off" } } }]))).json!.result.task;
    assert.equal(pending.status.state, "TASK_STATE_INPUT_REQUIRED");
    assert.equal(pending.artifacts[0].parts[0].data.plan.to, "poweredOff");
    const confirmed = (await v1("SendMessage", msg([{ data: { confirm: true } }], { taskId: pending.id }))).json!.result.task;
    assert.equal(confirmed.status.state, "TASK_STATE_COMPLETED");
    assert.equal(confirmed.artifacts.at(-1).parts[0].data.power_state, "poweredOff");
    const again = await v1("SendMessage", msg([{ text: "confirm" }], { taskId: pending.id }));
    assert.equal(again.json!.error.code, -32004, "terminal tasks reject new messages");

    const declined = (await v1("SendMessage", msg([{ data: { skill: "opensphere_prune_backups", arguments: { retention_count: 0 } } }]))).json!.result.task;
    assert.equal(declined.status.state, "TASK_STATE_INPUT_REQUIRED");
    assert.equal((await v1("SendMessage", msg([{ text: "cancel" }], { taskId: declined.id }))).json!.result.task.status.state, "TASK_STATE_CANCELED");
    const direct = (await v1("SendMessage", msg([{ data: { skill: "opensphere_power_vm", arguments: { vm_id: "vm-101", action: "on" }, confirm: true } }]))).json!.result.task;
    assert.equal(direct.status.state, "TASK_STATE_COMPLETED", "confirm=true skips the confirmation round trip");

    const got = (await v1("GetTask", { id: pending.id, historyLength: 1 })).json!.result;
    assert.equal(got.history.length, 1);
    assert.equal((await v1("GetTask", { id: pending.id, historyLength: 0 })).json!.result.history, undefined);
    assert.equal((await v1("CancelTask", { id: pending.id })).json!.error.code, -32002);

    const list = (await v1("ListTasks", { pageSize: 2 })).json!.result;
    assert.equal(list.tasks.length, 2);
    assert.equal(list.totalSize, 5, "five tasks; the help reply was a Message, not a task");
    assert.ok(list.nextPageToken);
    const completedOnly = (await v1("ListTasks", { status: "TASK_STATE_COMPLETED" })).json!.result;
    assert.ok(completedOnly.tasks.every((t: Json) => t.status.state === "TASK_STATE_COMPLETED"));

    const other = poster(base, "/a2a", operator);
    const foreign = await other({ jsonrpc: "2.0", id: 1, method: "GetTask", params: { id: pending.id } }, { "A2A-Version": "1.0" });
    assert.equal(foreign.json!.error.code, -32001, "another principal's task is indistinguishable from a missing one");
    assert.equal((await other({ jsonrpc: "2.0", id: 1, method: "ListTasks", params: {} }, { "A2A-Version": "1.0" })).json!.result.totalSize, 0);

    const rbac = (await other({ jsonrpc: "2.0", id: 1, method: "SendMessage", params: msg([{ data: { skill: "opensphere_ha_failover", arguments: { host_id: "host-01" }, confirm: true } }]) }, { "A2A-Version": "1.0" })).json!.result.task;
    assert.equal(rbac.status.state, "TASK_STATE_REJECTED");

    const badVersion = await a2a({ jsonrpc: "2.0", id: 1, method: "GetTask", params: { id: "x" } }, { "A2A-Version": "2.0" });
    assert.equal(badVersion.json!.error.code, -32009);
    assert.equal(badVersion.json!.error.data[0]["@type"], "type.googleapis.com/google.rpc.ErrorInfo");
    const sideEffectGuard = await v1("SendMessage", {
      ...msg([{ data: { skill: "opensphere_power_vm", arguments: { vm_id: "vm-105", action: "off" }, confirm: true } }]),
      configuration: { historyLength: -1 },
    });
    assert.equal(sideEffectGuard.json!.error.code, -32602);
    const vm105 = (await v1("SendMessage", msg([{ text: 'opensphere_list_vms {"name_contains":"elastic","fields":["power_state"]}' }]))).json!.result.task;
    assert.equal(vm105.artifacts[0].parts[0].data.items[0].power_state, "poweredOn", "invalid params are rejected before any tool runs");
    assert.equal((await v1("ListTasks", { statusTimestampAfter: "not-a-date" })).json!.error.code, -32602);
    const openTask = (await v1("SendMessage", msg([{ data: { skill: "opensphere_power_vm", arguments: { vm_id: "vm-102", action: "off" } } }]))).json!.result.task;
    assert.equal((await v1("CreateTaskPushNotificationConfig", { taskId: openTask.id, url: "http://127.0.0.1:1/hook" })).json!.error.code, -32602, "push webhooks to private addresses are refused");
    assert.equal((await v1("SendMessage", msg([{ url: "https://x/y.pdf", mediaType: "application/pdf" }]))).json!.error.code, -32005);

    const stream = await fetch(`${base}/a2a`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${admin}`, "A2A-Version": "1.0" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "SendStreamingMessage", params: msg([{ text: "opensphere_verify_audit" }]) }),
    });
    assert.match(stream.headers.get("content-type") ?? "", /text\/event-stream/);
    const events = (await stream.text()).split("\n\n").filter(Boolean).map((e) => JSON.parse(e.replace(/^data: /, "")) as Json);
    assert.deepEqual(events.map((e) => Object.keys(e.result)[0]), ["task", "artifactUpdate", "statusUpdate"]);
    assert.ok(events.every((e) => e.jsonrpc === "2.0" && e.id === 9));
    assert.equal(events[2].result.statusUpdate.status.state, "TASK_STATE_COMPLETED");
  } finally {
    await app.close();
  }
});

test("A2A 0.3 wire compatibility (no A2A-Version header)", async () => {
  const { app, base, admin } = await startApp();
  const a2a = poster(base, "/a2a", admin);
  try {
    const task = (await a2a({ jsonrpc: "2.0", id: 1, method: "message/send", params: { message: { kind: "message", messageId: "m1", role: "user", parts: [{ kind: "data", data: { skill: "opensphere_list_vms", arguments: { limit: 1 } } }] } } })).json!.result;
    assert.equal(task.kind, "task", "0.3 returns the Task directly with kind");
    assert.equal(task.status.state, "completed");
    assert.equal(task.artifacts[0].parts[0].kind, "data");
    const got = (await a2a({ jsonrpc: "2.0", id: 2, method: "tasks/get", params: { id: task.id } })).json!.result;
    assert.equal(got.history[0].role, "user");
    assert.equal((await a2a({ jsonrpc: "2.0", id: 3, method: "ListTasks", params: {} }, { "A2A-Version": "0.3" })).json!.error.code, -32004);

    const stream = await fetch(`${base}/a2a`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${admin}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "message/stream", params: { message: { kind: "message", messageId: "m2", role: "user", parts: [{ kind: "text", text: "opensphere_list_drivers" }] } } }),
    });
    const events = (await stream.text()).split("\n\n").filter(Boolean).map((e) => JSON.parse(e.replace(/^data: /, "")).result as Json);
    assert.deepEqual(events.map((e) => e.kind), ["task", "artifact-update", "status-update"]);
    assert.equal(events[2].final, true);
  } finally {
    await app.close();
  }
});

test("A2A: official @a2a-js/sdk client interop (1.0 and 0.3 legacy transports)", async () => {
  const { app, base, admin } = await startApp();
  const authFetch: typeof fetch = (input, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${admin}`);
    return fetch(input, { ...init, headers });
  };
  const userText = (text: string, taskId = "") => ({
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
  });
  try {
    for (const legacy of [false, true]) {
      const card = (await (await fetch(`${base}/.well-known/agent-card.json`)).json()) as Json;
      card.supportedInterfaces = card.supportedInterfaces.filter((i: Json) => i.protocolBinding === "JSONRPC" && i.protocolVersion === (legacy ? "0.3" : "1.0"));
      const factory = new ClientFactory({ transports: [new JsonRpcTransportFactory({ fetchImpl: authFetch, legacyCompat: legacy ? { enabled: true } : undefined })] });
      const client = await factory.createFromAgentCard(card as never);
      const label = legacy ? "0.3" : "1.0";

      const listed = (await client.sendMessage(userText('opensphere_list_vms {"limit":2}') as never)) as Json;
      assert.equal(listed.status.state, TaskState.TASK_STATE_COMPLETED, `${label}: completed`);
      assert.equal(listed.artifacts[0].parts[0].content.value.items.length, 2);

      const pending = (await client.sendMessage(userText('opensphere_power_vm {"vm_id":"vm-103","action":"suspend"}') as never)) as Json;
      assert.equal(pending.status.state, TaskState.TASK_STATE_INPUT_REQUIRED, `${label}: destructive call waits for confirmation`);
      const confirmed = (await client.sendMessage(userText("confirm", pending.id) as never)) as Json;
      assert.equal(confirmed.status.state, TaskState.TASK_STATE_COMPLETED);
      const fetched = (await client.getTask({ id: pending.id, historyLength: 2, tenant: "" } as never)) as Json;
      assert.equal(fetched.id, pending.id);

      const toCancel = (await client.sendMessage(userText('opensphere_power_vm {"vm_id":"vm-103","action":"on"}') as never)) as Json;
      assert.equal(((await client.cancelTask({ id: toCancel.id, tenant: "", metadata: undefined } as never)) as Json).status.state, TaskState.TASK_STATE_CANCELED);

      const kinds: string[] = [];
      for await (const ev of client.sendMessageStream(userText("opensphere_inventory") as never)) kinds.push((ev as Json).payload?.$case ?? (ev as Json).kind);
      assert.deepEqual(kinds, ["task", "artifactUpdate", "statusUpdate"], `${label}: stream event order`);

      if (!legacy) {
        const extended = (await client.getAgentCard()) as Json;
        assert.equal(extended.skills.length, MCP_TOOLS.length, "admin's extended card lists every skill");
      }
    }
  } finally {
    await app.close();
  }
});
