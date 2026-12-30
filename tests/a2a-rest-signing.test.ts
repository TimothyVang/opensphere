/**
 * A2A HTTP+JSON binding (1.0 and 0.3) and signed agent cards.
 * Raw-wire assertions pin the formats from a2a.proto / spec §11; the official @a2a-js/sdk
 * REST transports and verifyAgentCardSignature prove client interop.
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { ClientFactory, RestTransportFactory } from "@a2a-js/sdk/client";
import { Role, TaskState, verifyAgentCardSignature } from "@a2a-js/sdk";

type Json = Record<string, any>;

async function startApp(dbPath = ":memory:") {
  const app = createOpenSphereApp({ dbPath, enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = async (username: string, password: string) =>
    ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, password }) })).json()) as Json)
      .access_token as string;
  return { app, base, admin: await login("admin", "OpenSphere!2026"), operator: await login("operator", "Operator!2026") };
}

const sseEvents = (text: string) => text.split("\n\n").filter(Boolean).map((e) => JSON.parse(e.replace(/^data: /, "")) as Json);

test("A2A: agent cards are JWS-signed with a dedicated key and verify with the official SDK", async () => {
  const { app, base, admin } = await startApp();
  const resolveKey = async (kid: string, jku?: string) => {
    assert.equal(jku, `${base}/.well-known/a2a-card-jwks.json`);
    const jwks = (await (await fetch(jku!)).json()) as { keys: Json[] };
    const jwk = jwks.keys.find((k) => k.kid === kid);
    assert.ok(jwk, `kid ${kid} is published`);
    return crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: "jwk" });
  };
  const verify = verifyAgentCardSignature(resolveKey);
  try {
    const card = (await (await fetch(`${base}/.well-known/agent-card.json`)).json()) as Json;
    assert.equal(card.signatures.length, 1);
    const header = JSON.parse(Buffer.from(card.signatures[0].protected, "base64url").toString()) as Json;
    assert.deepEqual([header.alg, header.typ], ["RS256", "JOSE"]);
    await verify(card as never);

    const oidcKids = ((await (await fetch(`${base}/.well-known/jwks.json`)).json()) as { keys: Json[] }).keys.map((k) => k.kid);
    assert.ok(!oidcKids.includes(header.kid), "card key is not an OIDC token-signing key");

    await verify((await (await fetch(`${base}/.well-known/agent.json`)).json()) as never);
    const ext = (await (
      await fetch(`${base}/a2a`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${admin}`, "A2A-Version": "1.0" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "GetExtendedAgentCard", params: {} }),
      })
    ).json()) as Json;
    await verify(ext.result as never);

    await assert.rejects(verify({ ...card, description: "tampered" } as never), "a modified card fails verification");
  } finally {
    await app.close();
  }
});

test("A2A: card signing key persists across restarts", async () => {
  const fs = await import("node:fs");
  fs.mkdirSync(`${process.cwd()}/.scratch/tmp`, { recursive: true });
  const dir = fs.mkdtempSync(`${process.cwd()}/.scratch/tmp/card-key-`);
  const dbPath = `${dir}/card.sqlite`;
  const kidOf = async (base: string) => ((await (await fetch(`${base}/.well-known/a2a-card-jwks.json`)).json()) as { keys: Json[] }).keys[0].kid as string;
  try {
    const first = await startApp(dbPath);
    const kid1 = await kidOf(first.base);
    await first.app.close();
    const second = await startApp(dbPath);
    assert.equal(await kidOf(second.base), kid1, "previously published signatures stay verifiable");
    await second.app.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("A2A HTTP+JSON binding: 1.0 paths, google.rpc errors, SSE without envelopes; 0.3 /v1 proto JSON", async () => {
  const { app, base, admin, operator } = await startApp();
  const rest = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}, token = admin) => {
    const res = await fetch(`${base}/a2a/rest${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body ? { "content-type": "application/a2a+json" } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    return { status: res.status, type: res.headers.get("content-type") ?? "", text, json: text && !text.startsWith("data:") ? (JSON.parse(text) as Json) : null };
  };
  const msg = (text: string, extra: Json = {}) => ({ message: { messageId: crypto.randomUUID(), role: "ROLE_USER", parts: [{ text }], ...extra } });
  try {
    const sent = await rest("POST", "/message:send", msg('opensphere_list_vms {"limit":1}'));
    assert.equal(sent.status, 200);
    assert.match(sent.type, /application\/a2a\+json/);
    const task = sent.json!.task;
    assert.equal(task.status.state, "TASK_STATE_COMPLETED");
    assert.equal(task.artifacts[0].parts[0].data.items.length, 1);

    assert.equal((await rest("GET", `/tasks/${task.id}?historyLength=0`)).json!.history, undefined);
    const listed = (await rest("GET", "/tasks?pageSize=1&includeArtifacts=true")).json!;
    assert.equal(listed.tasks.length, 1);
    assert.ok(listed.tasks[0].artifacts);

    const missing = await rest("GET", "/tasks/does-not-exist");
    assert.equal(missing.status, 404);
    assert.deepEqual([missing.json!.error.code, missing.json!.error.status], [404, "NOT_FOUND"]);
    assert.equal(missing.json!.error.details[0].reason, "TASK_NOT_FOUND");
    const cancelDone = await rest("POST", `/tasks/${task.id}:cancel`, {});
    assert.equal(cancelDone.status, 400);
    assert.equal(cancelDone.json!.error.details[0].reason, "TASK_NOT_CANCELABLE");
    assert.equal((await rest("GET", `/tasks/${task.id}`, undefined, {}, operator)).status, 404, "tasks stay scoped to their owner");
    assert.equal((await rest("POST", `/tasks/${task.id}/pushNotificationConfigs`, { url: "https://hooks.example.com/x" })).json!.error.details[0].reason, "UNSUPPORTED_OPERATION", "no configs on finished tasks");
    const open = (await rest("POST", "/message:send", msg('opensphere_power_vm {"vm_id":"vm-102","action":"off"}'))).json!.task;
    assert.equal((await rest("POST", `/tasks/${open.id}/pushNotificationConfigs`, {})).json!.error.details[0].reason, "INVALID_PARAMS", "a push config without a url is rejected");
    assert.equal((await rest("GET", "/nope")).status, 404);
    assert.equal((await rest("GET", "/tasks", undefined, { "A2A-Version": "9.9" })).json!.error.details[0].reason, "VERSION_NOT_SUPPORTED");
    assert.equal((await rest("GET", "/tasks?pageSize=abc")).status, 400);
    const malformed = await rest("GET", "/tasks/%E0%A4%A");
    assert.equal(malformed.status, 400, "malformed percent-encoding is a client error, not a 500");
    assert.equal(malformed.json!.error.status, "INVALID_ARGUMENT");
    assert.ok(MCP_TOOLS.length >= 48);
    assert.equal((await rest("GET", "/extendedAgentCard")).json!.skills.length, MCP_TOOLS.length);
    assert.equal((await fetch(`${base}/a2a/rest/tasks`)).status, 401, "REST binding requires auth");

    const pending = (await rest("POST", "/message:send", msg('opensphere_power_vm {"vm_id":"vm-101","action":"off"}'))).json!.task;
    assert.equal(pending.status.state, "TASK_STATE_INPUT_REQUIRED");
    const sub = await fetch(`${base}/a2a/rest/tasks/${pending.id}:subscribe`, { headers: { authorization: `Bearer ${admin}` } });
    assert.match(sub.headers.get("content-type") ?? "", /text\/event-stream/);
    const reader = sub.body!.getReader();
    const first = new TextDecoder().decode((await reader.read()).value);
    assert.equal(JSON.parse(first.replace(/^data: /, "")).task.id, pending.id, "subscribe starts with the current Task");
    await rest("POST", "/message:send", msg("confirm", { taskId: pending.id }));
    let tail = "";
    for (let r = await reader.read(); !r.done; r = await reader.read()) tail += new TextDecoder().decode(r.value);
    assert.equal(sseEvents(tail).at(-1)!.statusUpdate.status.state, "TASK_STATE_COMPLETED", "subscription receives the confirmed result and closes");

    const stream = await rest("POST", "/message:stream", msg("opensphere_list_services"));
    assert.deepEqual(sseEvents(stream.text).map((e) => Object.keys(e)[0]), ["task", "artifactUpdate", "statusUpdate"], "REST SSE carries StreamResponse objects, no JSON-RPC envelope");

    // A2A 0.3 HTTP+JSON: /v1 paths and the 0.3 protobuf JSON shapes.
    const legacy = await rest("POST", "/v1/message:send", {
      request: { messageId: "l1", role: "ROLE_USER", content: [{ data: { data: { skill: "opensphere_list_vms", arguments: { limit: 1 } } } }] },
    });
    assert.equal(legacy.status, 200);
    const lt = legacy.json!.task;
    assert.equal(lt.status.state, "TASK_STATE_COMPLETED");
    assert.ok(lt.artifacts[0].parts[0].data.data.items, "0.3 proto DataPart wraps the payload");
    assert.ok(lt.history[0].content, "0.3 proto Message uses content");
    assert.ok((await rest("POST", "/v1/message:send", { request: { messageId: "l2", role: "ROLE_USER", content: [{ text: "hi" }] } })).json!.msg, "0.3 proto returns a Message as {msg}");
    const legacyMissing = await rest("GET", "/v1/tasks/nope");
    assert.equal(legacyMissing.status, 404);
    assert.equal(legacyMissing.json!.code, -32001);
    assert.equal((await rest("GET", "/v1/card")).json!.skills.length, MCP_TOOLS.length, "0.3 authenticated card");
  } finally {
    await app.close();
  }
});

test("A2A: official @a2a-js/sdk REST transport interop (1.0 and 0.3 legacy)", async () => {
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
      const label = legacy ? "REST 0.3" : "REST 1.0";
      const card = (await (await fetch(`${base}/.well-known/agent-card.json`)).json()) as Json;
      card.supportedInterfaces = card.supportedInterfaces.filter((i: Json) => i.protocolBinding === "HTTP+JSON" && i.protocolVersion === (legacy ? "0.3" : "1.0"));
      const factory = new ClientFactory({ transports: [new RestTransportFactory({ fetchImpl: authFetch, legacyCompat: legacy ? { enabled: true } : undefined })] });
      const client = await factory.createFromAgentCard(card as never);

      const listed = (await client.sendMessage(userText('opensphere_list_vms {"limit":2}') as never)) as Json;
      assert.equal(listed.status.state, TaskState.TASK_STATE_COMPLETED, `${label}: completed`);
      assert.equal(listed.artifacts[0].parts[0].content.value.items.length, 2, `${label}: data part decoded`);

      const pending = (await client.sendMessage(userText('opensphere_power_vm {"vm_id":"vm-102","action":"suspend"}') as never)) as Json;
      assert.equal(pending.status.state, TaskState.TASK_STATE_INPUT_REQUIRED, `${label}: confirmation required`);
      const confirmed = (await client.sendMessage(userText("confirm", pending.id) as never)) as Json;
      assert.equal(confirmed.status.state, TaskState.TASK_STATE_COMPLETED);
      assert.equal(((await client.getTask({ id: pending.id, historyLength: 1, tenant: "" } as never)) as Json).id, pending.id);

      const toCancel = (await client.sendMessage(userText('opensphere_power_vm {"vm_id":"vm-102","action":"on"}') as never)) as Json;
      assert.equal(((await client.cancelTask({ id: toCancel.id, tenant: "", metadata: undefined } as never)) as Json).status.state, TaskState.TASK_STATE_CANCELED);
      await assert.rejects(client.cancelTask({ id: toCancel.id, tenant: "", metadata: undefined } as never), (e: Error) => /cancel/i.test(`${e.name} ${e.message}`), `${label}: typed TaskNotCancelable error`);

      const kinds: string[] = [];
      for await (const ev of client.sendMessageStream(userText("opensphere_inventory") as never)) kinds.push((ev as Json).payload?.$case ?? (ev as Json).kind);
      assert.deepEqual(kinds, ["task", "artifactUpdate", "statusUpdate"], `${label}: stream order`);

      if (!legacy) {
        const lt = (await client.listTasks({ pageSize: 2, status: 0, tenant: "", contextId: "", pageToken: "", includeArtifacts: false } as never)) as Json;
        assert.equal(lt.tasks.length, 2);
      }
    }
  } finally {
    await app.close();
  }
});
