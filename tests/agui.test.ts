import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { HttpAgent } from "@ag-ui/client";
import type { Message } from "@ag-ui/core";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { UI_TOOLS } from "../apps/web/src/components/assistant/uiTools.js";
import { streamAguiRun } from "../apps/web/src/components/assistant/aguiStream.js";
import { healStreamingMarkdown } from "../apps/web/src/components/assistant/Markdown.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { sweepExpiredVmLeases } from "../apps/server/src/virtualization/vcenter-scheduled-tasks.js";

type Json = Record<string, any>;

/** OpenAI-compatible fake: first turn calls a server tool and a UI tool, second turn answers. */
async function fakeModel() {
  const seen: Json = {};
  const server = http.createServer(async (req, res) => {
    let raw = "";
    for await (const c of req) raw += c;
    res.setHeader("content-type", "application/json");
    const url = new URL(req.url ?? "/", "http://x");
    if (url.pathname.endsWith("/models")) return res.end(JSON.stringify({ data: [{ id: "gpt-test" }] }));
    const body = JSON.parse(raw);
    seen.system = body.messages[0].content;
    seen.toolNames = (body.tools as Json[]).map((t) => t.function.name);
    const hasTool = (body.messages as Json[]).some((m) => m.role === "tool");
    if (!hasTool) {
      return res.end(
        JSON.stringify({
          choices: [
            {
              message: {
                content: null,
                tool_calls: [
                  { id: "a", type: "function", function: { name: "opensphere_list_vms", arguments: JSON.stringify({ limit: 3 }) } },
                  { id: "b", type: "function", function: { name: "show_cards", arguments: JSON.stringify({ cards: [{ label: "VMs", value: 5, tone: "good" }] }) } },
                ],
              },
            },
          ],
        }),
      );
    }
    res.end(JSON.stringify({ choices: [{ message: { content: "You have **5 VMs**; the card above shows the count." } }] }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen, close: () => new Promise((r) => server.close(r)) };
}

test("AG-UI: official HttpAgent runs the assistant; server tools stream results, UI tools stream as frontend calls", async () => {
  const fake = await fakeModel();
  const prev = process.env.OPENSPHERE_AI_URL_OPENAI;
  process.env.OPENSPHERE_AI_URL_OPENAI = `${fake.base}/v1`;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const headers = { authorization: `Bearer ${admin}`, "content-type": "application/json" };
    assert.equal((await fetch(`${base}/api/v1/ai/providers/openai/key`, { method: "POST", headers, body: JSON.stringify({ api_key: "sk-test-key-123" }) })).status, 200);

    const events: string[] = [];
    const uiCalls: Array<{ name: string; args: Json }> = [];
    const results: string[] = [];
    let text = "";
    let live = "";
    const agent = new HttpAgent({ url: `${base}/api/v1/ai/agui`, headers: { Authorization: `Bearer ${admin}` }, threadId: "t1" });
    agent.messages = [{ id: "u1", role: "user", content: "How many VMs do I have?" } as Message];
    await agent.runAgent(
      {
        tools: UI_TOOLS,
        context: [{ description: "Selected VM", value: '{"name":"ubuntu-app-01"}' }],
        forwardedProps: { provider: "openai" },
      },
      {
        onEvent: ({ event }) => void events.push(event.type),
        onToolCallEndEvent: ({ toolCallName, toolCallArgs }) => void (toolCallName.startsWith("show_") && uiCalls.push({ name: toolCallName, args: toolCallArgs })),
        onToolCallResultEvent: ({ event }) => void results.push(event.toolCallId),
        onTextMessageEndEvent: ({ textMessageBuffer }) => void (text = textMessageBuffer),
        // What the console shows while streaming (AssistantDrawer): the buffer is the text before this delta.
        onTextMessageContentEvent: ({ event, textMessageBuffer }) => void (live = textMessageBuffer + event.delta),
      },
    );

    assert.equal(events[0], "RUN_STARTED");
    assert.equal(events.at(-1), "RUN_FINISHED");
    assert.ok(events.includes("TOOL_CALL_RESULT"), "the OpenSphere tool streamed its result");
    assert.equal(results.length, 1, "only the server tool has a server-side result");
    assert.deepEqual(uiCalls, [{ name: "show_cards", args: { cards: [{ label: "VMs", value: 5, tone: "good" }] } }]);
    assert.equal(text, "You have **5 VMs**; the card above shows the count.");
    assert.equal(live, text, "the streamed text ends with the last chunk (a reply longer than one 48-char chunk)");
    assert.ok(events.filter((e) => e === "TEXT_MESSAGE_CONTENT").length >= 1);
    assert.ok(fake.seen.toolNames.includes("show_cards") && fake.seen.toolNames.includes("opensphere_list_vms"), "model saw MCP and UI tools");
    assert.match(fake.seen.system, /Selected VM: \{"name":"ubuntu-app-01"\}/, "AG-UI context reaches the model");

    // Errors come back as RUN_ERROR, not a broken stream.
    const failing = new HttpAgent({ url: `${base}/api/v1/ai/agui`, headers: { Authorization: `Bearer ${admin}` } });
    failing.messages = [{ id: "u2", role: "user", content: "hi" } as Message];
    let runError = "";
    await failing.runAgent({ forwardedProps: { provider: "anthropic" } }, { onRunErrorEvent: ({ event }) => void (runError = event.message) }).catch(() => undefined);
    assert.match(runError, /not connected/);
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_AI_URL_OPENAI;
    else process.env.OPENSPHERE_AI_URL_OPENAI = prev;
    await app.close();
    await fake.close();
  }
});

test("AG-UI & HTTP optimizations: live SSE token deltas, parallel read tools, lightweight client, Markdown healing, and Brotli compression", async () => {
  assert.equal(healStreamingMarkdown("Hello **world"), "Hello **world**");
  assert.equal(healStreamingMarkdown("Run `ls -la"), "Run `ls -la`");
  assert.equal(healStreamingMarkdown("```sh\necho hi"), "```sh\necho hi\n```");

  const sseModel = http.createServer(async (req, res) => {
    if ((req.url ?? "").endsWith("/models")) {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ data: [{ id: "gpt-stream" }] }));
      return;
    }
    let raw = "";
    for await (const c of req) raw += c;
    const body = JSON.parse(raw) as Json;
    const hasTool = (body.messages as Json[]).some((m) => m.role === "tool");
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store" });
    if (!hasTool) {
      const calls = [
        { index: 0, id: "tc_1", type: "function", function: { name: "opensphere_inventory", arguments: "{}" } },
        { index: 1, id: "tc_2", type: "function", function: { name: "opensphere_list_datastores", arguments: "{}" } },
        { index: 2, id: "tc_3", type: "function", function: { name: "show_cards", arguments: '{"cards":[{"label":"OK","value":1}]}' } },
      ];
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { tool_calls: calls } }] })}\n\n`);
      res.write("data: [DONE]\n\n");
      res.end();
      return;
    }
    for (const tok of ["Live ", "**streamed** ", "answer."]) {
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: tok } }] })}\n\n`);
    }
    res.write("data: [DONE]\n\n");
    res.end();
  });
  const { promise: listening, resolve: onListen } = Promise.withResolvers<void>();
  sseModel.listen(0, "127.0.0.1", onListen);
  await listening;
  const prev = process.env.OPENSPHERE_AI_URL_OPENAI;
  process.env.OPENSPHERE_AI_URL_OPENAI = `http://127.0.0.1:${(sseModel.address() as AddressInfo).port}/v1`;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    await fetch(`${base}/api/v1/ai/providers/openai/key`, {
      method: "POST",
      headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" },
      body: JSON.stringify({ api_key: "sk-stream", model: "gpt-stream" }),
    });

    // Verify Brotli compression on large JSON endpoints (> 1 KiB)
    const { promise: rawHeaderP, resolve: onRawHeader } = Promise.withResolvers<string>();
    http.get(`${base}/api/v1/openapi.json`, { headers: { "Accept-Encoding": "br, gzip" } }, (r) => {
      r.resume();
      onRawHeader(String(r.headers["content-encoding"] ?? ""));
    });
    assert.equal(await rawHeaderP, "br");

    // Verify parallel read-only tool execution + live SSE token streaming via streamAguiRun
    let activeCalls = 0;
    let maxConcurrent = 0;
    const { promise: bothEntered, resolve: releaseBarrier } = Promise.withResolvers<void>();
    const origCall = app.mcp.callToolAndWait.bind(app.mcp);
    app.mcp.callToolAndWait = async (...args: Parameters<typeof origCall>) => {
      activeCalls++;
      maxConcurrent = Math.max(maxConcurrent, activeCalls);
      if (activeCalls >= 2) releaseBarrier();
      await bothEntered;
      try {
        return await origCall(...args);
      } finally {
        activeCalls--;
      }
    };

    const deltas: string[] = [];
    const uiSeen: string[] = [];
    let finalText = "";
    await streamAguiRun(
      {
        url: `${base}/api/v1/ai/agui`,
        token: admin,
        threadId: "t-stream",
        messages: [{ id: "m1", role: "user", content: "Stream status" }],
        tools: UI_TOOLS,
        context: [],
        forwardedProps: { provider: "openai", allow_changes: false },
      },
      {
        onTextDelta: (full, delta) => {
          finalText = full;
          deltas.push(delta);
        },
        onToolCallEnd: (_id, name) => {
          if (name === "show_cards") uiSeen.push(name);
        },
      },
    );
    assert.equal(maxConcurrent, 2, "both read-only server MCP tools ran concurrently");
    assert.deepEqual(deltas, ["Live ", "**streamed** ", "answer."]);
    assert.equal(finalText, "Live **streamed** answer.");
    assert.deepEqual(uiSeen, ["show_cards"]);
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_AI_URL_OPENAI;
    else process.env.OPENSPHERE_AI_URL_OPENAI = prev;
    await app.close();
    const { promise: closed, resolve: onClose } = Promise.withResolvers<void>();
    sseModel.close(() => onClose());
    await closed;
  }
});

test("Wave 2: scoped AI tool schemas with on-demand unlock, enriched count_by, and automatic VM sandbox TTL leases", async () => {
  const rounds: Array<{ toolCount: number; hasTerraform: boolean; hasUnlock: boolean }> = [];
  const unlockModel = http.createServer(async (req, res) => {
    res.setHeader("content-type", "application/json");
    if ((req.url ?? "").endsWith("/models")) {
      res.end(JSON.stringify({ data: [{ id: "gpt-unlock" }] }));
      return;
    }
    let raw = "";
    for await (const c of req) raw += c;
    const body = JSON.parse(raw) as Json;
    const names = ((body.tools ?? []) as Json[]).map((t) => String(t.function.name));
    rounds.push({
      toolCount: names.length,
      hasTerraform: names.includes("opensphere_terraform_plan"),
      hasUnlock: names.includes("unlock_opensphere_tools"),
    });
    const hasTool = (body.messages as Json[]).some((m) => m.role === "tool");
    if (!hasTool) {
      res.end(
        JSON.stringify({
          choices: [
            {
              message: {
                content: null,
                tool_calls: [{ id: "u1", type: "function", function: { name: "unlock_opensphere_tools", arguments: '{"domains":["terraform"]}' } }],
              },
            },
          ],
        }),
      );
      return;
    }
    res.end(JSON.stringify({ choices: [{ message: { content: "Terraform tools unlocked." } }] }));
  });
  const { promise: listening, resolve: onListen } = Promise.withResolvers<void>();
  unlockModel.listen(0, "127.0.0.1", onListen);
  await listening;
  const prev = process.env.OPENSPHERE_AI_URL_OPENAI;
  process.env.OPENSPHERE_AI_URL_OPENAI = `http://127.0.0.1:${(unlockModel.address() as AddressInfo).port}/v1`;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const H = { authorization: `Bearer ${admin}`, "content-type": "application/json" };
    assert.equal((await fetch(`${base}/api/v1/ai/providers/openai/key`, { method: "POST", headers: H, body: JSON.stringify({ api_key: "sk-unlock-test-key-123" }) })).status, 200);

    // 1. Default prompt sends compact core toolset (~26 tools, not 120+), and unlock_opensphere_tools activates specialist packs mid-turn
    const chatRes = await (await fetch(`${base}/api/v1/ai/chat`, { method: "POST", headers: H, body: JSON.stringify({ provider: "openai", messages: [{ role: "user", content: "Check fleet status" }] }) })).json() as Json;
    assert.equal(chatRes.reply, "Terraform tools unlocked.");
    assert.ok(rounds[0]!.toolCount <= 35 && rounds[0]!.hasUnlock && !rounds[0]!.hasTerraform, "round 1 sends compact core schemas");
    assert.ok(rounds[1]!.hasTerraform, "round 2 exposes unlocked terraform schemas");

    // 2. Enriched opensphere_list_vms count_by returns powered_off, suspended, vcpus, and memory_gb in one call
    const countReply = await (
      await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { ...H, accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "opensphere_list_vms", arguments: { count_by: "group" } } }),
      })
    ).json() as Json;
    const bucket = countReply.result.structuredContent.counts[0] as Json;
    assert.equal(typeof bucket.powered_off, "number");
    assert.equal(typeof bucket.suspended, "number");
    assert.equal(typeof bucket.vcpus, "number");
    assert.equal(typeof bucket.memory_gb, "number");
    assert.equal(bucket.powered_on + bucket.powered_off + bucket.suspended, bucket.total);

    // 3. Ephemeral VM sandbox TTL lease sets expiry and automatically powers off expired VM
    const inv = await (await fetch(`${base}/api/v1/inventory`, { headers: H })).json() as Json;
    const runningVm = (inv.vms as Json[]).find((v) => v.power_state === "poweredOn")!;
    const setLease = await (
      await fetch(`${base}/api/v1/vms/${encodeURIComponent(String(runningVm.id))}/lease`, {
        method: "POST",
        headers: H,
        body: JSON.stringify({ ttl_minutes: 5, on_expire: "power_off" }),
      })
    ).json() as Json;
    assert.equal(setLease.active, true);
    assert.equal(setLease.on_expire, "power_off");

    const pctx = buildParityServerContext({ db: app.db.sqlite, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
    const swept = await sweepExpiredVmLeases(pctx, new Date(Date.now() + 10 * 60_000));
    assert.deepEqual(swept, [{ vm_id: String(runningVm.id), action: "power_off" }]);
    const afterVm = await (await fetch(`${base}/api/v1/vms/${encodeURIComponent(String(runningVm.id))}`, { headers: H })).json() as Json;
    assert.equal(afterVm.power_state, "poweredOff");
    assert.equal(afterVm.lease_expires_at, null);
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_AI_URL_OPENAI;
    else process.env.OPENSPHERE_AI_URL_OPENAI = prev;
    await app.close();
    const { promise: closed, resolve: onClose } = Promise.withResolvers<void>();
    unlockModel.close(() => onClose());
    await closed;
  }
});
