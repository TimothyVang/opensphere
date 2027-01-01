/**
 * Agent-native standards: MCP Server Card (SEP-2127), MCP Apps (SEP-1865), MCP 2026-07-28 stateless
 * rules, Agentic Resource Discovery, llms.txt, Agent Skills, Arazzo, robots Agentmap, WebMCP, and
 * OpenTelemetry GenAI/MCP semantic conventions.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { context, propagation, trace, SpanKind } from "@opentelemetry/api";
import { AsyncLocalStorageContextManager } from "@opentelemetry/context-async-hooks";
import { W3CTraceContextPropagator } from "@opentelemetry/core";
import { BasicTracerProvider, InMemorySpanExporter, SimpleSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { startWebMcp } from "../apps/web/src/webmcp.js";

type Json = Record<string, any>;

// One global OpenTelemetry SDK for this test process (node --test isolates files in subprocesses).
const exporter = new InMemorySpanExporter();
context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
propagation.setGlobalPropagator(new W3CTraceContextPropagator());
trace.setGlobalTracerProvider(new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] }));

async function startApp(mcpToolProfile: "core" | "full" = "core") {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, mcpToolProfile });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = async (username: string, password: string) =>
    ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, password }) })).json()) as Json)
      .access_token as string;
  return { app, base, admin: await login("admin", "OpenSphere!2026"), auditor: await login("auditor", "Auditor!2026") };
}

const mcpPost = (base: string, token: string) => async (body: unknown, headers: Record<string, string> = {}) => {
  const res = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}`, ...headers },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: text ? (JSON.parse(text) as Json) : null };
};

test("MCP Server Card (SEP-2127): public, CORS *, cacheable, schema fields", async () => {
  const { app, base } = await startApp();
  try {
    const res = await fetch(`${base}/mcp/server-card`, { headers: { Accept: "application/mcp-server-card+json", Origin: "https://anything.example" } });
    assert.equal(res.status, 200, "served without auth");
    assert.equal(res.headers.get("content-type"), "application/mcp-server-card+json");
    assert.equal(res.headers.get("access-control-allow-origin"), "*");
    assert.equal(res.headers.get("access-control-expose-headers"), "ETag");
    assert.match(res.headers.get("cache-control") ?? "", /public, max-age=3600/);
    const card = (await res.json()) as Json;
    assert.equal(card.$schema, "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json");
    assert.match(card.name, /^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/);
    assert.ok(card.description.length >= 1 && card.description.length <= 100);
    assert.equal(card.remotes[0].type, "streamable-http");
    assert.equal(card.remotes[0].url, `${base}/mcp`);
    assert.ok(card.remotes[0].supportedProtocolVersions.includes("2026-07-28"));
    assert.ok(!JSON.stringify(card).match(/tools|secret|password/i), "no capabilities or credentials in the card");
    assert.equal((await fetch(`${base}/mcp/server-card`, { headers: { "If-None-Match": res.headers.get("etag")! } })).status, 304);
    const pre = await fetch(`${base}/mcp/server-card`, { method: "OPTIONS", headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "GET" } });
    assert.equal(pre.status, 204, "preflight from any origin succeeds for public discovery docs");
    assert.equal(pre.headers.get("access-control-allow-origin"), "*");

    const registry = JSON.parse(fs.readFileSync(path.resolve("server.json"), "utf-8")) as Json;
    assert.equal(registry.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
    assert.equal(registry.name, card.name, "registry server.json and server card agree on identity");
    assert.equal(registry.version, card.version);
    assert.ok(registry.description.length <= 100);
  } finally {
    await app.close();
  }
});

test("MCP Apps + 2026-07-28: ui:// resource, tool link, extension capability, -32022, serverInfo _meta", async () => {
  const { app, base, admin } = await startApp();
  const mcp = mcpPost(base, admin);
  const modern = { _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } };
  try {
    const discover = (await mcp({ jsonrpc: "2.0", id: 1, method: "server/discover", params: modern }, { "MCP-Protocol-Version": "2026-07-28" })).json!.result;
    assert.deepEqual(discover.capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes, ["text/html;profile=mcp-app"]);
    assert.ok(discover.capabilities.resources);

    const tools = (await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list", params: modern })).json!.result;
    assert.equal(tools._meta["io.modelcontextprotocol/serverInfo"].name, "opensphere-mcp", "stateless results identify the server");
    const listVms = tools.tools.find((t: Json) => t.name === "opensphere_list_vms");
    assert.equal(listVms._meta.ui.resourceUri, "ui://opensphere/vm-dashboard");

    const listed = (await mcp({ jsonrpc: "2.0", id: 3, method: "resources/list", params: modern })).json!.result;
    assert.equal(listed.resultType, "complete");
    assert.equal(listed.cacheScope, "public");
    assert.ok(Number.isInteger(listed.ttlMs) && listed.ttlMs >= 0);
    assert.equal(listed.resources[0].mimeType, "text/html;profile=mcp-app");

    const read = (await mcp({ jsonrpc: "2.0", id: 4, method: "resources/read", params: { ...modern, uri: "ui://opensphere/vm-dashboard" } })).json!.result;
    const html = read.contents[0].text as string;
    assert.match(html, /^<!doctype html>/);
    assert.ok(html.includes('"ui/initialize"') && html.includes("ui/notifications/tool-result") && html.includes('protocolVersion: "2026-01-26"'));
    assert.ok(!/<script[^>]+src=|<link[^>]+href=/.test(html), "self-contained: the default MCP Apps CSP blocks external loads");
    assert.equal((await mcp({ jsonrpc: "2.0", id: 5, method: "resources/read", params: { uri: "ui://nope" } })).json!.error.code, -32602);
    assert.deepEqual((await mcp({ jsonrpc: "2.0", id: 6, method: "resources/templates/list" })).json!.result.resourceTemplates, []);

    const badMeta = await mcp({ jsonrpc: "2.0", id: 7, method: "tools/list", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "2099-01-01" } } });
    assert.equal(badMeta.json!.error.code, -32022);
    const badHeader = await mcp({ jsonrpc: "2.0", id: 8, method: "ping" }, { "MCP-Protocol-Version": "2099-01-01" });
    assert.deepEqual([badHeader.status, badHeader.json!.error.code], [400, -32022]);
    const mismatch = await mcp({ jsonrpc: "2.0", id: 9, method: "tools/list" }, { "Mcp-Method": "tools/call" });
    assert.equal(mismatch.status, 400, "Mcp-Method header must match the body");
    const legacy = (await mcp({ jsonrpc: "2.0", id: 10, method: "tools/list" })).json!.result;
    assert.equal(legacy._meta, undefined, "handshake-era results stay unchanged");
  } finally {
    await app.close();
  }
});

test("Discovery: ARD manifest, llms.txt, robots Agentmap, Agent Skill, Arazzo, ARD link in the console", async () => {
  const { app, base } = await startApp();
  try {
    const ard = (await (await fetch(`${base}/.well-known/ard.json`)).json()) as Json;
    assert.ok(ard.entries.length >= 4);
    for (const e of ard.entries) {
      assert.match(e.identifier, /^urn:air:[^:]+:[^:]+:[^:]+$/);
      assert.ok(e.displayName && e.type && e.url && !e.data, `${e.identifier} has the required fields`);
      assert.ok(e.representativeQueries.length >= 2 && e.representativeQueries.length <= 5);
      assert.equal((await fetch(e.url)).status, 200, `${e.url} resolves without auth`);
    }
    assert.deepEqual(ard.entries.map((e: Json) => e.type).slice(0, 3), ["application/mcp-server-card+json", "application/a2a-agent-card+json", "application/agent-skills+md"]);

    const llms = await (await fetch(`${base}/llms.txt`)).text();
    assert.match(llms, /^# OpenSphere\n\n> /, "H1 then blockquote summary");
    assert.ok(llms.includes("## Optional"));
    assert.ok(llms.includes("`opensphere_power_vm` (Operator, destructive)"));
    for (const [, url] of llms.matchAll(/\]\((http[^)]+)\)/g)) {
      if (url.endsWith("/mcp")) continue; // POST-only endpoint
      assert.ok([200, 401].includes((await fetch(url)).status), `llms.txt link ${url} resolves`);
    }

    assert.match(await (await fetch(`${base}/robots.txt`)).text(), new RegExp(`Agentmap: ${base}/\\.well-known/ard\\.json`));

    const skillRes = await fetch(`${base}/skills/opensphere/SKILL.md`);
    const skill = await skillRes.text();
    // Tolerate CRLF checkouts (git autocrlf on Windows).
    const front = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(skill)![1];
    const name = /^name: (.+?)\r?$/m.exec(front)![1];
    const description = /^description: (.+?)\r?$/m.exec(front)![1];
    assert.equal(name, "opensphere");
    assert.equal(path.basename(path.dirname(path.resolve("skills/opensphere/SKILL.md"))), name, "skill name matches its directory");
    assert.match(name, /^[a-z0-9]+(-[a-z0-9]+)*$/);
    assert.ok(description.length <= 1024);
    assert.ok(skill.split("\n").length < 500, "SKILL.md stays under 500 lines");

    const arazzoRes = await fetch(`${base}/api/v1/arazzo.json`);
    assert.equal(arazzoRes.headers.get("content-type"), "application/vnd.oai.workflows+json");
    const arazzo = (await arazzoRes.json()) as Json;
    assert.equal(arazzo.arazzo, "1.1.0");
    const openapi = (await (await fetch(arazzo.sourceDescriptions[0].url)).json()) as Json;
    for (const wf of arazzo.workflows) {
      assert.ok(wf.workflowId && wf.steps.length >= 1);
      for (const step of wf.steps) {
        const pointer = /#\/paths\/([^/]+)\/(get|post)$/.exec(step.operationPath);
        assert.ok(pointer, `${wf.workflowId}.${step.stepId} uses an operationPath`);
        const apiPath = pointer![1].replace(/~1/g, "/").replace(/~0/g, "~");
        assert.ok(openapi.paths[apiPath]?.[pointer![2]], `${apiPath} ${pointer![2]} exists in the OpenAPI document`);
        assert.ok(step.successCriteria.length >= 1);
      }
    }

    const indexHtml = fs.readFileSync(path.resolve("apps/web/index.html"), "utf-8");
    assert.match(indexHtml, /<link rel="ard" href="\/\.well-known\/ard\.json"/);
    assert.ok(fs.readFileSync(path.resolve("CLAUDE.md"), "utf-8").startsWith("@AGENTS.md"), "Claude Code loads AGENTS.md via CLAUDE.md");
    assert.ok(fs.existsSync(path.resolve("AGENTS.md")));
  } finally {
    await app.close();
  }
});

test("OpenTelemetry: MCP SERVER spans with semantic-convention attributes, execute_tool child spans, traceparent propagation", async () => {
  const { app, base, admin } = await startApp();
  const mcp = mcpPost(base, admin);
  try {
    exporter.reset();
    const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    await mcp({ jsonrpc: "2.0", id: 42, method: "tools/call", params: { name: "opensphere_list_vms", arguments: { limit: 1 }, _meta: { traceparent: `00-${traceId}-00f067aa0ba902b7-01` } } }, { "MCP-Protocol-Version": "2025-11-25" });
    await mcp({ jsonrpc: "2.0", id: 43, method: "tools/call", params: { name: "opensphere_power_vm", arguments: {} } });
    const spans = exporter.getFinishedSpans();
    const server = spans.find((s) => s.name === "tools/call opensphere_list_vms")!;
    assert.ok(server, "span named {mcp.method.name} {gen_ai.tool.name}");
    assert.equal(server.kind, SpanKind.SERVER);
    assert.equal(server.spanContext().traceId, traceId, "continues the caller's trace from params._meta.traceparent");
    assert.deepEqual(
      ["mcp.method.name", "gen_ai.tool.name", "gen_ai.operation.name", "jsonrpc.request.id", "mcp.protocol.version", "network.transport"].map((k) => server.attributes[k]),
      ["tools/call", "opensphere_list_vms", "execute_tool", "42", "2025-11-25", "tcp"],
    );
    assert.equal(server.attributes["client.address"], "127.0.0.1");
    const tool = spans.find((s) => s.name === "execute_tool opensphere_list_vms")!;
    assert.equal(tool.kind, SpanKind.INTERNAL);
    assert.equal(tool.parentSpanContext?.spanId, server.spanContext().spanId, "tool execution nests under the request span");
    const failed = spans.find((s) => s.name === "tools/call opensphere_power_vm")!;
    assert.equal(failed.attributes["error.type"], "tool_error", "isError results are tool_error");

    exporter.reset();
    await fetch(`${base}/a2a`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${admin}`, "A2A-Version": "1.0" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "SendMessage", params: { message: { messageId: "m", role: "ROLE_USER", parts: [{ text: "opensphere_inventory" }] } } }),
    });
    assert.ok(exporter.getFinishedSpans().some((s) => s.name === "execute_tool opensphere_inventory"), "A2A calls share the execute_tool span");
  } finally {
    await app.close();
  }
});

test("WebMCP: console registers role-filtered tools on document.modelContext and follows the session", async () => {
  const { app, base, admin, auditor } = await startApp();
  // Spec-shaped fake (ModelContext.registerTool(tool, {signal}); abort unregisters) plus browser globals.
  const registered = new Map<string, Json>();
  const store = new Map<string, string>();
  const g = globalThis as Json;
  const saved = { document: g.document, sessionStorage: g.sessionStorage, window: g.window, fetch: g.fetch };
  g.document = {
    modelContext: {
      async registerTool(tool: Json, options: { signal?: AbortSignal } = {}) {
        if (!/^[A-Za-z0-9_.-]{1,128}$/.test(tool.name) || registered.has(tool.name)) throw new Error("InvalidStateError");
        registered.set(tool.name, tool);
        options.signal?.addEventListener("abort", () => registered.delete(tool.name));
      },
    },
  };
  g.sessionStorage = { getItem: (k: string) => store.get(k) ?? null };
  g.window = { setInterval, clearInterval };
  g.fetch = (input: string, init?: RequestInit) => saved.fetch(input.startsWith("/") ? `${base}${input}` : input, init);
  const settle = async (pred: () => boolean) => {
    for (let i = 0; i < 100 && !pred(); i++) await new Promise((r) => setTimeout(r, 20));
  };
  const stop = startWebMcp({ pollMs: 20 });
  try {
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(registered.size, 0, "nothing is exposed before sign-in");

    store.set("opensphere_token", auditor);
    await settle(() => registered.size > 0);
    assert.ok(registered.size > 0 && [...registered.values()].every((t) => t.annotations.readOnlyHint), "a ReadOnly user exposes only read-only tools");
    const result = (await registered.get("opensphere_list_vms")!.execute({ limit: 1 }, { signal: new AbortController().signal })) as Json;
    assert.equal(result.structuredContent.items.length, 1, "execute calls the server with the user's own token");

    store.set("opensphere_token", admin);
    await settle(() => registered.has("opensphere_power_vm"));
    assert.equal(registered.get("opensphere_power_vm")?.annotations.consequentialHint, true);
    assert.ok(!registered.has("opensphere_export_nftables"), "WebMCP follows the server's compact discovery profile");

    store.delete("opensphere_token");
    await settle(() => registered.size === 0);
    assert.equal(registered.size, 0, "sign-out unregisters every tool via AbortSignal");
  } finally {
    stop();
    Object.assign(g, saved);
    await app.close();
  }
});

test("WebMCP: a failed registration leaves nothing behind, and stale tools refuse to run under a new session", async () => {
  const { app, base, admin, auditor } = await startApp("full");
  const registered = new Map<string, Json>();
  const store = new Map<string, string>();
  let failOnCall = 5;
  let calls = 0;
  const g = globalThis as Json;
  const saved = { document: g.document, sessionStorage: g.sessionStorage, window: g.window, fetch: g.fetch };
  g.document = {
    modelContext: {
      async registerTool(tool: Json, options: { signal?: AbortSignal } = {}) {
        calls += 1;
        if (calls === failOnCall) throw new Error("transient failure");
        if (registered.has(tool.name)) throw new Error("InvalidStateError: duplicate");
        registered.set(tool.name, tool);
        options.signal?.addEventListener("abort", () => registered.delete(tool.name));
      },
    },
  };
  g.sessionStorage = { getItem: (k: string) => store.get(k) ?? null };
  g.window = { setInterval, clearInterval };
  g.fetch = (input: string, init?: RequestInit) => saved.fetch(input.startsWith("/") ? `${base}${input}` : input, init);
  const settle = async (pred: () => boolean) => {
    for (let i = 0; i < 150 && !pred(); i++) await new Promise((r) => setTimeout(r, 20));
  };
  const warn = console.warn;
  console.warn = () => {};
  const stop = startWebMcp({ pollMs: 20 });
  try {
    store.set("opensphere_token", admin);
    await settle(() => registered.size === MCP_TOOLS.length);
    assert.equal(registered.size, MCP_TOOLS.length, "after the 5th registerTool failed, the partial set was unregistered and a clean retry succeeded");

    const stale = registered.get("opensphere_power_vm")!;
    store.set("opensphere_token", auditor);
    await assert.rejects(stale.execute({ vm_id: "vm-101", action: "off", dry_run: true }, { signal: new AbortController().signal }), /session changed/);
    await settle(() => registered.size > 0 && !registered.has("opensphere_power_vm"));
    assert.ok(!registered.has("opensphere_power_vm"), "the admin-only tool is gone for the ReadOnly session");

    stop();
    assert.equal(registered.size, 0, "stop() unregisters everything");
  } finally {
    console.warn = warn;
    stop();
    Object.assign(g, saved);
    await app.close();
  }
});
