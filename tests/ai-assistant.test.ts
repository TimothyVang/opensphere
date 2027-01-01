// This suite runs the server on file databases and relies on the test fixtures (sample hosts, VMs, library items).
process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";

type Json = Record<string, any>;

/** One fake for every provider: OpenAI-compatible, Anthropic, OpenRouter PKCE and GitHub device flow. */
async function fakeProviders() {
  const log: Json[] = [];
  let challenge = "";
  let devicePolls = 0;
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    let raw = "";
    for await (const c of req) raw += c;
    const body = raw && req.headers["content-type"]?.includes("json") ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw));
    log.push({ path: url.pathname, auth: req.headers.authorization ?? req.headers["x-api-key"], body });
    const json = (o: unknown, status = 200) => ((res.statusCode = status), res.setHeader("content-type", "application/json"), res.end(JSON.stringify(o)));
    // OpenAI-compatible (used by openai / openrouter)
    if (url.pathname.endsWith("/models") && !url.pathname.startsWith("/anthropic")) {
      return req.headers.authorization === "Bearer sk-good-key" || req.headers.authorization === "Bearer sk-or-fake" ? json({ data: [{ id: "gpt-test" }] }) : json({ error: "bad key" }, 401);
    }
    if (url.pathname.endsWith("/chat/completions")) {
      const msgs = body.messages as Json[];
      const toolMsgs = msgs.filter((m) => m.role === "tool");
      const ask = String(msgs.filter((m) => m.role === "user").pop()?.content ?? "");
      if (!toolMsgs.length) {
        const call = ask.includes("power off")
          ? { name: "opensphere_power_vm", arguments: JSON.stringify({ vm_id: "vm-101", action: "off" }) }
          : ask.includes("candidate host")
            ? { name: "register_host", arguments: JSON.stringify({ cluster_id: ask.split(" ").at(-1), name: "candidate host", address: "simulation.example.test", driver: "simulator" }) }
            : { name: "opensphere_list_vms", arguments: JSON.stringify({ limit: 5 }) };
        return json({ choices: [{ message: { content: null, tool_calls: [{ id: "c1", type: "function", function: call }] } }] });
      }
      return json({ choices: [{ message: { content: `done: ${toolMsgs[0].content.slice(0, 40)}` } }] });
    }
    // Anthropic
    if (url.pathname === "/anthropic/v1/models") return req.headers["x-api-key"] === "sk-ant-good" ? json({ data: [{ id: "claude-test" }] }) : json({}, 401);
    if (url.pathname === "/anthropic/v1/messages") {
      const last = (body.messages as Json[]).at(-1)!;
      if (Array.isArray(last.content) && last.content[0]?.type === "tool_result") return json({ content: [{ type: "text", text: "inventory read" }], stop_reason: "end_turn" });
      return json({ content: [{ type: "tool_use", id: "t1", name: "opensphere_inventory", input: {} }], stop_reason: "tool_use" });
    }
    // OpenRouter OAuth PKCE
    if (url.pathname === "/auth") return json({ ok: true });
    if (url.pathname === "/api/v1/auth/keys") {
      const ok = crypto.createHash("sha256").update(String(body.code_verifier)).digest("base64url") === challenge && body.code === "or-code";
      return ok ? json({ key: "sk-or-fake" }) : json({ error: "bad pkce" }, 400);
    }
    // GitHub device flow
    if (url.pathname === "/login/device/code") return json({ device_code: "dc1", user_code: "ABCD-1234", verification_uri: "https://github.com/login/device", interval: 1, expires_in: 900 });
    if (url.pathname === "/login/oauth/access_token") return ++devicePolls < 2 ? json({ error: "authorization_pending" }) : json({ access_token: "ghu_fake", expires_in: 28800 });
    if (url.pathname === "/catalog/models") return json([{ id: "openai/gpt-4.1" }]);
    json({ error: "not found" }, 404);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { base, log, setChallenge: (c: string) => (challenge = c), close: () => new Promise((r) => server.close(r)) };
}

test("AI assistant: provider connect flows, encrypted storage, tool loop, changes off by default", async () => {
  const fake = await fakeProviders();
  const env: Record<string, string> = {
    OPENSPHERE_AI_URL_OPENAI: `${fake.base}/v1`,
    OPENSPHERE_AI_URL_ANTHROPIC: `${fake.base}/anthropic`,
    OPENSPHERE_AI_URL_OPENROUTER: `${fake.base}/api/v1`,
    OPENSPHERE_AI_URL_GITHUB: `${fake.base}/inference`,
    OPENSPHERE_OPENROUTER_URL: fake.base,
    OPENSPHERE_GITHUB_URL: fake.base,
    OPENSPHERE_GITHUB_MODELS_CLIENT_ID: "Iv1.models",
  };
  const prev = Object.fromEntries(Object.keys(env).map((k) => [k, process.env[k]]));
  Object.assign(process.env, env);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "os-ai-"));
  const dbPath = path.join(dir, "ai.sqlite");
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Ai-Test-Admin-1";
  const app = createOpenSphereApp({ dbPath, enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = async (u: string, p: string) => ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: u, password: p }) })).json()) as Json).access_token as string;
    const admin = await login("admin", "Ai-Test-Admin-1");
    const call = async (tok: string, method: string, p: string, body?: unknown) => {
      const r = await fetch(`${base}${p}`, { method, headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
      return { status: r.status, json: (await r.json().catch(() => ({}))) as Json, headers: r.headers };
    };

    // API key: a bad key is rejected, a good one is validated against /models and stored encrypted.
    assert.equal((await call(admin, "POST", "/api/v1/ai/providers/openai/key", { api_key: "sk-bad-key-1" })).status, 400);
    const ok = await call(admin, "POST", "/api/v1/ai/providers/openai/key", { api_key: "sk-good-key" });
    assert.equal(ok.status, 200, JSON.stringify(ok.json));
    assert.deepEqual(ok.json.models, ["gpt-test"]);
    const ro = new DatabaseSync(dbPath, { readOnly: true });
    const stored = ro.prepare("SELECT credential FROM ai_connections WHERE provider = 'openai'").get() as { credential: string };
    ro.close();
    assert.ok(stored.credential.startsWith("v1:") && !stored.credential.includes("sk-good-key"), "credential encrypted at rest");
    const listed = (await call(admin, "GET", "/api/v1/ai/providers")).json.items as Json[];
    assert.ok(!JSON.stringify(listed).includes("sk-good-key"), "listing never returns the key");

    // Chat: the model calls an OpenSphere tool and answers from its result.
    const chat = await call(admin, "POST", "/api/v1/ai/chat", { provider: "openai", messages: [{ role: "user", content: "list my vms" }] });
    assert.equal(chat.status, 200, JSON.stringify(chat.json));
    assert.equal(chat.json.steps[0].tool, "opensphere_list_vms");
    assert.match(chat.json.reply, /^done:/);

    // Changes are off by default: a power-off request only runs as a dry run.
    const before = ((await call(admin, "GET", "/api/v1/inventory")).json.vms as Json[]).find((v) => v.id === "vm-101")!.power_state;
    const plan = await call(admin, "POST", "/api/v1/ai/chat", { provider: "openai", messages: [{ role: "user", content: "power off vm-101" }] });
    assert.equal(plan.json.steps[0].args.dry_run, true);
    assert.equal(((await call(admin, "GET", "/api/v1/inventory")).json.vms as Json[]).find((v) => v.id === "vm-101")!.power_state, before, "nothing changed");

    // Aliases use the canonical tool's security metadata and do not unlock hidden tools.
    const { hosts: hostsBefore, clusters } = (await call(admin, "GET", "/api/v1/inventory")).json;
    const askRegistration = (content: string, allow_changes?: unknown) => call(admin, "POST", "/api/v1/ai/chat", { provider: "openai", messages: [{ role: "user", content: `${content} in cluster ${clusters[0].id}` }], allow_changes });
    const alias = await askRegistration("Use register_host to plan a candidate host", "true");
    assert.equal(alias.status, 200);
    assert.equal(alias.json.changes_allowed, false);
    assert.equal(alias.json.steps[0].tool, "opensphere_register_host");
    assert.equal(alias.json.steps[0].args.dry_run, true);
    assert.equal(alias.json.steps[0].ok, true, alias.json.steps[0].summary);
    const hidden = await askRegistration("Propose a candidate host", true);
    assert.equal(hidden.status, 200);
    assert.deepEqual(hidden.json.steps, []);
    assert.match(hidden.json.reply, /Tool is not available/);
    assert.equal((await call(admin, "GET", "/api/v1/inventory")).json.hosts.length, hostsBefore.length);

    // Anthropic tool-use loop.
    assert.equal((await call(admin, "POST", "/api/v1/ai/providers/anthropic/key", { api_key: "sk-ant-good" })).status, 200);
    const claude = await call(admin, "POST", "/api/v1/ai/chat", { provider: "anthropic", messages: [{ role: "user", content: "summarize" }] });
    assert.equal(claude.json.reply, "inventory read");
    assert.equal(claude.json.steps[0].tool, "opensphere_inventory");

    // OpenRouter OAuth PKCE: the key exchange proves the verifier matches the challenge.
    const start = await call(admin, "POST", "/api/v1/ai/providers/openrouter/start");
    const authorize = new URL(start.json.authorize_url);
    fake.setChallenge(authorize.searchParams.get("code_challenge")!);
    const cb = new URL(authorize.searchParams.get("callback_url")!);
    const back = await fetch(`${base}${cb.pathname}${cb.search}&code=or-code`, { redirect: "manual" });
    assert.equal(back.status, 302);
    assert.match(back.headers.get("location")!, /ai_connected=openrouter/);

    // GitHub Models device flow: pending, then connected.
    const dev = await call(admin, "POST", "/api/v1/ai/providers/github/device/start");
    assert.equal(dev.json.user_code, "ABCD-1234");
    assert.equal((await call(admin, "POST", "/api/v1/ai/providers/github/device/poll", { flow: dev.json.flow })).json.status, "pending");
    assert.equal((await call(admin, "POST", "/api/v1/ai/providers/github/device/poll", { flow: dev.json.flow })).json.status, "connected");
    const after = (await call(admin, "GET", "/api/v1/ai/providers")).json.items as Json[];
    assert.deepEqual(after.filter((p) => p.connected).map((p) => p.id).sort(), ["anthropic", "github", "openai", "openrouter"]);

    // Only administrators connect providers.
    const auditor = await login("auditor", "Auditor!2026").catch(() => "");
    if (auditor) assert.equal((await call(auditor, "POST", "/api/v1/ai/providers/openai/key", { api_key: "sk-good-key" })).status, 403);
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    await app.close();
    await fake.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});

test("AI assistant: opt-in ChatGPT sign-in (device code), Responses tool loop, token refresh", async () => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwt = (exp: number) => `${b64({ alg: "none" })}.${b64({ exp, "https://api.openai.com/auth": { chatgpt_account_id: "acct-123", chatgpt_plan_type: "plus" }, "https://api.openai.com/profile": { email: "you@example.com" } })}.sig`;
  const seen: Json = { polls: 0, tokenGrants: [] as string[], accountHeaders: [] as string[] };
  let expiresIn = 3600;
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    let raw = "";
    for await (const c of req) raw += c;
    const json = (o: unknown, s = 200) => ((res.statusCode = s), res.setHeader("content-type", "application/json"), res.end(JSON.stringify(o)));
    if (url.pathname === "/api/accounts/deviceauth/usercode") return json({ device_auth_id: "dev-1", user_code: "WXYZ-9876", interval: 1 });
    if (url.pathname === "/api/accounts/deviceauth/token") return ++seen.polls < 2 ? json({}, 403) : json({ authorization_code: "ac-1", code_verifier: "cv-1" });
    if (url.pathname === "/oauth/token") {
      const f = new URLSearchParams(raw);
      seen.tokenGrants.push(f.get("grant_type"));
      return json({ access_token: jwt(9999999999), refresh_token: "rt-1", id_token: jwt(9999999999), expires_in: expiresIn });
    }
    if (url.pathname === "/backend-api/codex/responses") {
      seen.accountHeaders.push(String(req.headers["chatgpt-account-id"]));
      seen.originator = req.headers.originator;
      const body = JSON.parse(raw);
      const hasOutput = (body.input as Json[]).some((i) => i.type === "function_call_output");
      res.setHeader("content-type", "text/event-stream");
      const item = hasOutput
        ? { type: "message", role: "assistant", content: [{ type: "output_text", text: "fleet looks fine" }] }
        : { type: "function_call", call_id: "call_1", name: "opensphere_list_vms", arguments: JSON.stringify({ limit: 3 }) };
      res.write(`data: ${JSON.stringify({ type: "response.output_item.done", item })}\n\n`);
      res.write(`data: ${JSON.stringify({ type: "response.completed", response: { output: [item] } })}\n\n`);
      return res.end();
    }
    json({}, 404);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const fake = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const env: Record<string, string> = { OPENSPHERE_OPENAI_AUTH_URL: fake, OPENSPHERE_AI_URL_CHATGPT: `${fake}/backend-api` };
  const prev = Object.fromEntries([...Object.keys(env), "OPENSPHERE_ENABLE_CHATGPT_LOGIN"].map((k) => [k, process.env[k]]));
  Object.assign(process.env, env);
  delete process.env.OPENSPHERE_ENABLE_CHATGPT_LOGIN;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const call = async (method: string, p: string, body?: unknown) => {
      const r = await fetch(`${base}${p}`, { method, headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
      return { status: r.status, json: (await r.json().catch(() => ({}))) as Json };
    };
    // Hidden and refused until the owner opts in.
    assert.ok(!((await call("GET", "/api/v1/ai/providers")).json.items as Json[]).some((p) => p.id === "chatgpt"));
    assert.equal((await call("POST", "/api/v1/ai/providers/chatgpt/device/start")).status, 400);
    process.env.OPENSPHERE_ENABLE_CHATGPT_LOGIN = "1";
    assert.ok(((await call("GET", "/api/v1/ai/providers")).json.items as Json[]).some((p) => p.id === "chatgpt"));

    const start = (await call("POST", "/api/v1/ai/providers/chatgpt/device/start")).json;
    assert.equal(start.user_code, "WXYZ-9876");
    assert.equal((await call("POST", "/api/v1/ai/providers/chatgpt/device/poll", { flow: start.flow })).json.status, "pending");
    const done = (await call("POST", "/api/v1/ai/providers/chatgpt/device/poll", { flow: start.flow })).json;
    assert.deepEqual([done.status, done.account, done.plan], ["connected", "you@example.com", "plus"]);

    const chat = await call("POST", "/api/v1/ai/chat", { provider: "chatgpt", messages: [{ role: "user", content: "how is my fleet?" }] });
    assert.equal(chat.status, 200, JSON.stringify(chat.json));
    assert.equal(chat.json.reply, "fleet looks fine");
    assert.equal(chat.json.steps[0].tool, "opensphere_list_vms");
    assert.equal(chat.json.model, "gpt-6.2-sol");
    assert.ok(seen.accountHeaders.every((h: string) => h === "acct-123"), "chatgpt-account-id from the token");
    assert.equal(seen.originator, "opensphere", "identifies itself honestly");

    // An expired token is refreshed before the next request.
    expiresIn = 0;
    await call("POST", "/api/v1/ai/providers/chatgpt/device/start").then((s) => call("POST", "/api/v1/ai/providers/chatgpt/device/poll", { flow: s.json.flow }));
    seen.polls = 0;
    const s2 = (await call("POST", "/api/v1/ai/providers/chatgpt/device/start")).json;
    await call("POST", "/api/v1/ai/providers/chatgpt/device/poll", { flow: s2.flow });
    await call("POST", "/api/v1/ai/providers/chatgpt/device/poll", { flow: s2.flow });
    expiresIn = 3600;
    await call("POST", "/api/v1/ai/chat", { provider: "chatgpt", messages: [{ role: "user", content: "again" }] });
    assert.ok(seen.tokenGrants.includes("refresh_token"), "expired token refreshed with the refresh token");
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await app.close();
    await new Promise((r) => server.close(r));
  }
});

test("AI assistant: all MCP tool schema regex patterns are valid across strict character-class engines", () => {
  const invalid: string[] = [];
  const checkPattern = (tool: string, pathStr: string, pattern: string) => {
    try {
      new RegExp(pattern, "u");
    } catch (err) {
      invalid.push(`${tool} ${pathStr}: JS RegExp error: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    // Strict engines (Rust regex / OpenAI schema validator) treat unescaped '[' inside '[...]' as a nested class.
    let inClass = false;
    let escaped = false;
    for (let i = 0; i < pattern.length; i++) {
      const ch = pattern[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (!inClass && ch === "[") {
        inClass = true;
      } else if (inClass && ch === "[") {
        invalid.push(`${tool} ${pathStr}: unescaped '[' inside character class in ${JSON.stringify(pattern)}`);
        return;
      } else if (inClass && ch === "]") {
        inClass = false;
      }
    }
    if (inClass) invalid.push(`${tool} ${pathStr}: unclosed character class in ${JSON.stringify(pattern)}`);
  };
  const walk = (node: unknown, pathStr: string, tool: string) => {
    if (!node || typeof node !== "object") return;
    const rec = node as Record<string, unknown>;
    if (typeof rec.pattern === "string") checkPattern(tool, pathStr, rec.pattern);
    for (const [k, v] of Object.entries(rec)) {
      if (v && typeof v === "object") walk(v, `${pathStr}.${k}`, tool);
    }
  };
  for (const t of MCP_TOOLS) walk(t.inputSchema, "inputSchema", t.name);
  assert.deepEqual(invalid, []);
});
