/** Browser sign-in for MCP clients, driven by the official MCP SDK client and by raw requests for the refusals. */
import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { UnauthorizedError, type OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { OAuthClientInformationMixed, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";

const REDIRECT = "https://chatgpt.com/connector/oauth/abc123";
const OPERATOR = { username: "operator", password: "Operator!2026" };
type Fields = Record<string, string>;

async function setup(t: TestContext) {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  t.after(() => app.close());
  const base = `http://127.0.0.1:${await app.listen(0, "127.0.0.1")}`;
  const json = (path: string, body: unknown) =>
    fetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  /** Browsers send `Origin: null` here because the page sets `Referrer-Policy: no-referrer`. */
  const form = (path: string, fields: Fields) =>
    fetch(`${base}${path}`, { method: "POST", redirect: "manual", headers: { origin: "null" }, body: new URLSearchParams(fields) });
  const register = async (redirect = REDIRECT) => {
    const res = await json("/oauth2/register", { client_name: "ChatGPT", redirect_uris: [redirect] });
    assert.equal(res.status, 201);
    return String((await res.json()).client_id);
  };
  const verifier = crypto.randomBytes(32).toString("base64url");
  const request = (clientId: string): Fields => ({
    response_type: "code",
    client_id: clientId,
    redirect_uri: REDIRECT,
    state: "s&1",
    code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  const signIn = async (clientId: string, extra: Fields = {}) => {
    const res = await form("/oauth2/authorize", { ...request(clientId), ...OPERATOR, access: "operate", decision: "allow", ...extra });
    assert.equal(res.status, 303);
    return new URL(res.headers.get("location") ?? "");
  };
  const redeem = (clientId: string, code: string, extra: Fields = {}) =>
    form("/oauth2/token", { grant_type: "authorization_code", client_id: clientId, code, redirect_uri: REDIRECT, code_verifier: verifier, resource: `${base}/mcp`, ...extra });
  const tokens = async (clientId: string, extra: Fields = {}) => {
    const res = await redeem(clientId, (await signIn(clientId, extra)).searchParams.get("code") ?? "");
    assert.equal(res.status, 200);
    return (await res.json()) as OAuthTokens;
  };
  const refresh = (clientId: string, token = "") => form("/oauth2/token", { grant_type: "refresh_token", client_id: clientId, refresh_token: token });
  const rpc = async (token: string, method: string, params: unknown = {}) => {
    const res = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return { status: res.status, body: await res.json() };
  };
  return { app, base, json, form, register, request, signIn, redeem, tokens, refresh, rpc };
}

const errorOf = async (res: Response) => {
  assert.equal(res.status, 400);
  return String((await res.json()).error);
};

test("MCP sign-in: the official SDK client registers, signs in through the page and calls a tool", async (t) => {
  const { base, form } = await setup(t);
  let client: OAuthClientInformationMixed | undefined;
  let saved: OAuthTokens | undefined;
  let verifier = "";
  let authorizeUrl: URL | undefined;
  const provider: OAuthClientProvider = {
    redirectUrl: REDIRECT,
    clientMetadata: { client_name: "SDK client", redirect_uris: [REDIRECT] },
    state: () => "state-1",
    clientInformation: () => client,
    saveClientInformation: (info) => void (client = info),
    tokens: () => saved,
    saveTokens: (next) => void (saved = next),
    redirectToAuthorization: (url) => void (authorizeUrl = url),
    saveCodeVerifier: (value) => void (verifier = value),
    codeVerifier: () => verifier,
  };
  const transport = () => new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { authProvider: provider });
  const first = transport();
  await assert.rejects(new Client({ name: "t", version: "1" }).connect(first), UnauthorizedError);
  assert.ok(authorizeUrl);

  const page = await fetch(authorizeUrl);
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.match(html, /Connect SDK client/);
  assert.match(html, /chatgpt\.com/);
  assert.match(page.headers.get("content-security-policy") ?? "", /form-action 'self' https:\/\/chatgpt\.com; frame-ancestors 'none'/);

  const fields = Object.fromEntries([...html.matchAll(/type="hidden" name="([^"]+)" value="([^"]*)"/g)].map((m) => [m[1], m[2].replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))]));
  const back = new URL((await form("/oauth2/authorize", { ...fields, ...OPERATOR, access: "view", decision: "allow" })).headers.get("location") ?? "");
  assert.equal(back.searchParams.get("state"), "state-1");
  assert.equal(back.searchParams.get("iss"), base);
  await first.finishAuth(back.searchParams.get("code") ?? "");

  const mcp = new Client({ name: "t", version: "1" });
  await mcp.connect(transport());
  const names = (await mcp.listTools()).tools;
  assert.ok(names.some((tool) => tool.name === "opensphere_list_vms"));
  assert.ok(names.every((tool) => tool.annotations?.readOnlyHint), "look-only access lists no changing tools");
  assert.ok(!(await mcp.callTool({ name: "opensphere_list_vms", arguments: {} })).isError);

  const used = saved?.access_token;
  saved = saved && { ...saved, access_token: "expired" };
  await mcp.listTools();
  assert.notEqual(saved?.access_token, "expired", "the client refreshed by itself");
  assert.notEqual(saved?.access_token, used);
  await mcp.close();
});

test("MCP sign-in: access is limited to what was agreed, and to /mcp", async (t) => {
  const { base, register, tokens, rpc, json } = await setup(t);
  const client = await register();
  const call = (token: string) => rpc(token, "tools/call", { name: "opensphere_power_vm", arguments: { vm_id: "vm-102", action: "stop", dry_run: true } });

  const view = await tokens(client, { access: "view" });
  assert.match(JSON.stringify((await call(view.access_token)).body), /RBAC denied/);
  const operate = await tokens(client);
  assert.doesNotMatch(JSON.stringify((await call(operate.access_token)).body), /RBAC denied/);

  const admin = await tokens(client, { username: "admin", password: "OpenSphere!2026" });
  assert.match(JSON.stringify((await rpc(admin.access_token, "tools/call", { name: "opensphere_register_host", arguments: { dry_run: true } })).body), /RBAC denied/);
  const auditor = await tokens(client, { username: "auditor", password: "Auditor!2026" });
  assert.match(JSON.stringify((await call(auditor.access_token)).body), /RBAC denied/, "asking for more than the account has gives the account's own access");

  for (const path of ["/api/v1/vms", "/api/v1/auth/me", "/oauth2/userinfo"]) {
    assert.ok([401, 403].includes((await fetch(`${base}${path}`, { headers: { authorization: `Bearer ${operate.access_token}` } })).status), path);
  }
  assert.equal((await json("/oauth2/token", { grant_type: "nope" })).status, 400);
});

test("MCP sign-in: wrong password, cancel and bad requests never issue a code", async (t) => {
  const { base, form, register, request, json } = await setup(t);
  const client = await register();
  const ask = (change: Fields) => fetch(`${base}/oauth2/authorize?${new URLSearchParams({ ...request(client), ...change })}`, { redirect: "manual" });

  const wrong = await form("/oauth2/authorize", { ...request(client), username: '"><b>x', password: "no", access: "view", decision: "allow" });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.headers.get("location"), null);
  assert.doesNotMatch(await wrong.text(), /<b>x/);

  const denied = new URL((await form("/oauth2/authorize", { ...request(client), decision: "deny" })).headers.get("location") ?? "");
  assert.equal(denied.searchParams.get("error"), "access_denied");
  assert.equal(denied.searchParams.get("state"), "s&1");

  const untrusted: Fields[] = [{ client_id: "nobody" }, { redirect_uri: "https://evil.example/cb" }, { redirect_uri: `${REDIRECT}/more` }, { redirect_uri: "nonsense" }];
  for (const change of untrusted) {
    const res = await ask(change);
    assert.equal(res.status, 400, JSON.stringify(change));
    assert.equal(res.headers.get("location"), null);
  }
  for (const [change, error] of [
    [{ response_type: "token" }, "unsupported_response_type"],
    [{ code_challenge: "" }, "invalid_request"],
    [{ code_challenge_method: "plain" }, "invalid_request"],
    [{ resource: "https://other.example/mcp" }, "invalid_target"],
  ] as const) {
    const location = new URL((await ask(change)).headers.get("location") ?? "");
    assert.equal(location.origin, "https://chatgpt.com");
    assert.equal(location.searchParams.get("error"), error);
  }
  for (const redirect_uris of [undefined, [], ["http://example.com/cb"], ["javascript:alert(1)"], ["https://a.example/#x"], ["https://u:p@a.example/"]]) {
    assert.equal(await errorOf(await json("/oauth2/register", { redirect_uris })), "invalid_redirect_uri");
  }
});

test("MCP sign-in: a local app may come back on another port, but not another host or path", async (t) => {
  const { base, register, request } = await setup(t);
  const client = await register("http://127.0.0.1:1111/callback");
  const status = async (redirect_uri: string) => (await fetch(`${base}/oauth2/authorize?${new URLSearchParams({ ...request(client), redirect_uri })}`)).status;
  assert.equal(await status("http://127.0.0.1:2222/callback"), 200);
  assert.equal(await status("http://127.0.0.1:2222/other"), 400);
  assert.equal(await status("http://localhost:1111/callback"), 400);
});

test("MCP sign-in: codes and refresh tokens work once, for one client, and reuse ends the sign-in", async (t) => {
  const { app, register, signIn, redeem, tokens, refresh, rpc } = await setup(t);
  const client = await register();
  const other = await register();
  const code = async () => (await signIn(client)).searchParams.get("code") ?? "";

  assert.equal(await errorOf(await redeem(other, await code())), "invalid_grant");
  assert.equal(await errorOf(await redeem(client, await code(), { code_verifier: "x".repeat(43) })), "invalid_grant");
  assert.equal(await errorOf(await redeem(client, await code(), { redirect_uri: "https://chatgpt.com/" })), "invalid_grant");
  assert.equal(await errorOf(await redeem(client, await code(), { resource: "https://other.example/mcp" })), "invalid_target");
  const late = await code();
  app.db.sqlite.prepare("UPDATE mcp_signin_grants SET expires_at = ? WHERE used = 0").run(Date.now() - 1);
  assert.equal(await errorOf(await redeem(client, late)), "invalid_grant");

  const replayed = await code();
  const fromReplayed = (await (await redeem(client, replayed)).json()) as OAuthTokens;
  assert.equal((await rpc(fromReplayed.access_token, "tools/list")).status, 200);
  assert.equal(await errorOf(await redeem(client, replayed)), "invalid_grant");
  assert.equal((await rpc(fromReplayed.access_token, "tools/list")).status, 401, "a replayed code ends the sign-in");

  const first = await tokens(client);
  assert.equal(await errorOf(await refresh(other, first.refresh_token)), "invalid_grant");
  const second = (await (await refresh(client, first.refresh_token)).json()) as OAuthTokens;
  assert.equal((await rpc(second.access_token, "tools/list")).status, 200);
  assert.equal(await errorOf(await refresh(client, first.refresh_token)), "invalid_grant");
  assert.equal(await errorOf(await refresh(client, second.refresh_token)), "invalid_grant");
  assert.equal((await rpc(second.access_token, "tools/list")).status, 401);
  assert.equal(await errorOf(await refresh(client)), "invalid_grant");
});

test("MCP sign-in: revoking, or changing the account, ends it", async (t) => {
  const { app, form, register, tokens, refresh, rpc } = await setup(t);
  const client = await register();
  const revoked = await tokens(client);
  assert.equal((await form("/oauth2/revoke", { token: revoked.refresh_token ?? "" })).status, 200);
  assert.equal((await rpc(revoked.access_token, "tools/list")).status, 401);

  const demoted = await tokens(client);
  app.db.sqlite.prepare("UPDATE users SET role = 'ReadOnly' WHERE username = 'operator'").run();
  assert.equal((await rpc(demoted.access_token, "tools/list")).status, 401);
  assert.equal(await errorOf(await refresh(client, demoted.refresh_token)), "invalid_grant");

  app.db.sqlite.prepare("UPDATE users SET role = 'Operator' WHERE username = 'operator'").run();
  const reset = await tokens(client);
  app.db.sqlite.prepare("UPDATE users SET session_version = COALESCE(session_version, 0) + 1 WHERE username = 'operator'").run();
  assert.equal((await rpc(reset.access_token, "tools/list")).status, 401);
  assert.equal(await errorOf(await refresh(client, reset.refresh_token)), "invalid_grant");
});

test("MCP sign-in: registrations are limited per address and abandoned ones are removed", async (t) => {
  const { app, json, register } = await setup(t);
  const old = await register();
  app.db.sqlite.prepare("UPDATE mcp_signin_clients SET created_at = 0").run();
  for (let i = 1; i < 30; i++) await register();
  assert.equal(app.db.sqlite.prepare("SELECT 1 FROM mcp_signin_clients WHERE client_id = ?").get(old), undefined);
  assert.equal((await json("/oauth2/register", { redirect_uris: [REDIRECT] })).status, 429);
});
