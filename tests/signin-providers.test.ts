import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Json = Record<string, any>;

/** Minimal GitHub: OAuth token endpoint (PKCE checked) and the /user + /user/emails API. */
async function fakeGithub(user: { id: number; login: string; email: string }) {
  const seen: Json = {};
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    let body = "";
    for await (const c of req) body += c;
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/login/oauth/access_token") {
      const form = new URLSearchParams(body);
      seen.code_verifier = form.get("code_verifier");
      seen.client_secret = form.get("client_secret");
      return res.end(JSON.stringify({ access_token: "gho_fake", token_type: "bearer", scope: "read:user,user:email" }));
    }
    if (req.headers.authorization !== "Bearer gho_fake") return (res.statusCode = 401), res.end("{}");
    if (url.pathname === "/user") return res.end(JSON.stringify({ id: user.id, login: user.login, name: `${user.login} name` }));
    if (url.pathname === "/user/emails") return res.end(JSON.stringify([{ email: user.email, primary: true, verified: true }]));
    res.statusCode = 404;
    res.end("{}");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen, user, close: () => new Promise((r) => server.close(r)) };
}

test("Console sign-in with GitHub: PKCE, allowlist roles, one-time browser hand-off, deny by default", async () => {
  const gh = await fakeGithub({ id: 42, login: "octo", email: "octo@example.com" });
  const prev = { url: process.env.OPENSPHERE_GITHUB_URL, api: process.env.OPENSPHERE_GITHUB_API_URL };
  process.env.OPENSPHERE_GITHUB_URL = gh.url;
  process.env.OPENSPHERE_GITHUB_API_URL = gh.url;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const addIdp = async (body: Json) =>
      (await (await fetch(`${base}/api/v1/sso/idps`, { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" }, body: JSON.stringify(body) })).json()) as Json;
    await addIdp({ id: "github", name: "GitHub", provider_type: "github", client_id: "Iv1.fake", client_secret: "shh", allowed_identities: "github:octo=Administrator", enabled: true });
    await addIdp({ id: "github-closed", name: "GitHub (no list)", provider_type: "github", client_id: "Iv1.other", client_secret: "shh", enabled: true });

    const providers = ((await (await fetch(`${base}/api/v1/auth/providers`)).json()) as Json).items as Json[];
    assert.ok(providers.some((p) => p.id === "github" && p.provider_type === "github"));
    assert.ok(!JSON.stringify(providers).includes("shh"), "no secrets on the public list");

    const signIn = async (idp: string) => {
      const start = (await (await fetch(`${base}/oauth2/federation/${idp}/start`)).json()) as Json;
      const authorize = new URL(start.authorizeUrl);
      assert.equal(authorize.origin + authorize.pathname, `${gh.url}/login/oauth/authorize`);
      assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
      assert.ok(authorize.searchParams.get("code_challenge"));
      return fetch(`${base}/oauth2/federation/${idp}/callback?code=c1&state=${encodeURIComponent(start.state)}`, { headers: { accept: "text/html" }, redirect: "manual" });
    };

    // Allowed user: browser redirect with a one-time code, swapped for a session with the allowlist's role.
    const ok = await signIn("github");
    assert.equal(ok.status, 302);
    const loc = new URL(ok.headers.get("location")!, base);
    const code = loc.searchParams.get("fedlogin");
    assert.ok(code, `expected a hand-off code, got ${loc.href}`);
    assert.ok(!loc.href.includes("eyJ"), "no token in the URL");
    assert.ok(gh.seen.code_verifier, "PKCE verifier sent to the token endpoint");
    const session = (await (await fetch(`${base}/api/v1/auth/federation/handoff`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code }) })).json()) as Json;
    assert.ok(session.access_token);
    const me = ((await (await fetch(`${base}/api/v1/auth/me`, { headers: { authorization: `Bearer ${session.access_token}` } })).json()) as Json).user;
    assert.equal(me.role, "Administrator");
    const fleetControl = (action: string) => fetch(`${base}/api/v1/fleet-operator/control`, {
      method: "POST",
      headers: { authorization: `Bearer ${session.access_token}`, "content-type": "application/json" },
      body: JSON.stringify({ action }),
    });
    assert.equal((await fleetControl("pause")).status, 200, "a federated Administrator can stop the fleet");
    assert.equal((await fleetControl("resume")).status, 403, "starting work again needs a password");
    app.db.sqlite.prepare("UPDATE users SET disabled = 1 WHERE id = ?").run(me.sub);
    assert.equal((await fleetControl("resume")).status, 401);
    const again = await fetch(`${base}/api/v1/auth/federation/handoff`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code }) });
    assert.equal(again.status, 400, "a hand-off code works once");

    // Someone not on the list: refused (browser gets a readable error, API gets 403).
    gh.user.login = "mallory";
    gh.user.id = 666;
    const denied = await signIn("github");
    assert.equal(denied.status, 302);
    assert.match(new URL(denied.headers.get("location")!, base).searchParams.get("fedlogin_error") ?? "", /not on the allowed list/);
    const start = (await (await fetch(`${base}/oauth2/federation/github/start`)).json()) as Json;
    const api = await fetch(`${base}/oauth2/federation/github/callback?code=c2&state=${encodeURIComponent(start.state)}`);
    assert.equal(api.status, 403);

    // A GitHub provider without entries lets nobody in.
    gh.user.login = "octo";
    gh.user.id = 42;
    const closed = await signIn("github-closed");
    assert.match(new URL(closed.headers.get("location")!, base).searchParams.get("fedlogin_error") ?? "", /not on the allowed list/);
  } finally {
    if (prev.url === undefined) delete process.env.OPENSPHERE_GITHUB_URL;
    else process.env.OPENSPHERE_GITHUB_URL = prev.url;
    if (prev.api === undefined) delete process.env.OPENSPHERE_GITHUB_API_URL;
    else process.env.OPENSPHERE_GITHUB_API_URL = prev.api;
    await app.close();
    await gh.close();
  }
});
