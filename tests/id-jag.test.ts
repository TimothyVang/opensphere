// Identity Assertion JWT Authorization Grant (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant-06)
// as used by MCP Enterprise-Managed Authorization: a trusted enterprise IdP's ID-JAG is exchanged at
// /oauth2/token with the RFC 7523 jwt-bearer grant for an OpenSphere access token.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { createOpenSphereApp } from "../apps/server/src/index.js";

const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const CLIENT_ID = "opensphere-ai-agent";
const CLIENT_SECRET = "opensphere-agent-secret-2026";

type Json = Record<string, any>;

function b64(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function signJwt(header: Record<string, unknown>, payload: Record<string, unknown>, key: crypto.KeyObject | null): string {
  const input = `${b64(header)}.${b64(payload)}`;
  if (!key) return `${input}.`;
  const sig =
    header.alg === "ES256"
      ? crypto.sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" })
      : crypto.sign("RSA-SHA256", Buffer.from(input), key);
  return `${input}.${sig.toString("base64url")}`;
}

async function startMockIdp(jwks: Array<Record<string, unknown>>) {
  let base = "";
  const server = http.createServer((req, res) => {
    const u = new URL(req.url || "/", base);
    if (u.pathname === "/.well-known/openid-configuration") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ issuer: base, token_endpoint: `${base}/token`, jwks_uri: `${base}/jwks` }));
      return;
    }
    if (u.pathname === "/jwks") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ keys: jwks }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  return { base, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

test("ID-JAG (Cross App Access): jwt-bearer exchange, validation rules, replay, client auth, metadata", async () => {
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const attacker = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const ecJwk = { ...(ec.publicKey.export({ format: "jwk" }) as Json), kid: "idp-ec-1", alg: "ES256", use: "sig" };
  const rsaJwk = { ...(rsa.publicKey.export({ format: "jwk" }) as Json), kid: "idp-rsa-1", alg: "RS256", use: "sig" };

  const idp = await startMockIdp([ecJwk, rsaJwk]);
  // A second IdP that is reachable but never registered in OpenSphere.
  const rogue = await startMockIdp([{ ...(attacker.publicKey.export({ format: "jwk" }) as Json), kid: "rogue-1", alg: "ES256", use: "sig" }]);

  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  const token = (form: Record<string, string>, headers: Record<string, string> = {}) =>
    fetch(`${base}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(form).toString(),
    });

  const claims = (over: Json = {}): Json => {
    const now = Math.floor(Date.now() / 1000);
    return {
      iss: idp.base,
      sub: "ext-bob-42",
      aud: base,
      client_id: CLIENT_ID,
      jti: crypto.randomUUID(),
      iat: now,
      exp: now + 300,
      resource: `${base}/mcp`,
      scope: "opensphere:mcp opensphere:api opensphere:admin",
      email: "bob.enterprise@corp.example",
      preferred_username: "bob.enterprise",
      groups: ["opensphere-operators"],
      ...over,
    };
  };
  const es = (over: Json = {}, header: Json = {}) =>
    signJwt({ alg: "ES256", typ: "oauth-id-jag+jwt", kid: "idp-ec-1", ...header }, claims(over), ec.privateKey);
  const exchange = (assertion: string, extra: Record<string, string> = {}) =>
    token({ grant_type: JWT_BEARER, assertion, client_id: CLIENT_ID, client_secret: CLIENT_SECRET, ...extra });
  const expectError = async (res: Response, status: number, error: string, label: string) => {
    const text = await res.text();
    assert.equal(res.status, status, `${label}: status (${text})`);
    assert.match(String(res.headers.get("content-type")), /^application\/json/, `${label}: content-type`);
    const body = JSON.parse(text) as Json;
    assert.equal(body.error, error, `${label}: error code`);
    assert.equal(typeof body.error_description, "string");
    assert.ok(!/SQLite|ERR_|at \w+ \(|kid=|expected '/i.test(text), `${label}: no internal detail leaked`);
    assert.equal(body.access_token, undefined);
  };

  try {
    // ---- Metadata advertises the grant (RFC 8414 + OIDC discovery share one document) ----
    for (const p of ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"]) {
      const md = (await (await fetch(`${base}${p}`)).json()) as Json;
      assert.ok(md.grant_types_supported.includes(JWT_BEARER), `${p} grant_types_supported`);
      assert.ok(md.authorization_grant_profiles_supported.includes("urn:ietf:params:oauth:grant-profile:id-jag"), `${p} profile`);
    }

    // Register the enterprise IdP the same way federation does (admin REST API).
    const login = (await (
      await fetch(`${base}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
      })
    ).json()) as Json;
    const reg = await fetch(`${base}/api/v1/sso/idps`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${login.access_token}` },
      body: JSON.stringify({
        id: "idp-enterprise",
        name: "Enterprise IdP",
        provider_type: "okta",
        issuer_url: idp.base,
        client_id: "opensphere-fed",
        scopes: "openid profile email groups",
        role_claim: "groups",
        enabled: true,
      }),
    });
    assert.ok(reg.ok, `register idp: ${reg.status}`);

    // Client not yet allowed the jwt-bearer grant -> unauthorized_client.
    await expectError(await exchange(es()), 400, "unauthorized_client", "grant not allowed for client");
    app.sso.allowClientGrant(CLIENT_ID, JWT_BEARER, "test");

    // ---- Happy path: ES256 ID-JAG with client_secret_post ----
    const good = es();
    const ok = await exchange(good);
    assert.equal(ok.status, 200, await ok.clone().text());
    const tok = (await ok.json()) as Json;
    assert.equal(tok.token_type, "Bearer");
    assert.equal(tok.expires_in, 3600);
    assert.equal(tok.refresh_token, undefined, "no refresh token (draft 4.4.2)");
    // opensphere:admin was asked for but the client is not registered for it -> intersection.
    assert.equal(tok.scope, "opensphere:mcp opensphere:api");
    const atPayload = JSON.parse(Buffer.from(tok.access_token.split(".")[1], "base64url").toString()) as Json;
    assert.equal(atPayload.aud, `${base}/mcp`, "access token audience-restricted to the resource claim");
    assert.equal(atPayload.client_id, CLIENT_ID);
    assert.equal(atPayload.iss, base);

    assert.equal(atPayload.preferred_username, "bob.enterprise");
    assert.equal(atPayload.role, "Operator", "role from JIT groups mapping");
    // Audience restriction is enforced: a token for /mcp is not valid on the general API (or A2A).
    const meRes = await fetch(`${base}/api/v1/auth/me`, { headers: { Authorization: `Bearer ${tok.access_token}` } });
    assert.equal(meRes.status, 401);
    assert.match(meRes.headers.get("www-authenticate") ?? "", /error="invalid_token"/);
    const a2aRes = await fetch(`${base}/a2a`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tok.access_token}`, "A2A-Version": "1.0" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ListTasks", params: {} }),
    });
    assert.equal(a2aRes.status, 401, "an /mcp token is not an A2A token");

    const mcpRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tok.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(mcpRes.status, 200);
    const mcpBody = (await mcpRes.json()) as Json;
    assert.ok(Array.isArray(mcpBody.result.tools) && mcpBody.result.tools.length > 0, "tools/list works with the ID-JAG token");

    // ---- Replay of the same jti ----
    await expectError(await exchange(good), 400, "invalid_grant", "replayed jti");

    // ---- RS256 ID-JAG with client_secret_basic ----
    const rs = signJwt({ alg: "RS256", typ: "oauth-id-jag+jwt", kid: "idp-rsa-1" }, claims({ resource: undefined, scope: "opensphere:api" }), rsa.privateKey);
    const basic = Buffer.from(`${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET)}`).toString("base64");
    const okBasic = await token({ grant_type: JWT_BEARER, assertion: rs }, { Authorization: `Basic ${basic}` });
    assert.equal(okBasic.status, 200, await okBasic.clone().text());
    const tokBasic = (await okBasic.json()) as Json;
    assert.equal(tokBasic.scope, "opensphere:api");
    // No resource claim -> audience is the issuer, so the token is valid on the general API.
    const meOk = (await (await fetch(`${base}/api/v1/auth/me`, { headers: { Authorization: `Bearer ${tokBasic.access_token}` } })).json()) as Json;
    assert.equal(meOk.user.username, "bob.enterprise");

    // ---- Rejections ----
    await expectError(await exchange(es({ aud: "https://other-as.example" })), 400, "invalid_grant", "wrong aud");
    await expectError(await exchange(es({ aud: [base, "https://other-as.example"] })), 400, "invalid_grant", "multi-valued aud");
    const past = Math.floor(Date.now() / 1000) - 1000;
    await expectError(await exchange(es({ iat: past, exp: past + 300 })), 400, "invalid_grant", "expired");
    await expectError(await exchange(es({ exp: Math.floor(Date.now() / 1000) + 7200 })), 400, "invalid_grant", "lifetime over policy");
    await expectError(await exchange(es({ iat: undefined })), 400, "invalid_grant", "missing iat");
    await expectError(await exchange(es({ jti: undefined })), 400, "invalid_grant", "missing jti");
    await expectError(await exchange(es({}, { typ: "JWT" })), 400, "invalid_grant", "wrong typ");
    await expectError(await exchange(es({ client_id: "some-other-client" })), 400, "invalid_grant", "client_id mismatch");
    await expectError(await exchange(es({ resource: "https://not-governed.example/mcp" })), 400, "invalid_grant", "resource not governed");
    await expectError(
      await exchange(signJwt({ alg: "ES256", typ: "oauth-id-jag+jwt", kid: "rogue-1" }, claims({ iss: rogue.base }), attacker.privateKey)),
      400,
      "invalid_grant",
      "untrusted issuer",
    );
    await expectError(
      await exchange(signJwt({ alg: "ES256", typ: "oauth-id-jag+jwt", kid: "idp-ec-1" }, claims(), attacker.privateKey)),
      400,
      "invalid_grant",
      "bad signature",
    );
    const tampered = es().split(".");
    tampered[1] = b64(claims({ groups: ["opensphere-admins"] }));
    await expectError(await exchange(tampered.join(".")), 400, "invalid_grant", "tampered payload");
    await expectError(await exchange(signJwt({ alg: "none", typ: "oauth-id-jag+jwt" }, claims(), null)), 400, "invalid_grant", "alg none");
    const hs = `${b64({ alg: "HS256", typ: "oauth-id-jag+jwt" })}.${b64(claims())}`;
    const hsSig = crypto.createHmac("sha256", JSON.stringify(ecJwk)).update(hs).digest("base64url");
    await expectError(await exchange(`${hs}.${hsSig}`), 400, "invalid_grant", "alg HS256");
    await expectError(await exchange("not-a-jwt"), 400, "invalid_grant", "malformed");
    // Colliding with a local account's email must not take it over.
    await expectError(
      await exchange(es({ sub: "ext-mallory", email: "admin@opensphere.local", preferred_username: "admin" })),
      400,
      "access_denied",
      "local account takeover",
    );
    await expectError(await exchange(es({ scope: "opensphere:admin" })), 400, "invalid_scope", "no allowed scope");

    // ---- Client authentication ----
    await expectError(await token({ grant_type: JWT_BEARER, assertion: es() }), 401, "invalid_client", "missing client auth");
    await expectError(
      await token({ grant_type: JWT_BEARER, assertion: es(), client_id: CLIENT_ID, client_secret: "wrong" }),
      401,
      "invalid_client",
      "bad client secret",
    );
    const badBasic = await token(
      { grant_type: JWT_BEARER, assertion: es() },
      { Authorization: `Basic ${Buffer.from(`${CLIENT_ID}:wrong`).toString("base64")}` },
    );
    assert.match(String(badBasic.headers.get("www-authenticate")), /^Basic/);
    await expectError(badBasic, 401, "invalid_client", "bad basic secret");
    await expectError(await token({ grant_type: JWT_BEARER, client_id: CLIENT_ID, client_secret: CLIENT_SECRET }), 400, "invalid_request", "missing assertion");
    await expectError(await token({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-dpop", assertion: es() }), 400, "unsupported_grant_type", "unsupported grant");

    // ---- Audit: success and failures recorded, never the assertion or secret ----
    const audits = app.sso.listAudit(200).filter((a) => a.action === "oauth2.id_jag");
    assert.ok(audits.some((a) => a.outcome === "success"));
    const reasons = audits.filter((a) => a.outcome === "denied").map((a) => JSON.parse(String(a.metadata)).reason);
    for (const r of ["jti_replay", "wrong_aud", "expired", "wrong_typ", "client_id_mismatch", "untrusted_issuer", "bad_signature", "unsupported_alg", "missing_client_auth"]) {
      assert.ok(reasons.includes(r), `audit reason ${r}`);
    }
    const auditText = JSON.stringify(audits);
    assert.ok(!auditText.includes(good) && !auditText.includes(good.split(".")[2]), "assertion not in audit");
    assert.ok(!auditText.includes(CLIENT_SECRET), "client secret not in audit");
    assert.equal(app.sso.verifyAuditChain().valid, true);
  } finally {
    await app.close();
    await idp.close();
    await rogue.close();
  }
});

test("Federation hardening: no account takeover by email; ID-JAG is enabled per client via OPENSPHERE_ID_JAG_CLIENTS", async () => {
  const saved = process.env.OPENSPHERE_ID_JAG_CLIENTS;
  process.env.OPENSPHERE_ID_JAG_CLIENTS = "opensphere-ai-agent";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const grants = JSON.parse(
      String((app.db.sqlite.prepare("SELECT grant_types FROM oidc_clients WHERE client_id = ?").get("opensphere-ai-agent") as { grant_types: string }).grant_types),
    ) as string[];
    assert.ok(grants.includes("urn:ietf:params:oauth:grant-type:jwt-bearer"), "env switch enables the ID-JAG grant for the named client");

    // A federated identity asserting the local admin's email must not be linked to that account.
    const jit = (app.sso as unknown as { jitProvisionFederatedUser: (...a: unknown[]) => unknown }).jitProvisionFederatedUser.bind(app.sso);
    assert.throws(() => jit("idp-evil", { email: "admin@opensphere.local", preferred_username: "admin" }, "groups", "evil-sub", { restrictToIdp: true }), /cannot be mapped/);
    const admin = app.db.sqlite.prepare("SELECT idp_source, role FROM users WHERE username = 'admin'").get() as { idp_source: string; role: string };
    assert.deepEqual([admin.idp_source, admin.role], ["local", "Administrator"], "the local admin is untouched");
  } finally {
    if (saved === undefined) delete process.env.OPENSPHERE_ID_JAG_CLIENTS;
    else process.env.OPENSPHERE_ID_JAG_CLIENTS = saved;
    await app.close();
  }
});

test("Auth review regressions: dot-segment audience bypass, vAPI shim audience, scope enforcement, same-IdP account merge", async () => {
  const { signJwtRs256 } = await import("../apps/server/src/sso/crypto.js");
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const mint = (extra: Record<string, unknown>) =>
    signJwtRs256({ iss: base, sub: "usr-admin", preferred_username: "admin", email: "admin@opensphere.local", name: "Admin", role: "Administrator", ...extra }, app.sso.keyPair);
  const get = (path: string, token: string, headers: Record<string, string> = {}) => fetch(`${base}${path}`, { headers: { authorization: `Bearer ${token}`, ...headers } });
  try {
    const a2aOnly = mint({ aud: `${base}/a2a` });
    assert.equal((await get("/api/v1/vms", a2aOnly)).status, 401, "a2a-restricted token refused on the API");
    // The router normalizes dot segments; classification must use the same path.
    const raw = await new Promise<number>((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port, path: "/a2a/../api/v1/vms", method: "GET", headers: { authorization: `Bearer ${a2aOnly}` } }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(raw, 401, "/a2a/../api/... cannot borrow the /a2a audience");
    const mcpOnly = mint({ aud: `${base}/mcp` });
    assert.equal((await get("/api/vcenter/vm", mcpOnly)).status, 401, "vAPI shim enforces audience");
    assert.equal((await get("/api/vcenter/vm", mcpOnly, { "vmware-api-session-id": mcpOnly })).status, 401);

    const mcpScoped = mint({ aud: "opensphere-ai-agent", scope: "opensphere:mcp" });
    assert.equal((await get("/api/v1/vms", mcpScoped)).status, 401, "opensphere:mcp alone does not reach the REST API");
    const mcpCall = await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${mcpScoped}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
    assert.equal(mcpCall.status, 200, "but it does reach MCP");
    assert.equal((await get("/api/v1/vms", mint({ aud: "opensphere-ai-agent", scope: "opensphere:api opensphere:mcp" }))).status, 200);
    assert.equal((await get("/api/v1/vms", mint({ aud: "opensphere-web" }))).status, 200, "unscoped legacy tokens unchanged");

    // Same IdP, different sub, email-derived username collision: must not merge into the first account.
    const jit = (app.sso as unknown as { jitProvisionFederatedUser: (...a: unknown[]) => { user: { id: string } } }).jitProvisionFederatedUser.bind(app.sso);
    const first = jit("idp-acme", { email: "alice@a.example" }, "groups", "sub-alice-a", { restrictToIdp: true });
    assert.throws(() => jit("idp-acme", { email: "alice@b.example" }, "groups", "sub-alice-b", { restrictToIdp: true }), /cannot be mapped/);
    assert.equal(jit("idp-acme", { email: "alice@a.example", name: "Alice A" }, "groups", "sub-alice-a", { restrictToIdp: true }).user.id, first.user.id, "the linked sub signs in again");
  } finally {
    await app.close();
  }
});
