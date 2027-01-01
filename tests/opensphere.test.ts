// This suite runs the server on file databases and relies on the test fixtures (sample hosts, VMs, library items).
process.env.OPENSPHERE_TEST_FIXTURES = "1";
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import WebSocket from "ws";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { generateTotpCode } from "../apps/server/src/sso/crypto.js";
import {
  EsxiBridgeAdapter,
  HyperVAdapter,
  HypervisorDriverRegistry,
  KvmLibvirtAdapter,
  type CommandRunner,
  type FetchLike,
} from "../apps/server/src/drivers/index.js";
import { parseUstarTarArchive } from "../apps/server/src/virtualization/engine.js";
import {
  RFB_ENC_RAW,
  RFB_ENC_ZLIB,
  RFB_ENC_ZRLE,
  ZlibInflateStream,
  decodeZrlePayload,
} from "../packages/console-sdk/src/index.js";
import { OpenSphereClient } from "../packages/sdk-ts/src/index.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function buildWebAuthnAssertion(params: {
  challenge: string;
  rpId: string;
  origin: string;
  signCount: number;
  privateKey: crypto.KeyObject;
}) {
  const clientDataJson = Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge: params.challenge, origin: params.origin }),
    "utf-8",
  );
  const rpIdHash = crypto.createHash("sha256").update(params.rpId).digest();
  const authData = Buffer.alloc(37);
  rpIdHash.copy(authData, 0);
  authData[32] = 0x05; // UP + UV
  authData.writeUInt32BE(params.signCount, 33);

  const clientDataHash = crypto.createHash("sha256").update(clientDataJson).digest();
  const signedPayload = Buffer.concat([authData, clientDataHash]);
  const signature = crypto.sign("sha256", signedPayload, params.privateKey);

  return {
    authenticatorDataB64Url: authData.toString("base64url"),
    clientDataJsonB64Url: clientDataJson.toString("base64url"),
    signatureB64Url: signature.toString("base64url"),
  };
}

function signEs256Jwt(payload: Record<string, unknown>, privateKey: crypto.KeyObject, kid: string): string {
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT", kid })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${header}.${body}`;
  const sig = crypto.sign("sha256", Buffer.from(signingInput), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return `${signingInput}.${sig.toString("base64url")}`;
}

test("OpenSphere v3.0 Core Control Plane (SSO/PKCE/Revocation, MCP v3, OpenDRS/HA, OpenSDN DFW, OVF/OVA, Backups & Pruning, Prometheus, Security Hardening)", async () => {
  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    corsOrigins: ["http://localhost:5173"],
  });
  const port = await app.listen(0, "127.0.0.1");
  const baseUrl = `http://127.0.0.1:${port}`;
  const sdk = new OpenSphereClient({ baseUrl });

  try {
    // 1. Pinned issuer ignores arbitrary Host header; strict CORS allowlist enforced
    const spoofedDisc = (await (
      await fetch(`${baseUrl}/.well-known/openid-configuration`, {
        headers: { Host: "evil.attacker.invalid", Origin: "https://evil.attacker.invalid" },
      })
    ).json()) as { issuer: string };
    assert.equal(spoofedDisc.issuer, baseUrl);

    const badCorsRes = await fetch(`${baseUrl}/healthz`, { headers: { Origin: "https://evil.attacker.invalid" } });
    assert.equal(badCorsRes.headers.get("access-control-allow-origin"), null);
    const badPreflight = await fetch(`${baseUrl}/healthz`, { method: "OPTIONS", headers: { Origin: "https://evil.attacker.invalid" } });
    assert.equal(badPreflight.status, 403);
    const goodCorsRes = await fetch(`${baseUrl}/healthz`, { headers: { Origin: "http://localhost:5173" } });
    assert.equal(goodCorsRes.headers.get("access-control-allow-origin"), "http://localhost:5173");
    const health = (await goodCorsRes.json()) as { version: string };
    assert.equal(health.version, "3.0.0");

    // Agent Card, OpenAPI 3.1, Prometheus /metrics
    const agentCard = (await (await fetch(`${baseUrl}/.well-known/agent.json`)).json()) as { tools_count: number };
    assert.ok(agentCard.tools_count >= 20);
    const openapi = (await (await fetch(`${baseUrl}/api/v1/openapi.json`)).json()) as { openapi: string; info: { version: string } };
    assert.equal(openapi.openapi, "3.2.0");
    assert.equal(openapi.info.version, "3.0.0");

    // 2. OIDC Authorization Code + PKCE S256 flow + Token Revocation (RFC 7009)
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const redirectUri = "http://127.0.0.1:8443/callback";
    const authRes = await fetch(`${baseUrl}/oauth2/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "opensphere-web",
        redirect_uri: redirectUri,
        code_challenge: challenge,
        code_challenge_method: "S256",
        username: "admin",
        password: "OpenSphere!2026",
      }),
    });
    assert.equal(authRes.status, 200);
    const { code } = (await authRes.json()) as { code: string };

    const badTok = await fetch(`${baseUrl}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code", client_id: "opensphere-web", redirect_uri: redirectUri, code, code_verifier: "wrong" }),
    });
    assert.equal(badTok.status, 400);

    const tokRes = await fetch(`${baseUrl}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code", client_id: "opensphere-web", redirect_uri: redirectUri, code, code_verifier: verifier }),
    });
    assert.equal(tokRes.status, 200);
    const tokData = (await tokRes.json()) as { access_token: string };
    sdk.setToken(tokData.access_token);

    // 3. AI-Native OAuth 2.0 client_credentials + MCP JSON-RPC 2.0 (/mcp and /api/v1/mcp)
    const agentTokRes = await fetch(`${baseUrl}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "client_credentials",
        client_id: "opensphere-ai-agent",
        client_secret: "opensphere-agent-secret-2026",
        scope: "opensphere:api opensphere:mcp",
      }),
    });
    assert.equal(agentTokRes.status, 200);
    const agentTok = ((await agentTokRes.json()) as { access_token: string }).access_token;

    const mcpList = (await (
      await fetch(`${baseUrl}/api/v1/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${agentTok}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      })
    ).json()) as { result: { tools: Array<{ name: string }> } };
    assert.ok(mcpList.result.tools.some((t) => t.name === "opensphere_export_nftables"));
    assert.ok(mcpList.result.tools.some((t) => t.name === "opensphere_prune_backups"));

    const mcpDenied = (await (
      await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${agentTok}` },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "opensphere_ha_failover", arguments: { host_id: "host-01" } },
        }),
      })
    ).json()) as { error?: { code: number } };
    assert.equal(mcpDenied.error?.code, -32003);

    // 4. TOTP MFA + Revocation
    const opLogin = await sdk.login("operator", "Operator!2026");
    const opSdk = new OpenSphereClient({ baseUrl, token: opLogin.access_token });
    const enroll = await opSdk.request<{ secret: string }>("/api/v1/auth/mfa/enroll", { method: "POST" });
    const confirm = await opSdk.request<{ totp_enabled: boolean }>("/api/v1/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({ code: generateTotpCode(enroll.secret) }),
    });
    assert.equal(confirm.totp_enabled, true);
    await opSdk.request("/oauth2/revoke", { method: "POST", body: JSON.stringify({}) });
    const afterRevoke = await fetch(`${baseUrl}/api/v1/auth/me`, { headers: { Authorization: `Bearer ${opLogin.access_token}` } });
    assert.equal(afterRevoke.status, 401);

    // 5. OpenDRS Rebalance + OpenHA Failover & Recovery
    const drsBefore = await sdk.request<{ recommendations: unknown[] }>("/api/v1/clusters/cls-prod/drs");
    assert.ok(drsBefore.recommendations.length >= 1);
    const staleDrs = await fetch(`${baseUrl}/api/v1/clusters/cls-prod/drs/rebalance`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tokData.access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ expected_moves: [] }),
    });
    assert.equal(staleDrs.status, 409, "a plan that differs from the reviewed one must not run");
    assert.deepEqual((await sdk.request<{ recommendations: unknown[] }>("/api/v1/clusters/cls-prod/drs")).recommendations, drsBefore.recommendations);
    const drsExec = await sdk.request<{ migrations_executed: number }>("/api/v1/clusters/cls-prod/drs/rebalance", { method: "POST", body: JSON.stringify({ expected_moves: drsBefore.recommendations }) });
    assert.ok(drsExec.migrations_executed >= 1);
    const haRes = await sdk.request<{ failed_over: unknown[] }>("/api/v1/hosts/host-01/failover-ha", { method: "POST", body: "{}" });
    assert.ok(haRes.failed_over.length >= 1);
    await sdk.request("/api/v1/hosts/host-01/recover", { method: "POST", body: "{}" });

    // 6. OpenSDN DFW Policy + Real nftables & OVS Ruleset Compilation Endpoints
    const denyRes = await sdk.request<{ action: string }>("/api/v1/firewall/evaluate", {
      method: "POST",
      body: JSON.stringify({ src_ip: "192.168.99.15", dst_ip: "1.1.1.1", protocol: "TCP", port: 443, direction: "EGRESS" }),
    });
    assert.equal(denyRes.action, "DENY");

    const nft = await sdk.exportNftables();
    assert.ok(nft.ruleset.includes("table inet opensphere_dfw"));
    assert.ok(nft.ruleset.includes("chain forward"));
    assert.ok(nft.rules_count >= 1);

    const ovs = await sdk.exportOvsFlows();
    assert.ok(ovs.script.includes("ovs-ofctl"));
    assert.ok(ovs.flows_count >= 1);

    // 7. VM Create, Storage vMotion, OVF, Genuine POSIX USTAR .OVA download (byte-for-byte SHA-256 verified!)
    const created = (await sdk.request<{ id: string; name: string }>("/api/v1/vms", {
      method: "POST",
      body: JSON.stringify({ name: "v3-ova-vm", host_id: "host-01", datastore_id: "ds-nvme-01", network_id: "net-prod", vcpus: 4, memory_mb: 8192, disk_gb: 50, power_on: true }),
    })) as { id: string; name: string };

    const ovaRes = await fetch(`${baseUrl}/api/v1/vms/${created.id}/ova`, {
      headers: { Authorization: `Bearer ${tokData.access_token}` },
    });
    assert.equal(ovaRes.status, 200);
    assert.equal(ovaRes.headers.get("content-type"), "application/x-tar");
    assert.ok((ovaRes.headers.get("content-disposition") || "").includes(".ova"));
    const ovaBuf = Buffer.from(await ovaRes.arrayBuffer());
    assert.equal(ovaBuf.length % 512, 0);

    const entries = parseUstarTarArchive(ovaBuf);
    const byName = new Map(entries.map((e) => [e.name, e.content]));
    const ovfEntry = entries.find((e) => e.name.endsWith(".ovf"));
    const vmdkEntry = entries.find((e) => e.name.endsWith(".vmdk"));
    const mfEntry = entries.find((e) => e.name.endsWith(".mf"));
    assert.ok(ovfEntry && vmdkEntry && mfEntry, "OVA must contain .ovf, .vmdk, and .mf");
    assert.ok(ovfEntry.content.toString("utf-8").includes("v3-ova-vm"));
    assert.equal(vmdkEntry.content.readUInt32LE(0), 0x564d444b, "VMDK must start with KDMV sparse header magic");

    const mfLines = mfEntry.content.toString("utf-8").trim().split(/\r?\n/);
    assert.equal(mfLines.length, 2);
    for (const line of mfLines) {
      const m = line.match(/^SHA256\((.+)\)=\s*([0-9a-f]{64})$/);
      assert.ok(m, `Invalid .mf line: ${line}`);
      const content = byName.get(m[1]);
      assert.ok(content, `Manifest file ${m[1]} missing from tar`);
      const actualHash = crypto.createHash("sha256").update(content).digest("hex");
      assert.equal(actualHash, m[2], `SHA-256 mismatch for ${m[1]}`);
    }

    // 8. Backup Retention Pruning
    for (let i = 0; i < 5; i++) {
      await sdk.request("/api/v1/backups", { method: "POST", body: JSON.stringify({ vm_id: created.id, policy: "nightly" }) });
    }
    const pruneRes = await sdk.pruneBackups(created.id, 2);
    assert.equal(pruneRes.deleted_count, 3);
    assert.equal(pruneRes.kept_count, 2);

    const metricsTxt = await (await fetch(`${baseUrl}/metrics`)).text();
    assert.ok(metricsTxt.includes("opensphere_ova_exports_total"));
    assert.ok(metricsTxt.includes("opensphere_firewall_compiles_total"));
    assert.ok(metricsTxt.includes("opensphere_backup_prunes_total"));

    // 9. Audit Hash Chain + Real IP Recorded
    const audit = await sdk.request<{ chain: { valid: boolean; checked: number }; items: Array<{ ip: string }> }>("/api/v1/audit");
    assert.equal(audit.chain.valid, true);
    assert.ok(audit.items.every((ev) => typeof ev.ip === "string" && ev.ip.length > 0));
  } finally {
    await app.close();
  }
});

test("Sprint 1: Restart-Persistent RS256 Keypair + Rotation JWKS Continuity + SQLite Idempotency Across Restart", async () => {
  const tmpDir = makeTempDir("opensphere-persist-");
  const dbPath = path.join(tmpDir, "opensphere.sqlite");
  // File-backed databases seed random credentials unless the admin password is pinned.
  const savedAdminPassword = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";

  try {
    // Instance 1: capture active kid, mint token T1, execute idempotent VM creation
    const app1 = createOpenSphereApp({ dbPath, enableTelemetryTimer: false });
    const port1 = await app1.listen(0, "127.0.0.1");
    const sdk1 = new OpenSphereClient({ baseUrl: `http://127.0.0.1:${port1}` });
    const jwks1 = await sdk1.getJwks();
    assert.equal(jwks1.keys.length, 1);
    const kid1 = String(jwks1.keys[0].kid);

    const login1 = await sdk1.login("admin", "OpenSphere!2026");
    sdk1.setToken(login1.access_token);

    const created1 = await sdk1.request<{ id: string }>("/api/v1/vms", {
      method: "POST",
      headers: { "Idempotency-Key": "replay-check" },
      body: JSON.stringify({
        name: "idem-restart-vm",
        host_id: "host-01",
        datastore_id: "ds-nvme-01",
        network_id: "net-prod",
        vcpus: 2,
        memory_mb: 4096,
        disk_gb: 30,
      }),
    });
    await app1.close();

    // Instance 2 (fresh restart against same SQLite DB): verify RS256 kid & token T1 survive + Idempotency replays!
    const app2 = createOpenSphereApp({ dbPath, enableTelemetryTimer: false });
    const port2 = await app2.listen(0, "127.0.0.1");
    const base2 = `http://127.0.0.1:${port2}`;
    const sdk2 = new OpenSphereClient({ baseUrl: base2, token: login1.access_token });
    try {
      const jwks2 = await sdk2.getJwks();
      assert.equal(String(jwks2.keys[0].kid), kid1, "RS256 signing keypair must persist across restart");

      // Token T1 minted before restart must still authenticate
      const me = await sdk2.request<{ user: { username: string } }>("/api/v1/auth/me");
      assert.equal(me.user.username, "admin");

      // SQLite Idempotency must replay exact VM from before restart
      const replayRes = await fetch(`${base2}/api/v1/vms`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${login1.access_token}`,
          "Content-Type": "application/json",
          "Idempotency-Key": "replay-check",
        },
        body: JSON.stringify({ name: "idem-restart-vm", host_id: "host-01", datastore_id: "ds-nvme-01", network_id: "net-prod" }),
      });
      assert.equal(replayRes.headers.get("x-idempotency-replayed"), "true");
      const replayedVm = (await replayRes.json()) as { id: string };
      assert.equal(replayedVm.id, created1.id);

      // Rotate RS256 signing key -> JWKS must contain both new kid2 & prior kid1; old token T1 still valid!
      const rot = await sdk2.rotateSigningKey();
      assert.notEqual(rot.active_kid, kid1);
      assert.ok(rot.previous_kids.includes(kid1));
      const jwksAfterRot = await sdk2.getJwks();
      assert.ok(jwksAfterRot.keys.length >= 2);
      assert.ok(jwksAfterRot.keys.some((k) => k.kid === rot.active_kid));
      assert.ok(jwksAfterRot.keys.some((k) => k.kid === kid1));

      const stillValid = await sdk2.request<{ user: { username: string } }>("/api/v1/auth/me");
      assert.equal(stillValid.user.username, "admin");
    } finally {
      await app2.close();
    }
  } finally {
    if (savedAdminPassword === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = savedAdminPassword;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Sprint 1: Real OpenCA X.509v3 Root CA Signing (X509Certificate.verify + SAN + BasicConstraints + Chain + CRL)", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const baseUrl = `http://127.0.0.1:${port}`;
  const sdk = new OpenSphereClient({ baseUrl });

  try {
    const login = await sdk.login("admin", "OpenSphere!2026");
    sdk.setToken(login.access_token);

    const caPem = await sdk.getRootCaPem();
    const caCert = new crypto.X509Certificate(caPem);
    assert.equal(caCert.ca, true, "Root CA must have BasicConstraints CA:TRUE");

    const issued = await sdk.request<{ id: string; pem_cert: string; common_name: string }>("/api/v1/pki/certificates", {
      method: "POST",
      body: JSON.stringify({
        common_name: "kvm-01.opensphere.local",
        cert_type: "host_mtls",
        sans: ["kvm-01.opensphere.local", "10.20.1.11"],
        validity_days: 365,
      }),
    });
    const leafCert = new crypto.X509Certificate(issued.pem_cert);
    assert.equal(leafCert.ca, false, "Leaf cert must have BasicConstraints CA:FALSE");
    assert.equal(leafCert.verify(caCert.publicKey), true, "Leaf cert MUST cryptographically verify against OpenCA Root CA");
    assert.equal(leafCert.checkIssued(caCert), true, "Leaf issuer must match OpenCA Root CA subject");
    assert.ok((leafCert.subjectAltName || "").includes("DNS:kvm-01.opensphere.local"));
    assert.ok((leafCert.subjectAltName || "").includes("IP Address:10.20.1.11"));

    // Chain PEM & server-side verify
    const chainPem = await sdk.getCertificateChainPem(issued.id);
    assert.equal((chainPem.match(/BEGIN CERTIFICATE/g) || []).length, 2);

    const verifyOk = await sdk.verifyCertificate(issued.pem_cert);
    assert.equal(verifyOk.valid, true);
    assert.equal(verifyOk.verified_by_ca, true);

    // Revoke & verify CRL reflects revocation
    await sdk.revokeCertificate(issued.id);
    const crl = (await sdk.getCrl()) as { revoked_count: number; revoked: Array<{ id: string }> };
    assert.ok(crl.revoked_count >= 1);
    assert.ok(crl.revoked.some((r) => r.id === issued.id));

    const verifyRevoked = await sdk.verifyCertificate(issued.pem_cert);
    assert.equal(verifyRevoked.valid, false);
    assert.equal(verifyRevoked.revoked, true);
  } finally {
    await app.close();
  }
});

test("Sprint 1: Real WebAuthn ECDSA P-256 Assertion Sign/Verify + Monotonic sign_count Replay Rejection", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const baseUrl = `http://127.0.0.1:${port}`;
  const sdk = new OpenSphereClient({ baseUrl });

  try {
    const login = await sdk.login("admin", "OpenSphere!2026");
    sdk.setToken(login.access_token);

    // Generate real ECDSA P-256 passkey
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const spkiPem = publicKey.export({ format: "pem", type: "spki" }).toString();
    const credentialId = `cred_${crypto.randomBytes(16).toString("base64url")}`;

    const regCh = await sdk.createWebAuthnChallenge("registration");
    await sdk.registerPasskey({
      label: "YubiKey 5C P-256",
      credential_id: credentialId,
      public_key_spki: spkiPem,
      challenge: regCh.challenge,
      sign_count: 0,
    });

    // Valid authentication assertion (sign_count = 1)
    const anonSdk = new OpenSphereClient({ baseUrl });
    const authCh1 = await anonSdk.createWebAuthnChallenge("authentication");
    const assertion1 = buildWebAuthnAssertion({
      challenge: authCh1.challenge,
      rpId: authCh1.rp.id,
      origin: baseUrl,
      signCount: 1,
      privateKey,
    });
    const res1 = await anonSdk.authenticateWebAuthn({
      challenge: authCh1.challenge,
      credentialId,
      ...assertion1,
      expectedOrigin: baseUrl,
      expectedRpId: authCh1.rp.id,
    });
    assert.equal(res1.sign_count, 1);
    assert.ok(res1.access_token);

    // Replay attack: sign_count stays at 1 (does not advance!) -> MUST be rejected with 401
    const authCh2 = await anonSdk.createWebAuthnChallenge("authentication");
    const replayAssertion = buildWebAuthnAssertion({
      challenge: authCh2.challenge,
      rpId: authCh2.rp.id,
      origin: baseUrl,
      signCount: 1,
      privateKey,
    });
    const replayRes = await fetch(`${baseUrl}/api/v1/auth/webauthn/authenticate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge: authCh2.challenge,
        credentialId,
        ...replayAssertion,
        expectedOrigin: baseUrl,
        expectedRpId: authCh2.rp.id,
      }),
    });
    assert.equal(replayRes.status, 401, "Non-advancing sign_count MUST be rejected as replay");

    // Advancing sign_count = 2 succeeds
    const authCh3 = await anonSdk.createWebAuthnChallenge("authentication");
    const assertion3 = buildWebAuthnAssertion({
      challenge: authCh3.challenge,
      rpId: authCh3.rp.id,
      origin: baseUrl,
      signCount: 2,
      privateKey,
    });
    const res3 = await anonSdk.authenticateWebAuthn({
      challenge: authCh3.challenge,
      credentialId,
      ...assertion3,
      expectedOrigin: baseUrl,
      expectedRpId: authCh3.rp.id,
    });
    assert.equal(res3.sign_count, 2);
  } finally {
    await app.close();
  }
});

test("Sprint 1: Real Outbound External OIDC Federation Against Local Mock IdP (Discovery + JWKS + Signed ID Token + JIT Role Mapping)", async () => {
  const idpKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const idpKid = "mock-idp-es256-01";
  const publicJwk = { ...(idpKeys.publicKey.export({ format: "jwk" }) as Record<string, unknown>), kid: idpKid, alg: "ES256", use: "sig" };

  let lastNonce = "";
  let idpBaseUrl = "";

  const mockIdp = http.createServer(async (req, res) => {
    const u = new URL(req.url || "/", idpBaseUrl);
    if (u.pathname === "/.well-known/openid-configuration") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          issuer: idpBaseUrl,
          authorization_endpoint: `${idpBaseUrl}/authorize`,
          token_endpoint: `${idpBaseUrl}/token`,
          jwks_uri: `${idpBaseUrl}/.well-known/jwks.json`,
        }),
      );
      return;
    }
    if (u.pathname === "/.well-known/jwks.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ keys: [publicJwk] }));
      return;
    }
    if (u.pathname === "/token" && req.method === "POST") {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const now = Math.floor(Date.now() / 1000);
      const idToken = signEs256Jwt(
        {
          iss: idpBaseUrl,
          sub: "ext-alice-9001",
          aud: "opensphere-fed-client",
          exp: now + 300,
          iat: now,
          nonce: lastNonce,
          preferred_username: "alice.federated",
          email: "alice.federated@corp.example",
          name: "Alice Federated",
          groups: ["opensphere-admins"],
        },
        idpKeys.privateKey,
        idpKid,
      );
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ token_type: "Bearer", access_token: "mock-remote-at", id_token: idToken }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => mockIdp.listen(0, "127.0.0.1", resolve));
  const idpAddr = mockIdp.address();
  const idpPort = typeof idpAddr === "object" && idpAddr ? idpAddr.port : 0;
  idpBaseUrl = `http://127.0.0.1:${idpPort}`;

  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const baseUrl = `http://127.0.0.1:${port}`;
  const sdk = new OpenSphereClient({ baseUrl });

  try {
    const adminLogin = await sdk.login("admin", "OpenSphere!2026");
    sdk.setToken(adminLogin.access_token);

    const idp = await sdk.request<{ id: string }>("/api/v1/sso/idps", {
      method: "POST",
      body: JSON.stringify({
        id: "idp-local-mock",
        name: "Local Mock Keycloak",
        provider_type: "keycloak",
        issuer_url: idpBaseUrl,
        client_id: "opensphere-fed-client",
        client_secret: "mock-client-secret",
        scopes: "openid profile email groups",
        role_claim: "groups",
        enabled: true,
      }),
    });

    const redirectUri = `${baseUrl}/oauth2/federation/${idp.id}/callback`;
    const started = await sdk.startExternalFederation(idp.id, redirectUri);
    assert.ok(started.authorizeUrl.startsWith(`${idpBaseUrl}/authorize`));
    lastNonce = started.nonce;

    const cbRes = await fetch(
      `${baseUrl}/oauth2/federation/${idp.id}/callback?code=mock-auth-code&state=${encodeURIComponent(started.state)}`,
    );
    assert.equal(cbRes.status, 200);
    const completed = (await cbRes.json()) as {
      access_token: string;
      mapped_role: string;
      user: { username: string; role: string; idp_source: string };
    };
    assert.equal(completed.mapped_role, "Administrator");
    assert.equal(completed.user.username, "alice.federated");
    assert.equal(completed.user.role, "Administrator");

    // Verify issued OpenSphere JWT works against protected API
    const fedSdk = new OpenSphereClient({ baseUrl, token: completed.access_token });
    const me = await fedSdk.request<{ user: { username: string; role: string } }>("/api/v1/auth/me");
    assert.equal(me.user.username, "alice.federated");
    assert.equal(me.user.role, "Administrator");
  } finally {
    await app.close();
    await new Promise<void>((resolve) => mockIdp.close(() => resolve()));
  }
});

test("Sprint 2: Multi-Hypervisor Execution Drivers (KVM Libvirt, Hyper-V, ESXi Bridge + 1-Click ESXi->KVM Migration & Zero Shell Injection)", async () => {
  const calls: Array<{ cmd: string; args: string[] }> = [];
  const mockRunner: CommandRunner = async (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "virsh" && args.includes("domdisplay")) {
      return { stdout: "vnc://10.20.1.33:5901\n", stderr: "", code: 0 };
    }
    if (cmd === "virsh" && args.includes("list")) {
      return { stdout: "vm-kvm-alpha\n", stderr: "", code: 0 };
    }
    if (cmd === "virsh" && args.includes("snapshot-dumpxml")) {
      return { stdout: "<domainsnapshot><creationTime>123</creationTime></domainsnapshot>", stderr: "", code: 0 };
    }
    return { stdout: "ok\n", stderr: "", code: 0 };
  };

  const fetchCalls: string[] = [];
  const mockFetch: FetchLike = async (input) => {
    const u = String(input);
    fetchCalls.push(u);
    if (u.endsWith("/api/session")) {
      return new Response(JSON.stringify("esxi-session-token-123"), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (u.endsWith("/api/vcenter/vm")) {
      return new Response(JSON.stringify([{ vm: "vm-42", name: "legacy-erp-01", power_state: "POWERED_ON", cpu_count: 4, memory_size_MiB: 8192 }]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
  };

  // Direct adapter assertions: KvmLibvirtAdapter
  const kvm = new KvmLibvirtAdapter(mockRunner);
  const kvmHost = { id: "h-kvm", name: "kvm-01", address: "10.20.1.33", driver: "kvm-ssh" as const };
  const kvmHost2 = { id: "h-kvm2", name: "kvm-02", address: "10.20.1.34", driver: "kvm-ssh" as const };
  const vmSpec = { id: "vm-k1", name: "app-kvm-01", vcpus: 4, memory_mb: 8192, disk_gb: 60, guest_os: "Ubuntu 24.04" };

  await kvm.createVm(kvmHost, vmSpec);
  await kvm.powerVm(kvmHost, vmSpec, "on");
  await kvm.migrateVm(kvmHost, kvmHost2, vmSpec);
  const kvmSnapshot = await kvm.createSnapshot(kvmHost, vmSpec, "pre-patch");
  assert.equal(kvmSnapshot.data?.external_id, "libvirt:123");
  const consoleInfo = await kvm.getConsoleEndpoint(kvmHost, vmSpec);
  assert.equal(consoleInfo.port, 5901);

  assert.ok(calls.some((c) => c.cmd === "qemu-img" && c.args.includes("create") && c.args.includes("qcow2")));
  assert.ok(calls.some((c) => c.cmd === "virsh" && c.args.includes("start") && c.args.includes("app-kvm-01")));
  assert.ok(calls.some((c) => c.cmd === "virsh" && c.args.includes("migrate") && c.args.includes("--live")));
  assert.ok(calls.some((c) => c.cmd === "virsh" && c.args.includes("snapshot-create-as") && c.args.includes("pre-patch")));

  // Shell injection MUST be rejected!
  await assert.rejects(() => kvm.powerVm(kvmHost, { ...vmSpec, name: "bad; rm -rf /" }, "on"));

  // HyperVAdapter assertions
  const hv = new HyperVAdapter(mockRunner);
  const hvHost = { id: "h-hv", name: "hv-01", address: "10.20.1.40", driver: "hyperv" as const };
  await hv.createVm(hvHost, vmSpec);
  await hv.powerVm(hvHost, vmSpec, "on");
  await hv.createSnapshot(hvHost, vmSpec, "hv-snap-1");
  assert.ok(calls.some((c) => c.cmd === "powershell.exe" && c.args.join(" ").includes("New-VM")));
  assert.ok(calls.some((c) => c.cmd === "powershell.exe" && c.args.join(" ").includes("Start-VM")));
  assert.ok(calls.some((c) => c.cmd === "powershell.exe" && c.args.join(" ").includes("Checkpoint-VM")));
  await assert.rejects(() => hv.powerVm(hvHost, { ...vmSpec, name: "vm$(whoami)" }, "on"));

  // EsxiBridgeAdapter + HTTP route POST /api/v1/hosts & POST /api/v1/hosts/:id/migrate-from-esxi
  const esxiAdapter = new EsxiBridgeAdapter(mockRunner, mockFetch);
  const esxiHostObj = { id: "h-esxi", name: "esxi-old-01", address: "https://10.20.1.50", driver: "esxi-bridge" as const };
  const esxiVms = await esxiAdapter.listHostVms(esxiHostObj);
  assert.equal(esxiVms.length, 1);
  assert.ok(fetchCalls.some((u) => u.endsWith("/api/session")));
  assert.ok(fetchCalls.some((u) => u.endsWith("/api/vcenter/vm")));

  const registry = new HypervisorDriverRegistry(mockRunner, mockFetch);
  const prevPwOuter = process.env.OPENSPHERE_ESXI_PASSWORD;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const sdk = new OpenSphereClient({ baseUrl: `http://127.0.0.1:${port}` });

  try {
    const login = await sdk.login("admin", "OpenSphere!2026");
    sdk.setToken(login.access_token);

    const esxiReg = await sdk.registerHost({
      cluster_id: "cls-prod",
      name: "esxi-legacy-01.lab.local",
      address: "10.20.1.50",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 131072,
    });
    const kvmReg = await sdk.registerHost({
      cluster_id: "cls-prod",
      name: "kvm-target-01.lab.local",
      address: "10.20.1.51",
      driver: "kvm-ssh",
      cpu_cores: 64,
      memory_mb: 262144,
    });

    // The pipeline runs on the KVM target over ssh (BatchMode, argv arrays) with the vCenter password in a 0600 file.
    const prevPw = process.env.OPENSPHERE_ESXI_PASSWORD;
    process.env.OPENSPHERE_ESXI_PASSWORD = "test-vc-password";
    let migRes: Awaited<ReturnType<typeof sdk.migrateFromEsxi>>;
    try {
      migRes = await sdk.migrateFromEsxi(String(esxiReg.id), {
        target_kvm_host_id: String(kvmReg.id),
        vm_name: "legacy-erp-01",
        vcpus: 4,
        memory_mb: 8192,
        disk_gb: 80,
        dry_run: false,
      });
    } finally {
      if (prevPw === undefined) delete process.env.OPENSPHERE_ESXI_PASSWORD;
      else process.env.OPENSPHERE_ESXI_PASSWORD = prevPw;
    }
    assert.ok(migRes.plan);
    const remote = (c: { cmd: string; args: string[] }) => (c.cmd === "ssh" ? c.args.slice(c.args.indexOf("--") + 2) : []);
    const sshCalls = calls.filter((c) => c.cmd === "ssh" && c.args.includes("BatchMode=yes") && c.args[c.args.indexOf("--") + 1] === "10.20.1.51");
    assert.ok(sshCalls.some((c) => remote(c)[0] === "virt-v2v" && remote(c).includes("-ip")));
    assert.ok(sshCalls.some((c) => remote(c)[0] === "qemu-img" && remote(c).join(" ").includes("-f qcow2 -O qcow2")));
    assert.ok(!calls.some((c) => c.cmd === "virt-v2v" || (c.cmd === "qemu-img" && c.args[0] === "convert")), "conversion no longer runs on the control plane");
    assert.ok(!calls.some((c) => c.args.join(" ").includes("test-vc-password")), "vCenter password never in argv");

    // MCP: opensphere_migrate_from_esxi runs as a detached task (returns task_id without waiting for the conversion);
    // opensphere_task_status follows it. REST wait:false does the same with 202 + GET /api/v1/tasks/{id}.
    const mcp = async (name: string, args: Record<string, unknown>) => {
      const r = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      const j = (await r.json()) as { result: { isError?: boolean; structuredContent: Record<string, any>; content?: Array<{ text: string }> } };
      assert.notEqual(j.result.isError, true, JSON.stringify(j.result.content));
      return j.result.structuredContent;
    };
    const waitTask = async (get: () => Promise<Record<string, any>>) => {
      for (let i = 0; i < 200; i++) {
        const st = await get();
        if (st.task.status !== "running") return st;
        await new Promise((r) => setTimeout(r, 25));
      }
      throw new Error("task still running");
    };
    process.env.OPENSPHERE_ESXI_PASSWORD = "test-vc-password";
    try {
      const migArgs = { esxi_host_id: String(esxiReg.id), target_kvm_host_id: String(kvmReg.id), vm_name: "legacy-crm-01" };
      const dry = await mcp("opensphere_migrate_from_esxi", { ...migArgs, dry_run: true });
      assert.equal(dry.valid, true, JSON.stringify(dry.errors));
      assert.ok(Array.isArray(dry.plan.steps) && dry.plan.steps.length > 0);
      const started = await mcp("opensphere_migrate_from_esxi", migArgs);
      assert.match(String(started.task_id), /^task-/);
      assert.equal(started.status, "running");
      assert.equal(started.driver_tasks, undefined, "detached: the MCP call did not wait for the conversion");
      const done = await waitTask(() => mcp("opensphere_task_status", { task_id: started.task_id }));
      assert.equal(done.task.status, "success", String(done.task.detail));
      assert.equal(done.result.imported_vm_name, "legacy-crm-01");

      const rest = await fetch(`http://127.0.0.1:${port}/api/v1/hosts/${esxiReg.id}/migrate-from-esxi`, {
        method: "POST",
        headers: { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ target_kvm_host_id: String(kvmReg.id), vm_name: "legacy-hr-01", wait: false }),
      });
      assert.equal(rest.status, 202);
      const restTask = (await rest.json()) as { task_id: string };
      const restDone = await waitTask(async () => (await fetch(`http://127.0.0.1:${port}/api/v1/tasks/${restTask.task_id}`, { headers: { Authorization: `Bearer ${login.access_token}` } })).json() as Promise<Record<string, any>>);
      assert.equal(restDone.task.status, "success", String(restDone.task.detail));
      assert.equal((await fetch(`http://127.0.0.1:${port}/api/v1/tasks/task-nope`, { headers: { Authorization: `Bearer ${login.access_token}` } })).status, 404);
    } finally {
      if (prevPwOuter === undefined) delete process.env.OPENSPHERE_ESXI_PASSWORD;
      else process.env.OPENSPHERE_ESXI_PASSWORD = prevPwOuter;
    }
  } finally {
    await app.close();
  }
});

test("Sprint 3: RFB 3.8 WebSocket ZRLE (16) & Zlib (6) Negotiation, >10x Compression vs Raw & Dirty-Rect Shrinkage", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const sdk = new OpenSphereClient({ baseUrl: `http://127.0.0.1:${port}` });

  try {
    const login = await sdk.login("admin", "OpenSphere!2026");
    sdk.setToken(login.access_token);

    const runRfbProbe = async (requestedEnc: number) => {
      const ticket = await sdk.acquireConsoleTicket("vm-101");
      return await new Promise<{
        encoding: number;
        fullWireBytes: number;
        incrementalWireBytes: number;
        incrementalRects: number;
        decodedPixels: number;
      }>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${port}${ticket.ws_path}`);
        const inflater = new ZlibInflateStream();
        let step = 0;
        let buf = Buffer.alloc(0);
        let fullEnc = -1;
        let fullWireBytes = 0;
        let decodedPixels = 0;
        const timer = setTimeout(() => {
          ws.close();
          reject(new Error(`RFB timeout at step ${step}`));
        }, 6000);

        const parseFbu = (): { wireBytes: number; rects: number; encoding: number; pixels: number } | null => {
          if (buf.length < 4 || buf[0] !== 0) return null;
          const numRects = buf.readUInt16BE(2);
          let off = 4;
          let encoding = -1;
          let pixels = 0;
          for (let i = 0; i < numRects; i++) {
            if (buf.length < off + 12) return null;
            const w = buf.readUInt16BE(off + 4);
            const h = buf.readUInt16BE(off + 6);
            encoding = buf.readInt32BE(off + 8);
            off += 12;
            if (encoding === RFB_ENC_ZRLE || encoding === RFB_ENC_ZLIB) {
              if (buf.length < off + 4) return null;
              const zlen = buf.readUInt32BE(off);
              off += 4;
              if (buf.length < off + zlen) return null;
              const payload = buf.subarray(off, off + zlen);
              const inflated = inflater.inflate(payload);
              if (encoding === RFB_ENC_ZRLE) {
                const rgba = decodeZrlePayload(inflated, w, h);
                assert.equal(rgba.length, w * h * 4);
                pixels += w * h;
              } else {
                assert.equal(inflated.length, w * h * 4);
                pixels += w * h;
              }
              off += zlen;
            } else if (encoding === RFB_ENC_RAW) {
              const rawLen = w * h * 4;
              if (buf.length < off + rawLen) return null;
              off += rawLen;
              pixels += w * h;
            }
          }
          buf = buf.subarray(off);
          return { wireBytes: off, rects: numRects, encoding, pixels };
        };

        ws.on("message", (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);
          if (step === 0 && buf.length >= 12) {
            buf = buf.subarray(12);
            ws.send(Buffer.from("RFB 003.008\n"));
            step = 1;
          } else if (step === 1 && buf.length >= 2) {
            buf = buf.subarray(2);
            ws.send(Buffer.from([1]));
            step = 2;
          } else if (step === 2 && buf.length >= 4) {
            buf = buf.subarray(4);
            ws.send(Buffer.from([1]));
            step = 3;
          } else if (step === 3 && buf.length >= 24) {
            const nlen = buf.readUInt32BE(20);
            if (buf.length >= 24 + nlen) {
              buf = buf.subarray(24 + nlen);
              // Send SetEncodings([requestedEnc, RFB_ENC_RAW])
              const setEnc = Buffer.alloc(4 + 8);
              setEnc.writeUInt8(2, 0);
              setEnc.writeUInt16BE(2, 2);
              setEnc.writeInt32BE(requestedEnc, 4);
              setEnc.writeInt32BE(RFB_ENC_RAW, 8);
              ws.send(setEnc);

              // Request non-incremental full frame
              const fbur = Buffer.alloc(10);
              fbur.writeUInt8(3, 0);
              fbur.writeUInt8(0, 1);
              fbur.writeUInt16BE(800, 6);
              fbur.writeUInt16BE(500, 8);
              ws.send(fbur);
              step = 4;
            }
          } else if (step === 4) {
            const parsed = parseFbu();
            if (parsed) {
              fullEnc = parsed.encoding;
              fullWireBytes = parsed.wireBytes;
              decodedPixels = parsed.pixels;
              // Send a single keystroke ('a') so only a small region changes, then request incremental update
              const keyDown = Buffer.alloc(8);
              keyDown.writeUInt8(4, 0);
              keyDown.writeUInt8(1, 1);
              keyDown.writeUInt32BE(0x61, 4);
              ws.send(keyDown);
              const fburInc = Buffer.alloc(10);
              fburInc.writeUInt8(3, 0);
              fburInc.writeUInt8(1, 1); // incremental = 1
              fburInc.writeUInt16BE(800, 6);
              fburInc.writeUInt16BE(500, 8);
              ws.send(fburInc);
              step = 5;
            }
          } else if (step === 5) {
            const parsed = parseFbu();
            if (parsed) {
              clearTimeout(timer);
              ws.close();
              resolve({
                encoding: fullEnc,
                fullWireBytes,
                incrementalWireBytes: parsed.wireBytes,
                incrementalRects: parsed.rects,
                decodedPixels,
              });
            }
          }
        });
        ws.on("error", reject);
      });
    };

    const rawFrameSize = 800 * 500 * 4; // 1,600,000 bytes
    const zrle = await runRfbProbe(RFB_ENC_ZRLE);
    assert.equal(zrle.encoding, RFB_ENC_ZRLE);
    assert.equal(zrle.decodedPixels, 800 * 500);
    assert.ok(rawFrameSize / zrle.fullWireBytes > 10, `Expected ZRLE >10x compression, got ${(rawFrameSize / zrle.fullWireBytes).toFixed(1)}x`);
    assert.ok(zrle.incrementalWireBytes < zrle.fullWireBytes, `Expected incremental dirty-rect (${zrle.incrementalWireBytes}B) < full (${zrle.fullWireBytes}B)`);

    const zlibRes = await runRfbProbe(RFB_ENC_ZLIB);
    assert.equal(zlibRes.encoding, RFB_ENC_ZLIB);
    assert.equal(zlibRes.decodedPixels, 800 * 500);
    assert.ok(rawFrameSize / zlibRes.fullWireBytes > 10, `Expected Zlib >10x compression, got ${(rawFrameSize / zlibRes.fullWireBytes).toFixed(1)}x`);
    assert.ok(zlibRes.incrementalWireBytes < zlibRes.fullWireBytes);
  } finally {
    await app.close();
  }
});

test("Deepmode Hardening: Input Validation, 404 Semantics, Zero Internal Error Leakage & v3 RBAC", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const baseUrl = `http://127.0.0.1:${port}`;
  const req = async (method: string, route: string, body?: unknown, token?: string) => {
    const res = await fetch(`${baseUrl}${route}`, {
      method,
      headers: {
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json: Record<string, unknown> = {};
    try { json = JSON.parse(text) as Record<string, unknown>; } catch { /* text response */ }
    return { status: res.status, text, json };
  };
  try {
    const login = async (username: string, password: string) => {
      const r = await req("POST", "/api/v1/auth/login", { username, password });
      assert.equal(r.status, 200);
      return String(r.json.access_token);
    };
    const adminTok = await login("admin", "OpenSphere!2026");
    const roTok = await login("auditor", "Auditor!2026");
    const coTok = await login("analyst", "Analyst!2026");

    // 1. RBAC enforcement across all v3 privileged routes
    for (const tok of [roTok, coTok]) {
      for (const [m, p, b] of [
        ["POST", "/api/v1/sso/keys/rotate", {}],
        ["POST", "/api/v1/hosts", { cluster_id: "cls-prod-01", name: "evil", address: "10.0.0.99", driver: "simulator" }],
        ["POST", "/api/v1/backups/prune", { retention_count: 1 }],
        ["POST", "/api/v1/vms", { name: "evil", host_id: "host-01" }],
        ["POST", "/api/v1/pki/certificates/cert-api/revoke", {}],
      ] as const) {
        const res = await req(m, p, b, tok);
        assert.equal(res.status, 403, `Expected 403 for ${m} ${p}`);
      }
    }

    // 2. Partial/empty POST /api/v1/vms & /api/v1/firewall/rules never leak SQLite errors
    const badVm = await req("POST", "/api/v1/vms", {}, adminTok);
    assert.equal(badVm.status, 400);
    assert.doesNotMatch(badVm.text, /SQLite/i);

    const badRule = await req("POST", "/api/v1/firewall/rules", {}, adminTok);
    assert.equal(badRule.status, 400);
    assert.doesNotMatch(badRule.text, /SQLite/i);

    // 3. POST /api/v1/vms with name + host_id cleanly defaults datastore_id & network_id
    const inv = await req("GET", "/api/v1/inventory", undefined, adminTok);
    assert.equal(inv.status, 200);
    assert.equal(Object.hasOwn(inv.json, "sample_exercise"), false);
    const hosts = (inv.json.hosts as Array<{ id: string; driver: string }>) || [];
    const simHostId = hosts.find((h) => h.driver === "simulator")!.id;
    const defaultVm = await req("POST", "/api/v1/vms", { name: "auto-defaults-vm", host_id: simHostId }, adminTok);
    assert.equal(defaultVm.status, 201);
    assert.ok(defaultVm.json.datastore_id && defaultVm.json.network_id);
    await req("DELETE", `/api/v1/vms/${defaultVm.json.id}`, undefined, adminTok);

    // 4. Negative retention_count rejected (never silently wipes all backups)
    const negPrune = await req("POST", "/api/v1/backups/prune", { retention_count: -5 }, adminTok);
    assert.equal(negPrune.status, 400);

    // 5. Missing VM on /ova & /ovf returns 404 (not 400)
    const missOva = await req("GET", "/api/v1/vms/does-not-exist/ova", undefined, adminTok);
    assert.equal(missOva.status, 404);

    // 6. Invalid PEM on /api/v1/pki/verify returns clean 400 without raw OpenSSL error code
    const badPem = await req("POST", "/api/v1/pki/verify", { pem: "not-a-cert" }, adminTok);
    assert.equal(badPem.status, 400);
    assert.doesNotMatch(badPem.text, /error:[0-9a-f]{8}:|PEM routines/i);
  } finally {
    await app.close();
  }
});

test("Bare-Metal OpenSphere Host Daemon (opensphere-hostd): Enroll Host, Provision VM & Auto-Bind Live VNC Backend", async () => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = makeTempDir("opensphere-hostd-test-");
  const hostd = createHostdApp({
    host: "127.0.0.1",
    port: 0,
    advertiseHost: "127.0.0.1",
    stateDir,
    token: "test-hostd-secret",
  });
  const hostdPort = await hostd.listen();
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  const prevTok = process.env.OPENSPHERE_HOSTD_TOKEN;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  process.env.OPENSPHERE_HOSTD_TOKEN = "test-hostd-secret";

  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const sdk = new OpenSphereClient({ baseUrl: `http://127.0.0.1:${port}` });

  try {
    const login = await sdk.login("admin", "OpenSphere!2026");
    sdk.setToken(login.access_token);

    const inv = (await sdk.getInventory()) as { clusters: Array<{ id: string }> };
    const host = (await sdk.registerHost({
      cluster_id: inv.clusters[0]!.id,
      name: "baremetal-node-01",
      address: `http://127.0.0.1:${hostdPort}`,
      driver: "hostd",
      cpu_cores: 20,
      memory_mb: 131072,
    })) as { id: string; driver: string };
    assert.equal(host.driver, "hostd");

    const created = (await sdk.createVm({
      name: "baremetal-kvm-guest",
      host_id: host.id,
      vcpus: 2,
      memory_mb: 1024,
      disk_gb: 8,
    })) as { id: string };
    await app.fleet.flushDriverOps();

    const vmDetail = app.fleet.getVm(created.id);
    assert.ok(vmDetail?.vnc_backend?.startsWith("tcp://127.0.0.1:59"), `Expected live VNC backend, got ${vmDetail?.vnc_backend}`);

    const hostdHealth = (await (await fetch(`http://127.0.0.1:${hostdPort}/host/v1/health`)).json()) as { vm_count: number };
    assert.equal(hostdHealth.vm_count, 1);

    await app.fleet.deleteVmAsync(created.id, "admin");
    const hostdAfter = (await (await fetch(`http://127.0.0.1:${hostdPort}/host/v1/health`)).json()) as { vm_count: number };
    assert.equal(hostdAfter.vm_count, 0);
  } finally {
    if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    if (prevTok === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevTok;
    await app.close();
    await hostd.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
