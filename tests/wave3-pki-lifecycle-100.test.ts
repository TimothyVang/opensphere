process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { PkiService } from "../apps/server/src/sso/pki.js";
import { AcmeClient, getHttp01ChallengeResponse } from "../apps/server/src/sso/acme.js";
import { applyHostUpdate, evaluateHostDrift, inspectHostUpdates, readActiveSlot, rollbackHostSlot } from "../apps/hostd/src/lifecycle.js";
import { checkHostProfileCompliance, createHostProfile, runClusterUpgrade } from "../apps/server/src/virtualization/cluster-lifecycle.js";
import { validateLifecycleAction } from "../apps/server/src/drivers/vcenter/esxi-config-vlcm.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

test("SPEC-16: OpenCA returns leaf key, encrypts Root CA key, verifies across CA rotation, generates DER/PEM CRL, OCSP, ACME v2 & live HTTPS hot-reload", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-tls-"));
  try {
    // Bootstrap initial HTTPS cert/key files via OpenCA
    const appTmp = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const pki = new PkiService(appTmp.db.sqlite);
    const leaf1 = pki.issue("localhost", "service_tls", ["localhost", "127.0.0.1"], 365);
    assert.ok(leaf1.private_key_pem?.includes("BEGIN PRIVATE KEY"), "issue() returns one-time leaf private key");

    // Root CA private key is encrypted at rest in signing_keys
    const keyRow = appTmp.db.sqlite.prepare("SELECT private_pem FROM signing_keys WHERE purpose = 'pki_root_ca'").get() as { private_pem: string };
    assert.ok(keyRow.private_pem.startsWith("enc:v1:"), "Root CA private key must be AES-256-GCM encrypted in SQLite");

    // Rotate Root CA -> older leaf1 MUST STILL verify against multi-CA trust bundle!
    pki.issue("OpenSphere Root CA v2", "root_ca", ["ca2.opensphere.local"], 3650);
    assert.equal(pki.verifyCertificateAgainstCa(leaf1.pem_cert).valid, true);
    assert.ok(pki.getTrustBundlePem().split("BEGIN CERTIFICATE").length >= 3);

    // Revoke + RFC 5280 PEM/DER CRL + OCSP responder
    assert.equal(pki.checkOcsp(leaf1.serial_hex).cert_status, "good");
    assert.equal(pki.revoke(leaf1.id), true);
    assert.equal(pki.checkOcsp(leaf1.serial_hex).cert_status, "revoked");
    const crlPem = pki.getCrlPem();
    assert.match(crlPem, /^-----BEGIN X509 CRL-----/);
    assert.ok(pki.getCrlDer().length > 60);

    const certFile = path.join(dir, "srv.crt");
    const keyFile = path.join(dir, "srv.key");
    fs.writeFileSync(certFile, leaf1.pem_cert);
    fs.writeFileSync(keyFile, leaf1.private_key_pem!);
    await appTmp.close();

    // Live HTTPS server with zero-downtime TLS hot-reload (serial changes without server restart) + CRL content-types + explicit cert/key reload persistence
    const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
    process.env.OPENSPHERE_ADMIN_PASSWORD = "Wave3-PKI-Admin-Pass1!";
    const httpsApp = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, tlsCertPath: certFile, tlsKeyPath: keyFile });
    const port = await httpsApp.listen(0);
    let leaf2!: ReturnType<typeof httpsApp.pki.issue>;
    try {
      const getLiveSerial = () => new Promise<string>((resolve, reject) => {
        const sock = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false }, () => {
          const serial = sock.getPeerCertificate().serialNumber;
          sock.end();
          resolve(serial);
        });
        sock.once("error", reject);
      });
      const serialBefore = await getLiveSerial();
      leaf2 = httpsApp.pki.issue("localhost", "service_tls", ["localhost", "127.0.0.1"], 365);
      const reloaded = httpsApp.reloadTlsContext({ key: leaf2.private_key_pem!, cert: leaf2.pem_cert, ca: httpsApp.pki.getTrustBundlePem() });
      assert.equal(reloaded.reloaded, true);
      assert.equal(reloaded.persisted, true);
      assert.equal(fs.readFileSync(certFile, "utf-8"), leaf2.pem_cert, "TLS reload must atomically persist cert_pem to tlsCertPath");
      assert.equal(fs.readFileSync(keyFile, "utf-8"), leaf2.private_key_pem!, "TLS reload must atomically persist key_pem to tlsKeyPath");
      const serialAfter = await getLiveSerial();
      assert.notEqual(serialAfter, serialBefore, "Live TLS handshake must present rotated certificate serial with zero restart");

      // POST /api/v1/pki/tls/reload with explicit cert_pem + key_pem hot-reloads AND persists to tlsCertPath/tlsKeyPath
      const leaf3 = httpsApp.pki.issue("localhost", "service_tls", ["localhost", "127.0.0.1"], 365);
      const adminToken = httpsApp.sso.issueTokensForUser(
        httpsApp.db.sqlite.prepare("SELECT * FROM users WHERE username = 'admin'").get() as never,
        httpsApp.getIssuer(),
      ).access_token;
      const reloadRes = await new Promise<{ status: number; body: Record<string, unknown> }>((resolve, reject) => {
        const payload = JSON.stringify({ cert_pem: leaf3.pem_cert, key_pem: leaf3.private_key_pem! });
        const req = https.request(
          {
            host: "127.0.0.1",
            port,
            path: "/api/v1/pki/tls/reload",
            method: "POST",
            agent: false,
            rejectUnauthorized: false,
            headers: {
              Authorization: `Bearer ${adminToken}`,
              "Content-Type": "application/json",
              "Content-Length": Buffer.byteLength(payload),
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (c) => chunks.push(c as Buffer));
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(Buffer.concat(chunks).toString("utf-8")) as Record<string, unknown> }));
          },
        );
        req.on("error", reject);
        req.end(payload);
      });
      assert.equal(reloadRes.status, 200, JSON.stringify(reloadRes.body));
      assert.equal(reloadRes.body.reloaded, true);
      assert.equal(reloadRes.body.persisted, true);
      assert.equal(reloadRes.body.explicit, true);
      assert.equal(fs.readFileSync(certFile, "utf-8"), leaf3.pem_cert);
      assert.equal(fs.readFileSync(keyFile, "utf-8"), leaf3.private_key_pem!);
      const serialAfterExplicit = await getLiveSerial();
      assert.notEqual(serialAfterExplicit, serialAfter);
    } finally {
      await httpsApp.close();
    }
    const httpApp = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const httpPort = await httpApp.listen(0);
    try {
      const crlPemRes = await fetch(`http://127.0.0.1:${httpPort}/api/v1/pki/crl.pem`);
      assert.equal(crlPemRes.status, 200);
      assert.match(crlPemRes.headers.get("content-type") ?? "", /application\/x-pem-file/);
      assert.match(await crlPemRes.text(), /^-----BEGIN X509 CRL-----/);

      const crlPemJsonRes = await fetch(`http://127.0.0.1:${httpPort}/api/v1/pki/crl.pem`, { headers: { Accept: "application/json" } });
      const crlPemJson = (await crlPemJsonRes.json()) as { crl_pem: string };
      assert.match(crlPemJson.crl_pem, /^-----BEGIN X509 CRL-----/);

      const crlDerRes = await fetch(`http://127.0.0.1:${httpPort}/api/v1/pki/crl.der`);
      assert.equal(crlDerRes.status, 200);
      assert.match(crlDerRes.headers.get("content-type") ?? "", /application\/pkix-crl/);
      assert.ok((await crlDerRes.arrayBuffer()).byteLength > 40);

      // RFC 8555 §8.3: /.well-known/acme-challenge/:token serves raw text/plain + polling loop handles pending->valid
      let authzPolls = 0;
      let orderPolls = 0;
      let httpChallengeRaw = "";
      let httpChallengeCt = "";
      const pollAcmeSrv = http.createServer((req, res) => {
        const base = `http://127.0.0.1:${(pollAcmeSrv.address() as { port: number }).port}`;
        res.setHeader("Replay-Nonce", "nonce-poll-1");
        if (req.url === "/dir") {
          res.end(JSON.stringify({ newNonce: `${base}/nonce`, newAccount: `${base}/acct`, newOrder: `${base}/order` }));
        } else if (req.url === "/nonce") {
          res.writeHead(200); res.end();
        } else if (req.url === "/acct") {
          res.setHeader("Location", `${base}/acct/1`); res.end(JSON.stringify({ status: "valid" }));
        } else if (req.url === "/order") {
          res.setHeader("Location", `${base}/order/1`);
          res.end(JSON.stringify({ authorizations: [`${base}/authz/1`], finalize: `${base}/fin/1`, status: "pending" }));
        } else if (req.url === "/authz/1") {
          authzPolls++;
          const status = authzPolls >= 3 ? "valid" : "pending";
          res.end(JSON.stringify({ status, identifier: { value: "poll.lab.local" }, challenges: [{ type: "http-01", url: `${base}/chal/1`, token: "testchallenge01" }] }));
        } else if (req.url === "/chal/1") {
          void fetch(`http://127.0.0.1:${httpPort}/.well-known/acme-challenge/testchallenge01`).then(async (r) => {
            httpChallengeCt = r.headers.get("content-type") ?? "";
            httpChallengeRaw = await r.text();
            res.end(JSON.stringify({ status: "pending" }));
          });
        } else if (req.url === "/fin/1") {
          res.setHeader("Location", `${base}/order/1`);
          res.end(JSON.stringify({ status: "processing" }));
        } else if (req.url === "/order/1") {
          orderPolls++;
          res.end(JSON.stringify(orderPolls >= 2 ? { status: "valid", certificate: `${base}/cert/1` } : { status: "processing" }));
        } else if (req.url === "/cert/1") {
          res.end(leaf2.pem_cert);
        }
      });
      await new Promise<void>((resolve) => pollAcmeSrv.listen(0, "127.0.0.1", resolve));
      const pollPort = (pollAcmeSrv.address() as { port: number }).port;
      try {
        const pollClient = new AcmeClient(`http://127.0.0.1:${pollPort}/dir`);
        const polled = await pollClient.orderCertificate({ email: "ops@lab.local", domains: ["poll.lab.local"], csrDerBase64Url: "AAEC", challengeType: "http-01", pollIntervalMs: 5 });
        assert.equal(polled.order_status, "valid");
        assert.ok(authzPolls >= 3, "ACME client must poll authorization until valid");
        assert.ok(orderPolls >= 2, "ACME client must poll finalize/order until certificate URL is issued");
        assert.match(httpChallengeCt, /^text\/plain/i, "HTTP-01 endpoint must serve raw text/plain");
        assert.ok(httpChallengeRaw.startsWith("testchallenge01.") && !httpChallengeRaw.startsWith("{"), "HTTP-01 body must be raw key authorization, not JSON");
      } finally {
        await new Promise<void>((resolve) => pollAcmeSrv.close(() => resolve()));
      }
    } finally {
      await httpApp.close();
      if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
      else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
    }
    // RFC 8555 ACME v2 full HTTP-01 order flow against local fake ACME directory
    let sawChallengeToken = "";
    const acmeSrv = http.createServer((req, res) => {
      const base = `http://127.0.0.1:${(acmeSrv.address() as { port: number }).port}`;
      res.setHeader("Replay-Nonce", "nonce-12345");
      if (req.url === "/dir") {
        res.end(JSON.stringify({ newNonce: `${base}/nonce`, newAccount: `${base}/acct`, newOrder: `${base}/order` }));
      } else if (req.url === "/nonce") {
        res.writeHead(200); res.end();
      } else if (req.url === "/acct") {
        res.setHeader("Location", `${base}/acct/1`); res.end(JSON.stringify({ status: "valid" }));
      } else if (req.url === "/order") {
        res.end(JSON.stringify({ authorizations: [`${base}/authz/1`], finalize: `${base}/fin/1`, status: "pending" }));
      } else if (req.url === "/authz/1") {
        res.end(JSON.stringify({ identifier: { value: "ops.lab.local" }, challenges: [{ type: "http-01", url: `${base}/chal/1`, token: "tok-acme-99" }] }));
      } else if (req.url === "/chal/1") {
        sawChallengeToken = getHttp01ChallengeResponse("tok-acme-99") ?? "";
        res.end(JSON.stringify({ status: "valid" }));
      } else if (req.url === "/fin/1") {
        res.end(JSON.stringify({ status: "valid", certificate: `${base}/cert/1` }));
      } else if (req.url === "/cert/1") {
        res.end(leaf2.pem_cert);
      }
    });
    await new Promise<void>((resolve) => acmeSrv.listen(0, "127.0.0.1", resolve));
    const acmePort = (acmeSrv.address() as { port: number }).port;
    try {
      const client = new AcmeClient(`http://127.0.0.1:${acmePort}/dir`);
      const ordered = await client.orderCertificate({ email: "ops@lab.local", domains: ["ops.lab.local"], csrDerBase64Url: "AAEC", challengeType: "http-01" });
      assert.equal(ordered.order_status, "valid");
      assert.ok(sawChallengeToken.startsWith("tok-acme-99."), "ACME HTTP-01 responder served live key authorization");
      assert.ok(ordered.cert_pem.includes("BEGIN CERTIFICATE"));
    } finally {
      await new Promise<void>((resolve) => acmeSrv.close(() => resolve()));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SPEC-15: vLCM full lifecycle validation, Ed25519 A/B host patching + rollback, rolling cluster upgrade with auto-halt & Host Profile drift", async () => {
  for (const act of ["vlcm_scan", "vlcm_precheck", "vlcm_stage", "vlcm_apply", "vlcm_draft_update"]) {
    validateLifecycleAction({ action: act, clusterId: "domain-c1" });
  }
  validateLifecycleAction({ action: "profile_extract" });
  validateLifecycleAction({ action: "profile_attach", profileRef: "hostprofile-1" });

  // Ed25519 signed A/B host OS image staging + rollback
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-hostd-ab-"));
  try {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const manifest = Buffer.from(JSON.stringify({ version: "3.1.0", sha256: "abc123" }));
    const sig = crypto.sign(null, manifest, privateKey).toString("base64");

    assert.equal(readActiveSlot(stateDir), "slot-a");
    assert.ok((await inspectHostUpdates(stateDir)).active_slot === "slot-a");
    await assert.rejects(() => applyHostUpdate(stateDir, { mode: "ab_image", manifest_b64: manifest.toString("base64"), signature_b64: "bad", signing_pubkey_pem: pubPem }), /Ed25519/);
    const applied = await applyHostUpdate(stateDir, { mode: "ab_image", target_version: "3.1.0", manifest_b64: manifest.toString("base64"), signature_b64: sig, signing_pubkey_pem: pubPem });
    assert.equal(applied.applied, true);
    assert.equal(applied.active_slot, "slot-b");
    assert.equal(rollbackHostSlot(stateDir).active_slot, "slot-a");
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }

  // Rolling cluster upgrade: 2 hosts succeed; injecting failure on host 1 auto-halts BEFORE touching host 2
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const ctx = buildParityServerContext({ db: app.db.sqlite, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
    const touched: string[] = [];
    const halted = await runClusterUpgrade(
      ctx,
      { cluster_id: "cls-prod", target_version: "3.1.0", skip_evacuate: true },
      "admin",
      async (h) => {
        touched.push(h.id);
        return { ok: false, rebooted: false, detail: "Simulated kernel panic on canary host" };
      },
    );
    assert.equal(halted.status, "paused");
    assert.equal(touched.length, 1, "Rolling upgrade MUST auto-halt after canary host failure without touching host #2");

    // Clean full rollout succeeds across simulator hosts in cls-prod with simulated: true
    const okRollout = await runClusterUpgrade(ctx, { cluster_id: "cls-prod", target_version: "3.1.0", skip_evacuate: true }, "admin");
    assert.equal(okRollout.status, "completed");
    assert.equal(JSON.parse(String(okRollout.steps[0]!.detail_json)).simulated, true);

    // Non-simulator hosts fail closed without faking hypervisor_version (hostd when live drivers disabled, kvm-ssh always without live executor)
    const now = new Date().toISOString();
    app.db.sqlite.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES ('cls-hd-upg', 'dc-01', 'hd-upg', 0, 'manual', ?), ('cls-kvm-upg', 'dc-01', 'kvm-upg', 0, 'manual', ?)").run(now, now);
    app.db.sqlite.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('hd-u1', 'cls-hd-upg', 'hd-u1', '127.0.0.1:19999', 'hostd', 'x', 8, 16384, 'hostd-1.0', ?), ('kvm-u1', 'cls-kvm-upg', 'kvm-u1', '10.0.0.99', 'kvm-ssh', 'x', 8, 16384, 'libvirt-9.0', ?)").run(now, now);
    const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    try {
      const hdDenied = await runClusterUpgrade(ctx, { cluster_id: "cls-hd-upg", target_version: "3.2.0", skip_evacuate: true }, "admin");
      assert.equal(hdDenied.status, "paused", "hostd upgrade must fail closed when live drivers are disabled");
      assert.equal((app.db.sqlite.prepare("SELECT hypervisor_version FROM hosts WHERE id = 'hd-u1'").get() as { hypervisor_version: string }).hypervisor_version, "hostd-1.0");

      const kvmDenied = await runClusterUpgrade(ctx, { cluster_id: "cls-kvm-upg", target_version: "3.2.0", skip_evacuate: true }, "admin");
      assert.equal(kvmDenied.status, "paused", "kvm-ssh upgrade must fail closed without a live executor");
      assert.equal((app.db.sqlite.prepare("SELECT hypervisor_version FROM hosts WHERE id = 'kvm-u1'").get() as { hypervisor_version: string }).hypervisor_version, "libvirt-9.0");

      // Real hostd HTTP POST /host/v1/lifecycle/apply succeeds when live drivers are enabled
      let sawLifecycleApply = false;
      const fakeHostd = http.createServer((req, res) => {
        if (req.url === "/host/v1/lifecycle/apply" && req.method === "POST") {
          sawLifecycleApply = true;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ applied: true, mode: "apt", reboot_required: false, detail: "Applied real hostd patch" }));
          return;
        }
        res.writeHead(404); res.end();
      });
      await new Promise<void>((resolve) => fakeHostd.listen(0, "127.0.0.1", resolve));
      const hdPort = (fakeHostd.address() as { port: number }).port;
      app.db.sqlite.prepare("UPDATE hosts SET address = ? WHERE id = 'hd-u1'").run(`http://127.0.0.1:${hdPort}`);
      process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
      try {
        const hdOk = await runClusterUpgrade(ctx, { cluster_id: "cls-hd-upg", target_version: "3.2.0", skip_evacuate: true }, "admin");
        assert.equal(hdOk.status, "completed");
        assert.equal(sawLifecycleApply, true, "hostd upgrade must invoke POST /host/v1/lifecycle/apply");
        assert.equal((app.db.sqlite.prepare("SELECT hypervisor_version FROM hosts WHERE id = 'hd-u1'").get() as { hypervisor_version: string }).hypervisor_version, "3.2.0");
      } finally {
        await new Promise<void>((resolve) => fakeHostd.close(() => resolve()));
      }
    } finally {
      if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
      else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    }
    // Cross-hypervisor declarative Host Profile drift detection
    const prof = createHostProfile(ctx, { name: "cis-prod", spec: { ntp_servers: ["ntp1.corp"], ssh_password_auth: false, mtu: 9000, sysctl: { "net.ipv4.ip_forward": "1" } } }, "admin") as { id: string };
    const drifted = checkHostProfileCompliance(ctx, prof.id, "host-01", { ntp_servers: ["ntp2.old"], ssh_password_auth: true, mtu: 1500, sysctl: { "net.ipv4.ip_forward": "0" } });
    assert.equal(drifted.status, "drifted");
    assert.equal(drifted.diffs.length, 4);
    assert.equal(evaluateHostDrift({ ntp_servers: ["ntp1.corp"], ssh_password_auth: false, mtu: 9000, sysctl: { "net.ipv4.ip_forward": "1" } }, { ntp_servers: ["ntp1.corp"], ssh_password_auth: false, mtu: 9000, sysctl: { "net.ipv4.ip_forward": "1" } }).length, 0);
  } finally {
    await app.close();
  }
});
