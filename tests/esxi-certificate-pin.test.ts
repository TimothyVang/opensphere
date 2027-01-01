/** A self-signed ESXi host is reachable only with its pinned certificate fingerprint. */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { once } from "node:events";
import https from "node:https";
import test from "node:test";

import { WebSocket, WebSocketServer } from "ws";

import { attachRfbConsoleSession } from "../apps/server/src/console/rfb-server.js";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import { createPinnedFetch } from "../apps/server/src/drivers/vcenter/pinned-fetch.js";
import { SsoService } from "../apps/server/src/sso/oidc.js";
import { createRootCaCertificate } from "../apps/server/src/sso/pki.js";
import { FleetEngine, type VmRow } from "../apps/server/src/virtualization/engine.js";

interface SeenRequest {
  method: string;
  url: string;
  auth: string | undefined;
  body: string;
}

async function startSelfSignedServer() {
  const ca = createRootCaCertificate("localhost.localdomain", ["localhost.localdomain"], 30);
  const seen: SeenRequest[] = [];
  const server = https.createServer({ key: ca.privateKeyPem, cert: ca.record.pem_cert }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      seen.push({
        method: req.method ?? "",
        url: req.url ?? "",
        auth: req.headers.authorization,
        body: Buffer.concat(chunks).toString("utf8"),
      });
      if (req.url === "/empty") return res.writeHead(204).end();
      res.writeHead(200, { "content-type": "text/xml", "set-cookie": ["a=1", "b=2"] });
      res.end("x".repeat(200_000));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  return {
    endpoint: `127.0.0.1:${address.port}`,
    fingerprint: new crypto.X509Certificate(ca.record.pem_cert).fingerprint256,
    seen,
    server,
    close: () => {
      server.closeAllConnections();
      server.close();
    },
  };
}

test("a matching pin sends the request and returns a normal response", async () => {
  const esxi = await startSelfSignedServer();
  try {
    const pinned = createPinnedFetch((endpoint) => (endpoint === esxi.endpoint ? esxi.fingerprint : null));
    const res = await pinned(`https://${esxi.endpoint}/sdk?x=1`, {
      method: "POST",
      headers: { Authorization: "Basic abc" },
      body: "<soap>é</soap>",
    });
    assert.equal(res.status, 200);
    assert.deepEqual(res.headers.getSetCookie(), ["a=1", "b=2"]);
    assert.equal((await res.text()).length, 200_000);
    const upload = await pinned(`https://${esxi.endpoint}/empty`, { method: "PUT", body: new Uint8Array([104, 105]) });
    assert.equal(upload.status, 204);
    assert.deepEqual(esxi.seen, [
      { method: "POST", url: "/sdk?x=1", auth: "Basic abc", body: "<soap>é</soap>" },
      { method: "PUT", url: "/empty", auth: undefined, body: "hi" },
    ]);
  } finally {
    esxi.close();
  }
});

test("a wrong pin or a missing pin fails before credentials are sent", async () => {
  const esxi = await startSelfSignedServer();
  try {
    const send = (pin: string | null) =>
      createPinnedFetch(() => pin)(`https://${esxi.endpoint}/sdk`, { headers: { Authorization: "Basic abc" } });
    await assert.rejects(send("AB".repeat(32)), /TLS fingerprint mismatch for 127\.0\.0\.1:\d+/);
    await assert.rejects(send(null), /is not trusted \([A-Z_]+\).*tls_fingerprint/);
    assert.deepEqual(esxi.seen, []);
  } finally {
    esxi.close();
  }
});

test("a pinned endpoint is never reached over plain http", async () => {
  const pinned = createPinnedFetch((endpoint) => (endpoint === "esxi.example:443" ? "AB".repeat(32) : null));
  await assert.rejects(pinned("http://esxi.example/api/session"), /only reached over https/);
});

test("the live console trusts the pinned certificate and no other", async () => {
  const esxi = await startSelfSignedServer();
  const upgrades: string[] = [];
  const display = new WebSocketServer({ server: esxi.server });
  display.on("connection", (socket, req) => {
    upgrades.push(req.url ?? "");
    socket.send(Buffer.from("RFB 003.008\n"));
  });
  const db = new OpenSphereDB(":memory:");
  const vm = db.sqlite.prepare("SELECT * FROM vms LIMIT 1").get();
  assert.ok(vm);
  const consoleServer = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  await once(consoleServer, "listening");
  const open = async (pin: string) => {
    consoleServer.removeAllListeners("connection");
    consoleServer.on("connection", (ws) =>
      attachRfbConsoleSession(
        ws,
        () => vm as unknown as VmRow,
        "admin",
        Promise.resolve({ kind: "wss", url: `wss://${esxi.endpoint}/ticket/abc`, source: "esxi", pin }),
      ),
    );
    const address = consoleServer.address();
    assert.ok(address && typeof address === "object");
    const browser = new WebSocket(`ws://127.0.0.1:${address.port}`);
    const { promise, resolve } = Promise.withResolvers<string>();
    browser.once("message", (data) => resolve(String(data)));
    browser.once("close", (code) => resolve(`closed ${code}`));
    const result = await promise;
    browser.terminate();
    return result;
  };
  try {
    assert.equal(await open(esxi.fingerprint), "RFB 003.008\n");
    assert.deepEqual(upgrades, ["/ticket/abc"]);
    assert.equal(await open("AB".repeat(32)), "closed 1011");
    assert.equal(upgrades.length, 1, "the ticket is not sent to a server with another certificate");
  } finally {
    consoleServer.close();
    display.close();
    db.close();
    esxi.close();
  }
});

test("enrolment refuses a pin on an http address and two different pins for one endpoint", () => {
  const db = new OpenSphereDB(":memory:");
  const fleet = new FleetEngine(db.sqlite, new SsoService(db.sqlite));
  const cluster = db.sqlite.prepare("SELECT id FROM clusters LIMIT 1").get();
  assert.ok(cluster);
  const enrol = (name: string, address: string, tls_fingerprint?: string) => {
    const host = fleet.registerHost(
      { cluster_id: String(cluster.id), name, address, driver: "esxi-bridge", tls_fingerprint },
      "admin",
    );
    assert.ok(host);
    return String(host.id);
  };
  assert.throws(() => enrol("plain", "http://esxi.example", "AB".repeat(32)), /needs an https address/);
  const first = enrol("one", "esxi.example", "AB".repeat(32));
  enrol("same-pin", "https://esxi.example:443", "AB".repeat(32));
  assert.throws(() => enrol("two", "https://esxi.example:443", "CD".repeat(32)), /already pins a different/);
  const unpinned = enrol("three", "esxi.example");
  assert.throws(() => fleet.setHostFingerprint(unpinned, "CD".repeat(32), "admin"), /already pins a different/);
  assert.throws(() => fleet.setHostFingerprint(first, "CD".repeat(32), "admin"), /Host same-pin already pins/);
  db.close();
});

test("a fingerprint stored on an enrolled host is used by the ESXi adapter and can be replaced", async () => {
  const esxi = await startSelfSignedServer();
  const db = new OpenSphereDB(":memory:");
  const live = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  try {
    const fleet = new FleetEngine(db.sqlite, new SsoService(db.sqlite));
    const cluster = db.sqlite.prepare("SELECT id FROM clusters LIMIT 1").get();
    assert.ok(cluster);
    const enrol = (name: string, driver: "esxi-bridge" | "hyperv", tls_fingerprint: string) =>
      fleet.registerHost(
        { cluster_id: String(cluster.id), name, address: esxi.endpoint, driver, tls_fingerprint },
        "admin",
      );
    assert.throws(() => enrol("bad", "esxi-bridge", "AA:BB"), /Invalid tls_fingerprint/);
    assert.throws(() => enrol("hv", "hyperv", esxi.fingerprint), /only used by esxi-bridge/);

    enrol("lab-esxi", "esxi-bridge", esxi.fingerprint.toLowerCase());
    const row = db.sqlite.prepare("SELECT id, tls_fingerprint FROM hosts WHERE name = 'lab-esxi'").get();
    assert.ok(row);
    assert.equal(row.tls_fingerprint, esxi.fingerprint);

    const hostId = String(row.id);
    await fleet.probeHost(hostId).catch(() => undefined);
    const reached = esxi.seen.length;
    assert.ok(reached > 0, "the pinned host receives the probe");

    fleet.setHostFingerprint(hostId, "AB".repeat(32), "admin");
    const wrong = await fleet.probeHost(hostId);
    assert.equal(wrong.reachable, false);
    assert.match(wrong.detail, /TLS fingerprint mismatch/);

    fleet.setHostFingerprint(hostId, null, "admin");
    const missing = await fleet.probeHost(hostId);
    assert.equal(missing.reachable, false);
    assert.match(missing.detail, /is not trusted .*tls_fingerprint/);
    assert.equal(esxi.seen.length, reached);
  } finally {
    if (live === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = live;
    db.close();
    esxi.close();
  }
});
