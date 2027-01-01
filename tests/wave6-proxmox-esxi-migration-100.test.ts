process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import https from "node:https";
import net from "node:net";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { PkiService } from "../apps/server/src/sso/pki.js";
import { EsxiBridgeAdapter, OpenSphereHostdAdapter, type HypervisorHost } from "../apps/server/src/drivers/index.js";
import { buildLinuxStaticIpNetplan, executeEsxiMigration, parseEsxiMigrationOptions, planEsxiMigration } from "../apps/server/src/drivers/esxi-to-kvm.js";
import { parseGuestRef, ProxmoxAdapter, ProxmoxClient, proxmoxPbsStatus, proxmoxRestHandler, stableGuestKey } from "../apps/server/src/drivers/proxmox/index.js";
import { buildPveWebSocketUpgradeRequest, encodeWsClientFrame, startPveWebSocketVncProxy, vncAuthResponse } from "../apps/server/src/drivers/proxmox/vnc-proxy.js";
import { discoverClusterPbsDatastores, enrollPbsEndpoint, PbsClient, pbsMcpModule, pbsRestHandler } from "../apps/server/src/drivers/proxmox/pbs.js";
import { isRestrictedFreeEsxiFault } from "../apps/server/src/drivers/vcenter/standalone-esxi.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

function encodeServerWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let hdr: Buffer;
  if (len < 126) {
    hdr = Buffer.from([0x80 | (opcode & 0x0f), len]);
  } else if (len <= 0xffff) {
    hdr = Buffer.allocUnsafe(4);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.allocUnsafe(10);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, payload]);
}

function decodeMaskedClientWsFrames(buf: Buffer): { frames: Array<{ opcode: number; payload: Buffer }>; rest: Buffer } {
  const frames: Array<{ opcode: number; payload: Buffer }> = [];
  let cur = buf;
  while (cur.length >= 2) {
    const opcode = cur[0]! & 0x0f;
    const masked = (cur[1]! & 0x80) !== 0;
    let len = cur[1]! & 0x7f;
    let off = 2;
    if (len === 126) {
      if (cur.length < 4) break;
      len = cur.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (cur.length < 10) break;
      len = Number(cur.readBigUInt64BE(2));
      off = 10;
    }
    const maskLen = masked ? 4 : 0;
    if (cur.length < off + maskLen + len) break;
    const payload = Buffer.from(cur.subarray(off + maskLen, off + maskLen + len));
    if (masked) {
      const mask = cur.subarray(off, off + 4);
      for (let i = 0; i < payload.length; i++) payload[i] = payload[i]! ^ mask[i & 3]!;
    }
    frames.push({ opcode, payload });
    cur = cur.subarray(off + maskLen + len);
  }
  return { frames, rest: cur };
}

test("SPEC-08 & SPEC-09: Proxmox VE full lifecycle (WS VNC proxy, PUT LXC/POST QEMU reconfigure, boot order, storage validation, migrate-node UPID/DB/audit, SDN/FW method guard) + Native PBS :8007 API (path=, pxar download, ns, try/catch, MCP)", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const pki = new PkiService(app.db.sqlite);
  const cert = pki.issue("127.0.0.1", "service_tls", ["localhost", "127.0.0.1"], 365);

  const pveCalls: Array<{ method: string; url: string; body: string }> = [];
  const wsObserved = {
    authenticated: false,
    pongPayloads: [] as string[],
    receivedLargeBytes: 0,
    wsUpgradePaths: [] as string[],
  };
  const vncTicket = "PVEVNC:TESTPASS1234";

  const pveSrv = https.createServer({ cert: cert.pem_cert, key: cert.private_key_pem! }, (req, res) => {
    const url = req.url || "/";
    let rawBody = "";
    req.setEncoding("utf8");
    req.on("data", (c) => (rawBody += c));
    req.on("end", () => {
      pveCalls.push({ method: req.method || "GET", url, body: rawBody });
      res.writeHead(200, { "Content-Type": "application/json" });
      if (url.endsWith("/cluster/nextid")) return res.end(JSON.stringify({ data: "150" }));
      if (url.endsWith("/nodes")) return res.end(JSON.stringify({ data: [{ node: "pve1", status: "online" }, { node: "pve2", status: "online" }] }));
      if (url.endsWith("/nodes/pve1/storage")) return res.end(JSON.stringify({ data: [{ storage: "pbs-node1", type: "pbs", active: 1, enabled: 1, shared: 1, total: 1000, used: 100, avail: 900 }] }));
      if (url.endsWith("/nodes/pve2/storage")) return res.end(JSON.stringify({ data: [{ storage: "pbs-node2", type: "pbs", active: 1, enabled: 1, shared: 0, total: 2000, used: 200, avail: 1800 }] }));
      if (url.includes("/tasks/") && url.endsWith("/status")) return res.end(JSON.stringify({ data: { status: "stopped", exitstatus: "OK" } }));
      if (url.endsWith("/cluster/sdn/zones")) return res.end(JSON.stringify({ data: [{ zone: "evpn1", type: "evpn" }] }));
      if (url.endsWith("/cluster/sdn/vnets")) return res.end(JSON.stringify({ data: [{ vnet: "vnet10", zone: "evpn1" }] }));
      if (url.endsWith("/cluster/firewall/rules")) return res.end(JSON.stringify({ data: [{ pos: 0, action: "ACCEPT", proto: "tcp", dport: "443" }] }));
      if (url.endsWith("/vncproxy") && req.method === "POST") {
        return res.end(JSON.stringify({ data: { port: "5901", ticket: vncTicket, user: "root@pam!os" } }));
      }
      if (url.includes("/config") && (req.method === "POST" || req.method === "PUT")) return res.end(JSON.stringify({ data: null }));
      return res.end(JSON.stringify({ data: "UPID:pve1:00001:00002:00003:qmcreate:150:root@pam:" }));
    });
  });

  // Real HTTPS WebSocket upgrade server implementing RFB 3.8 VNC-Auth DES + Ping + leftover banner in same packet as 101!
  pveSrv.on("upgrade", (req, socket) => {
    wsObserved.wsUpgradePaths.push(req.url || "");
    const key = String(req.headers["sec-websocket-key"] || "");
    const accept = crypto.createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
    const challenge = crypto.randomBytes(16);
    const http101 = Buffer.from(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
      "latin1",
    );
    // Send HTTP 101 + WS Ping + RFB server banner ALL in the same TCP write (tests leftover byte preservation + Ping/Pong!)
    const pingFrame = encodeServerWsFrame(0x9, Buffer.from("keepalive-ping"));
    const rfbBannerFrame = encodeServerWsFrame(0x2, Buffer.from("RFB 003.008\n", "latin1"));
    socket.write(Buffer.concat([http101, pingFrame, rfbBannerFrame]));

    let raw: Buffer = Buffer.alloc(0);
    let rfbBuf: Buffer = Buffer.alloc(0);
    let stage = 0;
    socket.on("data", (chunk: Buffer) => {
      raw = Buffer.concat([raw, chunk]);
      const decoded = decodeMaskedClientWsFrames(raw);
      raw = decoded.rest;
      for (const f of decoded.frames) {
        if (f.opcode === 0xA) {
          wsObserved.pongPayloads.push(f.payload.toString("utf8"));
          continue;
        }
        if (f.opcode === 0x8) {
          socket.destroy();
          return;
        }
        if (f.opcode !== 0x2 && f.opcode !== 0x0) continue;
        rfbBuf = Buffer.concat([rfbBuf, f.payload]);
        for (;;) {
          if (stage === 0 && rfbBuf.length >= 12) {
            rfbBuf = rfbBuf.subarray(12);
            socket.write(encodeServerWsFrame(0x2, Buffer.from([1, 2]))); // offer VNC Auth (2)
            stage = 1;
          } else if (stage === 1 && rfbBuf.length >= 1) {
            assert.equal(rfbBuf[0], 2, "Proxy must choose VNC Auth (2)");
            rfbBuf = rfbBuf.subarray(1);
            socket.write(encodeServerWsFrame(0x2, challenge));
            stage = 2;
          } else if (stage === 2 && rfbBuf.length >= 16) {
            const resp = rfbBuf.subarray(0, 16);
            rfbBuf = rfbBuf.subarray(16);
            const ok = vncAuthResponse(vncTicket, challenge).equals(resp);
            wsObserved.authenticated = ok;
            socket.write(encodeServerWsFrame(0x2, Buffer.from([0, 0, 0, ok ? 0 : 1])));
            stage = 3;
          } else if (stage === 3 && rfbBuf.length > 0) {
            wsObserved.receivedLargeBytes += rfbBuf.length;
            rfbBuf = Buffer.alloc(0);
            if (wsObserved.receivedLargeBytes >= 70_000) {
              // Reply with a >65535 byte 64-bit WebSocket binary frame (len === 127)
              socket.write(encodeServerWsFrame(0x2, Buffer.alloc(70_000, 0x5b)));
            }
            break;
          } else {
            break;
          }
        }
      }
    });
  });

  await new Promise<void>((r) => pveSrv.listen(0, "127.0.0.1", r));
  const pvePort = (pveSrv.address() as { port: number }).port;

  const pbsCalls: Array<{ method: string; url: string; body: string }> = [];
  const pbsSrv = https.createServer({ cert: cert.pem_cert, key: cert.private_key_pem! }, (req, res) => {
    const url = req.url || "/";
    let rawBody = "";
    req.setEncoding("utf8");
    req.on("data", (c) => (rawBody += c));
    req.on("end", () => {
      pbsCalls.push({ method: req.method || "GET", url, body: rawBody });
      assert.ok(String(req.headers.authorization || "").startsWith("PBSAPIToken=backup@pbs!ops:pbs-secret-1"));
      if (url.includes("/pxar-file-download")) {
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        return res.end(Buffer.from("127.0.0.1 localhost\n"));
      }
      if (url.includes("/datastore/failstore/")) {
        res.writeHead(500, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ message: "simulated PBS failure" }));
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      if (url.endsWith("/version")) return res.end(JSON.stringify({ data: { version: "3.3.1", release: "1" } }));
      if (url.endsWith("/status/datastore-usage")) return res.end(JSON.stringify({ data: [{ store: "vault01", total: 10_000, used: 1000, avail: 9000 }] }));
      if (url.includes("/snapshots") && req.method === "GET") return res.end(JSON.stringify({ data: [{ "backup-type": "vm", "backup-id": "101", "backup-time": 1733000000, protected: false }] }));
      if (url.includes("/catalog")) return res.end(JSON.stringify({ data: [{ filepath: "/etc/hosts", text: "hosts", type: "f", size: 220 }] }));
      return res.end(JSON.stringify({ data: "UPID:pbs1:0001:0002:0003:verify:vault01:backup@pbs:" }));
    });
  });
  await new Promise<void>((r) => pbsSrv.listen(0, "127.0.0.1", r));
  const pbsPort = (pbsSrv.address() as { port: number }).port;

  process.env.PBS_TEST_SECRET = "pbs-secret-1";
  process.env.PVE_TEST_W6 = "pve-sec";
  try {
    const client = new ProxmoxClient(
      { api_url: `https://127.0.0.1:${pvePort}`, token_id: "root@pam!os", token_secret: "pve-sec", tls_fingerprint: cert.fingerprint_sha256 },
      { live: true, pollIntervalMs: 10 },
    );
    const adapter = new ProxmoxAdapter(undefined, { live: true, pollIntervalMs: 10 });
    adapter.setEndpointStore({
      resolve: () => ({ api_url: `https://127.0.0.1:${pvePort}`, token_id: "root@pam!os", token_secret: "pve-sec", tls_fingerprint: cert.fingerprint_sha256, default_node: "pve1" }),
      report: () => undefined,
    });
    const host: HypervisorHost = { id: "h-pve", name: "pve-cluster", address: `127.0.0.1:${pvePort}`, driver: "proxmox" };

    // Stable key + backward-compatible parseGuestRef
    const stable = stableGuestKey("ep-1", "qemu", 150);
    assert.equal(stable, "ep-1:qemu:150");
    assert.deepEqual(parseGuestRef(stable, "pve2"), { type: "qemu", vmid: 150, node: "pve2" });

    // Create VM: boot order=scsi0 + storage ID validation
    const badStorage = await adapter.createVm(host, { id: "v-bad", name: "bad-pve", guest_os: "Ubuntu", vcpus: 2, memory_mb: 2048, disk_gb: 20, datastore_path: "../etc/passwd" });
    assert.equal(badStorage.ok, false, "Invalid storage ID must be rejected");

    const created = await adapter.createVm(host, { id: "v1", name: "app-pve", guest_os: "Ubuntu", vcpus: 4, memory_mb: 4096, disk_gb: 32, datastore_path: "ceph-rbd" });
    assert.equal(created.ok, true);
    assert.equal(created.data?.external_id, "qemu-150.pve1");
    const createReq = pveCalls.find((c) => c.method === "POST" && c.url.endsWith("/nodes/pve1/qemu"))!;
    assert.match(createReq.body, /boot=order%3Dscsi0/);

    const cloned = await adapter.cloneVm(host, { id: "v1", external_id: "qemu-150.pve1", name: "app-pve", guest_os: "Ubuntu", vcpus: 4, memory_mb: 4096, disk_gb: 32 }, { id: "v2", name: "app-clone", guest_os: "Ubuntu", vcpus: 4, memory_mb: 4096, disk_gb: 32 });
    assert.equal(cloned.ok, true);

    // Reconfigure: POST for QEMU + notes -> description, PUT for LXC, reject unsupported fields!
    const reconfQemu = await adapter.reconfigureVm(
      host,
      { id: "v1", external_id: "qemu-150.pve1", name: "app-pve", guest_os: "Ubuntu", vcpus: 4, memory_mb: 4096, disk_gb: 32 },
      { vcpus: 8, memory_mb: 8192, notes: "prod-tier-1" },
    );
    assert.equal(reconfQemu.ok, true);
    const qemuCfg = pveCalls.find((c) => c.url.endsWith("/nodes/pve1/qemu/150/config"))!;
    assert.equal(qemuCfg.method, "POST");
    assert.match(qemuCfg.body, /description=prod-tier-1/);

    const reconfLxc = await adapter.reconfigureVm(
      host,
      { id: "v-ct", external_id: "lxc-200.pve1", name: "dns-ct", guest_os: "LXC", vcpus: 1, memory_mb: 512, disk_gb: 8 },
      { vcpus: 2, notes: "edge-dns" },
    );
    assert.equal(reconfLxc.ok, true);
    const lxcCfg = pveCalls.find((c) => c.url.endsWith("/nodes/pve1/lxc/200/config"))!;
    assert.equal(lxcCfg.method, "PUT", "LXC reconfigure MUST use PUT /lxc/{vmid}/config");
    assert.match(lxcCfg.body, /description=edge-dns/);

    const reconfUnsup = await adapter.reconfigureVm(
      host,
      { id: "v1", external_id: "qemu-150.pve1", name: "app-pve", guest_os: "Ubuntu", vcpus: 8, memory_mb: 8192, disk_gb: 32 },
      { add_disk_gb: 50 },
    );
    assert.equal(reconfUnsup.ok, false, "Unsupported reconfigureVm fields must be rejected, not silently dropped");
    assert.match(reconfUnsup.detail, /add_disk_gb/);

    const intra = await adapter.migrateVm(host, host, { id: "v1", external_id: "qemu-150.pve1", name: "app-pve", guest_os: "Ubuntu", vcpus: 8, memory_mb: 8192, disk_gb: 32, power_state: "poweredOn" }, { target_node: "pve2" });
    assert.equal(intra.ok, true);
    assert.equal(intra.data?.external_id, "qemu-150.pve2");

    // End-to-end WebSocket VNC proxy test: leftover bytes + Pong reply + RFB DES auth + >65535 byte 64-bit frame + idle timer cleared!
    const wsReq = buildPveWebSocketUpgradeRequest({ wsPath: client.vncWebsocketPath("pve2", "qemu", 150, 5900, vncTicket), hostHeader: "pve.lab:8006", authHeader: "PVEAPIToken=root@pam!os=sec" });
    assert.match(wsReq, /GET \/api2\/json\/nodes\/pve2\/qemu\/150\/vncwebsocket/);

    const wsProxy = await startPveWebSocketVncProxy({
      apiHost: "127.0.0.1",
      apiPort: pvePort,
      wsPath: client.vncWebsocketPath("pve2", "qemu", 150, 5901, vncTicket),
      authHeader: "PVEAPIToken=root@pam!os=pve-sec",
      tlsFingerprint: cert.fingerprint_sha256,
      password: vncTicket,
      idleTimeoutMs: 120,
    });
    assert.equal(wsObserved.authenticated, true, "WS proxy MUST perform real RFB VNC-Auth DES handshake upstream");
    assert.deepEqual(wsObserved.pongPayloads, ["keepalive-ping"], "WS proxy MUST reply Pong to Ping without forwarding to RFB");

    // Direct 64-bit WS client encoder verification (>65535 bytes uses 10-byte extended header)
    const bigPayload = Buffer.alloc(70_000, 0x5a);
    const encoded64 = encodeWsClientFrame(0x2, bigPayload);
    assert.equal(encoded64[0], 0x82);
    assert.equal(encoded64[1], 0x80 | 127);
    assert.equal(encoded64.readBigUInt64BE(2), 70_000n);
    assert.equal(encoded64.length, 10 + 4 + 70_000);
    const decoded64 = decodeMaskedClientWsFrames(encoded64);
    assert.equal(decoded64.frames[0]?.payload.length, 70_000);

    // Connect downstream RFB SecurityType None client, send 70 KiB after idleTimeoutMs elapsed, receive 70 KiB 64-bit server WS frame!
    await new Promise<void>((resolve, reject) => {
      const sock = net.connect(wsProxy.port, "127.0.0.1");
      let buf: Buffer = Buffer.alloc(0);
      let stage = 0;
      const t = setTimeout(() => {
        sock.destroy();
        reject(new Error(`WS downstream client timed out at stage ${stage} (buf=${buf.length})`));
      }, 4000);
      sock.on("error", reject);
      sock.on("data", (d: Buffer) => {
        buf = Buffer.concat([buf, d]);
        if (stage === 0 && buf.length >= 12) {
          assert.equal(buf.subarray(0, 12).toString("latin1"), "RFB 003.008\n");
          buf = buf.subarray(12);
          sock.write("RFB 003.008\n");
          stage = 1;
        }
        if (stage === 1 && buf.length >= 2) {
          assert.deepEqual([...buf.subarray(0, 2)], [1, 1], "Downstream proxy must offer SecurityType None (1)");
          buf = buf.subarray(2);
          sock.write(Buffer.from([1]));
          stage = 2;
        }
        if (stage === 2 && buf.length >= 4) {
          assert.equal(buf.readUInt32BE(0), 0);
          buf = buf.subarray(4);
          stage = 3;
          // Wait longer than idleTimeoutMs (120ms) to prove idle timer was cleared on client connect!
          setTimeout(() => {
            sock.write(bigPayload);
          }, 180);
        }
        if (stage === 3 && buf.length >= 70_000) {
          assert.equal(buf[0], 0x5b);
          assert.equal(buf[69_999], 0x5b);
          clearTimeout(t);
          sock.destroy();
          resolve();
        }
      });
    });
    assert.ok(wsObserved.receivedLargeBytes >= 70_000, `Expected >=70000 bridged bytes, got ${wsObserved.receivedLargeBytes}`);
    // ProxmoxAdapter.getConsoleEndpoint uses WebSocket proxy automatically for non-API cluster node pve2!
    const wsConsole = await adapter.getConsoleEndpoint(host, { id: "v1", external_id: "qemu-150.pve2", name: "app-pve", guest_os: "Ubuntu", vcpus: 4, memory_mb: 4096, disk_gb: 32 });
    assert.equal(wsConsole.live_executed, true);
    assert.match(wsConsole.detail, /vncwebsocket/i);
    assert.ok(wsObserved.wsUpgradePaths.some((p) => p.includes("/nodes/pve2/qemu/150/vncwebsocket")));
    // Connect and close single-use proxy cleanly so test server shuts down immediately
    await new Promise<void>((resolve) => {
      const s = net.connect(wsConsole.port, "127.0.0.1", () => {
        s.destroy();
        resolve();
      });
      s.once("error", () => resolve());
    });

    // SPEC-08 REST routes: migrate-node waits on UPID, updates vms.external_id in SQLite + audit; SDN/FW reject DELETE with 405 + audit; proxmoxPbsStatus uses cluster discovery
    const nowIso = new Date().toISOString();
    const ctx = buildParityServerContext({ db: app.db.sqlite, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
    app.fleet.getDriverRegistry().register(adapter);
    const clId = (app.db.sqlite.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id;
    app.db.sqlite
      .prepare(
        "INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, status, hypervisor_version, created_at) VALUES ('h-pve-rest', ?, 'pve-rest', ?, 'proxmox', 'EPYC', 16, 65536, 'connected', 'PVE 8.3', ?)",
      )
      .run(clId, `https://127.0.0.1:${pvePort}`, nowIso);
    app.db.sqlite
      .prepare("INSERT INTO proxmox_endpoints (id, name, host_id, api_url, token_id, secret_ref, tls_fingerprint, default_node, status, created_at) VALUES ('pve-ep-1', 'pve-rest', 'h-pve-rest', ?, 'root@pam!os', 'env:PVE_TEST_W6', ?, 'pve1', 'connected', ?)")
      .run(`https://127.0.0.1:${pvePort}`, cert.fingerprint_sha256, nowIso);
    const dsId = (app.db.sqlite.prepare("SELECT id FROM datastores LIMIT 1").get() as { id: string }).id;
    const netId = (app.db.sqlite.prepare("SELECT id FROM networks LIMIT 1").get() as { id: string }).id;
    app.db.sqlite
      .prepare(
        "INSERT INTO vms (id, name, host_id, datastore_id, network_id, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, created_at, external_id) VALUES ('vm-pve-150', 'app-pve', 'h-pve-rest', ?, ?, 'Ubuntu', 4, 4096, 32, 'poweredOn', '52:54:00:aa:bb:66', ?, 'qemu-150.pve1')",
      )
      .run(dsId, netId, nowIso);
    const callRest = async (handler: typeof proxmoxRestHandler, method: string, urlPath: string, bodyObj: Record<string, unknown> = {}) => {
      let status = 0;
      let json: Record<string, unknown> = {};
      await handler(ctx, {
        req: {} as never,
        res: {} as never,
        url: new URL(`http://127.0.0.1${urlPath}`),
        pathname: urlPath.split("?")[0]!,
        method,
        clientIp: "127.0.0.1",
        requireAuth: () => ({ username: "admin", role: "Administrator", sub: "admin", authMethod: "test" } as never),
        readJsonBody: async () => bodyObj,
        readRawBuffer: async () => Buffer.alloc(0),
        sendJson: (st, data) => {
          status = st;
          json = data as Record<string, unknown>;
        },
        sendProblem: (st, title, detail) => {
          status = st;
          json = { title, detail };
        },
        replyIdem: (st, data) => {
          status = st;
          json = data as Record<string, unknown>;
        },
      });
      return { status, json };
    };

    const migRes = await callRest(proxmoxRestHandler, "POST", "/api/v1/proxmox/endpoints/pve-ep-1/migrate-node", {
      source_node: "pve1",
      target_node: "pve2",
      type: "qemu",
      vmid: 150,
    });
    assert.equal(migRes.status, 200);
    assert.equal(migRes.json.exitstatus, "OK");
    assert.equal(migRes.json.external_id, "qemu-150.pve2");
    const updatedVm = app.db.sqlite.prepare("SELECT external_id FROM vms WHERE id = 'vm-pve-150'").get() as { external_id: string };
    assert.equal(updatedVm.external_id, "qemu-150.pve2", "migrate-node MUST update vms.external_id in SQLite");

    const sdnDel = await callRest(proxmoxRestHandler, "DELETE", "/api/v1/proxmox/endpoints/pve-ep-1/sdn");
    assert.equal(sdnDel.status, 405, "/sdn MUST reject DELETE with 405");
    const fwDel = await callRest(proxmoxRestHandler, "DELETE", "/api/v1/proxmox/endpoints/pve-ep-1/firewall");
    assert.equal(fwDel.status, 405, "/firewall MUST reject DELETE with 405");
    const sdnPut = await callRest(proxmoxRestHandler, "PUT", "/api/v1/proxmox/endpoints/pve-ep-1/sdn");
    assert.equal(sdnPut.status, 200);
    const fwPost = await callRest(proxmoxRestHandler, "POST", "/api/v1/proxmox/endpoints/pve-ep-1/firewall", { action: "ACCEPT", proto: "tcp", dport: "443" });
    assert.equal(fwPost.status, 201);

    const audits = app.db.sqlite.prepare("SELECT action FROM audit_events").all() as Array<{ action: string }>;
    assert.ok(audits.some((a) => a.action === "proxmox.migrate_node"));
    assert.ok(audits.some((a) => a.action === "proxmox.sdn.apply"));
    assert.ok(audits.some((a) => a.action === "proxmox.firewall.rule.add"));

    // proxmoxPbsStatus uses discoverClusterPbsDatastores across ALL online nodes!
    const clusterPbs = await proxmoxPbsStatus(ctx, "pve-ep-1");
    assert.deepEqual(clusterPbs.nodes_scanned, ["pve1", "pve2"]);
    assert.equal(clusterPbs.datastores.length, 2);

    const discovered = await discoverClusterPbsDatastores(client);
    assert.deepEqual(discovered.nodes_scanned, ["pve1", "pve2"]);
    assert.equal(discovered.items.length, 2);

    assert.match(await client.vzdump("pve1", { vmid: 150, storage: "pbs-node1" }), /^UPID:/);
    assert.match(await client.restoreArchive("pve2", "qemu", { vmid: 155, archive: "pbs-node1:backup/vm/150/2026-12-01T00:00:00Z" }), /^UPID:/);

    // SPEC-09: Direct PBS :8007 API (path= param, pxar-file-download, ns forwarding, REST try/catch, MCP enroll/forget/retention)
    const enrolled = await enrollPbsEndpoint(
      ctx,
      { name: "pbs-main", api_url: `https://127.0.0.1:${pbsPort}`, token_id: "backup@pbs!ops", secret_ref: "env:PBS_TEST_SECRET", tls_fingerprint: cert.fingerprint_sha256, namespace: "prod/eu" },
      "admin",
      { live: true },
    );
    assert.equal(enrolled.version.version, "3.3.1");
    const pbs = new PbsClient({ api_url: `https://127.0.0.1:${pbsPort}`, token_id: "backup@pbs!ops", token_secret: "pbs-secret-1", tls_fingerprint: cert.fingerprint_sha256 }, { live: true });
    assert.equal((await pbs.listSnapshots("vault01", "prod/eu")).length, 1);
    await pbs.setProtection("vault01", "vm", "101", 1733000000, true, "prod/eu");
    await pbs.verifyDatastore("vault01", { ns: "prod/eu" });
    await pbs.pruneDatastore("vault01", { backupType: "vm", backupId: "101", keepLast: 5, keepDaily: 7, keepYearly: 1, ns: "prod/eu" });
    await pbs.forgetSnapshot("vault01", "vm", "101", 1733000000, "prod/eu");
    await pbs.garbageCollect("vault01");
    const flr = await pbs.listCatalog("vault01", "vm", "101", 1733000000, "/etc", "prod/eu");
    assert.equal(flr[0]?.filepath, "/etc/hosts");
    const catalogCall = pbsCalls.find((c) => c.url.includes("/catalog"))!;
    assert.ok(catalogCall.url.includes("path="), "PBS listCatalog MUST use path= query param");
    assert.ok(!catalogCall.url.includes("filepath="), "PBS listCatalog MUST NOT use filepath= query param");
    assert.ok(catalogCall.url.includes("ns=prod%2Feu"), "PBS listCatalog MUST forward ns");

    const downloaded = await pbs.downloadCatalogFile("vault01", "vm", "101", 1733000000, "/etc/hosts", "prod/eu");
    assert.equal(downloaded.bytes.toString("utf8"), "127.0.0.1 localhost\n");
    assert.ok(pbsCalls.some((c) => c.url.includes("/pxar-file-download") && c.url.includes("ns=prod%2Feu")));
    assert.ok(pbsCalls.some((c) => c.url.includes("/verify") && c.body.includes('"ns":"prod/eu"')));
    assert.ok(pbsCalls.some((c) => c.url.includes("/prune") && c.body.includes('"ns":"prod/eu"') && c.body.includes('"keep-yearly":1')));
    assert.ok(pbsCalls.some((c) => c.method === "DELETE" && c.url.includes("/snapshots?") && c.url.includes("ns=prod%2Feu")));

    // PBS REST handler error mapping (404, 400, 502)
    const pbs404 = await callRest(pbsRestHandler, "GET", "/api/v1/proxmox/pbs/endpoints/nonexistent/snapshots");
    assert.equal(pbs404.status, 404);
    const pbs400 = await callRest(pbsRestHandler, "GET", "/api/v1/proxmox/pbs/endpoints/pbs-main/snapshots?ns=../escape");
    assert.equal(pbs400.status, 400);
    process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
    try {
      const pbs502 = await callRest(pbsRestHandler, "GET", "/api/v1/proxmox/pbs/endpoints/pbs-main/snapshots?datastore=failstore");
      assert.equal(pbs502.status, 502);
    } finally {
      delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    }

    // PBS MCP schema exposes enroll, forget, download_file, ns, and retention options
    const pbsToolSchema = pbsMcpModule.tools[0]!.inputSchema.properties as Record<string, Record<string, unknown>>;
    const opsEnum = pbsToolSchema.operation!.enum as string[];
    assert.ok(opsEnum.includes("enroll") && opsEnum.includes("forget") && opsEnum.includes("download_file"));
    assert.ok(pbsToolSchema.keep_last && pbsToolSchema.keep_daily && pbsToolSchema.keep_weekly && pbsToolSchema.keep_monthly && pbsToolSchema.keep_yearly && pbsToolSchema.ns);
  } finally {
    delete process.env.PBS_TEST_SECRET;
    delete process.env.PVE_TEST_W6;
    await app.close();
    pveSrv.closeAllConnections();
    pbsSrv.closeAllConnections();
    await new Promise<void>((r) => pveSrv.close(() => r()));
    await new Promise<void>((r) => pbsSrv.close(() => r()));
  }
});

test("SPEC-10: Standalone ESXi HostAgent pure-SOAP (6.5->8.0 negotiation, external_id, SCSI/Disk/Vmxnet3, MakeDirectory+CopyVirtualDisk, power-off before Destroy, detail fault, reconfigure/guestPower) & HostdDriver enterprise create/reconfigure", async () => {
  const soapOps: string[] = [];
  const soapActions: string[] = [];
  let createVmBody = "";
  let licenseQueryBody = "";
  let copyDiskBody = "";
  let failWithRestricted = false;

  const fakeFetch = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    if (url.includes("/api/session")) return new Response("Not Found", { status: 404 });
    const headers = (init?.headers ?? {}) as Record<string, string>;
    if (headers.SOAPAction) soapActions.push(headers.SOAPAction);
    const body = String(init?.body || "");

    if (failWithRestricted && body.includes("CreateVM_Task")) {
      return new Response(
        `<soapenv:Fault><faultstring>License prohibits operation.</faultstring><detail><RestrictedVersionFault xmlns="urn:vim25" xsi:type="RestrictedVersionFault"/></detail></soapenv:Fault>`,
        { status: 500 },
      );
    }
    if (body.includes("RetrieveServiceContent")) {
      soapOps.push("RetrieveServiceContent");
      return new Response(
        `<returnval><sessionManager>ha-sessionmgr</sessionManager><propertyCollector>ha-property-collector</propertyCollector><rootFolder>ha-folder-root</rootFolder><viewManager>ViewManager</viewManager><fileManager>ha-nfc-file-manager</fileManager><licenseManager>custom-ha-license-mgr</licenseManager><virtualDiskManager>ha-vdiskmanager</virtualDiskManager><about><fullName>VMware ESXi 8.0.3 build-24022510</fullName><apiType>HostAgent</apiType><apiVersion>8.0.3.0</apiVersion></about></returnval>`,
        { status: 200, headers: { "set-cookie": "vmware_soap_session=\"esxi-standalone-1\"; Path=/" } },
      );
    }
    if (body.includes("Login")) { soapOps.push("Login"); return new Response("<LoginResponse/>", { status: 200 }); }
    if (body.includes("Logout")) { return new Response("<LogoutResponse/>", { status: 200 }); }
    if (body.includes("CreateContainerView")) { return new Response("<returnval>view-1</returnval>", { status: 200 }); }
    if (body.includes("DestroyView")) { return new Response("<DestroyViewResponse/>", { status: 200 }); }
    if (body.includes("LicenseManager")) { licenseQueryBody = body; return new Response("<objects/>", { status: 200 }); }
    if (body.includes("RetrievePropertiesEx") && body.includes("<vim25:type>ContainerView</vim25:type>")) {
      return new Response(`<objects><obj type="ContainerView">view-1</obj><propSet><name>view</name><val><ManagedObjectReference type="VirtualMachine">12</ManagedObjectReference></val></propSet></objects>`, { status: 200 });
    }
    if (body.includes("RetrievePropertiesEx") && body.includes("config.files.vmPathName")) {
      return new Response(`<objects><obj type="VirtualMachine">12</obj><propSet><name>config.files.vmPathName</name><val>[datastore1] web01/web01.vmx</val></propSet><propSet><name>config.hardware.device</name><val><VirtualDevice xsi:type="VirtualDisk"><key>2000</key><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[datastore1] web01/web01.vmdk</fileName><diskMode>persistent</diskMode></backing><controllerKey>1000</controllerKey><unitNumber>0</unitNumber><capacityInKB>41943040</capacityInKB></VirtualDevice></val></propSet></objects>`, { status: 200 });
    }
    if (body.includes("RetrievePropertiesEx") && body.includes("<vim25:type>VirtualMachine</vim25:type>")) {
      return new Response(`<objects><obj type="VirtualMachine">12</obj><propSet><name>name</name><val>esxi-standalone-vm</val></propSet><propSet><name>runtime.powerState</name><val>poweredOn</val></propSet><propSet><name>config.hardware.numCPU</name><val>4</val></propSet><propSet><name>config.hardware.memoryMB</name><val>8192</val></propSet></objects>`, { status: 200 });
    }
    if (body.includes("CreateVM_Task")) { createVmBody = body; soapOps.push("CreateVM_Task"); return new Response("<returnval>haTask-create-1</returnval>", { status: 200 }); }
    if (body.includes("MakeDirectory")) { soapOps.push("MakeDirectory"); return new Response("<MakeDirectoryResponse/>", { status: 200 }); }
    if (body.includes("CopyVirtualDisk_Task")) { copyDiskBody = body; soapOps.push("CopyVirtualDisk_Task"); return new Response("<returnval>haTask-vmdk-1</returnval>", { status: 200 }); }
    if (body.includes("CopyDatastoreFile_Task")) { soapOps.push("CopyDatastoreFile_Task"); return new Response("<returnval>haTask-copy-1</returnval>", { status: 200 }); }
    if (body.includes("RegisterVM_Task")) { soapOps.push("RegisterVM_Task"); return new Response("<returnval>haTask-reg-1</returnval>", { status: 200 }); }
    if (body.includes("PowerOnVM_Task")) { soapOps.push("PowerOnVM_Task"); return new Response("<returnval>haTask-pow-1</returnval>", { status: 200 }); }
    if (body.includes("PowerOffVM_Task")) { soapOps.push("PowerOffVM_Task"); return new Response("<returnval>haTask-off-1</returnval>", { status: 200 }); }
    if (body.includes("Destroy_Task")) { soapOps.push("Destroy_Task"); return new Response("<returnval>haTask-del-1</returnval>", { status: 200 }); }
    if (body.includes("ReconfigVM_Task")) { soapOps.push("ReconfigVM_Task"); return new Response("<returnval>haTask-reconf-1</returnval>", { status: 200 }); }
    if (body.includes("ShutdownGuest")) { soapOps.push("ShutdownGuest"); return new Response("<ShutdownGuestResponse/>", { status: 200 }); }
    if (body.includes("AcquireTicket")) { soapOps.push("AcquireTicket"); return new Response("<returnval><ticket>52abc999</ticket><host>192.0.2.99</host><port>443</port></returnval>", { status: 200 }); }
    if (body.includes("<vim25:type>Task</vim25:type>")) {
      return new Response(`<objects><obj type="Task">haTask-1</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val type="VirtualMachine">14</val></propSet></objects>`, { status: 200 });
    }
    return new Response("<ok/>", { status: 200 });
  };

  const adapter = new EsxiBridgeAdapter(undefined, fakeFetch);
  const host: HypervisorHost = { id: "h-esxi-sa", name: "esxi-standalone", address: "192.0.2.99", driver: "esxi-bridge", credentials: { username: "root", password: "pw" } };

  const probe = await adapter.probe(host);
  assert.equal(probe.reachable, true);
  assert.match(probe.hypervisor_version, /HostAgent/);
  assert.equal(soapActions[0], "urn:vim25/6.5", "RetrieveServiceContent MUST start with urn:vim25/6.5 before negotiating apiVersion");
  assert.equal(soapActions[1], "urn:vim25/8.0.3.0", "Subsequent calls MUST negotiate up to serviceContent.about.apiVersion");
  assert.ok(licenseQueryBody.includes("custom-ha-license-mgr"), "License probe MUST use serviceContent.licenseManager");

  const vms = await adapter.listHostVms(host);
  assert.equal(vms[0]?.name, "esxi-standalone-vm");
  assert.equal(vms[0]?.external_id, "12");

  const created = await adapter.createVm(host, { id: "v-new", name: "new-sa-vm", guest_os: "Ubuntu", vcpus: 2, memory_mb: 2048, disk_gb: 20 });
  assert.equal(created.ok, true);
  assert.equal(created.data?.external_id, "14", "CreateVM_Task MUST extract external_id from info.result <val>");
  assert.ok(createVmBody.includes("ParaVirtualSCSIController"), "CreateVM_Task must attach ParaVirtualSCSIController");
  assert.ok(createVmBody.includes("VirtualDisk") && createVmBody.includes("<vim25:fileOperation>create</vim25:fileOperation>"), "CreateVM_Task must create VirtualDisk");
  assert.ok(createVmBody.includes("VirtualVmxnet3"), "CreateVM_Task must attach VirtualVmxnet3 NIC");

  const cloned = await adapter.cloneVm(host, { id: "v12", external_id: "12", name: "web01", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40 }, { id: "v14", name: "web01-clone", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40 });
  assert.equal(cloned.ok, true);
  assert.equal(cloned.data?.external_id, "14", "cloneStandaloneEsxiVm MUST extract external_id from info.result <val>");
  assert.ok(soapOps.includes("MakeDirectory"), "cloneStandaloneEsxiVm must call FileManager.MakeDirectory");
  assert.ok(soapOps.includes("CopyVirtualDisk_Task"), "cloneStandaloneEsxiVm must call VirtualDiskManager.CopyVirtualDisk_Task");
  assert.ok(copyDiskBody.includes("[datastore1] web01/web01.vmdk") && copyDiskBody.includes("[datastore1] web01-clone/web01-clone.vmdk"));
  assert.ok(soapOps.includes("CopyDatastoreFile_Task") && soapOps.includes("RegisterVM_Task"));

  // Delete powered-on VM must PowerOffVM_Task before Destroy_Task
  soapOps.length = 0;
  const delRes = await adapter.deleteVm(host, { id: "v12", external_id: "12", name: "web01", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40, power_state: "poweredOn" });
  assert.equal(delRes.ok, true);
  assert.ok(soapOps.indexOf("PowerOffVM_Task") >= 0 && soapOps.indexOf("PowerOffVM_Task") < soapOps.indexOf("Destroy_Task"));

  // SOAP fallback for reconfigureVm and guestPower on standalone ESXi
  const reconfRes = await adapter.reconfigureVm(host, { id: "v12", external_id: "12", name: "web01", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40 }, { vcpus: 6, memory_mb: 12288 });
  assert.equal(reconfRes.ok, true);
  assert.ok(soapOps.includes("ReconfigVM_Task"));

  const gpRes = await adapter.guestPower(host, { id: "v12", external_id: "12", name: "web01", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40 }, "shutdown");
  assert.equal(gpRes.ok, true);
  assert.ok(soapOps.includes("ShutdownGuest"));

  // SOAP <detail> fault type extraction catches RestrictedVersionFault even when faultstring doesn't repeat its name
  failWithRestricted = true;
  const restricted = await adapter.createVm(host, { id: "v-free", name: "free-vm", guest_os: "Ubuntu", vcpus: 1, memory_mb: 1024, disk_gb: 10 });
  assert.equal(restricted.ok, false);
  assert.equal(isRestrictedFreeEsxiFault(restricted.detail), true);

  const con = await adapter.getConsoleEndpoint(host, { id: "v12", external_id: "12", name: "web01", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40 });
  assert.equal(con.protocol, "wss");
  assert.equal(con.uri, "wss://192.0.2.99:443/ticket/52abc999");

  // HostdDriver (OpenSphereHostdAdapter) createVm forwards enterprise fields & reconfigureVm calls PATCH /host/v1/vms/:id
  const hostdCalls: Array<{ method: string; url: string; body: Record<string, unknown> }> = [];
  const hostdAdapter = new OpenSphereHostdAdapter(async (input, init) => {
    hostdCalls.push({ method: String(init?.method), url: String(input), body: JSON.parse(String(init?.body || "{}")) });
    return new Response(JSON.stringify({ id: "vm-ent-1", accel: "kvm", vnc_backend: "tcp://127.0.0.1:5901" }), { status: 200 });
  });
  const hostdHost: HypervisorHost = { id: "h-hd", name: "hd-1", address: "http://127.0.0.1:8445", driver: "hostd" };
  const hdCreate = await hostdAdapter.createVm(hostdHost, {
    id: "vm-ent-1",
    name: "ent-vm",
    guest_os: "Ubuntu",
    vcpus: 4,
    memory_mb: 8192,
    disk_gb: 40,
    disks: [{ id: "disk0", bus: "virtio-blk", size_gb: 40 }, { id: "disk1", bus: "virtio-scsi", size_gb: 100 }],
    evc_mode: "intel-skylake",
    vtpm: true,
    secure_boot: true,
    numa: { nodes: 2 },
    balloon: true,
  });
  assert.equal(hdCreate.ok, true);
  assert.equal(hostdCalls[0]?.body.evc_mode, "intel-skylake");
  assert.equal(hostdCalls[0]?.body.vtpm, true);
  assert.equal(hostdCalls[0]?.body.secure_boot, true);
  assert.equal(hostdCalls[0]?.body.balloon, true);
  assert.deepEqual(hostdCalls[0]?.body.numa, { nodes: 2 });
  assert.equal((hostdCalls[0]?.body.disks as unknown[]).length, 2);

  const hdPatch = await hostdAdapter.reconfigureVm(
    hostdHost,
    { id: "vm-ent-1", name: "ent-vm", guest_os: "Ubuntu", vcpus: 4, memory_mb: 8192, disk_gb: 40 },
    { vcpus: 8, memory_mb: 16384, vtpm: true, balloon: false },
  );
  assert.equal(hdPatch.ok, true);
  assert.equal(hostdCalls[1]?.method, "PATCH");
  assert.equal(hostdCalls[1]?.url, "http://127.0.0.1:8445/host/v1/vms/vm-ent-1");
  assert.deepEqual(hostdCalls[1]?.body, { vcpus: 8, memory_mb: 16384, vtpm: true, balloon: false });
});

test("SPEC-11: Warm CBT/VDDK migration (no duplicate cold virt-v2v, auto_shutdown, virt-v2v -i disk), Netplan YAML upload via stdin, vddk_thumbprint gate & hostd multi-disk", async () => {
  // vddk_libdir without vddk_thumbprint MUST be rejected!
  assert.throws(
    () => parseEsxiMigrationOptions({ vddk_libdir: "/opt/vmware-vix-disklib" }),
    /vddk_thumbprint/,
  );

  const src: HypervisorHost = { id: "h-src", name: "esxi01", address: "192.0.2.24", driver: "esxi-bridge" };
  const dstPve: HypervisorHost = { id: "h-pve", name: "pve01", address: "192.0.2.50", driver: "proxmox" };
  const dstHostd: HypervisorHost = { id: "h-hd", name: "hd01", address: "http://192.0.2.60:8445", driver: "hostd" };
  const vmSpec = { id: "vm-1", name: "erp-db", guest_os: "Ubuntu 24.04", vcpus: 4, memory_mb: 8192, disk_gb: 100, mac_address: "00:50:56:aa:bb:01" };

  // Cold standalone ESXi with VDDK uses esx:// and -it vddk
  const coldOpts = parseEsxiMigrationOptions({
    source_type: "esxi",
    mode: "cold",
    vddk_libdir: "/opt/vmware-vix-disklib",
    vddk_thumbprint: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD",
    target_vmid: 210,
  });
  const coldPlan = planEsxiMigration(src, dstPve, vmSpec, "root", coldOpts);
  const coldV2v = coldPlan.steps.find((s) => s.name === "virt-v2v-convert")!;
  assert.ok(coldV2v.remote.includes("esx://root@192.0.2.24/"));
  assert.ok(coldV2v.remote.includes("-it") && coldV2v.remote.includes("vddk"));

  // Warm CBT/VDDK migration: (1) nbdcopy pre-copy -> (2) source-auto-shutdown -> (3) delta sync + virt-v2v -i disk!
  const warmOpts = parseEsxiMigrationOptions({
    source_type: "esxi",
    mode: "warm",
    auto_shutdown: true,
    vddk_libdir: "/opt/vmware-vix-disklib",
    vddk_thumbprint: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD",
    disks_count: 3,
    inject_linux_static_ips: true,
    static_ips: [{ mac: "00:50:56:AA:BB:01", address: "10.20.5.15", prefix: 24, gateway: "10.20.5.1", dns: ["10.20.0.10"] }],
    target_vmid: 210,
    target_storage: "ceph-rbd",
    target_bridge: "vmbr0",
  });
  const warmPlan = planEsxiMigration(src, dstPve, vmSpec, "root", warmOpts);
  const stepNames = warmPlan.steps.map((s) => s.name);
  assert.equal(warmPlan.steps.filter((s) => s.remote.includes("virt-v2v")).length, 1, "Warm mode MUST NOT run cold virt-v2v twice");
  assert.ok(stepNames.includes("warm-cbt-precopy") && stepNames.includes("source-auto-shutdown") && stepNames.includes("warm-cbt-delta-sync"));
  assert.ok(stepNames.indexOf("warm-cbt-precopy") < stepNames.indexOf("source-auto-shutdown"));
  assert.ok(stepNames.indexOf("source-auto-shutdown") < stepNames.indexOf("warm-cbt-delta-sync"));
  assert.ok(stepNames.indexOf("warm-cbt-delta-sync") < stepNames.indexOf("virt-v2v-convert"));
  const precopyStep = warmPlan.steps.find((s) => s.name === "warm-cbt-precopy")!;
  assert.equal(precopyStep.remote[0], "nbdcopy");
  const warmV2v = warmPlan.steps.find((s) => s.name === "virt-v2v-convert")!;
  assert.ok(warmV2v.remote.includes("-i") && warmV2v.remote.includes("disk"), "Warm final conversion must run virt-v2v -i disk");

  // Netplan static IP injection stages plain YAML via stdin (NO base64!) and uploads with 0600 permissions
  const stageNetplan = warmPlan.steps.find((s) => s.name === "stage-linux-netplan")!;
  assert.equal(stageNetplan.remote[0], "dd");
  assert.ok(stageNetplan.remote.includes("of=/var/lib/opensphere/v2v-staging/.netplan.yaml"));
  assert.equal(stageNetplan.stdin, "netplan-yaml");
  const injectStep = warmPlan.steps.find((s) => s.name === "inject-linux-static-ip")!;
  assert.ok(injectStep.remote.includes("--upload") && injectStep.remote.includes("/var/lib/opensphere/v2v-staging/.netplan.yaml:/etc/netplan/99-opensphere-migrated.yaml"));
  assert.ok(injectStep.remote.includes("--chmod") && injectStep.remote.includes("0600:/etc/netplan/99-opensphere-migrated.yaml"));
  assert.ok(!injectStep.remote.includes("--write"), "Must NOT write base64 strings via --write");

  const qmStep = warmPlan.steps.find((s) => s.name === "qm-create")!;
  assert.ok(qmStep.remote.includes("--scsi0") && qmStep.remote.includes("--scsi1") && qmStep.remote.includes("--scsi2"));
  const cleanupStep = warmPlan.steps.find((s) => s.name === "remove-staging")!;
  assert.ok(cleanupStep.remote.some((a) => a.endsWith("-sdc")));

  const netplan = buildLinuxStaticIpNetplan(warmOpts.static_ips!);
  assert.match(netplan, /macaddress: "00:50:56:aa:bb:01"/);
  assert.match(netplan, /10\.20\.5\.15\/24/);

  // Execute warm + multi-disk migration to hostd target: verify stdin YAML, powerOffSource call, and 3 disks passed to hostd!
  const hostdPlan = planEsxiMigration(src, dstHostd, vmSpec, "root", warmOpts);
  const runnerInputs: Array<{ args: string[]; stdin?: string }> = [];
  let powerOffCalled = 0;
  let hostdCreateBody: Record<string, unknown> | null = null;
  const execRes = await executeEsxiMigration(
    {
      runner: async (_cmd, args, o) => {
        runnerInputs.push({ args, stdin: o?.stdin });
        return { code: 0, stdout: "", stderr: "" };
      },
      live: true,
      password: "secret-esxi-password",
      powerOffSource: async () => {
        powerOffCalled++;
        return { ok: true, driver: "esxi-bridge", operation: "powerVm.off", live_executed: true, dry_run: false, commands: [], detail: "powered off" };
      },
      hostdFetch: async (_input, init) => {
        hostdCreateBody = JSON.parse(String(init?.body || "{}"));
        return new Response(JSON.stringify({ id: "vm-1", accel: "kvm" }), { status: 201 });
      },
    },
    hostdPlan,
  );
  assert.equal(execRes.ok, true, execRes.detail);
  assert.equal(powerOffCalled, 1, "auto_shutdown=true MUST invoke powerOffSource during warm cutover");
  const netplanWrite = runnerInputs.find((r) => r.args.includes("of=/var/lib/opensphere/v2v-staging/.netplan.yaml"))!;
  assert.equal(netplanWrite.stdin, netplan, "Plain Netplan YAML (not base64) MUST be piped via stdin");
  assert.ok(hostdCreateBody && Array.isArray((hostdCreateBody as Record<string, unknown>).disks));
  assert.equal(((hostdCreateBody as Record<string, unknown>).disks as unknown[]).length, 3, "hostd target MUST receive all 3 migrated disks");
});
