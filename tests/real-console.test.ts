import assert from "node:assert/strict";
import { createServer } from "node:net";
import { once } from "node:events";
import test from "node:test";
import zlib from "node:zlib";
import { WebSocket } from "ws";
import { parseTightRect, ZlibInflateStream } from "../packages/console-sdk/src/rfb-client.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry, type HypervisorHost } from "../apps/server/src/drivers/index.js";

type Json = Record<string, any>;
const HOST = { id: "h", name: "lab-vcenter", address: "vcenter.example.test", driver: "esxi-bridge" } as HypervisorHost;
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** vCenter REST subset: VM list, per-VM details, guest identity and WEBMKS console tickets. */
function fakeVcenter(opts: { ticket?: string | null; expiredSession?: string } = {}) {
  const calls: string[] = [];
  let sessions = 0;
  let sessionSeq = 0;
  const usedSessions = new Set<string>();
  const fetchFn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname;
    calls.push(`${method} ${path}`);
    if (path === "/api/session" && method === "POST") return (sessions++, json(201, `sid-${++sessionSeq}`));
    if (path === "/api/session" && method === "DELETE") return (sessions--, new Response(null, { status: 204 }));
    if (path === "/api/vcenter/vm" && method === "GET") {
      return json(200, [
        { vm: "vm-1003", name: "demo-linux-01", power_state: "POWERED_ON", cpu_count: 2, memory_size_MiB: 2048 },
        { vm: "vm-1004", name: "demo-win-01", power_state: "POWERED_OFF", cpu_count: 2, memory_size_MiB: 4096 },
      ]);
    }
    if (path === "/api/vcenter/vm/vm-1003") {
      return json(200, { guest_OS: "RHEL_9_64", disks: { "2000": { capacity: 24 * 1024 ** 3 } }, nics: { "4000": { mac_address: "00:0C:29:00:00:01" }, "4001": { mac_address: "00:0c:29:00:00:01" } } });
    }
    if (path === "/api/vcenter/vm/vm-1004") return json(200, { guest_OS: "WINDOWS_7_64", disks: {}, nics: {} });
    if (path === "/api/vcenter/vm/vm-1003/guest/identity") return json(200, { full_name: { default_message: "AlmaLinux (64-bit)" }, ip_address: "192.0.2.10" });
    if (path.endsWith("/console/tickets") && method === "POST") {
      assert.deepEqual(JSON.parse(String(init?.body)), { type: "WEBMKS" });
      const sid = (init?.headers as Record<string, string>)["vmware-api-session-id"];
      if (sid === opts.expiredSession && usedSessions.has(sid)) return json(401, { error_type: "UNAUTHENTICATED" }); // expires after first use
      usedSessions.add(sid);
      if (opts.ticket === null) return json(500, { error_type: "SERVICE_UNAVAILABLE", messages: [{ default_message: "console unavailable" }] });
      return json(201, { ticket: opts.ticket ?? "wss://esx1.lab:443/ticket/0123456789abcdef" });
    }
    return json(404, { error_type: "NOT_FOUND" });
  };
  return { fetchFn, calls, sessions: () => sessions };
}

test("ESXi bridge console endpoint is a real WEBMKS ticket from the public vCenter API", async () => {
  const vc = fakeVcenter();
  const d = new EsxiBridgeAdapter(undefined, vc.fetchFn as never);
  const ep = await d.getConsoleEndpoint(HOST, { id: "vm-x", external_id: "vm-1003", name: "demo-linux-01" } as never);
  assert.equal(ep.protocol, "wss");
  assert.equal(ep.live_executed, true);
  assert.equal(ep.host, "esx1.lab");
  assert.equal(ep.uri, "wss://esx1.lab/ticket/0123456789abcdef");
  assert.ok(vc.calls.includes("POST /api/vcenter/vm/vm-1003/console/tickets"));
  assert.ok(!ep.detail.includes("0123456789abcdef"), "the ticket stays out of the human-readable detail");

  // The next console reuses the warm vCenter session: one request, no second login.
  await d.getConsoleEndpoint(HOST, { id: "vm-x", external_id: "vm-1003", name: "demo-linux-01" } as never);
  assert.equal(vc.calls.filter((c) => c === "POST /api/session").length, 1, "one login for two consoles");
  assert.equal(vc.sessions(), 1);

  // An expired warm session (401) is replaced transparently.
  const vc2 = fakeVcenter({ expiredSession: "sid-1" });
  const d2 = new EsxiBridgeAdapter(undefined, vc2.fetchFn as never);
  const ep2 = await d2.getConsoleEndpoint(HOST, { id: "vm-x", external_id: "vm-1003", name: "a" } as never);
  assert.equal(ep2.live_executed, true);
  await d2.getConsoleEndpoint(HOST, { id: "vm-x", external_id: "vm-1003", name: "a" } as never);
  assert.equal(vc2.calls.filter((c) => c === "POST /api/session").length, 2, "re-login after the 401");

  // Anything other than wss://host/ticket/... is refused rather than proxied.
  const bad = new EsxiBridgeAdapter(undefined, fakeVcenter({ ticket: "https://evil.example/ticket/x" }).fetchFn as never);
  await assert.rejects(() => bad.getConsoleEndpoint(HOST, { id: "vm-x", external_id: "vm-1003", name: "a" } as never), /not a wss/);
});

test("ESXi bridge inventory carries the hypervisor's real MAC, disk, guest OS, IP and tools state (cached)", async () => {
  const vc = fakeVcenter();
  const d = new EsxiBridgeAdapter(undefined, vc.fetchFn as never);
  const first = await d.listHostVms(HOST);
  const alma = first.find((v) => v.external_id === "vm-1003")!;
  assert.equal(alma.mac_address, "00:0c:29:00:00:01");
  assert.equal(alma.disk_gb, 24);
  assert.equal(alma.guest_os, "AlmaLinux (64-bit)");
  assert.equal(alma.ip_address, "192.0.2.10");
  assert.equal(alma.tools_status, "toolsOk");
  const win = first.find((v) => v.external_id === "vm-1004")!;
  assert.equal(win.guest_os, "Windows 7 (64-bit)");
  assert.equal(win.mac_address, undefined, "no NIC: no invented MAC");
  assert.equal(win.ip_address, null);
  assert.equal(win.tools_status, "toolsNotRunning");
  assert.ok(!vc.calls.includes("GET /api/vcenter/vm/vm-1004/guest/identity"), "powered-off VMs skip the guest query");

  const before = vc.calls.length;
  const second = await d.listHostVms(HOST);
  assert.equal(second.find((v) => v.external_id === "vm-1003")!.mac_address, "00:0c:29:00:00:01");
  assert.ok(!vc.calls.slice(before).some((c) => c.startsWith("GET /api/vcenter/vm/vm-")), "details are cached between syncs");
  assert.equal(vc.sessions(), 0);
});

test("Tight decoder: fill, 2-colour palette, gradient, zlib basic, JPEG pass-through and partial input", () => {
  const streams = () => [new ZlibInflateStream(), new ZlibInflateStream(), new ZlibInflateStream(), new ZlibInflateStream()];
  const dv = (bytes: number[] | Buffer) => new DataView(Uint8Array.from(bytes).buffer);
  const pixel = (rgba: Uint8ClampedArray, i: number) => [...rgba.subarray(i * 4, i * 4 + 4)];

  // Fill (0x80) with TPIXEL 10,20,30
  const fill = parseTightRect(dv([0x80, 10, 20, 30]), 0, 3, 2, streams());
  assert.equal(fill.consumed, 4);
  assert.equal(fill.rect.kind, "pixels");
  if (fill.rect.kind === "pixels") assert.deepEqual(pixel(fill.rect.rgba, 5), [10, 20, 30, 255]);

  // Basic + explicit palette filter, 2 colours, 4x2 => 2 bytes of 1bpp rows (< 12 so sent uncompressed)
  const pal = parseTightRect(dv([0x40, 1, 1, 0, 0, 0, 255, 255, 255, 0b1010_0000, 0b0101_0000]), 0, 4, 2, streams());
  assert.equal(pal.rect.kind, "pixels");
  if (pal.rect.kind === "pixels") {
    assert.deepEqual([0, 1, 2, 3, 4, 5].map((i) => pixel(pal.rect.kind === "pixels" ? pal.rect.rgba : new Uint8ClampedArray(), i)[0]), [255, 0, 255, 0, 0, 255]);
  }

  // Basic copy filter, 2x2 (12 bytes => zlib, stream 0) with a compact length
  const raw = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const z = zlib.deflateSync(raw, { flush: zlib.constants.Z_SYNC_FLUSH });
  const copy = parseTightRect(dv([0x00, z.length, ...z]), 0, 2, 2, streams());
  assert.equal(copy.consumed, 2 + z.length);
  if (copy.rect.kind === "pixels") assert.deepEqual(pixel(copy.rect.rgba, 3), [10, 11, 12, 255]);
  else assert.fail("expected pixels");

  // Gradient filter (0x40 | filter 2), 2x1 => 6 bytes uncompressed: [10,20,30] then delta [5,5,5] predicted from left
  const grad = parseTightRect(dv([0x40, 2, 10, 20, 30, 5, 5, 5]), 0, 2, 1, streams());
  if (grad.rect.kind === "pixels") assert.deepEqual(pixel(grad.rect.rgba, 1), [15, 25, 35, 255]);
  else assert.fail("expected pixels");

  // JPEG (0x90): compact length 3 then the bytes, handed to the decoder untouched
  const jpeg = parseTightRect(dv([0x90, 3, 0xff, 0xd8, 0xff]), 0, 8, 8, streams());
  assert.equal(jpeg.rect.kind, "jpeg");
  if (jpeg.rect.kind === "jpeg") assert.deepEqual([...jpeg.rect.data], [0xff, 0xd8, 0xff]);

  // Truncated input asks for more bytes and does not touch zlib state
  assert.equal(parseTightRect(dv([0x00, z.length, ...z.subarray(0, 3)]), 0, 2, 2, streams()).rect.kind, "need-more");
  assert.equal(parseTightRect(dv([0x90, 0x85]), 0, 8, 8, streams()).rect.kind, "need-more");
});

/** Minimal RFB 3.8 client: handshake, ask for Raw, return ServerInit name and the first full framebuffer (RGBA). */
function readFirstFrame(url: string): Promise<{ name: string; w: number; h: number; fb: Buffer }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    let buf = Buffer.alloc(0);
    let stage = 0;
    let w = 0, h = 0, name = "";
    let fb: Buffer;
    let rects = 0;
    const timer = setTimeout(() => (ws.close(), reject(new Error(`timeout at stage ${stage}`))), 8000);
    ws.on("error", reject);
    ws.on("message", (m: Buffer) => {
      buf = Buffer.concat([buf, m]);
      for (;;) {
        if (stage === 0 && buf.length >= 12) { buf = buf.subarray(12); ws.send(Buffer.from("RFB 003.008\n")); stage = 1; continue; }
        if (stage === 1 && buf.length >= 2) { buf = buf.subarray(1 + buf[0]); ws.send(Buffer.from([1])); stage = 2; continue; }
        if (stage === 2 && buf.length >= 4) { buf = buf.subarray(4); ws.send(Buffer.from([1])); stage = 3; continue; }
        if (stage === 3 && buf.length >= 24) {
          const nl = buf.readUInt32BE(20);
          if (buf.length < 24 + nl) return;
          w = buf.readUInt16BE(0); h = buf.readUInt16BE(2); name = buf.subarray(24, 24 + nl).toString();
          buf = buf.subarray(24 + nl);
          fb = Buffer.alloc(w * h * 4);
          const se = Buffer.alloc(8); se[0] = 2; se.writeUInt16BE(1, 2); se.writeInt32BE(0, 4); ws.send(se);
          const fu = Buffer.alloc(10); fu[0] = 3; fu.writeUInt16BE(w, 6); fu.writeUInt16BE(h, 8); ws.send(fu);
          stage = 4; continue;
        }
        if (stage === 4 && buf.length >= 4) { rects = buf.readUInt16BE(2); buf = buf.subarray(4); stage = 5; continue; }
        if (stage === 5) {
          if (rects === 0) { clearTimeout(timer); ws.close(); return resolve({ name, w, h, fb: fb! }); }
          if (buf.length < 12) return;
          const x = buf.readUInt16BE(0), y = buf.readUInt16BE(2), rw = buf.readUInt16BE(4), rh = buf.readUInt16BE(6);
          assert.equal(buf.readInt32BE(8), 0, "Raw requested");
          if (buf.length < 12 + rw * rh * 4) return;
          for (let row = 0; row < rh; row++) buf.copy(fb!, ((y + row) * w + x) * 4, 12 + row * rw * 4, 12 + (row + 1) * rw * 4);
          buf = buf.subarray(12 + rw * rh * 4);
          rects--; continue;
        }
        return;
      }
    });
  });
}

test("a simulator VM with an explicit VNC backend never opens an external TCP connection", async (t) => {
  let connections = 0;
  const tripwire = createServer((socket) => {
    connections++;
    socket.destroy();
  });
  tripwire.listen(0, "127.0.0.1");
  await once(tripwire, "listening");
  t.after(() => tripwire.close());
  const address = tripwire.address();
  assert.ok(address && typeof address === "object");
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: new HypervisorDriverRegistry() });
  t.after(() => app.close());
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  async function post<T>(path: string, body: unknown, status: number, token?: string): Promise<T> {
    const response = await fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
    });
    const result: unknown = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result as T;
  }
  const { access_token: admin } = await post<{ access_token: string }>("/api/v1/auth/login", { username: "admin", password: "OpenSphere!2026" }, 200);
  const vm = await post<{ id: string }>("/api/v1/vms", {
    name: "demo-vnc-isolation", host_id: "host-01", datastore_id: "ds-nvme-01", network_id: "net-prod",
    power_on: true, vnc_backend: `tcp://127.0.0.1:${address.port}`,
  }, 201, admin);
  const ticket = await post<{ ws_path: string }>(`/api/v1/vms/${vm.id}/console-ticket`, {}, 201, admin);
  const frame = await readFirstFrame(`ws://127.0.0.1:${port}${ticket.ws_path}`);
  assert.equal(connections, 0);
  assert.equal(frame.name, "OpenSphere: demo-vnc-isolation");
  const lamp = (16 * frame.w + 18) * 4;
  assert.deepEqual([...frame.fb.subarray(lamp, lamp + 3)], [72, 214, 148]);
});

test("a real VM whose display cannot be reached gets an explicit NO LIVE CONSOLE screen, never the simulator", async () => {
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, fakeVcenter({ ticket: null }).fetchFn as never));
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const token = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const api = async (method: string, path: string, body?: unknown) =>
      (await (await fetch(`${base}${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) })).json()) as Json;
    const inv0 = await api("GET", "/api/v1/inventory");
    const host = await api("POST", "/api/v1/hosts", { cluster_id: inv0.clusters[0].id, name: "lab-vcenter", address: "vcenter.example.test", driver: "esxi-bridge", cpu_cores: 8, memory_mb: 65536 });
    await api("POST", `/api/v1/hosts/${host.id}/sync`);
    const vm = ((await api("GET", "/api/v1/inventory")).vms as Json[]).find((v) => v.external_id === "vm-1003")!;
    assert.equal(vm.mac_address, "00:0c:29:00:00:01", "imported with the real MAC, not a random 00:50:56 one");
    assert.equal(vm.disk_gb, 24);
    assert.equal(vm.ip_address, "192.0.2.10");

    const ticket = await api("POST", `/api/v1/vms/${vm.id}/console-ticket`);
    const frame = await readFirstFrame(`ws://127.0.0.1:${port}${ticket.ws_path}`);
    assert.equal(frame.name, "OpenSphere: demo-linux-01");
    // Status lamp (x 14-23, y 12-21) is red for "no live console" (green/amber are the simulator's power colours).
    const px = (x: number, y: number) => [...frame.fb.subarray((y * frame.w + x) * 4, (y * frame.w + x) * 4 + 3)];
    assert.deepEqual(px(18, 16), [232, 96, 96]);

    // A simulator-host VM still gets the demo console (green lamp while powered on).
    const sim = ((await api("GET", "/api/v1/inventory")).vms as Json[]).find((v) => v.host_id !== host.id && v.power_state === "poweredOn")!;
    const simTicket = await api("POST", `/api/v1/vms/${sim.id}/console-ticket`);
    const simFrame = await readFirstFrame(`ws://127.0.0.1:${port}${simTicket.ws_path}`);
    const s = (y: number) => [...simFrame.fb.subarray((y * simFrame.w + 18) * 4, (y * simFrame.w + 18) * 4 + 3)];
    assert.deepEqual(s(16), [72, 214, 148]);
  } finally {
    await app.close();
  }
});
