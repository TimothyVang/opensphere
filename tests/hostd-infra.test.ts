/**
 * Unit tests for opensphere-hostd's overlay, DFW, HA and fencing logic.
 * The live data-plane behavior (kernel tunnels, QEMU migration, NFS, fencing a real host) is
 * exercised by the multi-host lab: appliance/lab/run-e2e.sh.
 */
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { validateSegment, toBridgeFamilyRuleset, assertDfwRuleset, geneveName, tapName, bridgeName } from "../apps/hostd/src/overlay.js";
import { normalizeHaConfig } from "../apps/hostd/src/ha.js";
import { fenceHost, getPowerState, redactFence } from "../apps/hostd/src/fence.js";

test("overlay: segment validation, defaults and kernel-safe device names", () => {
  const g = validateSegment({ vni: 5001, type: "geneve", peers: ["10.0.0.2", "10.0.0.3", "10.0.0.1", "10.0.0.2"] }, { local_ip: "10.0.0.1" });
  assert.deepEqual(g.peers, ["10.0.0.2", "10.0.0.3"], "dedupes peers and drops the local VTEP");
  assert.equal(g.dstport, 6081);
  assert.equal(g.mtu, 1450);
  assert.equal(g.bridge, "osb5001");
  const v = validateSegment({ vni: 16_777_215, type: "vxlan", local_ip: "192.168.1.5" });
  assert.equal(v.dstport, 4789);
  for (const name of [bridgeName(16_777_215), geneveName(16_777_215, "255.255.255.255"), tapName("a".repeat(64), 7)]) {
    assert.ok(name.length <= 15, `${name} exceeds IFNAMSIZ`);
  }
  assert.notEqual(geneveName(5001, "10.0.0.2"), geneveName(5001, "10.0.0.3"));
  assert.throws(() => validateSegment({ vni: 0, local_ip: "10.0.0.1" }), /vni/);
  assert.throws(() => validateSegment({ vni: 5, type: "gre", local_ip: "10.0.0.1" }), /type/);
  assert.throws(() => validateSegment({ vni: 5 }), /local_ip/);
  assert.throws(() => validateSegment({ vni: 5, local_ip: "10.0.0.1", peers: ["10.0.0.1; rm -rf /"] }), /peer/);
  assert.throws(() => validateSegment({ vni: 5, local_ip: "10.0.0.1", underlay_dev: "eth0 down" }), /underlay_dev/);
  assert.throws(() => validateSegment({ vni: 5, local_ip: "10.0.0.1", host_cidr: "10.0.0.1" }), /host_cidr/);
});

const COMPILED = `#!/usr/sbin/nft -f
# OpenSphere OpenSDN Distributed Firewall — Atomic Linux nftables Ruleset (MIT)

table inet opensphere_dfw
delete table inet opensphere_dfw

table inet opensphere_dfw {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related counter accept comment "opensphere:stateful-return"
    ip daddr 10.50.1.0/24 tcp dport 80 counter accept comment "dfw:x"
    counter drop comment "opensphere:implicit-zero-trust-default-deny"
  }
}
`;

test("dfw: only the opensphere_dfw table may be applied", () => {
  assertDfwRuleset(COMPILED);
  assert.throws(() => assertDfwRuleset("flush ruleset\n" + COMPILED), /flush/);
  assert.throws(() => assertDfwRuleset("table inet filter { chain input { type filter hook input priority 0; policy drop; } }"), /opensphere_dfw/);
  assert.throws(() => assertDfwRuleset(COMPILED + "\ntable ip nat { }"), /opensphere_dfw/);
  assert.throws(() => assertDfwRuleset(""), /required/);
});

test("dfw: bridge-family translation scopes to overlay bridges and keeps L2 resolution", () => {
  const b = toBridgeFamilyRuleset(COMPILED);
  assert.doesNotMatch(b, /table inet/);
  assert.match(b, /table bridge opensphere_dfw \{/);
  const lines = b.split("\n").map((l) => l.trim());
  const hook = lines.findIndex((l) => l.startsWith("type filter hook forward"));
  assert.match(lines[hook + 1], /^meta ibrname != "osb\*" accept/);
  assert.match(lines[hook + 2], /^ether type arp accept/);
  assert.match(lines[hook + 3], /nd-neighbor-solicit/);
  assert.ok(lines.indexOf('counter drop comment "opensphere:implicit-zero-trust-default-deny"') > hook + 3, "default deny stays last");
});

test("ha: config normalization enforces sane timers and peer identity", () => {
  const c = normalizeHaConfig(
    { peers: [{ host_id: "h2", url: "http://10.0.0.2:8445/", fence: { type: "redfish", url: "https://idrac", username: "root", password: "x" } }], interval_ms: 50 },
    "h1",
  );
  assert.equal(c.host_id, "h1");
  assert.equal(c.interval_ms, 200, "interval is clamped");
  assert.ok(c.failure_timeout_ms >= c.interval_ms * 3);
  assert.equal(c.peers[0].url, "http://10.0.0.2:8445");
  assert.equal(c.require_fence, true, "fencing is required by default");
  assert.throws(() => normalizeHaConfig({ peers: [{ host_id: "h1", url: "http://x" }] }, "h1"), /peer/);
  assert.throws(() => normalizeHaConfig({ peers: [{ host_id: "h2", url: "file:///etc/passwd" }] }, "h1"), /url/);
});

test("fence: Redfish ForceOff, PowerState confirmation, auth failure and secret redaction", async () => {
  let power = "On";
  const calls: string[] = [];
  const srv = http.createServer(async (req, res) => {
    const ok = req.headers.authorization === `Basic ${Buffer.from("root:calvin").toString("base64")}`;
    calls.push(`${req.method} ${req.url}`);
    if (!ok) {
      res.writeHead(401).end();
      return;
    }
    if (req.url === "/redfish/v1/Systems" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ Members: [{ "@odata.id": "/redfish/v1/Systems/System.Embedded.1" }] }));
      return;
    }
    if (req.url === "/redfish/v1/Systems/System.Embedded.1" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ PowerState: power }));
      return;
    }
    if (req.url === "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset" && req.method === "POST") {
      let body = "";
      for await (const c of req) body += c;
      const t = (JSON.parse(body) as { ResetType: string }).ResetType;
      if (t === "ForceOff") setTimeout(() => (power = "Off"), 300);
      res.writeHead(204).end();
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  try {
    const cfg = { type: "redfish" as const, url: `http://127.0.0.1:${port}`, username: "root", password: "calvin" };
    assert.equal(await getPowerState(cfg), "On");
    const r = await fenceHost(cfg, 5000);
    assert.equal(r.fenced, true, r.detail);
    assert.ok(calls.some((c) => c.endsWith("ComputerSystem.Reset")), "issued Reset");
    const bad = await fenceHost({ ...cfg, password: "nope" }, 2000);
    assert.equal(bad.fenced, false);
    assert.match(bad.detail, /401/);
    assert.doesNotMatch(JSON.stringify(redactFence(cfg)), /calvin/);
    assert.equal((await fenceHost({ type: "none" })).fenced, false);
  } finally {
    srv.close();
  }
});

test("control plane: hostd adapter migrateVm issues a live migration on the source host (no power-off + re-create)", async () => {
  const { OpenSphereHostdAdapter } = await import("../apps/server/src/drivers/index.js");
  const calls: Array<{ url: string; method: string; body: Record<string, unknown> }> = [];
  const fakeFetch = async (input: string | URL, init?: RequestInit) => {
    calls.push({ url: String(input), method: String(init?.method), body: init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {} });
    return new Response(JSON.stringify({ status: "completed", storage: "shared", qemu_downtime_ms: 9, qemu_total_time_ms: 60 }), { status: 200 });
  };
  const adapter = new OpenSphereHostdAdapter(fakeFetch);
  const src = { id: "h1", name: "esx-replacement-01", address: "10.0.0.11", driver: "hostd" as const };
  const dst = { id: "h2", name: "esx-replacement-02", address: "10.0.0.12:8445", driver: "hostd" as const };
  const res = await adapter.migrateVm(src, dst, { id: "vm-a", name: "vm-a", guest_os: "linux", vcpus: 1, memory_mb: 512, disk_gb: 1 });
  assert.equal(res.ok, true);
  assert.equal(calls.length, 1, "exactly one call: no power-off, no create on target");
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].url, "http://10.0.0.11:8445/host/v1/vms/vm-a/migrate");
  assert.equal(calls[0].body.target_url, "http://10.0.0.12:8445");
  assert.match(res.detail, /Live-migrated vm-a/);
  // a VM the control plane imported from the host is addressed by the host's own id (external_id)
  calls.length = 0;
  await adapter.migrateVm(src, dst, { id: "vm-3f2a1b9c", external_id: "web-01", name: "web-01", guest_os: "linux", vcpus: 1, memory_mb: 512, disk_gb: 1 });
  assert.equal(calls[0].url, "http://10.0.0.11:8445/host/v1/vms/web-01/migrate");
});

test("storage: Ceph RBD disk paths are validated before reaching rbd/QEMU", async () => {
  const { parseRbd, isRbd } = await import("../apps/hostd/src/index.js");
  assert.deepEqual(parseRbd("rbd:opensphere/vm-k"), { pool: "opensphere", image: "vm-k" });
  assert.equal(isRbd("rbd:opensphere/vm-k"), true);
  assert.equal(isRbd("/datastore/nfs01/vm-a/vm-a.qcow2"), false);
  for (const bad of ["rbd:pool/img,driver=file", "rbd:../x/y", "rbd:pool/a/b", "rbd:pool/", "rbd:pool/img;id=admin"]) {
    assert.throws(() => parseRbd(bad), /invalid RBD/, bad);
  }
});

test("overlay: VXLAN learning can be disabled for controller-programmed / NATed peers", () => {
  assert.equal(validateSegment({ vni: 6101, local_ip: "10.0.2.100", peers: ["198.51.100.100"] }).learning, true);
  assert.equal(validateSegment({ vni: 6101, local_ip: "10.0.2.100", peers: ["198.51.100.100"], learning: false }).learning, false);
});

test("hostd: primary IPv4 comes from the default-route interface, skipping virtual devices", async () => {
  const { primaryIpv4 } = await import("../apps/hostd/src/index.js");
  const nic = (address: string) => [{ address, family: "IPv4", internal: false, netmask: "255.255.255.0", mac: "00:00:00:00:00:01", cidr: `${address}/24` }] as never;
  const ifaces = { lo: [{ address: "127.0.0.1", family: "IPv4", internal: true }] as never, docker0: nic("172.17.0.1"), eno1: nic("198.51.100.117"), eno2: nic("192.168.9.5") };
  const header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT";
  const route = `${header}\neno2\t00000000\t0109A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\neno1\t00000000\t013C7E0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\neno1\t003C7E0A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0`;
  assert.equal(primaryIpv4(route, ifaces), "198.51.100.117", "lowest-metric default route wins");
  assert.equal(primaryIpv4(`${header}\n`, ifaces), "198.51.100.117", "no default route: first physical NIC (docker0 skipped)");
  assert.equal(primaryIpv4(`${header}\n`, { lo: ifaces.lo, docker0: ifaces.docker0 }), null);
});

// Linux-only (hostd's platform): on Windows, rename() over a file another reader holds open fails with EPERM.
test("ha: two-host cluster - the survivor fences and restarts when its only peer dies", { skip: process.platform === "win32" && "rename-over-open-file semantics" }, async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { HaAgent } = await import("../apps/hostd/src/ha.js");
  const ds = fs.mkdtempSync(path.join(os.tmpdir(), "osha-"));
  const restarted: string[] = [];
  // isolation_address unset = reachable: this host is NOT isolated, its peer is simply gone
  // peer "a" answers health checks first (it must be seen alive before it can be declared failed), then dies
  const peerA = http.createServer((_q, r) => r.end("{}"));
  await new Promise<void>((r) => peerA.listen(0, "127.0.0.1", () => r()));
  const port = (peerA.address() as { port: number }).port;
  const cfg = normalizeHaConfig(
    { host_id: "b", interval_ms: 200, failure_timeout_ms: 600, datastore_dir: ds, require_fence: false, peers: [{ host_id: "a", url: `http://127.0.0.1:${port}` }] },
    "b",
  );
  const agent = new HaAgent(cfg, {
    protectedLocalVms: () => [],
    restartVm: async (spec) => void restarted.push(String(spec.id)),
    powerOffVm: async () => undefined,
    localReplicas: () => [],
    releaseReplica: async () => undefined,
    canRun: async () => true,
  });
  fs.writeFileSync(path.join(ds, ".opensphere-ha", "vms", "vm-x.json"), JSON.stringify({ vm_id: "vm-x", owner: "a", epoch: 1, spec: { id: "vm-x" }, updated_at: "" }));
  agent.start();
  try {
    for (let i = 0; i < 20 && !agent.events.some((e) => e.type === "ha.peer.alive"); i++) await new Promise((r) => setTimeout(r, 100));
    peerA.closeAllConnections();
    await new Promise((r) => peerA.close(() => r(undefined)));
    for (let i = 0; i < 40 && restarted.length === 0; i++) await new Promise((r) => setTimeout(r, 100));
  } finally {
    agent.stop();
  }
  assert.deepEqual(restarted, ["vm-x"], `survivor must restart the dead peer's VM; events: ${agent.events.map((e) => e.type).join(",")}`);
  assert.ok(!agent.events.some((e) => e.type === "ha.self.isolated"), "reachable isolation address: not isolated");
  assert.equal(agent.getRegistryEntry("vm-x")?.owner, "b");
  // no fence device and require_fence off: the restart happens, and nothing claims the dead host was fenced
  assert.ok(agent.events.some((e) => e.type === "ha.fence.skipped"), agent.events.map((e) => e.type).join(","));
  assert.ok(!agent.events.some((e) => e.type === "ha.fence.ok"));
  assert.equal((agent.status() as { peers: Array<{ host_id: string; state: string }> }).peers.find((p) => p.host_id === "a")?.state, "unfenced");
  fs.rmSync(ds, { recursive: true, force: true });
});

test("ha: peer datastore heartbeats are read (not masked by this tick's own write)", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { HaAgent } = await import("../apps/hostd/src/ha.js");
  const ds = fs.mkdtempSync(path.join(os.tmpdir(), "osha-"));
  const cfg = normalizeHaConfig({ host_id: "b", interval_ms: 200, datastore_dir: ds, peers: [{ host_id: "a", url: "http://127.0.0.1:9" }] }, "b");
  const agent = new HaAgent(cfg, { protectedLocalVms: () => [], restartVm: async () => undefined, powerOffVm: async () => undefined, localReplicas: () => [], releaseReplica: async () => undefined, canRun: async () => true });
  fs.writeFileSync(path.join(ds, ".opensphere-ha", "hb", "a"), "41");
  agent.start();
  // wait for the condition (not a fixed sleep): under a loaded test run a tick's read can time out and retry
  const seqOf = () => (agent.status() as { peers: Array<{ host_id: string; datastore_seq: number }> }).peers.find((p) => p.host_id === "a")?.datastore_seq;
  for (let i = 0; i < 50 && seqOf() !== 41; i++) await new Promise((r) => setTimeout(r, 100));
  await new Promise((r) => setTimeout(r, 500)); // a few more ticks, so a flap to unreachable would show up
  agent.stop();
  assert.equal(seqOf(), 41);
  assert.ok(!agent.events.some((e) => e.type === "ha.datastore.unreachable"), "a healthy datastore must not flap to unreachable");
  fs.rmSync(ds, { recursive: true, force: true });
});

test("ha: a slow heartbeat write is not 'stuck'; one outstanding past the grace (2 intervals, >= 1 s) is", async (t) => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { HaAgent } = await import("../apps/hostd/src/ha.js");
  const ds = fs.mkdtempSync(path.join(os.tmpdir(), "osha-"));
  t.after(() => fs.rmSync(ds, { recursive: true, force: true }));
  const cfg = normalizeHaConfig({ host_id: "b", interval_ms: 1000, datastore_dir: ds, peers: [{ host_id: "a", url: "http://127.0.0.1:9" }] }, "b");
  const agent = new HaAgent(cfg, { protectedLocalVms: () => [], restartVm: async () => undefined, powerOffVm: async () => undefined, localReplicas: () => [], releaseReplica: async () => undefined, canRun: async () => true });
  const a = agent as unknown as { dsWriteInFlight: boolean; dsWriteStartedAt: number; datastoreWriteStuck(now?: number): boolean };
  a.dsWriteInFlight = true;
  a.dsWriteStartedAt = 10_000;
  assert.equal(a.datastoreWriteStuck(11_200), false, "one tick late: slow, not stuck");
  assert.equal(a.datastoreWriteStuck(12_000), true, "two intervals outstanding: stuck");
  a.dsWriteInFlight = false;
  assert.equal(a.datastoreWriteStuck(99_000), false);
});

test("hostd: a shared-storage incoming migration whose disk is not visible says what this host does see", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const ds = fs.mkdtempSync(path.join(os.tmpdir(), "osds-vis-"));
  fs.mkdirSync(path.join(ds, "vm-x"));
  fs.writeFileSync(path.join(ds, "vm-x", "other.qcow2"), "");
  const app = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "h1", stateDir: fs.mkdtempSync(path.join(os.tmpdir(), "osst-")), datastores: { nfs01: ds } });
  const port = await app.listen();
  try {
    const r = await fetch(`http://127.0.0.1:${port}/host/v1/migrations/incoming`, {
      method: "POST",
      headers: { Authorization: "Bearer t0k", "Content-Type": "application/json" },
      body: JSON.stringify({ storage: "shared", vm: { id: "vm-x", disk_path: path.join(ds, "vm-x", "vm-x.qcow2") } }),
    });
    const j = (await r.json()) as { error?: string };
    assert.ok(r.status >= 400, `status ${r.status}`);
    assert.match(String(j.error), /is not visible on this host \(parent .*vm-x has 1 entry \(other\.qcow2\)\)/);
  } finally {
    await app.close();
    fs.rmSync(ds, { recursive: true, force: true });
  }
});

test("hostd: a stateless (live-booted) host restores its HA config from its profile on the shared datastore", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const tmp = (p: string) => fs.mkdtempSync(path.join(os.tmpdir(), p));
  const shared = tmp("osds-");
  const common = { host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "nest-a", datastores: { nfs01: shared } };
  const haCfg = { cluster_id: "c1", host_id: "nest-a", datastore_dir: shared, interval_ms: 1000, peers: [{ host_id: "nest-b", url: "http://127.0.0.1:9" }] };

  // first boot: configured through the API -> profile written to the shared datastore (mode 0600)
  const first = createHostdApp({ ...common, stateDir: tmp("osst-") });
  const port = await first.listen();
  const r = await fetch(`http://127.0.0.1:${port}/host/v1/ha`, { method: "PUT", headers: { Authorization: "Bearer t0k", "Content-Type": "application/json" }, body: JSON.stringify(haCfg) });
  assert.equal(r.status, 200);
  await first.flushProfile();
  await first.close();
  const prof = path.join(shared, ".opensphere-hosts", "nest-a.json");
  assert.equal(JSON.parse(fs.readFileSync(prof, "utf-8")).ha.cluster_id, "c1");
  if (process.platform !== "win32") assert.equal(fs.statSync(prof).mode & 0o777, 0o600, "profile holds fence credentials");

  // reboot of a live host: empty state dir -> restored from the datastore
  const second = createHostdApp({ ...common, stateDir: tmp("osst-") });
  const res = await second.restoreProfile();
  assert.deepEqual({ restored: res.restored, ha: res.ha, segments: res.segments }, { restored: true, ha: true, segments: 0 });
  assert.equal((second.ha?.status() as { cluster_id?: string }).cluster_id, "c1");
  await second.close();

  // a host with local state (installed host) is left alone; another host's profile is never applied
  const third = createHostdApp({ ...common, stateDir: tmp("osst-"), ha: haCfg });
  assert.equal((await third.restoreProfile()).reason, "local state present");
  await third.close();
  const other = createHostdApp({ ...common, hostId: "nest-z", stateDir: tmp("osst-") });
  assert.equal((await other.restoreProfile()).restored, false);
  await other.close();
});

test("host size is read from hostd health and from virsh nodeinfo", async () => {
  const { KvmLibvirtAdapter, OpenSphereHostdAdapter } = await import("../apps/server/src/drivers/index.js");
  const hostd = new OpenSphereHostdAdapter(async () => Response.json({ cpu_model: "EPYC", cpu_cores: 16, memory_mb: 32_768, free_memory_mb: 8_192 }));
  assert.deepEqual(await hostd.readHardware({ id: "h", name: "h", address: "10.0.0.11", driver: "hostd" }), {
    cpu_model: "EPYC", cpu_cores: 16, memory_mb: 32_768, memory_used_mb: 24_576,
  });
  const kvm = new KvmLibvirtAdapter(async (_cmd, args) => ({
    code: 0,
    stderr: "",
    stdout: args.includes("nodeinfo")
      ? "CPU model:           x86_64\nCPU(s):              8\nCPU frequency:       2400 MHz\nMemory size:         16777216 KiB\n"
      : "total  :             16777216 KiB\nfree   :              4194304 KiB\nbuffers:              1048576 KiB\ncached :              3145728 KiB\n",
  }));
  assert.deepEqual(await kvm.readHardware({ id: "k", name: "k", address: "10.0.0.12", driver: "kvm-ssh" }), {
    cpu_cores: 8, cpu_mhz: 2400, memory_mb: 16_384, memory_used_mb: 8_192,
  });
});
