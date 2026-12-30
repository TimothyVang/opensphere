/**
 * Control plane -> opensphere-hostd orchestration (overlays, DFW push, HA agents, replication),
 * exercised against stub hostd endpoints that record every request.
 */
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { hostVtepIp, hostdBaseUrl } from "../apps/server/src/virtualization/host-services.js";

type Rec = { method: string; url: string; body: Record<string, unknown>; auth?: string };

async function stubHostd(name: string) {
  const calls: Rec[] = [];
  const srv = http.createServer(async (req, res) => {
    let raw = "";
    for await (const c of req) raw += c;
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    calls.push({ method: req.method || "", url: req.url || "", body, auth: req.headers.authorization });
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/host/v1/health") return res.end(JSON.stringify({ status: "ok", service: "opensphere-hostd", hostname: name, cpu_cores: 8, kvm_ready: true }));
    if (req.url === "/host/v1/network/segments" && req.method === "GET") return res.end(JSON.stringify({ items: [] }));
    if (req.url === "/host/v1/ha" && req.method === "GET") return res.end(JSON.stringify({ enabled: true, host_id: name, peers: [] }));
    if (req.url === "/host/v1/network/dfw" && req.method === "POST") return res.end(JSON.stringify({ applied: true, family: body.family }));
    if (req.url?.endsWith("/replication") && req.method === "POST") return res.end(JSON.stringify({ state: "in-sync", target_host: "x" }));
    return res.end(JSON.stringify({ ok: true, echo: body }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  return { calls, srv, port: (srv.address() as { port: number }).port };
}

test("host services: helpers derive hostd URLs and VTEP addresses", () => {
  assert.equal(hostdBaseUrl("10.0.0.11"), "http://10.0.0.11:8445");
  assert.equal(hostdBaseUrl("10.0.0.11:9000"), "http://10.0.0.11:9000");
  assert.equal(hostVtepIp("http://10.0.0.12:8445"), "10.0.0.12");
  assert.equal(hostVtepIp("esx01.lab"), null);
  assert.throws(() => hostdBaseUrl("10.0.0.1;rm -rf /"));
});

test("host services: control plane drives overlays, DFW, HA agents and replication on hostd hosts", async () => {
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  const prevTok = process.env.OPENSPHERE_HOSTD_TOKEN;
  const stubs = await Promise.all(["esx01", "esx02", "esx03"].map(stubHostd));
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  process.env.OPENSPHERE_HOSTD_TOKEN = "hostd-secret";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as { access_token: string };
    const H = { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json" };
    const call = async (method: string, path: string, body?: unknown) => {
      const r = await fetch(`${base}${path}`, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
      return { status: r.status, json: (await r.json()) as Record<string, unknown> };
    };
    const inv = (await call("GET", "/api/v1/inventory")).json as { clusters: Array<{ id: string }> };
    const cluster = (await call("POST", "/api/v1/clusters", { name: "hostd-cluster", datacenter_id: undefined })).json as { id?: string };
    const clusterId = cluster.id || inv.clusters[0].id;
    const hostIds: string[] = [];
    for (const [i, s] of stubs.entries()) {
      const r = await call("POST", "/api/v1/hosts", { cluster_id: clusterId, name: `esx0${i + 1}`, address: `127.0.0.1:${s.port}`, driver: "hostd", cpu_cores: 8, memory_mb: 65536 });
      assert.equal(r.status, 201, JSON.stringify(r.json));
      hostIds.push(String(r.json.id));
    }

    // Overlay: each host gets its own VTEP + the full peer list (VTEP override, since all stubs are 127.0.0.1)
    const vteps = Object.fromEntries(hostIds.map((id, i) => [id, `10.9.0.${i + 1}`]));
    const ov = await call("POST", `/api/v1/clusters/${clusterId}/overlays`, { id: "web", vni: 5001, type: "geneve", vtep_ips: vteps });
    assert.equal(ov.status, 200, JSON.stringify(ov.json));
    assert.equal(ov.json.ok, true);
    stubs.forEach((s, i) => {
      const c = s.calls.find((x) => x.url === "/host/v1/network/segments" && x.method === "POST");
      assert.ok(c, `host ${i} got the segment`);
      assert.equal(c.body.local_ip, `10.9.0.${i + 1}`);
      assert.deepEqual(c.body.peers, ["10.9.0.1", "10.9.0.2", "10.9.0.3"]);
      assert.equal(c.body.type, "geneve");
      assert.equal(c.auth, "Bearer hostd-secret");
    });

    // DFW: the compiled opensphere_dfw ruleset is pushed (bridge family by default)
    await call("POST", "/api/v1/firewall/rules", { name: "allow-web", direction: "BOTH", action: "ALLOW", protocol: "TCP", port_range: "80" });
    const dfw = await call("POST", `/api/v1/clusters/${clusterId}/dfw/apply`, {});
    assert.equal(dfw.json.ok, true);
    assert.equal(dfw.json.family, "bridge");
    for (const s of stubs) {
      const c = s.calls.find((x) => x.url === "/host/v1/network/dfw" && x.method === "POST");
      assert.match(String(c?.body.ruleset), /table inet opensphere_dfw/);
      assert.equal(c?.body.family, "bridge");
    }

    // HA: every agent gets the other hosts as peers with their fence devices; secrets are not echoed back
    const fence = Object.fromEntries(hostIds.map((id, i) => [id, { type: "redfish", url: `https://idrac-esx0${i + 1}`, username: "root", password: `pw-${i}`, system_id: "System.Embedded.1" }]));
    const ha = await call("PUT", `/api/v1/clusters/${clusterId}/ha/agents`, { datastore_dir: "/datastore/nfs01", isolation_address: "10.9.0.254", fence });
    assert.equal(ha.status, 200, JSON.stringify(ha.json));
    assert.doesNotMatch(JSON.stringify(ha.json), /pw-\d|hostd-secret/);
    stubs.forEach((s, i) => {
      const c = s.calls.find((x) => x.url === "/host/v1/ha" && x.method === "PUT");
      assert.equal(c?.body.host_id, hostIds[i]);
      const peers = c?.body.peers as Array<{ host_id: string; fence: { password: string } }>;
      assert.deepEqual(peers.map((p) => p.host_id).sort(), hostIds.filter((h) => h !== hostIds[i]).sort());
      assert.ok(peers.every((p) => p.fence.password.startsWith("pw-")), "real fence secrets reach the host");
    });
    const audit = JSON.stringify(app.db.sqlite.prepare("SELECT * FROM audit_events WHERE action = 'hostd.ha.configure'").all());
    assert.doesNotMatch(audit, /pw-\d/, "fence passwords are not written to the audit log");
    const haStatus = await call("GET", `/api/v1/clusters/${clusterId}/ha/agents`);
    assert.equal((haStatus.json.agents as unknown[]).length, 3);

    // Replication: control plane asks the VM's host to mirror to the target host
    const vm = (await call("POST", "/api/v1/vms", { name: "rep-vm", host_id: hostIds[0], vcpus: 1, memory_mb: 512, disk_gb: 1 })).json as { id: string };
    await app.fleet.flushDriverOps();
    const rep = await call("POST", `/api/v1/vms/${vm.id}/replication`, { target_host_id: hostIds[1] });
    assert.equal(rep.json.ok, true, JSON.stringify(rep.json));
    const rc = stubs[0].calls.find((x) => x.url === `/host/v1/vms/${vm.id}/replication` && x.method === "POST");
    assert.equal(rc?.body.target_url, `http://127.0.0.1:${stubs[1].port}`);
    const bad = await call("POST", `/api/v1/vms/${vm.id}/replication`, { target_host_id: hostIds[0] });
    assert.equal(bad.status, 400);

    // Dry run without live drivers: returns the plan, touches no host
    process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "0";
    const before = stubs[0].calls.length;
    const plan = await call("POST", `/api/v1/clusters/${clusterId}/overlays`, { id: "db", vni: 5002, type: "vxlan", vtep_ips: vteps });
    assert.equal(plan.json.dry_run, true);
    assert.equal(stubs[0].calls.length, before);
    const missing = await call("GET", "/api/v1/hosts/nope/host-services");
    assert.equal(missing.status, 404);
  } finally {
    if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    if (prevTok === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevTok;
    await app.close();
    stubs.forEach((s) => s.srv.close());
  }
});
