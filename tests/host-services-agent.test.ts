/**
 * Agent tools for opensphere-hostd host services (MCP + A2A, one tool path): plans, live calls against stub
 * hostd endpoints and a stub Redfish BMC, RBAC, enforced schema bounds, destructive confirmation, fencing.
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Rec = { method: string; url: string; body: Record<string, unknown> };
type ToolResult = { isError?: boolean; structuredContent?: Record<string, unknown>; content: Array<{ text: string }> };
type Task = { id: string; status: { state: string }; artifacts: unknown[] };

async function stubHostd(name: string) {
  const calls: Rec[] = [];
  const srv = http.createServer(async (req, res) => {
    let raw = "";
    for await (const c of req) raw += c;
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    calls.push({ method: req.method || "", url: req.url || "", body });
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/host/v1/health") return res.end(JSON.stringify({ status: "ok", host_id: name, kvm_ready: true, profile_restore: { restored: false, reason: "local state present" } }));
    if (req.url === "/host/v1/network/segments" && req.method === "GET") return res.end(JSON.stringify({ items: [] }));
    if (req.url === "/host/v1/ha" && req.method === "GET") return res.end(JSON.stringify({ enabled: true, host_id: name, peers: [] }));
    return res.end(JSON.stringify({ ok: true }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  return { calls, srv, port: (srv.address() as { port: number }).port };
}

test("agent tools: MCP and A2A drive hostd host services (plans, live calls, RBAC, destructive confirmation, fencing)", async () => {
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  const prevTok = process.env.OPENSPHERE_HOSTD_TOKEN;
  const stubs = await Promise.all(["hs01", "hs02"].map(stubHostd));
  // stub Redfish BMC: the power state flips to Off on ForceOff
  let power = "On";
  const bmc = http.createServer(async (req, res) => {
    for await (const _ of req);
    res.setHeader("Content-Type", "application/json");
    if (req.method === "POST" && req.url?.endsWith("/Actions/ComputerSystem.Reset")) {
      power = "Off";
      res.statusCode = 204;
      return res.end();
    }
    return res.end(JSON.stringify({ Id: "node1", PowerState: power }));
  });
  await new Promise<void>((r) => bmc.listen(0, "127.0.0.1", () => r()));
  const bmcUrl = `http://127.0.0.1:${(bmc.address() as { port: number }).port}`;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  process.env.OPENSPHERE_HOSTD_TOKEN = "hostd-secret";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, mcpToolProfile: "full" });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = async (u: string, p: string) =>
    ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: u, password: p }) })).json()) as { access_token: string }).access_token;
  try {
    const admin = await login("admin", "OpenSphere!2026");
    const auditor = await login("auditor", "Auditor!2026");
    const rest = async (method: string, path: string, body?: unknown) =>
      (await (await fetch(`${base}${path}`, { method, headers: { Authorization: `Bearer ${admin}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) })).json()) as Record<string, unknown>;
    const rpc = async (token: string, method: string, params: unknown) => {
      const r = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const text = await r.text();
      const j = JSON.parse(text) as { result?: Record<string, unknown> };
      if (!j.result) throw new Error(`${method} ${JSON.stringify(params).slice(0, 120)} -> HTTP ${r.status} ${text.slice(0, 300)}`);
      return j as { result: Record<string, unknown> };
    };
    const mcp = async (token: string, name: string, args: unknown) => (await rpc(token, "tools/call", { name, arguments: args })).result as unknown as ToolResult;

    const created = (await rest("POST", "/api/v1/clusters", { name: "agent-hostd" })) as { id?: string };
    const inv = (await rest("GET", "/api/v1/inventory")) as { clusters: Array<{ id: string }> };
    const cluster = { id: created.id || inv.clusters[0].id };
    const ids: string[] = [];
    for (const [i, s] of stubs.entries()) {
      ids.push(String((await rest("POST", "/api/v1/hosts", { cluster_id: cluster.id, name: `hs0${i + 1}`, address: `127.0.0.1:${s.port}`, driver: "hostd", cpu_cores: 8, memory_mb: 65536 })).id));
    }

    // tools/list advertises the new tools with accurate annotations
    const tools = (await rpc(admin, "tools/list", {})).result.tools as Array<{ name: string; annotations: Record<string, boolean> }>;
    const ann = (n: string) => tools.find((t) => t.name === n)?.annotations;
    assert.equal(ann("opensphere_fence_host")?.destructiveHint, true);
    assert.equal(ann("opensphere_disable_ha")?.destructiveHint, true);
    assert.equal(ann("opensphere_ha_status")?.readOnlyHint, true);
    assert.equal(ann("opensphere_deploy_overlay")?.openWorldHint, true);

    // read: live status from both hosts (includes each host's profile_restore)
    const st = await mcp(admin, "opensphere_host_services_status", { cluster_id: cluster.id });
    assert.equal(st.isError, undefined, st.content?.[0]?.text);
    const hosts = st.structuredContent!.hosts as Array<{ health: { profile_restore?: unknown } }>;
    assert.equal(hosts.length, 2);
    assert.ok(hosts[0].health.profile_restore, "host profile restore state is visible to agents");

    // dry run: validated plan, nothing sent to the hosts, fence password redacted
    const before = stubs.map((s) => s.calls.length);
    const fence = Object.fromEntries(ids.map((id) => [id, { type: "redfish", url: bmcUrl, username: "root", password: "bmc-secret", system_id: "node1" }]));
    const plan = await mcp(admin, "opensphere_configure_ha", { cluster_id: cluster.id, datastore_dir: "/datastore/nfs01", fence, dry_run: true });
    assert.equal(plan.structuredContent!.valid, true, JSON.stringify(plan.structuredContent));
    assert.deepEqual(
      stubs.map((s) => s.calls.length),
      before,
      "a dry run must not contact the hosts",
    );
    assert.ok(!JSON.stringify(plan.structuredContent).includes("bmc-secret"), "fence password redacted in the plan");
    const bad = await mcp(admin, "opensphere_deploy_overlay", { cluster_id: "no-such-cluster", id: "web", vni: 5001, dry_run: true });
    assert.equal(bad.structuredContent!.valid, false, "an invalid target is reported by the plan, not discovered mid-run");
    assert.match(String((bad.structuredContent!.errors as string[])[0]), /not found/);
    const good = await mcp(admin, "opensphere_deploy_overlay", { cluster_id: cluster.id, id: "web", vni: 5001, vtep_ips: { [ids[0]]: "10.9.0.1", [ids[1]]: "10.9.0.2" }, dry_run: true });
    assert.equal(good.structuredContent!.valid, true, JSON.stringify(good.structuredContent));

    // storage dry runs: the whole Ceph deployment and a ZFS pool are planned without touching any host
    const beforeStorage = stubs.map((s) => s.calls.length);
    const ceph = await mcp(admin, "opensphere_deploy_ceph", { cluster_id: cluster.id, mon_host_id: ids[0], mon_ip: "10.9.0.1", public_network: "10.9.0.0/24", osds: { [ids[0]]: ["/dev/sdb"], [ids[1]]: ["/dev/sdb"] }, pool: { name: "vmpool", size: 2 }, dry_run: true });
    assert.equal(ceph.structuredContent!.valid, true, JSON.stringify(ceph.structuredContent));
    const cephPlan = ceph.structuredContent!.plan as { steps: Array<{ step: string }>; osds: number };
    assert.deepEqual(cephPlan.steps.map((s) => s.step), ["bootstrap", "join", "osd", "pool", "datastore"]);
    assert.equal(cephPlan.osds, 2);
    const badCeph = await mcp(admin, "opensphere_deploy_ceph", { cluster_id: cluster.id, mon_host_id: ids[0], mon_ip: "10.9.0.1", public_network: "10.9.0.0/24", osds: { "not-a-host": ["/dev/sdb"] }, dry_run: true });
    assert.equal(badCeph.structuredContent!.valid, false);
    assert.equal((await mcp(admin, "opensphere_deploy_ceph", { cluster_id: cluster.id, mon_host_id: ids[0], public_network: "10.9.0.0/24", osds: { [ids[0]]: ["sdb; rm -rf /"] } })).isError, true, "device paths are schema-checked");
    const zpool = await mcp(admin, "opensphere_create_zfs_pool", { host_id: ids[0], name: "tank", devices: ["/dev/sdc"], datastore: "zfs01", dry_run: true });
    assert.equal(zpool.structuredContent!.valid, true, JSON.stringify(zpool.structuredContent));
    assert.deepEqual(stubs.map((s) => s.calls.length), beforeStorage, "storage dry runs must not contact hosts");

    // live: HA configured on both hosts, each with its one peer and that peer's fence device
    const live = await mcp(admin, "opensphere_configure_ha", { cluster_id: cluster.id, datastore_dir: "/datastore/nfs01", fence });
    assert.equal(live.isError, undefined, live.content?.[0]?.text);
    assert.equal(live.structuredContent!.ok, true);
    for (const s of stubs) assert.ok(s.calls.some((c) => c.method === "PUT" && c.url === "/host/v1/ha" && (c.body.peers as unknown[]).length === 1));
    assert.ok(!JSON.stringify(live.structuredContent).includes("bmc-secret"));

    // RBAC: the auditor reads, but cannot configure
    await assert.rejects(mcp(auditor, "opensphere_configure_ha", { cluster_id: cluster.id }), /-32003.*RBAC denied/);
    assert.equal((await mcp(auditor, "opensphere_ha_status", { cluster_id: cluster.id })).isError, undefined);

    // schema bounds are enforced, not just advertised
    assert.equal((await mcp(admin, "opensphere_deploy_overlay", { cluster_id: cluster.id, id: "web", vni: 99_999_999 })).isError, true);
    assert.equal((await mcp(admin, "opensphere_remove_overlay", { cluster_id: cluster.id, id: "bad id!" })).isError, true);
    assert.equal((await mcp(admin, "opensphere_configure_ha", { cluster_id: cluster.id, fence: { [ids[0]]: { type: "redfish", bogus: 1 } } })).isError, true);

    // fencing: the host name must be confirmed; then the BMC powers the host off and the result is confirmed
    assert.equal((await mcp(admin, "opensphere_fence_host", { host_id: ids[1], confirm_host_name: "wrong", fence: fence[ids[1]] })).isError, true);
    assert.equal(power, "On");
    const fenced = await mcp(admin, "opensphere_fence_host", { host_id: ids[1], confirm_host_name: "hs02", fence: fence[ids[1]] });
    assert.equal(fenced.isError, undefined, fenced.content?.[0]?.text);
    assert.equal(fenced.structuredContent!.fenced, true);
    assert.equal(power, "Off");
    assert.ok(!JSON.stringify(fenced.structuredContent).includes("bmc-secret"));

    // A2A: a destructive host-services skill returns its validated plan and waits for confirmation
    const a2a = async (method: string, params: unknown) =>
      ((await (
        await fetch(`${base}/a2a`, {
          method: "POST",
          headers: { Authorization: `Bearer ${admin}`, "Content-Type": "application/json", "A2A-Version": "1.0" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        })
      ).json()) as { result: Record<string, unknown> }).result;
    const msg = (parts: unknown[], extra: Record<string, unknown> = {}) => ({ message: { messageId: crypto.randomUUID(), role: "ROLE_USER", parts, ...extra } });
    const pending = (await a2a("SendMessage", msg([{ data: { skill: "opensphere_disable_ha", arguments: { cluster_id: cluster.id } } }]))).task as Task;
    assert.equal(pending.status.state, "TASK_STATE_INPUT_REQUIRED");
    assert.ok(!stubs.some((s) => s.calls.some((c) => c.method === "DELETE" && c.url === "/host/v1/ha")), "nothing disabled before confirmation");
    let done = (await a2a("SendMessage", msg([{ data: { confirm: true } }], { taskId: pending.id }))).task as Task;
    for (let i = 0; i < 30 && done.status.state !== "TASK_STATE_COMPLETED" && done.status.state !== "TASK_STATE_FAILED"; i++) {
      await new Promise((r) => setTimeout(r, 100));
      done = (await a2a("GetTask", { id: pending.id })) as unknown as Task;
    }
    assert.equal(done.status.state, "TASK_STATE_COMPLETED");
    for (const s of stubs) assert.ok(s.calls.some((c) => c.method === "DELETE" && c.url === "/host/v1/ha"));
  } finally {
    if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    if (prevTok === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevTok;
    await app.close();
    stubs.forEach((s) => s.srv.close());
    bmc.close();
  }
});
