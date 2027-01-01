// Regressions found driving the live console: a telemetry snapshot that committed once per sample, a migration plan
// that ignored the inventory VM it was asked for by name, SAN dry runs that were refused outright, and HA-protected
// VMs that could not be created from the control plane or followed after the agents restarted them elsewhere.
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MetricsTsdb } from "../apps/server/src/observability/tsdb.js";
import type { HaConfig } from "../apps/hostd/src/ha.js";

type Json = Record<string, any>;
const isRecord = (v: unknown): v is Json => typeof v === "object" && v !== null;

async function json(r: Response): Promise<Json> {
  const body: unknown = await r.json();
  assert.ok(isRecord(body), "the response is a JSON object");
  return body;
}

function sampleCount(db: DatabaseSync): number {
  const row = db.prepare("SELECT COUNT(*) AS n FROM metric_samples").get();
  assert.ok(row && typeof row.n === "number");
  return row.n;
}

async function session() {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = await json(await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) }));
  const headers = { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
  const rest = async (method: string, path: string, body?: Json) => {
    const r = await fetch(base + path, { method, headers: { ...headers, "Idempotency-Key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await json(r) };
  };
  const mcp = async (name: string, args: Json) => {
    const r = await fetch(`${base}/mcp`, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
    const reply = await json(r);
    assert.ok(isRecord(reply.result?.structuredContent), JSON.stringify(reply));
    return reply.result.structuredContent;
  };
  return { app, rest, mcp };
}

test("a fleet telemetry snapshot is all-or-nothing", async () => {
  const { app } = await session();
  try {
    const db = app.db.sqlite;
    const tsdb = new MetricsTsdb(db);
    const before = sampleCount(db);
    assert.ok(tsdb.snapshotFleet("simulator") > 1, "the seeded fleet has more than one entity to record");
    const afterGood = sampleCount(db);
    assert.ok(afterGood > before + 1);

    // datastores are recorded last: failing there must not leave the hosts and VMs of the same snapshot behind
    db.exec("CREATE TRIGGER reject_datastore_samples BEFORE INSERT ON metric_samples WHEN NEW.entity_type = 'datastore' BEGIN SELECT RAISE(ABORT, 'disk full'); END");
    assert.throws(() => tsdb.snapshotFleet("simulator"), /disk full/);
    assert.equal(sampleCount(db), afterGood);
    assert.equal(db.isTransaction, false, "the failed snapshot left no transaction open");
  } finally {
    await app.close();
  }
});

test("a migration plan asked for by VM name plans the inventory VM on the source host", async () => {
  const { app, rest, mcp } = await session();
  try {
    const esxi = (await rest("POST", "/api/v1/hosts", { cluster_id: "cls-prod", name: "vc-plan-01", address: "10.20.1.50", driver: "esxi-bridge", cpu_cores: 32, memory_mb: 131072 })).body;
    const kvm = (await rest("POST", "/api/v1/hosts", { cluster_id: "cls-prod", name: "kvm-plan-01", address: "10.20.1.51", driver: "kvm-ssh", cpu_cores: 16, memory_mb: 65536 })).body;
    const moved = app.db.sqlite
      .prepare("UPDATE vms SET host_id = ?, name = 'legacy-crm-01', vcpus = 2, memory_mb = 3072, disk_gb = 37, mac_address = '00:50:56:aa:bb:01' WHERE id = (SELECT id FROM vms ORDER BY id LIMIT 1) RETURNING id")
      .get(esxi.id);
    assert.ok(moved && typeof moved.id === "string");
    const vmId = moved.id;

    const viaRest = await rest("POST", `/api/v1/hosts/${esxi.id}/migrate-from-esxi`, { target_kvm_host_id: kvm.id, vm_name: "legacy-crm-01", dry_run: true });
    assert.equal(viaRest.status, 200);
    assert.deepEqual(
      { id: viaRest.body.plan.vm.id, vcpus: viaRest.body.plan.vm.vcpus, memory_mb: viaRest.body.plan.vm.memory_mb, disk_gb: viaRest.body.plan.vm.disk_gb },
      { id: vmId, vcpus: 2, memory_mb: 3072, disk_gb: 37 },
    );
    assert.deepEqual(viaRest.body.plan.preserved_macs, ["00:50:56:aa:bb:01"]);

    const viaMcp = await mcp("opensphere_plan_esxi_to_kvm_migration", { esxi_host_id: esxi.id, target_kvm_host_id: kvm.id, vm_name: "legacy-crm-01" });
    assert.equal(viaMcp.vm.id, vmId);

    // a name that is not in the inventory still plans from the sizes given
    const unknown = await mcp("opensphere_plan_esxi_to_kvm_migration", { esxi_host_id: esxi.id, target_kvm_host_id: kvm.id, vm_name: "not-imported-yet", vcpus: 6 });
    assert.equal(unknown.vm.name, "not-imported-yet");
    assert.equal(unknown.vm.vcpus, 6);
  } finally {
    await app.close();
  }
});

test("a SAN dry run returns the hostd call it would make, or says what is missing", async () => {
  const { app, rest, mcp } = await session();
  try {
    const host = (await rest("POST", "/api/v1/hosts", { cluster_id: "cls-prod", name: "hostd-san-01", address: "127.0.0.1:18445", driver: "hostd", cpu_cores: 8, memory_mb: 32768 })).body;

    const plan = await mcp("opensphere_manage_host_san", { host_id: host.id, operation: "iscsi_login", portal: "10.0.0.5:3260", iqn: "iqn.2026-12.local.lab:lun0", chap_username: "init", chap_password: "s3cret-chap", dry_run: true });
    assert.equal(plan.valid, true, JSON.stringify(plan.errors));
    assert.equal(plan.plan.planned_call.method, "POST");
    assert.match(plan.plan.planned_call.url, /127\.0\.0\.1:18445\/host\/v1\/storage\/san\/iscsi\/login$/);
    assert.equal(JSON.stringify(plan).includes("s3cret-chap"), false, "the CHAP secret is not echoed in the plan");

    const missing = await mcp("opensphere_manage_host_san", { host_id: host.id, operation: "create_lvm_shared", vg_name: "vg_san01", dry_run: true });
    assert.equal(missing.valid, false);
    assert.match(missing.errors[0], /create_lvm_shared needs devices/);

    const wrongDriver = await mcp("opensphere_manage_host_san", { host_id: "host-01", operation: "fc_rescan", dry_run: true });
    assert.equal(wrongDriver.valid, false);
    assert.match(wrongDriver.errors[0], /requires 'hostd'/);
  } finally {
    await app.close();
  }
});

/** A hostd that records the VM creates it receives and lists whatever VMs the test says it runs, or fails to list them. */
async function stubHostd() {
  const firstCreate = Promise.withResolvers<Json>();
  const state = {
    vms: [] as Json[],
    listFails: false,
    listWaiters: 0,
    onTwoWaiters: null as (() => void) | null,
    listGate: null as Promise<void> | null,
    ha: null as Json | null,
    agent: null as { config: unknown } | null,
  };
  const srv = http.createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/host/v1/vms" && req.method === "GET") {
      if (state.listGate) {
        if (++state.listWaiters === 2) state.onTwoWaiters?.();
        await state.listGate;
      }
      if (state.listFails) {
        res.statusCode = 503;
        return res.end(JSON.stringify({ error: "unavailable" }));
      }
      return res.end(JSON.stringify({ items: state.vms }));
    }
    if (req.url === "/host/v1/vms" && req.method === "POST") {
      const body: unknown = JSON.parse(raw);
      assert.ok(isRecord(body));
      firstCreate.resolve(body);
      return res.end(JSON.stringify({ id: body.id, accel: "kvm" }));
    }
    if (req.url === "/host/v1/ha" && req.method === "GET") {
      return res.end(JSON.stringify(state.ha ?? { enabled: false }));
    }
    if (req.url === "/host/v1/ha" && req.method === "PUT") {
      const body: unknown = JSON.parse(raw);
      assert.ok(isRecord(body));
      const { HaAgent, mergePreservedPeerSecrets, normalizeHaConfig } = await import("../apps/hostd/src/ha.js");
      try {
        const prevCfg = state.agent ? (state.agent.config as HaConfig) : null;
        const merged = mergePreservedPeerSecrets(body, prevCfg);
        const agent = new HaAgent(normalizeHaConfig(merged, "stub"), {
          protectedLocalVms: () => [],
          restartVm: async () => undefined,
          powerOffVm: async () => undefined,
          localReplicas: () => [],
          releaseReplica: async () => undefined,
          canRun: async () => true,
        });
        state.agent = agent;
        state.ha = agent.status() as unknown as Json;
        return res.end(JSON.stringify(state.ha));
      } catch (err) {
        res.statusCode = 400;
        return res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
    }
    return res.end(JSON.stringify({ status: "ok", service: "opensphere-hostd", cpu_cores: 8, kvm_ready: true }));
  });
  srv.listen(0, "127.0.0.1");
  await once(srv, "listening");
  const address = srv.address();
  assert.ok(address && typeof address === "object");
  return { firstCreate: firstCreate.promise, state, srv, port: address.port };
}

test("an HA-protected VM lands on the named hostd datastore and follows an HA restart to the surviving host", async (t) => {
  const datastoreRoot = mkdtempSync(join(tmpdir(), "opensphere-ha-"));
  t.after(() => rmSync(datastoreRoot, { recursive: true, force: true }));
  const sharedDatastore = join(datastoreRoot, "shared");
  const movedDatastore = join(datastoreRoot, "shared-v2");
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  const prevToken = process.env.OPENSPHERE_HOSTD_TOKEN;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  process.env.OPENSPHERE_HOSTD_TOKEN = "hostd-secret";
  const [survivor, failed] = await Promise.all([stubHostd(), stubHostd()]);
  const { app, rest, mcp } = await session();
  try {
    const inv = (await rest("GET", "/api/v1/inventory")).body;
    const placement = { datastore_id: inv.datastores[0].id, network_id: inv.networks[0].id };
    const hostA = (await rest("POST", "/api/v1/hosts", { cluster_id: "cls-prod", name: "kvm-a", address: `127.0.0.1:${survivor.port}`, driver: "hostd", cpu_cores: 8, memory_mb: 32768 })).body;
    const hostB = (await rest("POST", "/api/v1/hosts", { cluster_id: "cls-prod", name: "kvm-b", address: `127.0.0.1:${failed.port}`, driver: "hostd", cpu_cores: 8, memory_mb: 32768 })).body;

    const refused = await rest("POST", "/api/v1/vms", { name: "not-hostd", host_id: "host-01", ...placement, ha_protected: true });
    assert.ok(refused.status >= 400, "HA protection is refused on a host the HA agents do not run on");

    const created = await rest("POST", "/api/v1/vms", { name: "ha-web-01", host_id: hostB.id, ...placement, vcpus: 1, memory_mb: 512, disk_gb: 1, hostd_datastore: "shared", ha_protected: true });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const sent = await failed.firstCreate;
    assert.deepEqual({ datastore: sent.datastore, ha_protected: sent.ha_protected }, { datastore: "shared", ha_protected: true });

    // host B dies; the HA agent on host A restarts the VM under the same id
    failed.state.vms = [];
    survivor.state.vms = [{ id: created.body.id, name: "ha-web-01", power_state: "poweredOn", vcpus: 1, memory_mb: 512, disk_gb: 1 }];
    const synced = await mcp("opensphere_sync_host_inventory", { host_id: hostA.id });
    assert.match(synced.driver_tasks[0].detail, /0 imported, 1 updated, 0 removed/, "the restarted VM is not imported as a second VM");

    const rows = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
    assert.equal(rows.length, 1);
    assert.deepEqual({ id: rows[0].id, host_id: rows[0].host_id, power_state: rows[0].power_state }, { id: created.body.id, host_id: hostA.id, power_state: "poweredOn" });

    // the failed host returns without the VM: the one row stays where the VM runs
    await mcp("opensphere_sync_host_inventory", { host_id: hostB.id });
    const after = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
    assert.deepEqual(after.map((v: Json) => v.host_id), [hostA.id]);

    // or it returns still holding a stale powered-off copy: that copy neither takes the VM back nor becomes a second VM
    failed.state.vms = [{ id: created.body.id, name: "ha-web-01", power_state: "poweredOff", vcpus: 1, memory_mb: 512, disk_gb: 1 }];
    const stale = await mcp("opensphere_sync_host_inventory", { host_id: hostB.id });
    assert.match(stale.driver_tasks[0].detail, /0 imported, 0 updated, 0 removed/);
    const kept = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
    assert.deepEqual(kept.map((v: Json) => [v.host_id, v.power_state]), [[hostA.id, "poweredOn"]]);

    // split-brain with fencing off: both hosts report the VM poweredOn, HA registry gives host A epoch 2 over host B's stale epoch 1
    failed.state.vms = [{ id: created.body.id, name: "ha-web-01", power_state: "poweredOn", vcpus: 1, memory_mb: 512, disk_gb: 1 }];
    survivor.state.ha = { enabled: true, registry: [{ vm_id: created.body.id, owner: hostA.id, epoch: 2 }] };
    failed.state.ha = { enabled: true, registry: [{ vm_id: created.body.id, owner: hostB.id, epoch: 1 }] };
    for (const hid of [hostB.id, hostA.id, hostB.id, hostA.id]) {
      await mcp("opensphere_sync_host_inventory", { host_id: hid });
      const curRows = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
      assert.deepEqual(curRows.map((v: Json) => [v.id, v.host_id, v.power_state]), [[created.body.id, hostA.id, "poweredOn"]]);
    }

    // even after HA is turned off on both hosts while both QEMUs keep running, periodic syncs never flip the row or duplicate it
    survivor.state.ha = null;
    failed.state.ha = null;
    for (const hid of [hostB.id, hostA.id, hostB.id, hostA.id]) {
      await mcp("opensphere_sync_host_inventory", { host_id: hid });
      const curRows = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
      assert.deepEqual(curRows.map((v: Json) => [v.id, v.host_id, v.power_state]), [[created.body.id, hostA.id, "poweredOn"]]);
    }

    // the VM later runs on host B again, and the host that lost it syncs first: the row follows it instead of being dropped
    survivor.state.vms = [];
    failed.state.vms = [{ id: created.body.id, name: "ha-web-01", power_state: "poweredOn", vcpus: 1, memory_mb: 512, disk_gb: 1 }];
    const lostIt = await mcp("opensphere_sync_host_inventory", { host_id: hostA.id });
    assert.match(lostIt.driver_tasks[0].detail, /0 imported, 0 updated, 0 removed/);
    const gainedIt = await mcp("opensphere_sync_host_inventory", { host_id: hostB.id });
    assert.match(gainedIt.driver_tasks[0].detail, /0 imported, \d updated, 0 removed/);
    const back = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
    assert.deepEqual(back.map((v: Json) => [v.id, v.host_id, v.power_state]), [[created.body.id, hostB.id, "poweredOn"]]);

    // host B loses the VM while host A cannot be asked: A may be the one running it, so the row is kept for now
    failed.state.vms = [];
    survivor.state.listFails = true;
    const unknown = await mcp("opensphere_sync_host_inventory", { host_id: hostB.id });
    assert.match(unknown.driver_tasks[0].detail, /0 imported, 0 updated, 0 removed/);
    const held = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-web-01");
    assert.deepEqual(held.map((v: Json) => [v.id, v.host_id]), [[created.body.id, hostB.id]]);

    // host A answers again and does not run it either: now it is gone
    survivor.state.listFails = false;
    const gone = await mcp("opensphere_sync_host_inventory", { host_id: hostB.id });
    assert.match(gone.driver_tasks[0].detail, /0 imported, 0 updated, 1 removed/);

    // overlapping syncs of survivor while a VM moves from B to A never insert a duplicate VM row
    const overlapVm = await rest("POST", "/api/v1/vms", { name: "ha-overlap-01", host_id: hostB.id, ...placement, vcpus: 1, memory_mb: 512, disk_gb: 1, hostd_datastore: "shared", ha_protected: true });
    assert.equal(overlapVm.status, 201);
    survivor.state.vms = [{ id: overlapVm.body.id, name: "ha-overlap-01", power_state: "poweredOn", vcpus: 1, memory_mb: 512, disk_gb: 1 }];
    failed.state.vms = [{ id: overlapVm.body.id, name: "ha-overlap-01", power_state: "poweredOn", vcpus: 1, memory_mb: 512, disk_gb: 1 }];
    survivor.state.ha = { enabled: true, registry: [{ vm_id: overlapVm.body.id, owner: hostA.id, epoch: 2 }] };
    failed.state.ha = { enabled: true, registry: [{ vm_id: overlapVm.body.id, owner: hostB.id, epoch: 1 }] };
    const twoArrived = Promise.withResolvers<void>();
    const gate = Promise.withResolvers<void>();
    failed.state.listWaiters = 0;
    failed.state.onTwoWaiters = twoArrived.resolve;
    failed.state.listGate = gate.promise;
    const p1 = mcp("opensphere_sync_host_inventory", { host_id: hostA.id });
    const p2 = mcp("opensphere_sync_host_inventory", { host_id: hostA.id });
    await twoArrived.promise;
    assert.equal(failed.state.listWaiters, 2, "both overlapping syncs are paused inside clusterHostdState before BEGIN");
    gate.resolve();
    await Promise.all([p1, p2]);
    failed.state.listGate = null;
    failed.state.onTwoWaiters = null;
    const overlapRows = (await rest("GET", "/api/v1/vms")).body.items.filter((v: Json) => v.name === "ha-overlap-01");
    assert.deepEqual(overlapRows.map((v: Json) => [v.id, v.host_id]), [[overlapVm.body.id, hostA.id]]);

    // configure_ha rejects missing password on a new BMC config, preserves an unchanged stored password when preserve_password is set,
    // and still reports redacted self_fence when a peer goes down
    const noPass = await rest("PUT", "/api/v1/clusters/cls-prod/ha/agents", {
      datastore_dir: sharedDatastore,
      fence: { [hostB.id]: { type: "ipmi", host: "10.0.0.51", username: "admin" } },
    });
    assert.equal(noPass.status, 400);

    const cfgRes = await rest("PUT", "/api/v1/clusters/cls-prod/ha/agents", {
      datastore_dir: sharedDatastore,
      require_fence: false,
      fence: {
        [hostA.id]: { type: "none" },
        [hostB.id]: { type: "ipmi", host: "10.0.0.51", username: "admin", password: "secret-bmc-password" },
      },
    });
    assert.equal(cfgRes.status, 200, JSON.stringify(cfgRes.body));
    assert.equal(cfgRes.body.ok, true, JSON.stringify(cfgRes.body));

    const keepPass = await rest("PUT", "/api/v1/clusters/cls-prod/ha/agents", {
      datastore_dir: movedDatastore,
      require_fence: false,
      fence: {
        [hostA.id]: { type: "none" },
        [hostB.id]: { type: "ipmi", host: "10.0.0.51", username: "admin", preserve_password: true },
      },
    });
    assert.equal(keepPass.status, 200, JSON.stringify(keepPass.body));
    assert.equal(keepPass.body.ok, true, JSON.stringify(keepPass.body));
    const keptPeer = ((survivor.state.agent?.config as Json)?.peers as Json[])?.[0];
    assert.equal((keptPeer?.fence as Json)?.password, "secret-bmc-password");

    const changedHostNoPass = await rest("PUT", "/api/v1/clusters/cls-prod/ha/agents", {
      datastore_dir: movedDatastore,
      require_fence: false,
      fence: {
        [hostA.id]: { type: "none" },
        [hostB.id]: { type: "ipmi", host: "10.0.0.99", username: "admin", preserve_password: true },
      },
    });
    assert.equal(changedHostNoPass.body.ok, false, "changing BMC host without retyping password must fail on the host");

    failed.srv.close();
    const agentsRes = await rest("GET", "/api/v1/clusters/cls-prod/ha/agents");
    assert.equal(agentsRes.status, 200);
    assert.equal(JSON.stringify(agentsRes.body).includes("secret-bmc-password"), false);
    const agentA = (agentsRes.body.agents as Json[]).find((a) => a.host_id === hostA.id)!;
    const statusA = agentA.status as Json;
    assert.deepEqual(statusA.self_fence, { type: "none" });
    assert.deepEqual((statusA.peers as Json[])[0]?.fence, { type: "ipmi", host: "10.0.0.51", username: "admin" });
  } finally {
    await app.close();
    survivor.srv.close();
    failed.srv.close();
    if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    if (prevToken === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevToken;
  }
});
