// Host/datastore evacuation: feature tests live here (already listed in `npm test`). Live protocols are exercised against
// in-process fakes only (a fake hostd migrate route behind the adapter's fetch, a recording virsh runner); never real
// hypervisor hosts.
import assert from "node:assert/strict";
import test from "node:test";
import type { DatabaseSync } from "node:sqlite";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { evacuationMcpModule, evacuationRestHandler } from "../apps/server/src/virtualization/evacuation.js";
import { HypervisorDriverRegistry, type CommandRunner, type FetchLike } from "../apps/server/src/drivers/index.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Json = Record<string, any>;

test("Host/datastore evacuation: module is registered in the MCP catalog and REST router", () => {
  assert.ok(PARITY_MCP_MODULES.includes(evacuationMcpModule));
  assert.ok(PARITY_REST_HANDLERS.includes(evacuationRestHandler));
  for (const t of evacuationMcpModule.tools) assert.equal((t.inputSchema as { additionalProperties?: unknown }).additionalProperties, false, t.name);
  const names = evacuationMcpModule.tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["opensphere_evacuate_datastore", "opensphere_evacuate_host", "opensphere_evacuation_status"]);
  for (const t of evacuationMcpModule.tools) {
    assert.ok(t.title && t.tags.length, `${t.name} has title and tags`);
    const props = (t.inputSchema as { properties: Record<string, Json> }).properties;
    for (const [k, p] of Object.entries(props)) {
      if (p.type === "integer" || p.type === "number") assert.ok(typeof p.minimum === "number" && typeof p.maximum === "number", `${t.name}.${k} is bounded`);
    }
    if (t.mutating) assert.ok("dry_run" in props, `${t.name} has dry_run`);
  }
  assert.equal(evacuationMcpModule.tools.find((t) => t.name === "opensphere_evacuation_status")?.mutating, false);
});

// ---------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------

/** In-process fake of opensphere-hostd's POST /host/v1/vms/{id}/migrate (the only route evacuation calls). */
function fakeHostd(opts: { delayMs?: number } = {}) {
  const state = {
    inflight: 0,
    maxInflight: 0,
    calls: [] as Array<{ url: string; vm: string; body: Json }>,
    fail: new Set<string>(),
  };
  const fetchFn: FetchLike = async (input, init) => {
    const url = String(input);
    const m = /\/host\/v1\/vms\/([^/]+)\/migrate$/.exec(new URL(url).pathname);
    if (!m || init?.method !== "POST") return new Response(JSON.stringify({ error: `fake hostd: no route ${url}` }), { status: 404 });
    const vm = decodeURIComponent(m[1]!);
    const body = JSON.parse(String(init.body ?? "{}")) as Json;
    state.calls.push({ url, vm, body });
    state.inflight++;
    state.maxInflight = Math.max(state.maxInflight, state.inflight);
    try {
      await new Promise((r) => setTimeout(r, opts.delayMs ?? 30));
      if (state.fail.has(vm)) return new Response(JSON.stringify({ error: `fake hostd: migration of ${vm} aborted (target refused)` }), { status: 500 });
      return new Response(JSON.stringify({ vm_id: vm, storage: body.storage ?? "shared", qemu_downtime_ms: 11, qemu_total_time_ms: 250 }), { status: 200 });
    } finally {
      state.inflight--;
    }
  };
  return { state, fetchFn };
}

function addCluster(db: DatabaseSync, id: string, drsMode = "manual") {
  db.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES (?, 'dc-01', ?, 0, ?, ?)").run(id, id, drsMode, new Date().toISOString());
}

let addrSeq = 100;
function addHost(db: DatabaseSync, h: { id: string; cluster: string; driver: string; cores?: number; memMb?: number; address?: string }) {
  db.prepare(
    `INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at)
     VALUES (?, ?, ?, ?, ?, 'test cpu', ?, ?, 'test', ?)`,
  ).run(h.id, h.cluster, `${h.id}.lab`, h.address ?? `10.0.8.${addrSeq++}`, h.driver, h.cores ?? 32, h.memMb ?? 65536, new Date().toISOString());
}

function addVm(db: DatabaseSync, v: { id: string; host: string; ds?: string; vcpus?: number; memMb?: number; diskGb?: number; cpu?: number; memPct?: number; power?: string; firmware?: string }) {
  db.prepare(
    `INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, cpu_usage_pct, memory_usage_pct, boot_firmware, created_at)
     VALUES (?, ?, ?, 'net-prod', ?, 'Linux', ?, ?, ?, ?, '00:50:56:00:00:01', ?, ?, ?, ?)`,
  ).run(v.id, v.host, v.ds ?? "ds-nvme-01", v.id, v.vcpus ?? 2, v.memMb ?? 4096, v.diskGb ?? 20, v.power ?? "poweredOn", v.cpu ?? 10, v.memPct ?? 20, v.firmware ?? "bios", new Date().toISOString());
}

interface Env {
  db: DatabaseSync;
  api: (m: string, p: string, b?: unknown) => Promise<{ status: number; json: Json }>;
  tool: (name: string, args: Json) => Promise<Json>;
  app: ReturnType<typeof createOpenSphereApp>;
}

async function withServer(fn: (env: Env) => Promise<void>, opts: { fetchFn?: FetchLike; runner?: CommandRunner } = {}) {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: new HypervisorDriverRegistry(opts.runner, opts.fetchFn) });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json;
    const H = { authorization: `Bearer ${login.access_token}`, "content-type": "application/json" };
    const api = async (method: string, p: string, body?: unknown) => {
      const r = await fetch(`${base}${p}`, { method, headers: { ...H, "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, json: (await r.json()) as Json };
    };
    let rpcId = 0;
    const tool = async (name: string, args: Json) => {
      const r = (await (await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { ...H, accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args } }),
      })).json()) as Json;
      return r.result as Json;
    };
    await fn({ db: app.db.sqlite, api, tool, app });
  } finally {
    await app.close();
  }
}

async function waitFor(pred: () => boolean | Promise<boolean>, ms = 5000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if (await pred()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error("timed out waiting for condition");
}

const one = (db: DatabaseSync, sql: string, ...args: Array<string | number>) => db.prepare(sql).get(...args) as Json;

// ---------------------------------------------------------------------------------------------------------------
// Evacuate host
// ---------------------------------------------------------------------------------------------------------------

test("evacuate_host dry_run: placement follows LIVE cpu/memory pressure, not allocations, and changes nothing", async () => {
  await withServer(async ({ db, tool }) => {
    addCluster(db, "cls-live");
    addHost(db, { id: "sim-src", cluster: "cls-live", driver: "simulator" });
    addHost(db, { id: "sim-busy", cluster: "cls-live", driver: "simulator" });
    addHost(db, { id: "sim-idle", cluster: "cls-live", driver: "simulator" });
    // sim-busy has FEWER allocated vCPUs but its one VM is pegged; sim-idle has more allocations but they are idle.
    addVm(db, { id: "hot-1", host: "sim-busy", vcpus: 16, cpu: 95, memPct: 90, memMb: 16384 });
    addVm(db, { id: "cold-1", host: "sim-idle", vcpus: 12, cpu: 2, memPct: 5, memMb: 8192 });
    addVm(db, { id: "cold-2", host: "sim-idle", vcpus: 12, cpu: 2, memPct: 5, memMb: 8192 });
    addVm(db, { id: "mover-1", host: "sim-src", vcpus: 4, cpu: 30, memMb: 4096 });
    addVm(db, { id: "off-1", host: "sim-src", power: "poweredOff" });

    const res = await tool("opensphere_evacuate_host", { host_id: "sim-src", dry_run: true });
    assert.notEqual(res.isError, true, JSON.stringify(res));
    const env = res.structuredContent as Json;
    assert.equal(env.valid, true, JSON.stringify(env));
    const steps = env.plan.steps as Json[];
    const mover = steps.find((s) => s.vm_id === "mover-1")!;
    assert.equal(mover.to_ref, "sim-idle", "live-idle host wins even though it has more allocated vCPUs");
    assert.equal(mover.method, "live_migrate");
    assert.equal(mover.status, "pending");
    const off = steps.find((s) => s.vm_id === "off-1")!;
    assert.equal(off.status, "skipped", "powered-off VMs stay unless include_powered_off");
    assert.ok((env.plan.host_loads as Json[]).some((h) => h.host_id === "sim-busy" && h.basis === "live"));

    // dry_run left everything alone.
    assert.equal(Number(one(db, "SELECT maintenance_mode FROM hosts WHERE id='sim-src'").maintenance_mode), 0);
    assert.equal(Number(one(db, "SELECT COUNT(*) AS n FROM evacuation_plans").n), 0);

    const withOff = (await tool("opensphere_evacuate_host", { host_id: "sim-src", include_powered_off: true, dry_run: true })).structuredContent as Json;
    assert.equal((withOff.plan.steps as Json[]).find((s) => s.vm_id === "off-1")!.method, "cold_migrate");
  });
});

test("evacuate_host dry_run: anti-affinity and memory capacity are respected; nothing fits -> invalid", async () => {
  await withServer(async ({ db, tool }) => {
    addCluster(db, "cls-aa");
    addHost(db, { id: "aa-src", cluster: "cls-aa", driver: "simulator" });
    addHost(db, { id: "aa-t1", cluster: "cls-aa", driver: "simulator" });
    addHost(db, { id: "aa-t2", cluster: "cls-aa", driver: "simulator", memMb: 8192 });
    addVm(db, { id: "web-a", host: "aa-t1", cpu: 1 });
    addVm(db, { id: "web-b", host: "aa-src", cpu: 1, memMb: 4096 });
    db.prepare("INSERT INTO affinity_rules (id, cluster_id, name, rule_type, vm_ids, enabled, created_at) VALUES ('aff-web', 'cls-aa', 'web-spread', 'anti-affinity', ?, 1, ?)").run(JSON.stringify(["web-a", "web-b"]), new Date().toISOString());
    const env = (await tool("opensphere_evacuate_host", { host_id: "aa-src", dry_run: true })).structuredContent as Json;
    assert.equal(env.valid, true, JSON.stringify(env));
    assert.equal((env.plan.steps as Json[])[0].to_ref, "aa-t2", "anti-affinity keeps web-b off web-a's host");

    addVm(db, { id: "huge", host: "aa-src", memMb: 200000 });
    const bad = (await tool("opensphere_evacuate_host", { host_id: "aa-src", dry_run: true })).structuredContent as Json;
    assert.equal(bad.valid, false);
    assert.match(bad.errors.join(" "), /huge/);
  });
});

test("evacuate_host: hostd hosts drain with throttled parallel live migrations, persisted steps and bandwidth cap", async () => {
  const hostd = fakeHostd({ delayMs: 40 });
  await withServer(
    async ({ db, tool }) => {
      addCluster(db, "cls-hd");
      addHost(db, { id: "hd-src", cluster: "cls-hd", driver: "hostd", address: "10.0.9.11" });
      addHost(db, { id: "hd-t1", cluster: "cls-hd", driver: "hostd", address: "10.0.9.12" });
      addHost(db, { id: "hd-t2", cluster: "cls-hd", driver: "hostd", address: "10.0.9.13" });
      for (let i = 1; i <= 5; i++) addVm(db, { id: `hd-vm-${i}`, host: "hd-src", memMb: 2048 });

      const res = await tool("opensphere_evacuate_host", { host_id: "hd-src", max_concurrent: 2, bandwidth_limit_mbps: 800 });
      assert.notEqual(res.isError, true, JSON.stringify(res));
      const out = res.structuredContent as Json;
      // MCP waits for the evacuation task (waitForTask) before answering.
      assert.equal(out.plan.status, "completed", JSON.stringify(out));
      assert.equal(out.driver_tasks?.[0]?.status, "success");
      assert.equal(hostd.state.calls.length, 5);
      assert.equal(hostd.state.maxInflight, 2, "never more than max_concurrent moves in flight");
      for (const c of hostd.state.calls) {
        assert.equal(c.body.max_bandwidth_mbps, 800, "bandwidth cap reaches hostd");
        assert.match(c.url, /^http:\/\/10\.0\.9\.11:8445\//, "the source hostd runs the migration");
      }
      assert.equal(Number(one(db, "SELECT maintenance_mode FROM hosts WHERE id='hd-src'").maintenance_mode), 1);
      assert.equal(Number(one(db, "SELECT COUNT(*) AS n FROM vms WHERE host_id='hd-src'").n), 0);
      const steps = db.prepare("SELECT * FROM evacuation_steps WHERE plan_id = ? ORDER BY seq").all(out.plan.id) as Json[];
      assert.equal(steps.length, 5);
      for (const s of steps) {
        assert.equal(s.status, "done");
        assert.ok(s.task_id && s.started_at && s.finished_at);
        assert.equal(one(db, "SELECT status FROM tasks WHERE id = ?", s.task_id).status, "success");
      }
      // Both targets got work (placement re-scores after each placement).
      assert.equal(new Set(steps.map((s) => s.to_ref)).size, 2);

      const status = (await tool("opensphere_evacuation_status", { plan_id: out.plan.id })).structuredContent as Json;
      assert.equal(status.plan.counts.done, 5);
      assert.equal(status.plan.progress_pct, 100);
    },
    { fetchFn: hostd.fetchFn },
  );
});

test("evacuate_host: a failed move leaves the host in maintenance with a clear status, and resume retries only that VM", async () => {
  const hostd = fakeHostd({ delayMs: 10 });
  hostd.state.fail.add("hd-vm-2");
  await withServer(
    async ({ db, tool, api }) => {
      addCluster(db, "cls-f");
      addHost(db, { id: "f-src", cluster: "cls-f", driver: "hostd", address: "10.0.9.21" });
      addHost(db, { id: "f-t1", cluster: "cls-f", driver: "hostd", address: "10.0.9.22" });
      for (let i = 1; i <= 3; i++) addVm(db, { id: `hd-vm-${i}`, host: "f-src" });

      const res = await tool("opensphere_evacuate_host", { host_id: "f-src", max_concurrent: 3 });
      assert.equal(res.isError, true, "MCP reports the failed evacuation as an error");
      assert.match(JSON.stringify(res.content), /hd-vm-2/);
      const plan = one(db, "SELECT * FROM evacuation_plans WHERE source_id = 'f-src'");
      assert.equal(plan.status, "failed");
      assert.match(String(plan.error), /1 of 3 moves failed/);
      assert.match(String(plan.error), /maintenance/);
      assert.equal(Number(one(db, "SELECT maintenance_mode FROM hosts WHERE id='f-src'").maintenance_mode), 1, "host stays in maintenance");
      const failed = db.prepare("SELECT * FROM evacuation_steps WHERE plan_id = ? AND status = 'failed'").all(plan.id) as Json[];
      assert.deepEqual(failed.map((s) => s.vm_id), ["hd-vm-2"]);
      assert.match(String(failed[0]!.error), /target refused/);
      assert.equal(one(db, "SELECT host_id FROM vms WHERE id='hd-vm-2'").host_id, "f-src", "the failed VM did not move");

      const view = await api("GET", `/api/v1/evacuations/${plan.id}`);
      assert.equal(view.status, 200);
      assert.equal(view.json.counts.failed, 1);
      assert.equal(view.json.resumable, true);

      // Fix the cause, then resume: only the failed step runs again.
      hostd.state.fail.clear();
      const before = hostd.state.calls.length;
      const resumed = await tool("opensphere_evacuate_host", { host_id: "f-src", plan_id: plan.id });
      assert.notEqual(resumed.isError, true, JSON.stringify(resumed));
      assert.equal(resumed.structuredContent.plan.status, "completed");
      assert.equal(hostd.state.calls.length - before, 1);
      assert.equal(hostd.state.calls.at(-1)!.vm, "hd-vm-2");
      assert.equal(Number(one(db, "SELECT COUNT(*) AS n FROM vms WHERE host_id='f-src'").n), 0);
    },
    { fetchFn: hostd.fetchFn },
  );
});

test("evacuate_host: a plan interrupted by a restart is reported as failed and resumes without re-moving finished VMs", async () => {
  await withServer(async ({ db, api }) => {
    addCluster(db, "cls-r");
    addHost(db, { id: "r-src", cluster: "cls-r", driver: "simulator" });
    addHost(db, { id: "r-t1", cluster: "cls-r", driver: "simulator" });
    addVm(db, { id: "r-moved", host: "r-t1" }); // already moved before the restart, step still says running
    addVm(db, { id: "r-left", host: "r-src" });
    const now = new Date().toISOString();
    db.prepare("UPDATE hosts SET maintenance_mode = 1 WHERE id = 'r-src'").run();
    db.prepare("INSERT INTO evacuation_plans (id, source_kind, source_id, target_kind, max_concurrent, status, created_by, created_at, started_at) VALUES ('evac-old', 'host', 'r-src', 'auto', 1, 'running', 'admin', ?, ?)").run(now, now);
    db.prepare("INSERT INTO evacuation_steps (id, plan_id, seq, vm_id, from_ref, to_ref, method, status, started_at) VALUES ('st-1', 'evac-old', 1, 'r-moved', 'r-src', 'r-t1', 'live_migrate', 'running', ?)").run(now);
    db.prepare("INSERT INTO evacuation_steps (id, plan_id, seq, vm_id, from_ref, to_ref, method, status) VALUES ('st-2', 'evac-old', 2, 'r-left', 'r-src', 'r-t1', 'live_migrate', 'pending')").run();

    const view = await api("GET", "/api/v1/evacuations/evac-old");
    assert.equal(view.json.status, "failed");
    assert.match(String(view.json.error), /interrupted/);
    assert.equal(view.json.resumable, true);

    const resumed = await api("POST", "/api/v1/evacuations/evac-old/resume", {});
    assert.equal(resumed.status, 202, JSON.stringify(resumed.json));
    await waitFor(async () => (await api("GET", "/api/v1/evacuations/evac-old")).json.status === "completed");
    const steps = db.prepare("SELECT * FROM evacuation_steps WHERE plan_id = 'evac-old' ORDER BY seq").all() as Json[];
    assert.equal(steps[0]!.status, "done");
    assert.equal(steps[0]!.task_id, null, "the already-moved VM was not migrated again");
    assert.equal(steps[1]!.status, "done");
    assert.equal(one(db, "SELECT host_id FROM vms WHERE id='r-left'").host_id, "r-t1");
  });
});

test("evacuate_host: REST start returns at once with live progress, cancel stops new moves and keeps maintenance", async () => {
  const hostd = fakeHostd({ delayMs: 80 });
  await withServer(
    async ({ db, api }) => {
      addCluster(db, "cls-c");
      addHost(db, { id: "c-src", cluster: "cls-c", driver: "hostd", address: "10.0.9.31" });
      addHost(db, { id: "c-t1", cluster: "cls-c", driver: "hostd", address: "10.0.9.32" });
      for (let i = 1; i <= 4; i++) addVm(db, { id: `c-vm-${i}`, host: "c-src" });

      const preview = await api("POST", "/api/v1/evacuations/plan", { source_kind: "host", source_id: "c-src" });
      assert.equal(preview.status, 200);
      assert.equal(preview.json.valid, true);
      assert.equal(preview.json.plan.steps.length, 4);

      const started = await api("POST", "/api/v1/evacuations", { source_kind: "host", source_id: "c-src", max_concurrent: 1 });
      assert.equal(started.status, 202, JSON.stringify(started.json));
      const id = started.json.plan.id as string;
      assert.ok(started.json.task_id);
      assert.equal(started.json.plan.status, "running");

      const dup = await api("POST", "/api/v1/evacuations", { source_kind: "host", source_id: "c-src" });
      assert.equal(dup.status, 409, "one evacuation per source at a time");

      await waitFor(async () => (await api("GET", `/api/v1/evacuations/${id}`)).json.counts.done >= 1);
      const cancel = await api("POST", `/api/v1/evacuations/${id}/cancel`, {});
      assert.equal(cancel.status, 200);
      await waitFor(async () => (await api("GET", `/api/v1/evacuations/${id}`)).json.status === "cancelled");
      const view = (await api("GET", `/api/v1/evacuations/${id}`)).json;
      assert.ok(view.counts.skipped >= 1, "steps not started are skipped");
      assert.ok(view.counts.done >= 1 && view.counts.done < 4);
      assert.equal(Number(one(db, "SELECT maintenance_mode FROM hosts WHERE id='c-src'").maintenance_mode), 1);
      const list = await api("GET", "/api/v1/evacuations");
      assert.ok((list.json.items as Json[]).some((p) => p.id === id));
    },
    { fetchFn: hostd.fetchFn },
  );
});

test("evacuate_host: kvm-ssh passes the bandwidth cap to virsh migrate as an argument array", async () => {
  const calls: Array<{ cmd: string; args: string[] }> = [];
  const runner: CommandRunner = async (cmd, args) => {
    calls.push({ cmd, args });
    return { code: 0, stdout: "", stderr: "" };
  };
  await withServer(
    async ({ db, tool }) => {
      addCluster(db, "cls-kvm");
      addHost(db, { id: "k-src", cluster: "cls-kvm", driver: "kvm-ssh", address: "root@10.0.9.41" });
      addHost(db, { id: "k-t1", cluster: "cls-kvm", driver: "kvm-ssh", address: "root@10.0.9.42" });
      addVm(db, { id: "kvm-vm-1", host: "k-src" });
      const res = await tool("opensphere_evacuate_host", { host_id: "k-src", bandwidth_limit_mbps: 1600 });
      assert.notEqual(res.isError, true, JSON.stringify(res));
      const migrate = calls.find((c) => c.args.includes("migrate"));
      assert.ok(migrate, JSON.stringify(calls));
      const i = migrate.args.indexOf("--bandwidth");
      assert.ok(i > 0, "virsh migrate --bandwidth");
      assert.equal(migrate.args[i + 1], "200", "1600 Mbit/s = 200 MiB/s");
    },
    { runner },
  );
});

test("evacuate_host: vCenter-DRS clusters and unknown hosts are refused in the plan", async () => {
  await withServer(async ({ db, tool }) => {
    addCluster(db, "cls-vc", "fullyAutomated");
    addHost(db, { id: "vc-1", cluster: "cls-vc", driver: "esxi-bridge" });
    addHost(db, { id: "vc-2", cluster: "cls-vc", driver: "esxi-bridge" });
    addVm(db, { id: "vc-vm", host: "vc-1" });
    const env = (await tool("opensphere_evacuate_host", { host_id: "vc-1", dry_run: true })).structuredContent as Json;
    assert.equal(env.valid, false);
    assert.match(env.errors.join(" "), /DRS/);

    const missing = (await tool("opensphere_evacuate_host", { host_id: "nope", dry_run: true })).structuredContent as Json;
    assert.equal(missing.valid, false);
  });
});

test("host_maintenance dry_run on a non-ESXi host previews the evacuation plan", async () => {
  await withServer(async ({ tool }) => {
    const env = (await tool("opensphere_host_maintenance", { host_id: "host-01", enabled: true, dry_run: true })).structuredContent as Json;
    assert.equal(env.valid, true, JSON.stringify(env));
    const evac = env.plan.evacuation as Json;
    assert.ok(evac, "evacuation preview attached");
    assert.ok((evac.steps as Json[]).some((s) => s.vm_id === "vm-102" && s.to_ref === "host-02"));
    assert.match(env.warnings.join(" "), /opensphere_evacuate_host/);
    // The seeded anti-affinity rule keeps vm-101 and vm-102 apart, and host-02 is the only other host in the cluster.
    assert.match(env.warnings.join(" "), /Evacuation: No host can take ubuntu-app-01 .*anti-affinity/);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Evacuate datastore
// ---------------------------------------------------------------------------------------------------------------

test("evacuate_datastore: dry_run checks capacity and lists EFI NVRAM with the disks; execution drains every VM", async () => {
  await withServer(async ({ db, tool }) => {
    db.prepare("UPDATE vms SET boot_firmware = 'efi' WHERE id = 'vm-102'").run();
    db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES ('ds-tiny', 'dc-01', 'tiny', 'NFS', 100, 50, '/vmfs/volumes/tiny')").run();
    const onSource = (db.prepare("SELECT id FROM vms WHERE datastore_id = 'ds-nvme-01'").all() as Json[]).map((r) => r.id).sort();
    assert.ok(onSource.length >= 3);

    const tooSmall = (await tool("opensphere_evacuate_datastore", { datastore_id: "ds-nvme-01", target_datastore_id: "ds-tiny", dry_run: true })).structuredContent as Json;
    assert.equal(tooSmall.valid, false);
    assert.match(tooSmall.errors.join(" "), /free/);

    const env = (await tool("opensphere_evacuate_datastore", { datastore_id: "ds-nvme-01", target_datastore_id: "ds-nfs-01", dry_run: true })).structuredContent as Json;
    assert.equal(env.valid, true, JSON.stringify(env));
    const steps = env.plan.steps as Json[];
    assert.deepEqual(steps.map((s) => s.vm_id).sort(), onSource);
    for (const s of steps) assert.equal(s.method, "storage_migrate");
    assert.deepEqual(steps.find((s) => s.vm_id === "vm-102")!.includes, ["disk", "efi_nvram"]);
    assert.ok(env.plan.capacity.required_gb > 0 && env.plan.capacity.free_gb === 11840);
    assert.equal(Number(one(db, "SELECT COUNT(*) AS n FROM vms WHERE datastore_id = 'ds-nvme-01'").n), onSource.length, "dry_run moved nothing");

    const res = await tool("opensphere_evacuate_datastore", { datastore_id: "ds-nvme-01", target_datastore_id: "ds-nfs-01", max_concurrent: 2 });
    assert.notEqual(res.isError, true, JSON.stringify(res));
    assert.equal(res.structuredContent.plan.status, "completed");
    assert.equal(Number(one(db, "SELECT COUNT(*) AS n FROM vms WHERE datastore_id = 'ds-nvme-01'").n), 0);

    const auto = (await tool("opensphere_evacuate_datastore", { datastore_id: "ds-nfs-01", dry_run: true })).structuredContent as Json;
    assert.equal(auto.valid, true, JSON.stringify(auto));
    assert.ok((auto.plan.steps as Json[]).every((s) => s.to_ref && s.to_ref !== "ds-nfs-01"));
  });
});

test("evacuate_datastore: hostd VMs move through the hostd NBD storage-copy migration to the target datastore's host", async () => {
  const hostd = fakeHostd({ delayMs: 5 });
  await withServer(
    async ({ db, tool }) => {
      addCluster(db, "cls-ds");
      addHost(db, { id: "ds-h1", cluster: "cls-ds", driver: "hostd", address: "10.0.9.51" });
      addHost(db, { id: "ds-h2", cluster: "cls-ds", driver: "hostd", address: "10.0.9.52" });
      db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id) VALUES ('ds-h1-local', 'dc-01', 'h1-local', 'local', 500, 300, '/var/lib/opensphere/disks', 'ds-h1')").run();
      db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id) VALUES ('ds-h2-local', 'dc-01', 'h2-local', 'local', 500, 400, '/var/lib/opensphere/disks2', 'ds-h2')").run();
      addVm(db, { id: "hdd-1", host: "ds-h1", ds: "ds-h1-local", firmware: "efi" });
      addVm(db, { id: "hdd-2", host: "ds-h1", ds: "ds-h1-local", power: "poweredOff" });

      const env = (await tool("opensphere_evacuate_datastore", { datastore_id: "ds-h1-local", target_datastore_id: "ds-h2-local", dry_run: true })).structuredContent as Json;
      assert.equal(env.valid, false, "a powered-off hostd VM has no storage migration path");
      assert.match(env.errors.join(" "), /hdd-2/);

      db.prepare("UPDATE vms SET power_state = 'poweredOn' WHERE id = 'hdd-2'").run();
      const res = await tool("opensphere_evacuate_datastore", { datastore_id: "ds-h1-local", target_datastore_id: "ds-h2-local", bandwidth_limit_mbps: 500 });
      assert.notEqual(res.isError, true, JSON.stringify(res));
      assert.equal(hostd.state.calls.length, 2);
      for (const c of hostd.state.calls) {
        assert.equal(c.body.storage, "copy", "disk is mirrored over NBD");
        assert.equal(c.body.max_bandwidth_mbps, 500);
        assert.match(String(c.body.target_url), /10\.0\.9\.52/);
      }
      for (const id of ["hdd-1", "hdd-2"]) {
        const vm = one(db, "SELECT host_id, datastore_id FROM vms WHERE id = ?", id);
        assert.deepEqual({ ...vm }, { host_id: "ds-h2", datastore_id: "ds-h2-local" });
      }
    },
    { fetchFn: hostd.fetchFn },
  );
});
