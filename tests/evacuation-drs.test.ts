// Live OpenDRS background loop: drs_mode handling and hysteresis/damping. Simulator hosts only (in-memory DB); the
// migrations go through FleetEngine.migrateVmAsync exactly as on live hosts, but nothing leaves the process.
import assert from "node:assert/strict";
import test from "node:test";
import type { DatabaseSync } from "node:sqlite";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import { SsoService } from "../apps/server/src/sso/oidc.js";
import { FleetEngine } from "../apps/server/src/virtualization/engine.js";
import { OpenDrsLoop, type DrsDampingConfig } from "../apps/server/src/virtualization/drs-loop.js";
import { computeLiveHostLoads } from "../apps/server/src/virtualization/scheduler.js";

type Json = Record<string, any>;

function setup(drsMode: string) {
  const db = new OpenSphereDB(":memory:");
  const sso = new SsoService(db.sqlite);
  const fleet = new FleetEngine(db.sqlite, sso);
  const s = db.sqlite;
  const now = new Date().toISOString();
  s.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES ('cls-drs', 'dc-01', 'drs', 0, ?, ?)").run(drsMode, now);
  for (const id of ["drs-h1", "drs-h2"]) {
    s.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, 'cls-drs', ?, ?, 'simulator', 'x', 16, 65536, 't', ?)").run(id, id, `10.0.7.${id.endsWith("1") ? 1 : 2}`, now);
  }
  const addVm = (id: string, host: string, vcpus: number, cpu: number) =>
    s.prepare(
      "INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, cpu_usage_pct, memory_usage_pct, created_at) VALUES (?, ?, 'ds-nvme-01', 'net-prod', ?, 'Linux', ?, 4096, 20, 'poweredOn', '00:50:56:00:00:09', ?, 10, ?)",
    ).run(id, host, id, vcpus, cpu, now);
  // One big hot VM (8 vCPU at 90% = 45% of a 16-core host) and a small one on h1; one small VM on h2.
  addVm("big", "drs-h1", 8, 90);
  addVm("small-1", "drs-h1", 2, 50);
  addVm("small-2", "drs-h2", 2, 50);
  return { db, s, sso, fleet };
}

const hostOf = (s: DatabaseSync, vm: string) => (s.prepare("SELECT host_id FROM vms WHERE id = ?").get(vm) as Json).host_id as string;

/** Telemetry noise between ticks: every VM's CPU wobbles around its base value. */
function jitter(s: DatabaseSync, tick: number) {
  const base: Record<string, number> = { big: 90, "small-1": 50, "small-2": 50 };
  for (const [id, b] of Object.entries(base)) s.prepare("UPDATE vms SET cpu_usage_pct = ? WHERE id = ?").run(Math.max(1, Math.min(99, b + (tick % 2 === 0 ? 6 : -6))), id);
}

async function runTicks(loop: OpenDrsLoop, s: DatabaseSync, ticks: number, clock: { t: number }) {
  const path: string[] = [hostOf(s, "big")];
  for (let i = 0; i < ticks; i++) {
    jitter(s, i);
    clock.t += 60_000;
    await loop.tick();
    const h = hostOf(s, "big");
    if (h !== path.at(-1)) path.push(h);
  }
  return path;
}

test("live host loads come from VM cpu/memory usage, not allocations", () => {
  const { s, fleet } = setup("manual");
  const loads = computeLiveHostLoads(s, ["drs-h1", "drs-h2"], (id) => fleet.telemetrySourceForHost(id));
  const h1 = loads.find((l) => l.host_id === "drs-h1")!;
  assert.equal(h1.basis, "live");
  assert.equal(h1.cpu_pct, Number((((8 * 0.9 + 2 * 0.5) / 16) * 100).toFixed(2)));
  assert.equal(h1.allocated_vcpus, 10);
});

test("OpenDRS ping-pong regression: damped loop settles; the same scenario without damping thrashes", async () => {
  // Without damping (legacy behaviour: any imbalance -> move, no cooldown, no improvement check) the hot VM bounces.
  {
    const { s, sso, fleet } = setup("fullyAutomated");
    const clock = { t: Date.now() };
    const naive: Partial<DrsDampingConfig> = { min_imbalance_pct: 2.5, min_improvement_pct: 0, require_improvement: false, vm_cooldown_sec: 0, stable_ticks: 1, smoothing_alpha: 1, max_moves_per_interval: 1 };
    const loop = new OpenDrsLoop({ db: s, fleet, sso }, naive, () => clock.t);
    const path = await runTicks(loop, s, 12, clock);
    assert.ok(path.length >= 4, `undamped DRS ping-pongs the hot VM: ${path.join(" -> ")}`);
  }
  // With the default damping the cluster converges: at most one move per VM, the hot VM never returns, moves stop.
  {
    const { s, sso, fleet } = setup("fullyAutomated");
    const clock = { t: Date.now() };
    const loop = new OpenDrsLoop({ db: s, fleet, sso }, {}, () => clock.t);
    const path = await runTicks(loop, s, 40, clock);
    assert.equal(path.length, 1, `hot VM stays put: ${path.join(" -> ")}`);
    const moves = loop.status().history.filter((h) => h.applied);
    const perVm = new Map<string, number>();
    for (const m of moves) perVm.set(m.vm_id, (perVm.get(m.vm_id) ?? 0) + 1);
    for (const [vm, n] of perVm) assert.equal(n, 1, `${vm} moved ${n} times`);
    assert.ok(moves.length >= 1, "a move that really reduces the spread still happens");
    assert.equal(moves[0]!.vm_id, "small-1");
    const last10 = loop.status().history.filter((h) => h.applied && h.at > clock.t - 10 * 60_000);
    assert.equal(last10.length, 0, "no moves in the last ten ticks: settled");
  }
});

test("OpenDRS honours drs_mode: manual recommends only, fullyAutomated applies, damping waits for a stable imbalance", async () => {
  const manual = setup("manual");
  const clock = { t: Date.now() };
  const loop = new OpenDrsLoop({ db: manual.s, fleet: manual.fleet, sso: manual.sso }, {}, () => clock.t);
  const r1 = await loop.tick();
  const c1 = r1.clusters.find((c) => c.cluster_id === "cls-drs")!;
  assert.equal(c1.mode, "manual");
  assert.equal(c1.recommendations.length, 0, "first imbalanced tick only starts the stability streak");
  assert.match(String(c1.note), /stable/);
  clock.t += 60_000;
  const r2 = await loop.tick();
  const c2 = r2.clusters.find((c) => c.cluster_id === "cls-drs")!;
  assert.equal(c2.recommendations.length, 1);
  assert.equal(c2.recommendations[0]!.applied, false);
  assert.equal(hostOf(manual.s, "small-1"), "drs-h1", "manual mode never moves VMs");

  const auto = setup("fullyAutomated");
  const loop2 = new OpenDrsLoop({ db: auto.s, fleet: auto.fleet, sso: auto.sso }, { stable_ticks: 1 }, () => clock.t);
  const r = await loop2.tick();
  const c = r.clusters.find((x) => x.cluster_id === "cls-drs")!;
  assert.equal(c.recommendations[0]!.applied, true);
  assert.equal(hostOf(auto.s, "small-1"), "drs-h2");
  const task = auto.s.prepare("SELECT actor, status FROM tasks WHERE action = 'vm.migrate' AND target_id = 'small-1'").get() as Json;
  assert.equal(task.actor, "opendrs:auto");
  assert.equal(task.status, "success");
});

test("OpenDRS: per-VM cooldown also covers moves made by others, and hosts under evacuation are left alone", async () => {
  const { s, sso, fleet } = setup("fullyAutomated");
  const clock = { t: Date.now() };
  // small-1 was just migrated by an operator: DRS must not bounce it straight away.
  await fleet.migrateVmAsync("small-1", "drs-h2", "admin");
  await fleet.migrateVmAsync("small-1", "drs-h1", "admin");
  const loop = new OpenDrsLoop({ db: s, fleet, sso }, { stable_ticks: 1 }, () => clock.t);
  const r = await loop.tick();
  const c = r.clusters.find((x) => x.cluster_id === "cls-drs")!;
  assert.ok(!c.recommendations.some((x) => x.vm_id === "small-1"), "cooldown applies to the operator's move");

  // A running evacuation owns its source host.
  s.prepare("INSERT INTO evacuation_plans (id, source_kind, source_id, target_kind, max_concurrent, status, created_by, created_at) VALUES ('ev-x', 'host', 'drs-h1', 'auto', 1, 'running', 'admin', ?)").run(new Date().toISOString());
  clock.t += 3600_000;
  const r2 = await loop.tick();
  const c2 = r2.clusters.find((x) => x.cluster_id === "cls-drs")!;
  assert.equal(c2.recommendations.length, 0);
  assert.match(String(c2.note), /evacuat/);
});

test("OpenDRS never migrates a VM another mover holds, and re-checks hosts right before each move", async () => {
  const { claimVmMove } = await import("../apps/server/src/virtualization/vm-move-claims.js");
  // A VM claimed by an in-flight evacuation step is left alone.
  {
    const { s, sso, fleet } = setup("fullyAutomated");
    const clock = { t: Date.now() };
    const release = claimVmMove(s, "small-1", "evacuation evac-test")!;
    const loop = new OpenDrsLoop({ db: s, fleet, sso }, { stable_ticks: 1 }, () => clock.t);
    const c = (await loop.tick()).clusters.find((x) => x.cluster_id === "cls-drs")!;
    const rec = c.recommendations.find((r) => r.vm_id === "small-1");
    assert.ok(rec, "the move is still recommended");
    assert.equal(rec!.applied, false);
    assert.match(String(rec!.error), /being moved by evacuation evac-test/);
    assert.equal(hostOf(s, "small-1"), "drs-h1");
    release();
  }
  // The source host entered maintenance (an evacuation started) after the recommendation was computed.
  {
    const { s, sso, fleet } = setup("fullyAutomated");
    const clock = { t: Date.now() };
    const loop = new OpenDrsLoop({ db: s, fleet, sso }, { stable_ticks: 1 }, () => clock.t);
    const orig = fleet.migrateVmAsync.bind(fleet);
    let calls = 0;
    (fleet as unknown as { migrateVmAsync: typeof orig }).migrateVmAsync = async (...a: Parameters<typeof orig>) => {
      calls++;
      return orig(...a);
    };
    // Flip maintenance between planning and applying (an evacuation puts its host in maintenance first).
    const origPrepare = s.prepare.bind(s);
    let flipped = false;
    (s as unknown as { prepare: typeof origPrepare }).prepare = (sql: string) => {
      if (!flipped && sql.startsWith("SELECT host_id FROM vms WHERE id = ?")) {
        flipped = true;
        origPrepare("UPDATE hosts SET maintenance_mode = 1 WHERE id = 'drs-h1'").run();
      }
      return origPrepare(sql);
    };
    const c = (await loop.tick()).clusters.find((x) => x.cluster_id === "cls-drs")!;
    (s as unknown as { prepare: typeof origPrepare }).prepare = origPrepare;
    assert.ok(c.recommendations.length >= 1);
    assert.ok(c.recommendations.every((r) => !r.applied), JSON.stringify(c.recommendations));
    assert.match(String(c.recommendations[0]!.error), /no longer available/);
    assert.equal(calls, 0, "no migration was started");
  }
});

test("OpenDRS stops applying a pass after a failed move (later moves assumed it happened)", async () => {
  const { s, sso, fleet } = setup("fullyAutomated");
  const clock = { t: Date.now() };
  const loop = new OpenDrsLoop({ db: s, fleet, sso }, { stable_ticks: 1, require_improvement: false, min_imbalance_pct: 1, max_moves_per_interval: 2, vm_cooldown_sec: 0 }, () => clock.t);
  let calls = 0;
  (fleet as unknown as { migrateVmAsync: (vmId: string) => Promise<never> }).migrateVmAsync = async (vmId: string) => {
    // Seeded fixture clusters tick too; count only this cluster's VMs.
    if (["big", "small-1", "small-2"].includes(vmId)) calls++;
    throw new Error("target refused the migration");
  };
  const c = (await loop.tick()).clusters.find((x) => x.cluster_id === "cls-drs")!;
  assert.equal(c.recommendations.length, 2, JSON.stringify(c.recommendations));
  assert.equal(calls, 1, "the second move is not attempted");
  assert.match(String(c.recommendations[1]!.error), /earlier move/);
});

test("evacuation step waits for an in-flight move of the same VM instead of migrating it twice", async () => {
  const { claimVmMove } = await import("../apps/server/src/virtualization/vm-move-claims.js");
  const { startEvacuation } = await import("../apps/server/src/virtualization/evacuation.js");
  const { createOpenSphereApp } = await import("../apps/server/src/index.js");
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const s = app.db.sqlite;
    const now = new Date().toISOString();
    s.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES ('cls-ev', 'dc-01', 'ev', 0, 'manual', ?)").run(now);
    for (const id of ["ev-h1", "ev-h2", "ev-h3"]) {
      s.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, 'cls-ev', ?, ?, 'simulator', 'x', 16, 65536, 't', ?)").run(id, id, `10.0.6.${id.at(-1)}`, now);
    }
    s.prepare(
      "INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, cpu_usage_pct, memory_usage_pct, created_at) VALUES ('ev-vm', 'ev-h1', 'ds-nvme-01', 'net-prod', 'ev-vm', 'Linux', 2, 4096, 20, 'poweredOn', '00:50:56:00:00:0a', 10, 10, ?)",
    ).run(now);
    const { buildParityServerContext } = await import("../apps/server/src/virtualization/parity-context.js");
    const { HypervisorDriverRegistry } = await import("../apps/server/src/drivers/index.js");
    const ctx = buildParityServerContext({ db: s, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: new HypervisorDriverRegistry() });
    // Another mover (OpenDRS) is moving ev-vm to ev-h3 right now.
    const release = claimVmMove(s, "ev-vm", "opendrs")!;
    const fleet = app.fleet;
    const started = startEvacuation(ctx, { source_kind: "host", source_id: "ev-h1", target_kind: "auto" }, "admin");
    await new Promise((r) => setTimeout(r, 50));
    const step = s.prepare("SELECT status, task_id FROM evacuation_steps WHERE plan_id = ?").get(started.plan.id) as Json;
    assert.equal(step.task_id, null, "no migration task while the other move is in flight");
    // The other move lands the VM on ev-h3, then releases its claim.
    await fleet.migrateVmAsync("ev-vm", "ev-h3", "opendrs:auto");
    release();
    await fleet.waitForTask(started.task_id);
    const after = s.prepare("SELECT status, task_id FROM evacuation_steps WHERE plan_id = ?").get(started.plan.id) as Json;
    assert.equal(after.status, "done");
    assert.equal(after.task_id, null, "VM was already off the source: not migrated a second time");
    assert.equal(hostOf(s, "ev-vm"), "ev-h3");
  } finally {
    await app.close();
  }
});
