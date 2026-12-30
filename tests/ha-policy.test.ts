/**
 * HA policy: restart priority, admission control (host failures to tolerate) and re-protection after a
 * failover, exercised on the real HaAgent with a temporary shared datastore and fake peers.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { HaAgent, haPriorityOf, normalizeHaConfig, type HaHooks } from "../apps/hostd/src/ha.js";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "osha-pol-"));
const baseHooks = (): HaHooks => ({
  protectedLocalVms: () => [],
  restartVm: async () => undefined,
  powerOffVm: async () => undefined,
  localReplicas: () => [],
  releaseReplica: async () => undefined,
  canRun: async () => true,
});
const putEntry = (ds: string, e: Record<string, unknown>) => fs.writeFileSync(path.join(ds, ".opensphere-ha", "vms", `${String(e.vm_id)}.json`), JSON.stringify({ epoch: 1, updated_at: "", ...e }));

/** A peer that answers health with the given memory, until closed. */
async function fakePeer(memoryMb: number) {
  const srv = http.createServer((_q, r) => r.end(JSON.stringify({ status: "ok", memory_mb: memoryMb })));
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  return { srv, url: `http://127.0.0.1:${(srv.address() as { port: number }).port}` };
}
const until = async (cond: () => boolean, ms = 4000) => {
  for (let t = 0; t < ms && !cond(); t += 50) await new Promise((r) => setTimeout(r, 50));
};

test("ha policy: priority parsing and config defaults", () => {
  assert.equal(haPriorityOf({ ha_priority: "high" }), "high");
  assert.equal(haPriorityOf({ ha_priority: "bogus" }), "medium");
  assert.equal(haPriorityOf({}), "medium");
  assert.equal(normalizeHaConfig({}, "h1").admission_control.host_failures_to_tolerate, 0, "admission control is opt-in");
  assert.equal(normalizeHaConfig({ admission_control: { host_failures_to_tolerate: 1 } }, "h1").admission_control.host_failures_to_tolerate, 1);
});

test("ha policy: admission control refuses a protected power-on that one host failure could not absorb", async () => {
  const ds = tmp();
  const peer = await fakePeer(16_384); // peer: 16 GiB
  const cfg = normalizeHaConfig({ host_id: "a", interval_ms: 200, datastore_dir: ds, admission_control: { host_failures_to_tolerate: 1 }, peers: [{ host_id: "b", url: peer.url }] }, "a");
  const agent = new HaAgent(cfg, { ...baseHooks(), memoryCapacityMb: () => 16_384 }); // this host: 16 GiB
  agent.start();
  try {
    await until(() => agent.status().peers[0].state === "alive");
    putEntry(ds, { vm_id: "b1", owner: "b", spec: { memory_mb: 8192 } }); // b already protects 8 GiB
    // a adds 6 GiB: if b fails, 8 GiB must fit in a's 16-6=10 GiB spare; if a fails, 6 GiB in b's 8 GiB spare -> ok
    assert.equal(agent.admissionCheck("a1", 6144).ok, true);
    // a adds 10 GiB: either failure breaks (a fails: 10 GiB > b's 8 spare; b fails: 8 GiB > a's 6 spare) -> refused
    const no = agent.admissionCheck("a2", 10_240);
    assert.equal(no.ok, false);
    assert.match(String(no.reason), /if (a failed, 10240 MiB .* 8192 MiB free|b failed, 8192 MiB .* 6144 MiB free)/);
    // "disabled" VMs are never restarted, so they do not count as protected demand
    putEntry(ds, { vm_id: "b1", owner: "b", spec: { memory_mb: 8192, ha_priority: "disabled" } });
    assert.equal(agent.admissionCheck("a2", 10_240).ok, true);
  } finally {
    agent.stop();
    peer.srv.close();
    fs.rmSync(ds, { recursive: true, force: true });
  }
});

test("ha policy: after a peer dies, VMs restart by priority, disabled ones never, and replica VMs are re-protected", { skip: process.platform === "win32" && "rename-over-open-file semantics" }, async () => {
  const ds = tmp();
  const dying = await fakePeer(65_536);
  const order: string[] = [];
  const running = new Set<string>();
  const replicatedTo: string[] = [];
  const cfg = normalizeHaConfig({ host_id: "b", interval_ms: 200, failure_timeout_ms: 600, datastore_dir: ds, require_fence: false, peers: [{ host_id: "a", url: dying.url }] }, "b");
  let peerBack = false;
  const agent = new HaAgent(cfg, {
    ...baseHooks(),
    restartVm: async (spec) => {
      order.push(String(spec.id));
      running.add(String(spec.id));
    },
    isRunningLocally: (id) => running.has(id),
    replicateTo: async (id, peer) => {
      if (!peerBack) throw new Error("no live target yet");
      replicatedTo.push(`${id}->${peer.host_id}`);
      agent.claim(id, { id }, { replica_host: peer.host_id });
    },
  });
  // a owns three shared-storage VMs; vm-low is listed first on disk but must restart last
  putEntry(ds, { vm_id: "vm-low", owner: "a", spec: { id: "vm-low", ha_priority: "low" } });
  putEntry(ds, { vm_id: "vm-off", owner: "a", spec: { id: "vm-off", ha_priority: "disabled" } });
  putEntry(ds, { vm_id: "vm-high", owner: "a", spec: { id: "vm-high", ha_priority: "high" } });
  putEntry(ds, { vm_id: "vm-rep", owner: "a", replica_host: "b", spec: { id: "vm-rep", ha_priority: "medium" } });
  agent.start();
  try {
    await until(() => agent.status().peers[0].state === "alive");
    dying.srv.closeAllConnections();
    await new Promise((r) => dying.srv.close(() => r(undefined)));
    await until(() => order.length >= 3);
    assert.deepEqual(order, ["vm-high", "vm-rep", "vm-low"], "high, then medium, then low; disabled never");
    assert.ok(agent.events.some((e) => e.type === "ha.restart.disabled" && /vm-off/.test(e.detail)));
    const rep = agent.getRegistryEntry("vm-rep");
    assert.equal(rep?.owner, "b");
    assert.equal(rep?.replica_host ?? null, null, "restarted from its replica: it has no replica now");
    assert.equal(rep?.protection, "replica", "but replica protection is still wanted");

    // the failed host comes back: b re-protects vm-rep to it without being asked
    const back = http.createServer((_q, r) => r.end(JSON.stringify({ status: "ok", memory_mb: 65_536 })));
    await new Promise<void>((r) => back.listen(Number(new URL(dying.url).port), "127.0.0.1", () => r()));
    peerBack = true;
    try {
      await until(() => replicatedTo.length > 0, 40_000);
      assert.deepEqual(replicatedTo, ["vm-rep->a"]);
      assert.equal(agent.getRegistryEntry("vm-rep")?.replica_host, "a");
      assert.ok(agent.events.some((e) => e.type === "ha.reprotect.ok"));
    } finally {
      back.close();
    }
  } finally {
    agent.stop();
    fs.rmSync(ds, { recursive: true, force: true });
  }
});
