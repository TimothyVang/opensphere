import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { nativeSnapshotDeps, nativeSnapshotOp } from "../apps/hostd/src/native-snapshot.js";
import { createHostdApp, type HostVmRecord } from "../apps/hostd/src/index.js";
import { HypervisorDriverRegistry, type CommandRunner, type DriverKind, type FetchLike } from "../apps/server/src/drivers/index.js";
import { ProxmoxAdapter, ProxmoxClient } from "../apps/server/src/drivers/proxmox/index.js";
import { deleteVmSnapshotWithOptions, revertVmSnapshot } from "../apps/server/src/drivers/vcenter/snapshots.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { VcenterSoapSession } from "../apps/server/src/drivers/vcenter/types.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { planWorker, reservationKey, runWorkerStep } from "../apps/server/src/virtualization/fleet-steps.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { createVmSnapshotTreeItem, revertVmSnapshotTreeItem } from "../apps/server/src/virtualization/vcenter-snapshots.js";

const vmId = "vm-101";
const vmName = "native-fixture";
const snapshotName = "approved";
const uuid = "591f0305-3747-4be5-a521-4a0d51b46473";
const replacementUuid = "bd748dac-9325-42bc-86b1-65b6fc6cb035";
const actionArgs = { vm_ids: [vmId], snapshot_name: snapshotName };

function fixture(t: TestContext, driver: DriverKind, externalId: string, drivers = new HypervisorDriverRegistry()) {
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers });
  t.after(async () => {
    if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    await app.close();
  });
  const db = app.db.sqlite;
  const hostId = String(db.prepare("SELECT host_id FROM vms WHERE id = ?").get(vmId)?.host_id);
  db.prepare("UPDATE hosts SET driver = ?, address = ? WHERE id = ?").run(driver, "native.invalid", hostId);
  db.prepare("UPDATE vms SET name = ?, external_id = ?, power_state = 'poweredOff' WHERE id = ?").run(vmName, externalId, vmId);
  if (driver === "proxmox") {
    db.prepare("INSERT INTO proxmox_endpoints (id, name, host_id, api_url, token_id, secret_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)").run(
      "fake-endpoint", "fake-endpoint", hostId, "https://native.invalid:8006", "root@pam!fixture", "env:PVE_FIXTURE", new Date().toISOString());
  }
  const ctx = buildParityServerContext({ db, dbPath: ":memory:", sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers });
  const step = (action: "snapshot" | "restore" | "shutdown") => runWorkerStep(ctx, { action, ...actionArgs }, vmId, 0, "admin", {
    check() {},
    submit() {},
  });
  const local = () => db.prepare("SELECT id, external_id, power_state, is_current FROM snapshots WHERE vm_id = ? AND name = ?").get(vmId, snapshotName);
  return { ctx, db, hostId, step, local };
}

function kvmFake() {
  let domain = uuid;
  let timestamp = 100;
  const calls: string[][] = [];
  const runner: CommandRunner = async (_cmd, args) => {
    calls.push(args);
    const stdout = args.includes("list") ? ` Id   Name              State\n--------------------------------------\n  -   ${vmName}   shut off\n`
      : args.includes("domuuid") ? domain
      : args.includes("snapshot-dumpxml") ? `<domainsnapshot><creationTime>${timestamp}</creationTime></domainsnapshot>` : "";
    return { code: 0, stderr: "", stdout };
  };
  return { drivers: new HypervisorDriverRegistry(runner), calls, replaceDomain: () => { domain = replacementUuid; }, replaceSnapshot: () => { timestamp++; } };
}

test("libvirt snapshots persist their creation time and only revert the approved snapshot on the approved UUID", async t => {
  const fake = kvmFake();
  const { db, local, step, ctx } = fixture(t, "kvm-ssh", uuid, fake.drivers);
  await step("snapshot");
  assert.equal(local()?.external_id, "libvirt:100");
  const before = planWorker(ctx, { action: "restore", ...actionArgs }, vmId).fingerprint;
  db.prepare("UPDATE snapshots SET external_id = NULL WHERE id = ?").run(local()!.id);
  await assert.rejects(step("restore"), /approved snapshot identity is missing/i);
  db.prepare("UPDATE snapshots SET external_id = 'libvirt:99' WHERE id = ?").run(local()!.id);
  assert.notEqual(planWorker(ctx, { action: "restore", ...actionArgs }, vmId).fingerprint, before);
  db.prepare("UPDATE snapshots SET external_id = 'libvirt:100' WHERE id = ?").run(local()!.id);
  assert.match(await step("restore"), /verified/);
  assert.equal(fake.calls.filter(args => args.includes("snapshot-revert") && args.includes(uuid)).length, 1);
  fake.replaceSnapshot();
  await assert.rejects(step("restore"), /approved snapshot identity/i);
  fake.replaceDomain();
  await assert.rejects(step("restore"), /live VM identity/i);
  assert.equal(fake.calls.filter(args => args.includes("snapshot-revert")).length, 1);
});

test("libvirt sync updates a unique legacy numeric-id row in place and keeps its snapshots", async t => {
  const fake = kvmFake();
  const { db, ctx, hostId } = fixture(t, "kvm-ssh", "kvm-7", fake.drivers);
  db.prepare("INSERT INTO snapshots (id, vm_id, name, power_state, vcpus, memory_mb, created_at) VALUES ('legacy-snap', ?, 'legacy', 'poweredOff', 1, 1024, '2026-02-02')").run(vmId);
  const result = await ctx.fleet.syncHostInventory(hostId, "admin");
  assert.equal(result.imported, 0);
  assert.equal(db.prepare("SELECT external_id FROM vms WHERE id = ?").get(vmId)?.external_id, uuid);
  assert.equal(db.prepare("SELECT vm_id FROM snapshots WHERE id = 'legacy-snap'").get()?.vm_id, vmId);
});

test("Proxmox verifies its native snapshot timestamp and does not collapse unknown or transitional power into off", async t => {
  let timestamp = 200;
  let status: string | undefined = "stopped";
  // The cluster-wide list keeps the old state for a while after a guest changes.
  let listed: string | undefined = "stopped";
  let rollbacks = 0;
  const upid = "UPID:node1:01:02:03:qmsnapshot:101:root@pam:";
  const client = new ProxmoxClient({ api_url: "https://native.invalid", token_id: "root@pam!fixture", token_secret: "fixture", tls_fingerprint: null }, { live: true });
  Object.defineProperty(client, "request", { value: async (method: string, path: string) => {
    if (path.startsWith("/cluster/resources")) return [{ vmid: 101, type: "qemu", name: vmName, node: "node1", status: listed }];
    if (path.endsWith("/status/current")) return { status };
    if (path.endsWith("/status") && path.includes("/tasks/")) return { status: "stopped", exitstatus: "OK" };
    if (method === "GET" && path.endsWith("/snapshot")) return [{ name: snapshotName, snaptime: timestamp }];
    if (method === "POST" && path.endsWith("/snapshot")) return upid;
    if (method === "POST" && path.endsWith("/rollback")) { rollbacks++; status = "stopped"; return upid; }
    assert.fail(`Unexpected Proxmox call: ${method} ${path}`);
  } });
  const drivers = new HypervisorDriverRegistry();
  const adapter = new ProxmoxAdapter();
  adapter.clientFor = () => client;
  drivers.register(adapter);
  const { ctx, hostId, db, local, step } = fixture(t, "proxmox", "qemu-101.node1", drivers);
  await step("snapshot");
  assert.equal(local()?.external_id, "pve:200");
  assert.match(await step("restore"), /verified/);

  db.prepare("DELETE FROM snapshots WHERE vm_id = ?").run(vmId);
  db.prepare("UPDATE vms SET power_state = 'poweredOn' WHERE id = ?").run(vmId);
  status = "running";
  await step("snapshot");
  listed = "running";
  assert.match(await step("restore"), /live power verified/, "a running guest is stopped by the rollback, whatever the stale list says");
  assert.equal(db.prepare("SELECT power_state FROM vms WHERE id = ?").get(vmId)?.power_state, "poweredOff");

  timestamp++;
  await assert.rejects(step("restore"), /approved snapshot identity/i);
  assert.equal(rollbacks, 2);
  for (status of [undefined, "starting"]) {
    listed = status;
    assert.equal((await adapter.listHostVms(ctx.getHost(hostId)))[0]?.power_state, "unknown");
    await assert.rejects(step("shutdown"), /unknown or transitional/i);
  }
  db.prepare("UPDATE vms SET power_state = 'poweredOn' WHERE id = ?").run(vmId);
  await ctx.fleet.syncHostInventory(hostId, "admin");
  assert.equal(db.prepare("SELECT power_state FROM vms WHERE id = ?").get(vmId)?.power_state, "poweredOn");
});

test("hostd guards QCOW2 identity and verifies storage-only restore against powered off", async t => {
  let identity = '["qcow2","1","2026-01-01T00:00:00.000Z",12]';
  let power = "poweredOff";
  let diskOnly = false;
  let reverts = 0;
  const fakeFetch: FetchLike = async (url, init) => {
    const { pathname } = new URL(url);
    const method = init?.method ?? "GET";
    if (pathname === "/host/v1/vms" && method === "GET") return Response.json({ items: [{ id: vmId, name: vmName, power_state: power }] });
    if (pathname.endsWith("/snapshots") && method === "POST") return Response.json({ external_id: identity, ...(diskOnly ? { restore_power_state: "poweredOff" } : {}) });
    if (pathname.endsWith(`/snapshots/${snapshotName}`) && method === "GET") return Response.json({ external_id: identity });
    if (pathname.endsWith("/revert") && method === "POST") {
      assert.equal(JSON.parse(String(init?.body)).expected_identity, identity);
      reverts++;
      return Response.json({ external_id: identity });
    }
    assert.fail(`Unexpected hostd call: ${method} ${pathname}`);
  };
  const { db, local, step } = fixture(t, "hostd", vmId, new HypervisorDriverRegistry(undefined, fakeFetch));
  await step("snapshot");
  assert.equal(local()?.external_id, identity);
  assert.match(await step("restore"), /verified/);
  identity = '["qcow2","1","2026-01-01T00:00:00.000Z",13]';
  await assert.rejects(step("restore"), /approved snapshot identity/i);
  assert.equal(reverts, 1);
  db.prepare("DELETE FROM snapshots WHERE id = ?").run(local()!.id);
  diskOnly = true;
  identity = "zvol:12345678";
  power = "poweredOn";
  db.prepare("UPDATE vms SET power_state = 'poweredOn' WHERE id = ?").run(vmId);
  await step("snapshot");
  assert.equal(local()?.power_state, "poweredOff");
  power = "poweredOff";
  db.prepare("UPDATE vms SET power_state = 'poweredOff' WHERE id = ?").run(vmId);
  assert.match(await step("restore"), /verified/);
  assert.equal(reverts, 2);
});

test("hostd itself rejects a QCOW2 snapshot replaced between approval and submission", async t => {
  const stateDir = await mkdtemp(path.join(os.tmpdir(), "opensphere-snapshot-"));
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, stateDir, token: "fixture" });
  t.after(async () => {
    await hostd.close();
    await rm(stateDir, { recursive: true, force: true });
  });
  const port = await hostd.listen();
  const call = (route: string, body?: unknown) => fetch(`http://127.0.0.1:${port}/host/v1/vms${route}`, {
    headers: { Authorization: "Bearer fixture", "Content-Type": "application/json" },
    ...(body !== undefined ? { method: "POST", body: JSON.stringify(body) } : {}),
  });
  const vm = await call("", { id: vmId, name: vmName, disk_gb: 1 }).then(r => r.json()) as HostVmRecord;
  const image = Buffer.alloc(2048);
  image.writeUInt32BE(0x514649fb, 0);
  image.writeUInt32BE(3, 4);
  image.writeUInt32BE(16, 20);
  image.writeUInt32BE(1, 60);
  image.writeBigUInt64BE(1024n, 64);
  image.writeUInt16BE(1, 1024 + 12);
  image.writeUInt16BE(snapshotName.length, 1024 + 14);
  image.writeUInt32BE(100, 1024 + 16);
  image.writeUInt32BE(101, 1024 + 20);
  image.write("1" + snapshotName, 1024 + 40);
  await writeFile(vm.disk_path, image);
  const route = `/${vmId}/snapshots/${snapshotName}`;
  const approved = await call(route).then(r => r.json()) as { external_id: string };
  assert.deepEqual(JSON.parse(approved.external_id), ["qcow2", "1", "1970-01-01T00:01:40.000Z", 101]);
  image.writeUInt32BE(102, 1024 + 20);
  await writeFile(vm.disk_path, image);
  const refused = await call(`${route}/revert`, { expected_identity: approved.external_id });
  assert.equal(refused.status, 409);
  assert.match(await refused.text(), /approved snapshot identity/i);
});

test("hostd rejects writable multi-disk snapshots before any native storage command", async t => {
  const run = t.mock.method(nativeSnapshotDeps, "run", async () => ({ stdout: "", stderr: "" }));
  for (const disk_path of ["rbd:pool/test", "vm.qcow2"]) {
    const primary = { id: "disk0", path: disk_path, size_gb: 1 };
    const vm = { id: vmId, disk_path, disks: [primary, { ...primary, id: "data", path: "data.qcow2" }] } as HostVmRecord;
    await assert.rejects(nativeSnapshotOp(vm, "create", snapshotName, { running: false }), /other writable disks/i);
  }
  assert.equal(run.mock.callCount(), 0);
});

function fakeSoap(t: TestContext, snapshotXml: string, call: VcenterSoapSession["call"]) {
  const transport = new VcenterTransport(async () => assert.fail("SOAP fake must not use network"));
  const soap = {
    call,
    waitTask: async (taskId: string) => ({ taskId, resultXml: "<val>snapshot-replacement</val>" }),
    retrieveProps: async () => [{ type: "VirtualMachine", ref: "vm-native", props: new Map([["snapshot", snapshotXml]]),
      bool: () => false, text: () => null, num: () => null }],
  } satisfies Pick<VcenterSoapSession, "call" | "waitTask" | "retrieveProps">;
  t.mock.method(transport, "withSoap", async (_host: unknown, fn: (session: VcenterSoapSession) => Promise<unknown>) => fn(soap as unknown as VcenterSoapSession));
  return transport;
}
const vcenterXml = (name: string) => `<rootSnapshotList><snapshot>snapshot-replacement</snapshot><name>${name}</name><state>poweredOn</state></rootSnapshotList>`;

test("a missing vCenter native reference never falls back to a snapshot with that name", async t => {
  const { ctx } = fixture(t, "esxi-bridge", "vm-native");
  const { host, spec } = ctx.getVmAndHost(vmId);
  let calls = 0;
  const transport = fakeSoap(t, vcenterXml("snapshot-missing"), async () => { calls++; return "<returnval>task-1</returnval>"; });
  for (const operation of [revertVmSnapshot, deleteVmSnapshotWithOptions]) {
    const result = await operation(transport, host, spec, "snapshot-missing");
    assert.equal(result.ok, false);
    assert.match(result.detail, /reference.*not found/i);
  }
  assert.equal(calls, 0);
});

test("failed vCenter create and restore never publish an optimistic snapshot pointer or guest hardware", async t => {
  const { ctx, db } = fixture(t, "esxi-bridge", "vm-native");
  db.prepare(`INSERT INTO snapshots (id, vm_id, name, power_state, vcpus, memory_mb, is_current, created_at, external_id)
    VALUES ('old', ?, 'old', 'poweredOff', 2, 2048, 1, '2026-02-01', 'snapshot-old'),
      ('target', ?, 'approved', 'poweredOn', 1, 1024, 0, '2026-02-02', 'snapshot-replacement')`).run(vmId, vmId);
  const inventory = () => ({ snapshots: db.prepare("SELECT id, is_current FROM snapshots WHERE vm_id = ? ORDER BY id").all(vmId),
    vm: db.prepare("SELECT power_state, vcpus, memory_mb FROM vms WHERE id = ?").get(vmId) });
  const before = inventory();
  let calls = 0;
  const transport = fakeSoap(t, vcenterXml(snapshotName), async () => {
    calls++;
    assert.deepEqual(inventory(), before);
    throw new Error("task failed");
  });
  const live = { ...ctx, vcenterFor: () => transport };
  await assert.rejects(createVmSnapshotTreeItem(live, vmId, { name: "new" }, "admin"), /task failed/);
  await assert.rejects(revertVmSnapshotTreeItem(live, vmId, "target", "admin"), /task failed/);
  assert.equal(calls, 2);
  assert.deepEqual(inventory(), before);
});

test("Proxmox aliases share a reservation but unrelated or unknown guests do not", async t => {
  const { db, ctx } = fixture(t, "proxmox", "qemu-101.node1");
  const vm2 = "vm-102";
  const vm3 = "vm-103";
  const otherHost = String(db.prepare("SELECT host_id FROM vms WHERE id = ?").get(vm3)?.host_id);
  db.prepare("UPDATE hosts SET driver = 'proxmox' WHERE id = ?").run(otherHost);
  const setAlias = db.prepare("UPDATE vms SET host_id = ?, name = ?, external_id = ? WHERE id = ?");
  setAlias.run(otherHost, vmName, "qemu-101.node2", vm2);
  setAlias.run(otherHost, vmName, "qemu-102.node2", vm3);
  assert.equal(reservationKey(ctx, vmId), reservationKey(ctx, vm2));
  assert.notEqual(reservationKey(ctx, vmId), reservationKey(ctx, vm3));
  assert.equal(reservationKey(ctx, "missing"), "missing");
});
