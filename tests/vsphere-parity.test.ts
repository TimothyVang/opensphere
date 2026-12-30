import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import { buildUstarTarArchive, parseUstarTarArchive } from "../apps/server/src/virtualization/engine.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry, type HypervisorHost } from "../apps/server/src/drivers/index.js";

type Json = Record<string, any>;
const HOST = { id: "h", name: "lab-vcenter", address: "vcenter.example.test", driver: "esxi-bridge" } as HypervisorHost;
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const soapOk = (inner: string, cookie?: string) =>
  new Response(`<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`, {
    status: 200,
    headers: { "content-type": "text/xml", ...(cookie ? { "set-cookie": cookie } : {}) },
  });

/** vCenter subset for the parity features. `fail` makes chosen REST paths answer with an error. */
function fakeVcenter(opts: { fail?: RegExp; isoExists?: boolean } = {}) {
  const calls: string[] = [];
  const soapOps: string[] = [];
  const vms = new Map<string, Json>([["vm-1", { vm: "vm-1", name: "web-01", power_state: "POWERED_OFF", cpu_count: 1, memory_size_MiB: 512 }]]);
  let nextId = 50;
  const fetchFn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname;
    calls.push(`${method} ${path}${url.searchParams.get("action") === "clone" ? "?action=clone" : ""}`);
    if (opts.fail?.test(`${method} ${path}`)) return json(500, { error_type: "INTERNAL_SERVER_ERROR", messages: [{ default_message: "refused by fake vCenter" }] });
    if (path === "/sdk") {
      const body = String(init?.body ?? "");
      const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "?";
      soapOps.push(op);
      if (op === "RetrieveServiceContent") return soapOk(`<R><returnval><sessionManager type="SessionManager">SessionManager</sessionManager></returnval></R>`);
      if (op === "Login") return soapOk("<LoginResponse/>", 'vmware_soap_session="c"; Path=/');
      if (op === "Logout") return soapOk("<LogoutResponse/>");
      if (op === "Rename_Task") {
        const id = /<vim25:_this type="VirtualMachine">([^<]+)</.exec(body)![1];
        vms.get(id)!.name = /<vim25:newName>([^<]+)</.exec(body)![1];
        return soapOk(`<R><returnval type="Task">task-1</returnval></R>`);
      }
      if (op === "ReconfigVM_Task") return soapOk(`<R><returnval type="Task">task-2</returnval></R>`);
      if (op === "RetrievePropertiesEx") {
        if (body.includes("<vim25:type>Task</vim25:type>")) return soapOk(`<R><returnval><propSet><name>info.state</name><val xsi:type="TaskInfoState">success</val></propSet></returnval></R>`);
        const objs = [...body.matchAll(/<vim25:obj type="VirtualMachine">([^<]+)</g)].map((m) => m[1]);
        const objects = objs
          .map(
            (id) =>
              `<objects><obj type="VirtualMachine">${id}</obj><propSet><name>summary.config.memorySizeMB</name><val xsi:type="xsd:int">2048</val></propSet><propSet><name>summary.quickStats.guestMemoryUsage</name><val xsi:type="xsd:int">512</val></propSet><propSet><name>summary.quickStats.overallCpuUsage</name><val xsi:type="xsd:int">300</val></propSet><propSet><name>summary.runtime.maxCpuUsage</name><val xsi:type="xsd:int">6000</val></propSet></objects>`,
          )
          .join("");
        return soapOk(`<RetrievePropertiesExResponse><returnval>${objects}</returnval></RetrievePropertiesExResponse>`);
      }
      return new Response(`<faultstring>unknown ${op}</faultstring>`, { status: 500 });
    }
    if (path.startsWith("/folder/")) return new Response(null, { status: opts.isoExists ? 200 : 404 });
    if (path === "/api/session" && method === "POST") return json(201, "sid");
    if (path === "/api/session" && method === "DELETE") return new Response(null, { status: 204 });
    if (path === "/api/vcenter/datacenter") return json(200, [{ datacenter: "datacenter-1", name: "ha-datacenter" }]);
    if (path === "/api/vcenter/network") return json(200, [{ network: "network-12", name: "VM Network", type: "STANDARD_PORTGROUP" }]);
    if (path === "/api/vcenter/folder") return json(200, [{ folder: "group-v4", name: "vm" }]);
    if (path === "/api/vcenter/resource-pool") return json(200, [{ resource_pool: "resgroup-1", name: "Resources" }]);
    if (path === "/api/vcenter/datastore") return json(200, [{ datastore: "datastore-13", name: "datastore2", free_space: 8e13 }]);
    if (path === "/api/vcenter/vm" && method === "GET") return json(200, [...vms.values()]);
    if (path === "/api/vcenter/vm" && method === "POST") {
      const spec = JSON.parse(String(init?.body));
      (fetchFn as any).lastCreate = spec;
      const id = `vm-${nextId++}`;
      vms.set(id, { vm: id, name: spec.name, power_state: "POWERED_OFF", cpu_count: spec.cpu.count, memory_size_MiB: spec.memory.size_MiB });
      return json(201, id);
    }
    if (path === "/api/vcenter/vm" && url.searchParams.get("action") === "clone") return json(200, `vm-${nextId++}`);
    const hw = /^\/api\/vcenter\/vm\/(vm-\d+)\/hardware\/(cpu|memory|disk|cdrom|adapter\/sata)(?:\/(\d+))?(\/connect)?$/.exec(path);
    if (hw) {
      if (hw[2] === "cdrom" && method === "GET") return json(200, [{ cdrom: "16000" }]);
      if (hw[2] === "adapter/sata" && method === "GET") return json(200, [{ adapter: "15000" }]);
      return new Response(null, { status: 204 });
    }
    if (/^\/api\/vcenter\/vm\/vm-\d+\/guest\/power$/.test(path)) return json(503, { error_type: "SERVICE_UNAVAILABLE", messages: [{ default_message: "VMware Tools are not running in the guest" }] });
    if (/^\/api\/vcenter\/vm\/vm-\d+\/power$/.test(path)) return new Response(null, { status: 204 });
    if (/^\/api\/vcenter\/vm\/vm-\d+$/.test(path)) return json(200, { guest_OS: "OTHER_LINUX_64", disks: {}, nics: {} });
    return json(404, { error_type: "NOT_FOUND" });
  };
  return { fetchFn, calls, soapOps, vms };
}

test("vCenter reconfigure: rename/notes over SOAP, CPU/memory/disk/CD over REST, missing ISO refused before any change", async () => {
  const vc = fakeVcenter({ isoExists: false });
  const d = new EsxiBridgeAdapter(undefined, vc.fetchFn as never);
  const vm = { id: "x", external_id: "vm-1", name: "web-01" } as never;
  const r = await d.reconfigureVm(HOST, vm, { name: "web-01b", notes: "hello", vcpus: 2, memory_mb: 1024, add_disk_gb: 5 });
  assert.equal(r.ok, true, r.detail);
  assert.deepEqual(vc.soapOps.filter((o) => o === "Rename_Task" || o === "ReconfigVM_Task"), ["Rename_Task", "ReconfigVM_Task"]);
  assert.equal(vc.vms.get("vm-1")!.name, "web-01b");
  for (const c of ["PATCH /api/vcenter/vm/vm-1/hardware/cpu", "PATCH /api/vcenter/vm/vm-1/hardware/memory", "POST /api/vcenter/vm/vm-1/hardware/disk"]) assert.ok(vc.calls.includes(c), c);

  const before = vc.calls.length;
  const missing = await d.reconfigureVm(HOST, vm, { cdrom_iso: "[datastore2] isos/none.iso" });
  assert.equal(missing.ok, false);
  assert.match(missing.detail, /ISO not found/);
  assert.ok(!vc.calls.slice(before).some((c) => c.startsWith("PATCH /api/vcenter/vm/vm-1/hardware/cdrom")), "no CD change attempted");

  const vc2 = fakeVcenter({ isoExists: true });
  const d2 = new EsxiBridgeAdapter(undefined, vc2.fetchFn as never);
  const mounted = await d2.reconfigureVm(HOST, vm, { cdrom_iso: "[datastore2] isos/ubuntu.iso" });
  assert.equal(mounted.ok, true, mounted.detail);
  assert.ok(vc2.calls.includes("PATCH /api/vcenter/vm/vm-1/hardware/cdrom/16000"));
});

test("vCenter guest power uses VMware Tools and reports the guest's refusal; quickStats become percentages", async () => {
  const vc = fakeVcenter();
  const d = new EsxiBridgeAdapter(undefined, vc.fetchFn as never);
  const g = await d.guestPower(HOST, { id: "x", external_id: "vm-1", name: "web-01" } as never, "shutdown");
  assert.equal(g.ok, false);
  assert.match(g.detail, /VMware Tools are not running/);
  assert.ok(vc.calls.includes("POST /api/vcenter/vm/vm-1/guest/power"));
  const stats = await d.vmQuickStats(HOST);
  assert.deepEqual(stats, [{ external_id: "vm-1", cpu_usage_pct: 5, memory_usage_pct: 25 }]);
});

test("new vCenter VMs get a SATA CD/DVD drive and a VMXNET3 NIC on VM Network, like the vSphere New VM wizard", async () => {
  const vc = fakeVcenter();
  const d = new EsxiBridgeAdapter(undefined, vc.fetchFn as never);
  const r = await d.createVm(HOST, { id: "x", name: "new-01", vcpus: 1, memory_mb: 512, disk_gb: 2, power_state: "poweredOff" } as never);
  assert.equal(r.ok, true, r.detail);
  const spec = (vc.fetchFn as any).lastCreate;
  assert.deepEqual(spec.sata_adapters, [{}]);
  assert.equal(spec.cdroms[0].type, "SATA");
  assert.deepEqual(spec.nics, [{ type: "VMXNET3", backing: { type: "STANDARD_PORTGROUP", network: "network-12" }, start_connected: true }]);
});

test("refused hypervisor calls roll OpenSphere back; clone sends one driver clone, not a create plus a clone", async () => {
  const vc = fakeVcenter({ fail: /^(POST \/api\/vcenter\/vm\/vm-1\/power|PATCH \/api\/vcenter\/vm\/vm-1\/hardware\/cpu)$/ });
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn as never));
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
    const vm = ((await api("GET", "/api/v1/inventory")).vms as Json[]).find((v) => v.external_id === "vm-1")!;
    const waitIdle = async () => {
      for (let i = 0; i < 50; i++) {
        const tasks = (await api("GET", "/api/v1/tasks?limit=20")) as unknown as Json[] | Json;
        const list = Array.isArray(tasks) ? tasks : (tasks.items ?? tasks.tasks ?? []);
        if (!list.some((t: Json) => t.status === "running")) return;
        await new Promise((r) => setTimeout(r, 50));
      }
    };

    // Power on is refused: the optimistic "poweredOn" must be undone.
    const on = await api("POST", `/api/v1/vms/${vm.id}/power`, { action: "on" });
    assert.equal(on.power_state, "poweredOn", "optimistic answer");
    await waitIdle();
    assert.equal((await api("GET", `/api/v1/vms/${vm.id}`)).power_state, "poweredOff", "rolled back after vCenter refused");

    // CPU change refused: vcpus restored.
    await api("PATCH", `/api/v1/vms/${vm.id}`, { vcpus: 4 });
    await waitIdle();
    assert.equal((await api("GET", `/api/v1/vms/${vm.id}`)).vcpus, 1);

    // Clone: exactly one vCenter clone call and no blank create.
    const creates = () => vc.calls.filter((c) => c === "POST /api/vcenter/vm").length;
    const createsBefore = creates();
    await api("POST", `/api/v1/vms/${vm.id}/clone`, { name: "web-01-clone" });
    await waitIdle();
    assert.equal(creates(), createsBefore, "no blank create for a clone");
    assert.equal(vc.calls.filter((c) => c === "POST /api/vcenter/vm?action=clone").length, 1, "exactly one vCenter clone");
  } finally {
    await app.close();
  }
});

test("parseUstarTarArchive rejects negative octal size and truncated archives; backups survive rollback and VM deletion", async () => {
  const validTar = buildUstarTarArchive([{ name: "vm.ovf", content: Buffer.from("<Envelope/>", "utf8") }]);
  const negTar = Buffer.from(validTar);
  negTar.write("-0000001000\0", 124, "ascii");
  assert.throws(() => parseUstarTarArchive(negTar), /malformed octal size/);

  const truncTar = validTar.subarray(0, 512 + 11);
  assert.throws(() => parseUstarTarArchive(truncTar), /Invalid or truncated POSIX USTAR tar archive/);
  const noEofTar = validTar.subarray(0, 1024);
  assert.throws(() => parseUstarTarArchive(noEofTar), /missing end-of-archive marker|Invalid or truncated POSIX USTAR tar archive/);
  // Legacy backups table with ON DELETE CASCADE is upgraded in-place without losing rows.
  const scratchBase = path.resolve(process.cwd(), ".scratch/tmp");
  fs.mkdirSync(scratchBase, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(scratchBase, "bkp-upgrade-"));
  const tmpDbPath = path.join(tmpDir, "legacy.sqlite");
  const prevFix = process.env.OPENSPHERE_TEST_FIXTURES;
  const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_TEST_FIXTURES = "1";
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";
  try {
    new OpenSphereDB(tmpDbPath).close();
    const rawDb = new DatabaseSync(tmpDbPath);
    rawDb.exec("PRAGMA foreign_keys = OFF");
    rawDb.exec(`
      DROP TABLE backups;
      CREATE TABLE backups (
        id TEXT PRIMARY KEY,
        vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
        vm_name TEXT NOT NULL,
        policy TEXT NOT NULL DEFAULT 'on-demand',
        size_mb INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        snapshot_state TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'completed',
        created_at TEXT NOT NULL
      );
      INSERT INTO backups (id, vm_id, vm_name, policy, size_mb, sha256, snapshot_state, status, created_at)
      VALUES ('bkp-legacy', 'vm-101', 'legacy-vm', 'on-demand', 10, 'deadbeef', '{}', 'completed', '2026-01-01T00:00:00Z');
    `);
    rawDb.close();

    const upgraded = new OpenSphereDB(tmpDbPath);
    try {
      const ddlRow = upgraded.sqlite
        .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'backups'")
        .get() as { sql: string } | undefined;
      assert.ok(ddlRow && !/ON DELETE CASCADE/i.test(ddlRow.sql), "ON DELETE CASCADE removed from backups DDL");
      upgraded.sqlite.exec("DELETE FROM vms WHERE id = 'vm-101'");
      const kept = upgraded.sqlite.prepare("SELECT id FROM backups WHERE id = 'bkp-legacy'").get() as { id: string } | undefined;
      assert.equal(kept?.id, "bkp-legacy", "legacy backup row survives deleting its source VM");
    } finally {
      upgraded.close();
    }
  } finally {
    if (prevFix === undefined) delete process.env.OPENSPHERE_TEST_FIXTURES;
    else process.env.OPENSPHERE_TEST_FIXTURES = prevFix;
    if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  const vc = fakeVcenter({ fail: /^PATCH \/api\/vcenter\/vm\/vm-1\/hardware\/cpu$/ });
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn as never));
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const loginRes = (await (
      await fetch(`${base}/api/v1/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
      })
    ).json()) as Record<string, unknown>;
    const token = String(loginRes.access_token);
    const api = async (method: string, reqPath: string, body?: unknown): Promise<Record<string, unknown>> =>
      (await (
        await fetch(`${base}${reqPath}`, {
          method,
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
          body: body === undefined ? undefined : JSON.stringify(body),
        })
      ).json()) as Record<string, unknown>;

    const inv0 = await api("GET", "/api/v1/inventory");
    const clusters = inv0.clusters as Array<Record<string, unknown>>;
    const host = await api("POST", "/api/v1/hosts", {
      cluster_id: clusters[0]?.id,
      name: "lab-vcenter",
      address: "vcenter.example.test",
      driver: "esxi-bridge",
      cpu_cores: 8,
      memory_mb: 65536,
    });
    await api("POST", `/api/v1/hosts/${String(host.id)}/sync`);
    const vmsAfterSync = (await api("GET", "/api/v1/inventory")).vms as Array<Record<string, unknown>>;
    const remoteVm = vmsAfterSync.find((v) => v.external_id === "vm-1")!;
    const remoteVmId = String(remoteVm.id);

    // Attach a backup and a console ticket (FK ON DELETE CASCADE) before triggering restoreVm rollback.
    const rollbackBkp = { id: "bkp-rollback-1" };
    app.db.sqlite
      .prepare(
        "INSERT INTO backups (id, vm_id, vm_name, policy, size_mb, sha256, snapshot_state, status, created_at) VALUES (?, ?, 'web-01', 'on-demand', 64, 'aabbcc', '{}', 'completed', ?)",
      )
      .run(rollbackBkp.id, remoteVmId, new Date().toISOString());
    const ticketRes = await api("POST", `/api/v1/vms/${remoteVmId}/console-ticket`);
    assert.ok(typeof ticketRes.ticket === "string");

    await api("PATCH", `/api/v1/vms/${remoteVmId}`, { vcpus: 4 });
    await app.fleet.flushDriverOps();
    assert.equal((await api("GET", `/api/v1/vms/${remoteVmId}`)).vcpus, 1);
    const bkpsAfterRollback = (await api("GET", `/api/v1/backups?vm_id=${remoteVmId}`)).items as Array<Record<string, unknown>>;
    assert.ok(bkpsAfterRollback.some((b) => b.id === rollbackBkp.id), "backup survives restoreVm rollback");
    const ticketStillExists = app.db.sqlite.prepare("SELECT 1 FROM console_tickets WHERE ticket = ?").get(String(ticketRes.ticket));
    assert.ok(ticketStillExists, "FK child console_tickets survives in-place restoreVm UPDATE rollback");

    // Backup on a VM must also survive DELETE /api/v1/vms/:id so the deleted VM can be restored.
    const simVm = vmsAfterSync.find((v) => v.id === "vm-101")!;
    const simBkp = await api("POST", "/api/v1/backups", { vm_id: simVm.id, policy: "pre-delete" });
    await api("POST", `/api/v1/vms/${String(simVm.id)}/power`, { action: "off" });
    const delRes = await fetch(`${base}/api/v1/vms/${String(simVm.id)}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(delRes.status, 200);
    const getDeleted = await fetch(`${base}/api/v1/vms/${String(simVm.id)}`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(getDeleted.status, 404);
    const bkpsAfterDelete = (await api("GET", `/api/v1/backups?vm_id=${String(simVm.id)}`)).items as Array<Record<string, unknown>>;
    assert.ok(bkpsAfterDelete.some((b) => b.id === simBkp.id), "backup survives DELETE /api/v1/vms/:id");
  } finally {
    await app.close();
  }
});
