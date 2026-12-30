// Streaming incremental backups: feature tests live here (already listed in `npm test`). Live protocols are exercised against
// in-process fakes only; never real hypervisor hosts.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import test from "node:test";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { backupStreamMcpModule, backupStreamRestHandler, backupStreamServerDeps } from "../apps/server/src/virtualization/backup-stream.js";
import { exportVmDisksViaHttpNfcStream } from "../apps/server/src/drivers/vcenter/nfc-stream.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { ustarHeader, writeOvaStreaming } from "../apps/server/src/virtualization/ova-stream.js";
import { parseUstarTarArchive } from "../apps/server/src/virtualization/engine.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry, type CommandResult } from "../apps/server/src/drivers/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { createFakeVcenter } from "./fakes/fake-vcenter.js";
import { startFakeQmp, type FakeQmpServer } from "./fakes/fake-qmp.js";
import { backupStreamDeps } from "../apps/hostd/src/backup-stream.js";

const GiB = 1024 ** 3;
const MiB = 1024 ** 2;

test("Streaming incremental backups: module is registered in the MCP catalog and REST router", () => {
  assert.ok(PARITY_MCP_MODULES.includes(backupStreamMcpModule));
  assert.ok(PARITY_REST_HANDLERS.includes(backupStreamRestHandler));
  for (const t of backupStreamMcpModule.tools) assert.equal((t.inputSchema as { additionalProperties?: unknown }).additionalProperties, false, t.name);
  const names = backupStreamMcpModule.tools.map((t) => t.name);
  assert.deepEqual(names, ["opensphere_backup_incremental", "opensphere_backup_chain_status", "opensphere_restore_backup_chain"]);
  for (const n of names) assert.ok(MCP_TOOLS.some((t) => t.name === n), `${n} in MCP_TOOLS`);
  const byName = new Map(backupStreamMcpModule.tools.map((t) => [t.name, t]));
  assert.equal(byName.get("opensphere_backup_incremental")!.mutating, true);
  assert.equal(byName.get("opensphere_backup_chain_status")!.mutating, false);
  assert.equal(byName.get("opensphere_restore_backup_chain")!.destructive, true);
  for (const t of backupStreamMcpModule.tools) {
    assert.ok(t.title && t.tags.length, t.name);
    if (t.mutating) assert.ok((t.inputSchema as { properties: Record<string, unknown> }).properties.dry_run, `${t.name} dry_run`);
  }
});

test("streaming USTAR writer matches the in-memory parser and encodes >8 GiB members in base-256", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-ova-"));
  try {
    const part = path.join(dir, "d.vmdk");
    const data = crypto.randomBytes(70_000);
    fs.writeFileSync(part, data);
    const out = path.join(dir, "x.ova");
    const w = await writeOvaStreaming(out, [
      { name: "x.ovf", content: Buffer.from("<Envelope/>") },
      { name: "x-disk1.vmdk", path: part, size: data.length },
      { name: "x.mf", content: Buffer.from("m\n") },
    ]);
    const file = fs.readFileSync(out);
    assert.equal(w.bytes, file.length);
    assert.equal(w.sha256, crypto.createHash("sha256").update(file).digest("hex"));
    const entries = parseUstarTarArchive(file);
    assert.deepEqual(entries.map((e) => e.name), ["x.ovf", "x-disk1.vmdk", "x.mf"]);
    assert.ok(entries.every((e) => e.checksumValid));
    assert.ok(entries[1]!.content.equals(data));
    const big = ustarHeader("huge.vmdk", 9 * GiB);
    assert.equal(big[124], 0x80);
    assert.equal(big.readBigUInt64BE(128), BigInt(9 * GiB));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("HttpNfcLease export streams a >2 GiB generated VMDK to a sink with backpressure, no Buffer ceiling, and lease progress", async () => {
  const total = 2 * GiB + 3 * MiB;
  const vc = createFakeVcenter({ nfcDiskBytes: total, nfcChunkBytes: MiB });
  const transport = new VcenterTransport(vc.fetchFn);
  const host = { id: "h-vc", name: "vc", address: "vcenter.lab.internal", driver: "esxi-bridge" as const };
  const vm = { id: "vm-big", external_id: "vm-201", name: "big-vm", guest_os: "linux", vcpus: 2, memory_mb: 2048, disk_gb: 3, mac_address: "00:50:56:00:00:01", power_state: "poweredOff" as const };
  const prevMax = process.env.OPENSPHERE_MAX_NFC_DISK_BYTES;
  delete process.env.OPENSPHERE_MAX_NFC_DISK_BYTES;
  let received = 0;
  let maxRss = 0;
  const rss0 = process.memoryUsage().rss;
  const sampler = setInterval(() => {
    maxRss = Math.max(maxRss, process.memoryUsage().rss);
  }, 25);
  try {
    const result = await exportVmDisksViaHttpNfcStream(transport, host, vm, () =>
      new Writable({
        highWaterMark: 4 * MiB,
        write(chunk: Buffer, _enc, cb) {
          received += chunk.length;
          setImmediate(cb); // an async sink, like a disk: forces the pipeline to respect backpressure
        },
      }),
    );
    assert.equal(received, total);
    assert.equal(result.disks.length, 1);
    assert.equal(result.disks[0]!.bytes, total);
    assert.equal(result.disks[0]!.sha256, vc.nfcSha256());
    assert.ok(result.ovf_xml.includes(`ovf:size="${total}"`), "fallback OVF carries the streamed size");
    assert.ok(vc.soapOps.includes("HttpNfcLeaseComplete"));
    assert.ok(!vc.soapOps.includes("HttpNfcLeaseAbort"));
    // progress rose monotonically from 5 toward 95 while bytes flowed
    assert.ok(vc.leaseProgress.length >= 5, `progress updates: ${vc.leaseProgress.join(",")}`);
    for (let i = 1; i < vc.leaseProgress.length; i++) assert.ok(vc.leaseProgress[i]! >= vc.leaseProgress[i - 1]!, "monotonic progress");
    assert.ok(Math.max(...vc.leaseProgress) >= 90);
    assert.deepEqual(result.lease_progress, vc.leaseProgress);
    // a buffered export would hold the whole 2 GiB; the streamed one stays far below that
    const growth = Math.max(maxRss, process.memoryUsage().rss) - rss0;
    assert.ok(growth < 768 * MiB, `RSS grew by ${Math.round(growth / MiB)} MiB`);
  } finally {
    clearInterval(sampler);
    if (prevMax !== undefined) process.env.OPENSPHERE_MAX_NFC_DISK_BYTES = prevMax;
  }
});

// ----------------------------------------------------------------------------------------------------------------
// end-to-end through a running server (REST + MCP) against fakes
// ----------------------------------------------------------------------------------------------------------------

async function startServer(registry: HypervisorDriverRegistry) {
  const { createOpenSphereApp } = await import("../apps/server/src/index.js");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-bkchain-"));
  const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";
  const app = createOpenSphereApp({ dbPath: path.join(tmpDir, "opensphere.db"), enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) });
  const token = String(((await login.json()) as Record<string, unknown>).access_token);
  const sql = app.db.sqlite;
  const now = new Date().toISOString();
  // a file database starts with one datacenter + cluster only (inventory comes from hypervisors): add a datastore + network
  sql.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES ('ds-bk', 'dc-01', 'ds-bk', 'nfs', 1000, 900, '/srv/ds-bk')").run();
  sql.prepare("INSERT INTO networks (id, datacenter_id, name, switch_name, cidr) VALUES ('net-bk', 'dc-01', 'net-bk', 'vs0', '10.0.0.0/24')").run();
  const ids = { cluster: (sql.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id, datastore: "ds-bk", network: "net-bk" };
  const addHost = (id: string, driver: string, address: string) =>
    sql.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, ?, ?, ?, 'x86', 8, 16384, 'test', ?)").run(id, ids.cluster, id, address, driver, now);
  const addVm = (id: string, hostId: string, externalId: string | null, power = "poweredOff") =>
    sql
      .prepare("INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, created_at, external_id) VALUES (?, ?, ?, ?, ?, 'linux', 2, 2048, 10, ?, '52:54:00:aa:bb:01', ?, ?)")
      .run(id, hostId, ids.datastore, ids.network, id, power, now, externalId);
  const mcp = async (name: string, args: Record<string, unknown>) => {
    const res = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    const rpc = (await res.json()) as { error?: unknown; result: { isError?: boolean; structuredContent?: Record<string, unknown>; content?: Array<{ text?: string }> } };
    assert.equal(rpc.error, undefined, JSON.stringify(rpc.error));
    return rpc.result;
  };
  const ok = async (name: string, args: Record<string, unknown>) => {
    const r = await mcp(name, args);
    assert.notEqual(r.isError, true, JSON.stringify(r.content));
    return r.structuredContent as Record<string, unknown>;
  };
  const api = async (method: string, route: string, body?: unknown) => {
    const res = await fetch(`${base}${route}`, { method, headers: { authorization: `Bearer ${token}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  const close = async () => {
    await app.close();
    if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };
  return { app, base, tmpDir, sql, addHost, addVm, mcp, ok, api, close };
}

test("vSphere CBT: full + incremental via MCP (changeTracking, QueryChangedDiskAreas changeId chain, range reads) and chain restore", async (t) => {
  const cap = 16 * MiB;
  const flat = Buffer.alloc(cap);
  crypto.randomFillSync(flat);
  const vc = createFakeVcenter({ flat });
  vc.cbt.areas.set("*", [{ start: 0, length: MiB }, { start: 4 * MiB, length: 2 * MiB }, { start: 12 * MiB, length: 512 * 1024 }]);
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));
  const s = await startServer(registry);
  t.after(s.close);
  s.addHost("vc-cbt", "esxi-bridge", "vcenter.lab.internal");
  s.addVm("vm-cbt", "vc-cbt", "vm-201");

  // dry run: auto with no chain -> full via CBT, nothing contacted
  const dry = await s.ok("opensphere_backup_incremental", { vm_id: "vm-cbt", dry_run: true });
  assert.equal(dry.valid, true, JSON.stringify(dry.errors));
  assert.equal((dry.plan as Record<string, unknown>).kind, "full");
  assert.equal((dry.plan as Record<string, unknown>).change_source, "vsphere-cbt");
  assert.equal(vc.soapOps.length, 0);
  const dryInc = await s.ok("opensphere_backup_incremental", { vm_id: "vm-cbt", mode: "incremental", dry_run: true });
  assert.equal(dryInc.valid, false);

  // full: CBT gets enabled, changeId "*" returns the allocated areas, each read with a Range GET
  vc.cbt.nextChangeId = "52 aa bb/11";
  const full = await s.ok("opensphere_backup_incremental", { vm_id: "vm-cbt", mode: "auto" });
  const fullTask = (full.driver_tasks as Array<Record<string, unknown>>)[0]!;
  assert.equal(fullTask.status, "success", String(fullTask.detail));
  const fullPoint = (fullTask.result as { point: Record<string, unknown> }).point;
  assert.equal(fullPoint.kind, "full");
  assert.equal(fullPoint.change_id, "52 aa bb/11");
  assert.equal(fullPoint.bytes, MiB + 2 * MiB + 512 * 1024);
  assert.ok(vc.soapOps.includes("ReconfigVM_Task"), "CBT enabled");
  assert.deepEqual(vc.queryChangeIds, ["*", "*"], "two pages of QueryChangedDiskAreas");
  assert.deepEqual(vc.rangeRequests, [`bytes=0-${MiB - 1}`, `bytes=${4 * MiB}-${6 * MiB - 1}`, `bytes=${12 * MiB}-${12 * MiB + 512 * 1024 - 1}`]);
  assert.ok(vc.folderUrls.every((u) => u.startsWith("/folder/cbt-vm/cbt-vm-flat.vmdk?dcPath=ha-datacenter&dsName=ds1")), vc.folderUrls[0]);
  assert.ok(vc.soapOps.includes("RemoveSnapshot_Task"));

  // guest writes; incremental asks for changes since the full's changeId
  flat.fill(0xab, 5 * MiB, 5 * MiB + 256 * 1024);
  flat.fill(0xcd, 14 * MiB, 14 * MiB + 4096);
  vc.cbt.areas.set("52 aa bb/11", [{ start: 5 * MiB, length: 256 * 1024 }, { start: 14 * MiB, length: 4096 }]);
  vc.cbt.nextChangeId = "52 aa bb/12";
  vc.soapOps.length = 0;
  vc.rangeRequests.length = 0;
  const inc = await s.ok("opensphere_backup_incremental", { vm_id: "vm-cbt" });
  const incPoint = ((inc.driver_tasks as Array<Record<string, unknown>>)[0]!.result as { point: Record<string, unknown> }).point;
  assert.equal(incPoint.kind, "incremental");
  assert.equal(incPoint.parent_id, fullPoint.id);
  assert.equal(incPoint.base_id, fullPoint.id);
  assert.equal(incPoint.change_id, "52 aa bb/12");
  assert.equal(incPoint.bytes, 256 * 1024 + 4096);
  assert.ok(!vc.soapOps.includes("ReconfigVM_Task"), "CBT already on");
  assert.deepEqual(vc.queryChangeIds.slice(-2), ["52 aa bb/11", "52 aa bb/11"]);

  const status = await s.ok("opensphere_backup_chain_status", { vm_id: "vm-cbt" });
  const chains = status.chains as Array<{ base_id: string; points: Array<{ id: string }>; total_bytes: number }>;
  assert.equal(chains.length, 1);
  assert.deepEqual(chains[0]!.points.map((p) => p.id), [fullPoint.id, incPoint.id]);
  const rest = await s.api("GET", "/api/v1/backup-chains?vm_id=vm-cbt");
  assert.equal(rest.status, 200);
  assert.equal((rest.json.chains as unknown[]).length, 1);

  // restore of the chain = full areas + incremental areas over a sparse image
  const rdry = await s.ok("opensphere_restore_backup_chain", { point_id: String(incPoint.id), dry_run: true });
  assert.equal(rdry.valid, true, JSON.stringify(rdry.errors));
  assert.equal(((rdry.plan as Record<string, unknown>).chain as unknown[]).length, 2);
  const restored = await s.ok("opensphere_restore_backup_chain", { point_id: String(incPoint.id) });
  const rTask = (restored.driver_tasks as Array<Record<string, unknown>>)[0]!;
  assert.equal(rTask.status, "success", String(rTask.detail));
  const img = fs.readFileSync(String((rTask.result as Record<string, unknown>).image_path));
  const expected = Buffer.alloc(cap);
  for (const a of [{ start: 0, length: MiB }, { start: 4 * MiB, length: 2 * MiB }, { start: 12 * MiB, length: 512 * 1024 }, { start: 5 * MiB, length: 256 * 1024 }, { start: 14 * MiB, length: 4096 }]) {
    flat.copy(expected, a.start, a.start, a.start + a.length);
  }
  assert.equal(img.length, cap);
  assert.ok(img.equals(expected), "restored image equals full + incremental");
});

test("hostd + kvm-ssh + simulator backup chains through the server: QMP bitmap chain, auto fallback after bitmap loss, restore, virsh argv", async (t) => {
  // ---- in-process hostd with a fake QMP socket and an argv recorder for qemu-img ----
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-bkhd-"));
  const bitmaps = new Map<string, { name: string; count: number; granularity: number; persistent: boolean }>();
  const qmp: FakeQmpServer = await startFakeQmp((c) => {
    const a = c.arguments ?? {};
    if (c.execute === "query-block") return { return: [{ device: "", inserted: { "node-name": "disk0", "dirty-bitmaps": [...bitmaps.values()] } }] };
    if (c.execute === "blockdev-add" || c.execute === "blockdev-del") return { return: {} };
    if (c.execute === "transaction") {
      const acts = a.actions as Array<{ type: string; data: Record<string, unknown> }>;
      for (const x of acts) if (x.type === "block-dirty-bitmap-add") bitmaps.set(String(x.data.name), { name: String(x.data.name), count: 0, granularity: 65536, persistent: true });
      const job = acts.find((x) => x.type === "blockdev-backup")!.data["job-id"];
      return { return: {}, events: [{ event: "BLOCK_JOB_COMPLETED", data: { device: job, len: 1, offset: 1 } }] };
    }
    if (c.execute === "blockdev-backup") return { return: {}, events: [{ event: "BLOCK_JOB_COMPLETED", data: { device: a["job-id"], len: 1, offset: 1 } }] };
    return undefined;
  });
  const hostdCalls: string[][] = [];
  const origRun = backupStreamDeps.run;
  const origBin = backupStreamDeps.qemuImgBin;
  backupStreamDeps.qemuImgBin = () => "qemu-img";
  backupStreamDeps.run = async (cmd, args) => {
    hostdCalls.push([cmd, ...args]);
    if (args[0] === "info") return { stdout: JSON.stringify({ "virtual-size": 10 * GiB }), stderr: "" };
    if (args[0] === "create") fs.writeFileSync(args[args.length - 2]!, Buffer.alloc(2048));
    if (args[0] === "convert") fs.writeFileSync(args[args.length - 1]!, Buffer.alloc(4096));
    return { stdout: "", stderr: "" };
  };
  const idle = spawn(process.execPath, [path.join(import.meta.dirname, "fakes", "idle-child.mjs")], { stdio: "ignore" });
  const liveDisk = path.join(stateDir, "disks", "hd-live.qcow2");
  const offDisk = path.join(stateDir, "disks", "hd-off.qcow2");
  fs.mkdirSync(path.dirname(liveDisk), { recursive: true });
  fs.writeFileSync(liveDisk, Buffer.alloc(512));
  fs.writeFileSync(offDisk, Buffer.alloc(512));
  const rec = (id: string, disk: string, over: Record<string, unknown>) => ({
    id, name: id, guest_os: "linux", vcpus: 1, memory_mb: 512, disk_gb: 10, disk_path: disk, mac_address: "52:54:00:00:00:02",
    vnc_display: 2, vnc_port: 5902, vnc_backend: "127.0.0.1:5902", qmp_socket: qmp.path, power_state: "poweredOff", pid: null,
    accel: "tcg", arch: "x86_64", created_at: new Date().toISOString(), ...over,
  });
  fs.writeFileSync(path.join(stateDir, "vms.json"), JSON.stringify([rec("hd-live", liveDisk, { pid: idle.pid, power_state: "poweredOn" }), rec("hd-off", offDisk, {})]));
  const prevTok = process.env.OPENSPHERE_HOSTD_TOKEN;
  process.env.OPENSPHERE_HOSTD_TOKEN = "t0k";
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "bk-hd", stateDir, datastores: {} });
  const hostdPort = await hostd.listen();

  // ---- kvm-ssh argv recorder (virsh) ----
  const virsh: Array<{ args: string[]; files: Record<string, string> }> = [];
  let jobPolls = 0;
  const run = async (cmd: string, args: string[]): Promise<CommandResult> => {
    const files: Record<string, string> = {};
    for (const a of args) if (a.endsWith(".xml") && fs.existsSync(a)) files[path.basename(a)] = fs.readFileSync(a, "utf8");
    virsh.push({ args: [cmd, ...args], files });
    if (args.includes("domjobinfo") && args.includes("--completed")) return { code: 0, stdout: "Job type:         Completed\nOperation:        Backup\nData processed:   3.50 GiB\n", stderr: "" };
    if (args.includes("domjobinfo")) return { code: 0, stdout: ++jobPolls % 2 ? "Job type:         Unbounded\nOperation:        Backup\n" : "Job type:         None\n", stderr: "" };
    return { code: 0, stdout: "Backup started\n", stderr: "" };
  };
  const prevDeps = { ...backupStreamServerDeps };
  backupStreamServerDeps.hostdFetch = (i, init) => fetch(i, init);
  backupStreamServerDeps.run = run;
  backupStreamServerDeps.pollMs = 10;

  const s = await startServer(new HypervisorDriverRegistry());
  t.after(async () => {
    Object.assign(backupStreamServerDeps, prevDeps);
    backupStreamDeps.run = origRun;
    backupStreamDeps.qemuImgBin = origBin;
    if (prevTok === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevTok;
    await s.close();
    await hostd.close();
    idle.kill();
    await qmp.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  });
  s.addHost("hd-1", "hostd", `http://127.0.0.1:${hostdPort}`);
  s.addVm("vm-hd-live", "hd-1", "hd-live", "poweredOn");
  s.addVm("vm-hd-off", "hd-1", "hd-off", "poweredOff");
  s.addHost("kvm-1", "kvm-ssh", "kvm1.lab.internal");
  s.addVm("vm-kvm", "kvm-1", "web01", "poweredOn");

  // hostd: auto -> full (bitmap os-cbt-<point>), auto -> incremental against that bitmap
  const full = await s.ok("opensphere_backup_incremental", { vm_id: "vm-hd-live" });
  const fullT = (full.driver_tasks as Array<Record<string, unknown>>)[0]!;
  assert.equal(fullT.status, "success", String(fullT.detail));
  const p1 = (fullT.result as { point: Record<string, unknown> }).point;
  assert.equal(p1.kind, "full");
  assert.equal(p1.change_source, "qemu-dirty-bitmap");
  assert.equal(p1.change_id, `os-cbt-${String(p1.id)}`);
  assert.equal(p1.archive_path, path.join(stateDir, "backups", "hd-live", "disk0", `${String(p1.id)}.qcow2`));
  const inc = await s.ok("opensphere_backup_incremental", { vm_id: "vm-hd-live" });
  const p2 = ((inc.driver_tasks as Array<Record<string, unknown>>)[0]!.result as { point: Record<string, unknown> }).point;
  assert.equal(p2.kind, "incremental");
  assert.equal(p2.parent_id, p1.id);
  assert.equal(p2.change_id, p1.change_id, "the bitmap keeps tracking across the chain");
  const bb = qmp.commands.filter((c) => c.execute === "blockdev-backup").pop()!;
  assert.equal(bb.arguments?.sync, "incremental");
  assert.equal(bb.arguments?.bitmap, p1.change_id);
  assert.ok(hostdCalls.some((c) => c.includes("-b") && c.includes(String(p1.archive_path))), "incremental target is backed by the full");

  // QEMU restarted: the bitmap is gone. auto falls back to a new full instead of failing.
  bitmaps.clear();
  const fb = await s.ok("opensphere_backup_incremental", { vm_id: "vm-hd-live" });
  const fbT = (fb.driver_tasks as Array<Record<string, unknown>>)[0]!;
  assert.match(String(fbT.detail), /fell back to a full/);
  const p3 = (fbT.result as { point: Record<string, unknown> }).point;
  assert.equal(p3.kind, "full");
  assert.equal(p3.base_id, p3.id);
  assert.equal(p3.parent_id, null);
  // explicit incremental with a lost bitmap is an error, recorded as a failed point
  bitmaps.clear();
  const bad = await s.mcp("opensphere_backup_incremental", { vm_id: "vm-hd-live", mode: "incremental" });
  assert.equal(bad.isError, true);
  const chainsLive = (await s.ok("opensphere_backup_chain_status", { vm_id: "vm-hd-live" })).chains as Array<{ points: Array<{ status: string }> }>;
  assert.equal(chainsLive.length, 2);
  assert.ok(chainsLive.some((c) => c.points.some((p) => p.status === "failed")));

  // stopped hostd VM: offline full (bitmap added to the qcow2), then restore of the chain into the disk
  hostdCalls.length = 0;
  const off = await s.ok("opensphere_backup_incremental", { vm_id: "vm-hd-off", mode: "full" });
  const offP = ((off.driver_tasks as Array<Record<string, unknown>>)[0]!.result as { point: Record<string, unknown> }).point;
  const offTarget = path.join(stateDir, "backups", "hd-off", "disk0", `${String(offP.id)}.qcow2`);
  assert.deepEqual(hostdCalls, [
    ["qemu-img", "bitmap", "--add", offDisk, `os-cbt-${String(offP.id)}`],
    ["qemu-img", "convert", "-O", "qcow2", offDisk, offTarget],
  ]);
  hostdCalls.length = 0;
  const liveRestore = await s.mcp("opensphere_restore_backup_chain", { point_id: String(p2.id) });
  assert.equal(liveRestore.isError, true, "restore refused while the VM is powered on");
  const r = await s.ok("opensphere_restore_backup_chain", { point_id: String(offP.id) });
  assert.equal((r.driver_tasks as Array<Record<string, unknown>>)[0]!.status, "success");
  assert.deepEqual(hostdCalls, [["qemu-img", "convert", "-O", "qcow2", offTarget, `${offDisk}.restore-tmp`]]);
  assert.ok(fs.existsSync(offDisk) && !fs.existsSync(`${offDisk}.restore-tmp`), "restored disk renamed into place");

  // kvm-ssh: libvirt checkpoints through virsh argv (no shell), XML handed over as files
  const kdry = await s.ok("opensphere_backup_incremental", { vm_id: "vm-kvm", dry_run: true });
  assert.equal(kdry.valid, true, JSON.stringify(kdry.errors));
  assert.equal(virsh.length, 0, "dry run runs nothing");
  const k1 = await s.ok("opensphere_backup_incremental", { vm_id: "vm-kvm" });
  const k1p = ((k1.driver_tasks as Array<Record<string, unknown>>)[0]!.result as { point: Record<string, unknown> }).point;
  assert.equal(k1p.kind, "full");
  assert.equal(k1p.bytes, Math.round(3.5 * GiB));
  const begin1 = virsh.find((v) => v.args.includes("backup-begin"))!;
  assert.deepEqual(begin1.args.slice(0, 6), ["virsh", "-c", "qemu+ssh://kvm1.lab.internal/system", "backup-begin", "web01", begin1.args[5]]);
  assert.match(Object.values(begin1.files).join(""), new RegExp(`<name>os-cbt-${String(k1p.id)}</name>`));
  assert.ok(!Object.values(begin1.files).join("").includes("<incremental>"));
  virsh.length = 0;
  const k2 = await s.ok("opensphere_backup_incremental", { vm_id: "vm-kvm" });
  const k2p = ((k2.driver_tasks as Array<Record<string, unknown>>)[0]!.result as { point: Record<string, unknown> }).point;
  assert.equal(k2p.kind, "incremental");
  const begin2 = virsh.find((v) => v.args.includes("backup-begin"))!;
  assert.match(Object.values(begin2.files).join(""), new RegExp(`<incremental>os-cbt-${String(k1p.id)}</incremental>`));
  const kr = await s.mcp("opensphere_restore_backup_chain", { point_id: String(k2p.id) });
  assert.equal(kr.isError, true, "kvm-ssh chain restore is not implemented and says so");

  // simulator over REST: bookkeeping chain, restore
  s.addHost("sim-1", "simulator", "sim-1.local");
  s.addVm("vm-sim", "sim-1", null, "poweredOn");
  const simVm = "vm-sim";
  const sp1 = await s.api("POST", "/api/v1/backup-chains", { vm_id: simVm, mode: "auto" });
  assert.equal(sp1.status, 202, JSON.stringify(sp1.json));
  const sp2 = await s.api("POST", "/api/v1/backup-chains", { vm_id: simVm, mode: "auto" });
  assert.equal((sp2.json.point as Record<string, unknown>).kind, "incremental");
  const sdry = await s.api("POST", `/api/v1/backup-chains/points/${String((sp2.json.point as Record<string, unknown>).id)}/restore`, { dry_run: true });
  assert.equal(sdry.status, 200);
  assert.equal(sdry.json.valid, true);
  const bad404 = await s.api("GET", "/api/v1/backup-chains/points/bkc-nope");
  assert.equal(bad404.status, 404);

  // live gate: without a transport seam and without OPENSPHERE_ENABLE_LIVE_DRIVERS, hostd backups are refused
  backupStreamServerDeps.hostdFetch = null;
  const gated = await s.ok("opensphere_backup_incremental", { vm_id: "vm-hd-live", dry_run: true });
  assert.equal(gated.valid, false);
  assert.match(JSON.stringify(gated.errors), /OPENSPHERE_ENABLE_LIVE_DRIVERS/);
});
