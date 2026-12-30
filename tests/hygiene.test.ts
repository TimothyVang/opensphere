// Hygiene scanners: feature tests live here (already listed in `npm test`). Live protocols are exercised against
// in-process fakes only (an in-process hostd on a temp state dir, a fake vCenter fetch); never real hypervisor hosts.
process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import {
  hygieneMcpModule,
  hygieneRestHandler,
  certSeverity,
  snapshotSeverity,
  setHygieneDepsForTests,
  startHygieneScheduler,
} from "../apps/server/src/virtualization/hygiene.js";
import { browseDatastoreTreeWithMeta } from "../apps/server/src/virtualization/hygiene-vcenter.js";
import { classifyDiskFile, findOrphanUnits, groupDiskUnits, type DiskFileEntry } from "../apps/hostd/src/disk-units.js";
import { readQcow2Info } from "../apps/hostd/src/hygiene.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { HypervisorDriverRegistry } from "../apps/server/src/drivers/index.js";
import { derBitString, derInt, derNull, derOid, derSeq, derSet, derTag, derUtf8 } from "../apps/server/src/sso/crypto.js";

type Json = Record<string, any>;
const HOUR = 3_600_000;
const tmp = (p: string) => fs.mkdtempSync(path.join(os.tmpdir(), p));

test("Hygiene scanners: module is registered in the MCP catalog and REST router", () => {
  assert.ok(PARITY_MCP_MODULES.includes(hygieneMcpModule));
  assert.ok(PARITY_REST_HANDLERS.includes(hygieneRestHandler));
  for (const t of hygieneMcpModule.tools) assert.equal((t.inputSchema as { additionalProperties?: unknown }).additionalProperties, false, t.name);
  const names = hygieneMcpModule.tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["opensphere_hygiene_findings", "opensphere_hygiene_remediate", "opensphere_hygiene_scan"]);
  const remediate = hygieneMcpModule.tools.find((t) => t.name === "opensphere_hygiene_remediate")!;
  assert.equal(remediate.mutating, true);
  assert.equal(remediate.destructive, true);
  assert.equal(remediate.minRole, "Administrator");
  assert.ok((remediate.inputSchema as Json).properties.dry_run);
  const findings = hygieneMcpModule.tools.find((t) => t.name === "opensphere_hygiene_findings")!;
  assert.equal(findings.mutating, false);
  for (const t of hygieneMcpModule.tools) {
    assert.ok(t.title && t.tags.includes("hygiene"), t.name);
    for (const [k, v] of Object.entries((t.inputSchema as Json).properties as Record<string, Json>)) {
      if (v.type === "integer" || v.type === "number") assert.ok(v.minimum !== undefined && v.maximum !== undefined, `${t.name}.${k} bounded`);
    }
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Disk-unit grouping (pure)
// ---------------------------------------------------------------------------------------------------------------

const old = new Date(Date.now() - 48 * HOUR).toISOString();
const fresh = new Date(Date.now() - 5 * 60_000).toISOString();
function entry(folder: string, name: string, size = 1024, modified = old): DiskFileEntry {
  return { path: `[ds1] ${folder ? `${folder}/` : ""}${name}`, folder, name, size_bytes: size, modified };
}

test("Hygiene disk units: VMDK companions and snapshot chains group under their base disk", () => {
  assert.deepEqual(classifyDiskFile("vm-flat.vmdk"), { role: "extent", owner: "vm.vmdk", chain_root: "vm.vmdk", snapshot: false, format: "vmdk" });
  assert.deepEqual(classifyDiskFile("vm-ctk.vmdk"), { role: "ctk", owner: "vm.vmdk", chain_root: "vm.vmdk", snapshot: false, format: "vmdk" });
  assert.deepEqual(classifyDiskFile("vm-000002-sesparse.vmdk"), { role: "extent", owner: "vm-000002.vmdk", chain_root: "vm.vmdk", snapshot: true, format: "vmdk" });
  assert.deepEqual(classifyDiskFile("vm-000001-ctk.vmdk"), { role: "ctk", owner: "vm-000001.vmdk", chain_root: "vm.vmdk", snapshot: true, format: "vmdk" });
  assert.equal(classifyDiskFile("vm_1.vmdk")?.chain_root, "vm_1.vmdk");
  assert.equal(classifyDiskFile("data.qcow2")?.format, "qcow2");
  assert.equal(classifyDiskFile("disk.img")?.format, "raw");
  assert.equal(classifyDiskFile("vm.vmx"), null);
  assert.equal(classifyDiskFile("vm.nvram"), null);

  const units = groupDiskUnits([entry("vm", "vm.vmdk"), entry("vm", "vm-flat.vmdk", 4096), entry("vm", "vm-000001.vmdk"), entry("vm", "vm-000001-delta.vmdk", 2048), entry("vm", "vm_1.vmdk"), entry("vm", "vm.vmx")]);
  assert.equal(units.length, 2);
  const main = units.find((u) => u.root_name === "vm.vmdk")!;
  assert.equal(main.files.length, 4);
  assert.equal(main.size_bytes, 1024 + 4096 + 1024 + 2048);
  assert.equal(main.snapshot_chain, true);
  assert.equal(main.root_path, "[ds1] vm/vm.vmdk");
});

test("Hygiene disk units: orphans exclude referenced chains, templates, hidden folders and fresh files", () => {
  const entries = [
    // VM disk: only the snapshot delta is referenced (the running point); the whole chain is in use.
    entry("vm", "vm.vmdk"), entry("vm", "vm-flat.vmdk"), entry("vm", "vm-000001.vmdk"), entry("vm", "vm-000001-delta.vmdk"), entry("vm", "vm-ctk.vmdk"),
    // detached disk left in the VM folder
    entry("vm", "vm_old.vmdk"), entry("vm", "vm_old-flat.vmdk", 10_000),
    // lone extent whose descriptor is gone
    entry("lost", "gone-flat.vmdk", 5000),
    // template folder (.vmtx) and system folders
    entry("tmpl", "tmpl.vmtx"), entry("tmpl", "tmpl.vmdk"),
    entry(".sdd.sf", "x.vmdk"), entry("a/.snapshot", "y.qcow2"),
    // fresh copy in progress, and an unknown mtime
    entry("copy", "new.qcow2", 1, fresh), { ...entry("copy", "unknown.raw"), modified: null },
    entry("img", "old.qcow2", 777),
    entry("skipme", "keep.vmdk"),
  ];
  const referenced = new Set(["[ds1] vm/vm-000001.vmdk"]);
  const orphans = findOrphanUnits(entries, (p) => referenced.has(p), { now: Date.now(), minAgeMs: HOUR, excludeFolders: new Set(["skipme"]) });
  assert.deepEqual(orphans.map((o) => o.root_path), ["[ds1] img/old.qcow2", "[ds1] lost/gone.vmdk", "[ds1] vm/vm_old.vmdk"]);
  assert.equal(orphans.find((o) => o.root_name === "vm_old.vmdk")!.size_bytes, 1024 + 10_000);
  assert.deepEqual(orphans.find((o) => o.root_name === "gone.vmdk")!.files.map((f) => f.name), ["gone-flat.vmdk"]);
});

test("Hygiene severities: snapshot age/delta and certificate expiry", () => {
  assert.equal(snapshotSeverity(80, 72, 0), "warning");
  assert.equal(snapshotSeverity(72 * 3, 72, 0), "critical");
  assert.equal(snapshotSeverity(80, 72, 200 * 1024 ** 3), "critical");
  assert.equal(certSeverity(20, 30), "warning");
  assert.equal(certSeverity(7, 30), "critical");
  assert.equal(certSeverity(-1, 30), "critical");
  assert.equal(certSeverity(31, 30), null);
});

// ---------------------------------------------------------------------------------------------------------------
// qcow2 header parsing (hostd)
// ---------------------------------------------------------------------------------------------------------------

function qcow2Image(opts: { backing?: string; snapshots?: Array<{ id: string; name: string; dateSec: number; vmState: number }> }): Buffer {
  const buf = Buffer.alloc(8192);
  buf.writeUInt32BE(0x514649fb, 0);
  buf.writeUInt32BE(3, 4);
  if (opts.backing) {
    buf.writeBigUInt64BE(512n, 8);
    buf.writeUInt32BE(Buffer.byteLength(opts.backing), 16);
    buf.write(opts.backing, 512, "utf-8");
  }
  buf.writeUInt32BE(16, 20);
  buf.writeBigUInt64BE(10n * 1024n ** 3n, 24);
  const snaps = opts.snapshots ?? [];
  buf.writeUInt32BE(snaps.length, 60);
  buf.writeBigUInt64BE(snaps.length ? 1024n : 0n, 64);
  buf.writeUInt32BE(104, 100);
  let off = 1024;
  for (const s of snaps) {
    buf.writeUInt16BE(Buffer.byteLength(s.id), off + 12);
    buf.writeUInt16BE(Buffer.byteLength(s.name), off + 14);
    buf.writeUInt32BE(s.dateSec, off + 16);
    buf.writeUInt32BE(s.vmState, off + 32);
    buf.writeUInt32BE(16, off + 36);
    buf.writeBigUInt64BE(BigInt(s.vmState), off + 40);
    let p = off + 56;
    p += buf.write(s.id, p, "utf-8");
    p += buf.write(s.name, p, "utf-8");
    off = p + ((8 - (p % 8)) % 8);
  }
  return buf;
}

test("Hygiene hostd: qcow2 header gives the backing file and the internal snapshot table", () => {
  const dir = tmp("os-hyg-q-");
  try {
    const file = path.join(dir, "d.qcow2");
    const t = Math.floor(Date.now() / 1000) - 100 * 3600;
    fs.writeFileSync(file, qcow2Image({ backing: "../base/base.qcow2", snapshots: [{ id: "1", name: "before-upgrade", dateSec: t, vmState: 4096 }, { id: "2", name: "s2", dateSec: t + 60, vmState: 0 }] }));
    const info = readQcow2Info(file)!;
    assert.equal(info.backing_file, "../base/base.qcow2");
    assert.equal(info.snapshots.length, 2);
    assert.equal(info.snapshots[0]!.name, "before-upgrade");
    assert.equal(info.snapshots[0]!.vm_state_bytes, 4096);
    assert.equal(info.snapshots[0]!.created_at, new Date(t * 1000).toISOString());
    fs.writeFileSync(path.join(dir, "raw.img"), Buffer.alloc(2048));
    assert.equal(readQcow2Info(path.join(dir, "raw.img")), null);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// hostd routes against an in-process hostd on a temp state dir
// ---------------------------------------------------------------------------------------------------------------

function ageFile(file: string, hoursAgo: number) {
  const t = new Date(Date.now() - hoursAgo * HOUR);
  fs.utimesSync(file, t, t);
}
function writeOld(file: string, data: Buffer | string = Buffer.alloc(1024), hoursAgo = 48) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data);
  ageFile(file, hoursAgo);
}

async function startHostd(hostId = "hyg-a") {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = tmp("osst-hyg-");
  const ds1 = tmp("osds-hyg-");
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId, stateDir, datastores: { ds1 } });
  const port = await hostd.listen();
  const base = `http://127.0.0.1:${port}`;
  const call = async (method: string, p: string, body?: unknown) => {
    const r = await fetch(`${base}${p}`, { method, headers: { Authorization: "Bearer t0k", "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, json: (await r.json()) as Json };
  };
  const vm = (await call("POST", "/host/v1/vms", { name: "web-01", datastore: "ds1", disk_gb: 1 })).json;
  assert.ok(vm.disk_path, JSON.stringify(vm));
  const t = Math.floor(Date.now() / 1000) - 100 * 3600;
  // the VM disk is a qcow2 overlay over base/base.qcow2 with one 100h-old internal snapshot
  writeOld(vm.disk_path, qcow2Image({ backing: "../base/base.qcow2", snapshots: [{ id: "1", name: "pre-patch", dateSec: t, vmState: 8192 }] }));
  writeOld(path.join(ds1, "base", "base.qcow2"));
  writeOld(path.join(ds1, "old", "zombie.qcow2"), Buffer.alloc(3000));
  writeOld(path.join(ds1, "old", "zombie2.vmdk"), "# Disk DescriptorFile\n");
  writeOld(path.join(ds1, "old", "zombie2-flat.vmdk"), Buffer.alloc(5000));
  writeOld(path.join(ds1, "new", "fresh.qcow2"), Buffer.alloc(10), 0);
  writeOld(path.join(ds1, ".opensphere-ha", "hidden.qcow2"));
  writeOld(path.join(ds1, "tmpl", "golden.vmtx"), "x");
  writeOld(path.join(ds1, "tmpl", "golden.vmdk"));
  writeOld(path.join(stateDir, "disks", "local-zombie.raw"));
  return {
    hostd, port, base, call, vm, stateDir, ds1,
    async close() {
      await hostd.close();
      fs.rmSync(stateDir, { recursive: true, force: true });
      fs.rmSync(ds1, { recursive: true, force: true });
    },
  };
}

test("Hygiene hostd: orphan-disk route lists only unreferenced, settled disks; reap re-verifies before deleting", async () => {
  const h = await startHostd();
  try {
    const listed = await h.call("GET", "/host/v1/hygiene/orphan-disks?min_age_minutes=60");
    assert.equal(listed.status, 200, JSON.stringify(listed.json));
    const items = listed.json.items as Json[];
    const rel = items.map((i) => `${i.datastore}:${path.relative(i.datastore === "_local" ? path.join(h.stateDir, "disks") : h.ds1, i.path).replace(/\\/g, "/")}`).sort();
    assert.deepEqual(rel, ["_local:local-zombie.raw", "ds1:old/zombie.qcow2", "ds1:old/zombie2.vmdk"]);
    const z2 = items.find((i) => String(i.path).endsWith("zombie2.vmdk"))!;
    assert.equal(z2.size_bytes, Buffer.byteLength("# Disk DescriptorFile\n") + 5000);
    assert.equal((z2.files as Json[]).length, 2);
    assert.equal(z2.shared_datastore, true);

    const snaps = await h.call("GET", "/host/v1/hygiene/snapshots");
    assert.equal(snaps.status, 200);
    const s = (snaps.json.items as Json[]).find((i) => i.snapshot === "pre-patch")!;
    assert.equal(s.vm_id, h.vm.id);
    assert.equal(s.vm_state_bytes, 8192);
    assert.ok(Date.now() - Date.parse(s.created_at) > 99 * HOUR);

    // reap refuses a referenced disk, a stale plan (size changed), and then deletes the verified orphan
    const refused = await h.call("POST", "/host/v1/hygiene/orphan-disks/reap", { datastore: "ds1", path: h.vm.disk_path, size_bytes: 1, modified: old });
    assert.equal(refused.status, 409);
    const zq = items.find((i) => String(i.path).endsWith("zombie.qcow2"))!;
    const stale = await h.call("POST", "/host/v1/hygiene/orphan-disks/reap", { datastore: "ds1", path: zq.path, size_bytes: 1, modified: zq.modified });
    assert.equal(stale.status, 409);
    assert.ok(fs.existsSync(zq.path));
    const dry = await h.call("POST", "/host/v1/hygiene/orphan-disks/reap", { datastore: "ds1", path: zq.path, size_bytes: zq.size_bytes, modified: zq.modified, dry_run: true });
    assert.equal(dry.status, 200);
    assert.equal(dry.json.dry_run, true);
    assert.ok(fs.existsSync(zq.path));
    const reaped = await h.call("POST", "/host/v1/hygiene/orphan-disks/reap", { datastore: "ds1", path: zq.path, size_bytes: zq.size_bytes, modified: zq.modified });
    assert.equal(reaped.status, 200, JSON.stringify(reaped.json));
    assert.deepEqual(reaped.json.deleted, [zq.path]);
    assert.equal(fs.existsSync(zq.path), false);
    assert.ok(fs.existsSync(h.vm.disk_path));
    assert.ok(fs.existsSync(path.join(h.ds1, "base", "base.qcow2")));
  } finally {
    await h.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Control plane: scan, findings, remediate (simulator inventory, in-process hostd, fake vCenter)
// ---------------------------------------------------------------------------------------------------------------

async function startServer(drivers?: HypervisorDriverRegistry) {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, ...(drivers ? { drivers } : {}) });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json;
  const H = { authorization: `Bearer ${login.access_token}`, "content-type": "application/json" };
  let rpc = 0;
  const tool = async (name: string, args: Json = {}) => {
    const r = (await (await fetch(`${base}/mcp`, { method: "POST", headers: { ...H, accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpc, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json;
    return { isError: r.result?.isError === true || Boolean(r.error), data: (r.result?.structuredContent ?? {}) as Json, text: JSON.stringify(r) };
  };
  const api = async (method: string, p: string, body?: unknown) => {
    const r = await fetch(`${base}${p}`, { method, headers: { ...H, "idempotency-key": crypto.randomUUID() }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, json: (await r.json()) as Json };
  };
  const db = app.db.sqlite;
  const ids = db.prepare("SELECT h.cluster_id, d.id AS datacenter_id FROM hosts h JOIN clusters c ON c.id = h.cluster_id JOIN datacenters d ON d.id = c.datacenter_id LIMIT 1").get() as { cluster_id: string; datacenter_id: string };
  const networkId = (db.prepare("SELECT id FROM networks LIMIT 1").get() as { id: string }).id;
  return { app, base, tool, api, db, ids, networkId };
}

test("Hygiene control plane: snapshot sprawl and OpenCA expiry findings, idempotent rescans, guarded remediation", async () => {
  const s = await startServer();
  try {
    const vm = s.db.prepare("SELECT v.id, v.name, v.vcpus, v.memory_mb, v.host_id FROM vms v JOIN hosts h ON h.id = v.host_id WHERE h.driver = 'simulator' LIMIT 1").get() as Json;
    const insertSnap = s.db.prepare("INSERT INTO snapshots (id, vm_id, name, power_state, vcpus, memory_mb, created_at) VALUES (?, ?, ?, 'poweredOff', ?, ?, ?)");
    insertSnap.run("snap-hyg-old", vm.id, "forgotten", vm.vcpus, vm.memory_mb, new Date(Date.now() - 100 * HOUR).toISOString());
    insertSnap.run("snap-hyg-new", vm.id, "today", vm.vcpus, vm.memory_mb, new Date(Date.now() - 1 * HOUR).toISOString());
    const expiring = s.app.pki.issue("svc-expiring.lab.test", "service_tls", ["svc-expiring.lab.test"], 10);
    s.app.pki.issue("svc-ok.lab.test", "service_tls", ["svc-ok.lab.test"], 365);

    const plan = await s.tool("opensphere_hygiene_scan", { kinds: ["snapshot_sprawl", "cert_expiry"], dry_run: true });
    assert.equal(plan.isError, false, plan.text);
    assert.equal(plan.data.valid, true);
    assert.equal(s.db.prepare("SELECT COUNT(*) n FROM hygiene_findings").get()!.n, 0, "dry_run writes nothing");

    const scan = await s.tool("opensphere_hygiene_scan", { kinds: ["snapshot_sprawl", "cert_expiry"] });
    assert.equal(scan.isError, false, scan.text);
    const refs = (scan.data.findings as Json[]).map((f) => f.object_ref).sort();
    assert.deepEqual(refs, [`openca:${expiring.id}`, "snapshot:snap-hyg-old"]);
    const snapFinding = (scan.data.findings as Json[]).find((f) => f.kind === "snapshot_sprawl")!;
    assert.equal(snapFinding.severity, "warning");
    assert.equal(snapFinding.host_id, vm.host_id);
    assert.ok(snapFinding.detail.age_hours >= 99 && snapFinding.detail.age_hours < 101);
    assert.equal(snapFinding.detail.vm_id, vm.id);
    assert.equal(snapFinding.remediation.action, "delete_snapshot");

    const again = await s.tool("opensphere_hygiene_scan", { kinds: ["snapshot_sprawl", "cert_expiry"] });
    assert.equal(again.isError, false, again.text);
    assert.equal(s.db.prepare("SELECT COUNT(*) n FROM hygiene_findings").get()!.n, 2, "rescan updates instead of duplicating");
    assert.equal((again.data.findings as Json[]).find((f) => f.kind === "snapshot_sprawl")!.id, snapFinding.id);

    // REST listing, grouped counts
    const listed = await s.api("GET", "/api/v1/hygiene/findings");
    assert.equal(listed.status, 200, JSON.stringify(listed.json));
    assert.equal(listed.json.total, 2);
    assert.equal(listed.json.counts.snapshot_sprawl, 1);
    assert.equal(listed.json.counts.cert_expiry, 1);
    assert.ok(listed.json.last_scan?.scanned_at);
    const viaTool = await s.tool("opensphere_hygiene_findings", { kind: "cert_expiry" });
    assert.equal((viaTool.data.items as Json[]).length, 1);

    // remediation needs the single-use confirm token from a dry_run plan
    const noToken = await s.tool("opensphere_hygiene_remediate", { finding_id: snapFinding.id });
    assert.equal(noToken.isError, true);
    assert.match(noToken.text, /confirm_token/);
    const rplan = await s.tool("opensphere_hygiene_remediate", { finding_id: snapFinding.id, dry_run: true });
    assert.equal(rplan.isError, false, rplan.text);
    assert.equal(rplan.data.valid, true, rplan.text);
    assert.equal(rplan.data.plan.action, "delete_snapshot");
    const token = String(rplan.data.plan.confirm_token);
    assert.ok(token.length >= 16);
    assert.ok(s.db.prepare("SELECT 1 FROM snapshots WHERE id = 'snap-hyg-old'").get(), "dry_run deleted nothing");
    const done = await s.tool("opensphere_hygiene_remediate", { finding_id: snapFinding.id, confirm_token: token });
    assert.equal(done.isError, false, done.text);
    assert.equal(done.data.status, "remediated");
    assert.equal(s.db.prepare("SELECT 1 FROM snapshots WHERE id = 'snap-hyg-old'").get(), undefined);
    assert.ok(s.db.prepare("SELECT 1 FROM snapshots WHERE id = 'snap-hyg-new'").get());
    assert.ok((s.db.prepare("SELECT resolved_at FROM hygiene_findings WHERE id = ?").get(snapFinding.id) as Json).resolved_at);
    const audit = s.db.prepare("SELECT outcome FROM audit_events WHERE action = 'hygiene.remediate' AND resource = ?").all("snapshot:snap-hyg-old") as Json[];
    assert.deepEqual(audit.map((a) => a.outcome), ["success"]);
    const reuse = await s.tool("opensphere_hygiene_remediate", { finding_id: snapFinding.id, confirm_token: token });
    assert.equal(reuse.isError, true, "tokens are single-use");

    // OpenCA renewal over REST: plan, confirm, the new certificate supersedes the old one on the next scan
    const certFinding = (await s.api("GET", "/api/v1/hygiene/findings?kind=cert_expiry")).json.items[0] as Json;
    assert.equal(certFinding.remediation.action, "renew_certificate");
    const cplan = await s.api("POST", `/api/v1/hygiene/findings/${certFinding.id}/remediate`, { dry_run: true });
    assert.equal(cplan.status, 200, JSON.stringify(cplan.json));
    const renewed = await s.api("POST", `/api/v1/hygiene/findings/${certFinding.id}/remediate`, { confirm_token: cplan.json.plan.confirm_token });
    assert.equal(renewed.status, 200, JSON.stringify(renewed.json));
    const newest = s.db.prepare("SELECT not_after FROM certificates WHERE common_name = 'svc-expiring.lab.test' ORDER BY not_after DESC LIMIT 1").get() as Json;
    assert.ok(Date.parse(newest.not_after) - Date.now() > 300 * 24 * HOUR);
    const after = await s.tool("opensphere_hygiene_scan", { kinds: ["snapshot_sprawl", "cert_expiry"] });
    assert.equal((after.data.findings as Json[]).length, 0, after.text);
    assert.equal((await s.api("GET", "/api/v1/hygiene/findings")).json.total, 0);
    assert.equal((await s.api("GET", "/api/v1/hygiene/findings?include_resolved=1")).json.total, 2);
  } finally {
    await s.app.close();
  }
});

test("Hygiene control plane: hostd orphan disks and qcow2 snapshot sizes via an in-process hostd; reap is planned, confirmed and audited", async () => {
  const h = await startHostd("hyg-b");
  const s = await startServer();
  const prevToken = process.env.OPENSPHERE_HOSTD_TOKEN;
  process.env.OPENSPHERE_HOSTD_TOKEN = "t0k";
  const restore = setHygieneDepsForTests({ hostdFetch: (input, init) => fetch(input, init) });
  try {
    const hostId = "host-hyg-b";
    s.db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, 'hyg-b', ?, 'hostd', 'x', 4, 8192, 'hostd', ?)").run(hostId, s.ids.cluster_id, h.base, new Date().toISOString());
    const dsId = "ds-hyg-b";
    s.db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id) VALUES (?, ?, 'hyg-b-ds1', 'dir', 100, 50, ?, ?)").run(dsId, s.ids.datacenter_id, h.ds1, hostId);
    s.db.prepare("INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, created_at, external_id) VALUES ('vm-hyg-b', ?, ?, ?, 'web-01', 'linux', 1, 512, 1, 'poweredOff', '52:54:00:00:00:01', ?, ?)").run(hostId, dsId, s.networkId, new Date().toISOString(), h.vm.id);
    s.db.prepare("INSERT INTO snapshots (id, vm_id, name, power_state, vcpus, memory_mb, created_at) VALUES ('snap-hyg-b', 'vm-hyg-b', 'pre-patch', 'poweredOff', 1, 512, ?)").run(new Date(Date.now() - 100 * HOUR).toISOString());

    const scan = await s.tool("opensphere_hygiene_scan", { host_id: hostId, kinds: ["orphan_disk", "snapshot_sprawl"] });
    assert.equal(scan.isError, false, scan.text);
    assert.deepEqual(scan.data.errors, []);
    const orphans = (scan.data.findings as Json[]).filter((f) => f.kind === "orphan_disk");
    assert.deepEqual(orphans.map((f) => path.basename(String(f.detail.path))).sort(), ["local-zombie.raw", "zombie.qcow2", "zombie2.vmdk"]);
    const snap = (scan.data.findings as Json[]).find((f) => f.kind === "snapshot_sprawl")!;
    assert.equal(snap.object_ref, "snapshot:snap-hyg-b");
    assert.equal(snap.detail.vm_state_bytes, 8192);
    assert.ok(snap.detail.disk_file_bytes > 0);

    const target = orphans.find((f) => String(f.detail.path).endsWith("zombie2.vmdk"))!;
    assert.equal(target.remediation.action, "reap_orphan_disk");
    assert.equal(target.remediation.destructive, true);
    const plan = await s.tool("opensphere_hygiene_remediate", { finding_id: target.id, dry_run: true });
    assert.equal(plan.data.valid, true, plan.text);
    assert.equal((plan.data.plan.files as Json[]).length, 2);
    assert.ok(plan.data.warnings.some((w: string) => /permanently/i.test(w)));
    const done = await s.tool("opensphere_hygiene_remediate", { finding_id: target.id, confirm_token: plan.data.plan.confirm_token });
    assert.equal(done.isError, false, done.text);
    assert.equal(fs.existsSync(path.join(h.ds1, "old", "zombie2.vmdk")), false);
    assert.equal(fs.existsSync(path.join(h.ds1, "old", "zombie2-flat.vmdk")), false);
    assert.ok(fs.existsSync(h.vm.disk_path), "the VM disk is untouched");
    const audit = s.db.prepare("SELECT outcome FROM audit_events WHERE action = 'hygiene.remediate' AND resource = ?").all(target.object_ref) as Json[];
    assert.deepEqual(audit.map((a) => a.outcome), ["success"]);

    // the rescan resolves the reaped finding and keeps the others open
    const rescan = await s.tool("opensphere_hygiene_scan", { host_id: hostId, kinds: ["orphan_disk"] });
    assert.equal(rescan.data.resolved, 0, "already resolved by the remediation");
    assert.equal((rescan.data.findings as Json[]).length, 2);
  } finally {
    restore();
    if (prevToken === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevToken;
    await s.app.close();
    await h.close();
  }
});

test("Hygiene control plane: hostd hosts are not contacted while live drivers are off", async () => {
  const s = await startServer();
  let calls = 0;
  const restore = setHygieneDepsForTests({ hostdFetch: null });
  const origFetch = globalThis.fetch;
  try {
    s.db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('host-hyg-off', ?, 'hyg-off', 'http://127.0.0.1:9', 'hostd', 'x', 4, 8192, 'hostd', ?)").run(s.ids.cluster_id, new Date().toISOString());
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      if (String(input).startsWith("http://127.0.0.1:9")) calls++;
      return origFetch(input, init);
    }) as typeof fetch;
    const scan = await s.tool("opensphere_hygiene_scan", { host_id: "host-hyg-off", kinds: ["orphan_disk"] });
    assert.equal(scan.isError, false, scan.text);
    assert.equal(calls, 0);
    assert.ok((scan.data.skipped as string[]).some((m) => /live drivers/i.test(m)), scan.text);
  } finally {
    globalThis.fetch = origFetch;
    restore();
    await s.app.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Fake vCenter (in-process fetch): VM layouts, datastore browse, ESXi + VECS certificates
// ---------------------------------------------------------------------------------------------------------------

function makeCsr() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8("esxi-01.lab.test"))));
  const info = derSeq(derInt(Buffer.from([0])), subject, publicKey.export({ format: "der", type: "spki" }) as Buffer, derTag(0xa0, Buffer.alloc(0)));
  const csrDer = derSeq(info, derSeq(derOid("1.2.840.113549.1.1.11"), derNull()), derBitString(crypto.sign("RSA-SHA256", info, privateKey)));
  return `-----BEGIN CERTIFICATE REQUEST-----\n${csrDer.toString("base64").match(/.{1,64}/g)?.join("\n")}\n-----END CERTIFICATE REQUEST-----\n`;
}

function fakeVcenter() {
  const ops: string[] = [];
  const deleted: string[] = [];
  /** Folders searched, in request order; a folder in failFolders answers its search with a SOAP fault. */
  const searched: string[] = [];
  const failFolders = new Set<string>();
  const csr = makeCsr();
  const days = (n: number) => new Date(Date.now() + n * 24 * HOUR).toISOString();
  const oldIso = new Date(Date.now() - 48 * HOUR).toISOString();
  const snapIso = new Date(Date.now() - 200 * HOUR).toISOString();
  const files: Record<string, Array<[string, number]>> = {
    vm1: [["vm1.vmx", 3000], ["vm1.vmdk", 500], ["vm1-flat.vmdk", 10_000_000], ["vm1-000001.vmdk", 400], ["vm1-000001-delta.vmdk", 2_000_000], ["vm1-ctk.vmdk", 600], ["vm1-Snapshot1.vmsn", 30_000], ["vm1_old.vmdk", 500], ["vm1_old-flat.vmdk", 7_000_000]],
    zombie: [["z.vmdk", 500], ["z-flat.vmdk", 4_000_000], ["z-ctk.vmdk", 600], ["z-000001.vmdk", 400], ["z-000001-delta.vmdk", 1_000_000]],
    tmpl: [["tmpl.vmtx", 3000], ["tmpl.vmdk", 500], ["tmpl-flat.vmdk", 5_000_000]],
    ".sdd.sf": [["vh.sf", 100]],
  };
  const layout: Array<[number, string, string, number]> = [
    [0, "[ds1] vm1/vm1.vmx", "config", 3000],
    [1, "[ds1] vm1/vm1.vmdk", "diskDescriptor", 500],
    [2, "[ds1] vm1/vm1-flat.vmdk", "diskExtent", 10_000_000],
    [3, "[ds1] vm1/vm1-000001.vmdk", "diskDescriptor", 400],
    [4, "[ds1] vm1/vm1-000001-delta.vmdk", "diskExtent", 2_000_000],
    [5, "[ds1] vm1/vm1-ctk.vmdk", "digestDescriptor", 600],
    [6, "[ds1] vm1/vm1-Snapshot1.vmsn", "snapshotData", 30_000],
  ];
  const fileInfo = layout.map(([k, n, t, sz]) => `<VirtualMachineFileLayoutExFileInfo><key>${k}</key><name>${n}</name><type>${t}</type><size>${sz}</size><uniqueSize>${sz}</uniqueSize></VirtualMachineFileLayoutExFileInfo>`).join("");
  const vmObjects =
    `<objects><obj type="VirtualMachine">vm-1</obj><propSet><name>name</name><val>vm1</val></propSet><propSet><name>config.template</name><val>false</val></propSet>` +
    `<propSet><name>layoutEx.file</name><val>${fileInfo}</val></propSet>` +
    `<propSet><name>layoutEx.disk</name><val><VirtualMachineFileLayoutExDiskLayout><key>2000</key><chain><fileKey>1</fileKey><fileKey>2</fileKey></chain><chain><fileKey>3</fileKey><fileKey>4</fileKey></chain></VirtualMachineFileLayoutExDiskLayout></val></propSet>` +
    `<propSet><name>layoutEx.snapshot</name><val><VirtualMachineFileLayoutExSnapshotLayout><key type="VirtualMachineSnapshot">snapshot-1</key><dataKey>6</dataKey><disk><key>2000</key><chain><fileKey>1</fileKey><fileKey>2</fileKey></chain></disk></VirtualMachineFileLayoutExSnapshotLayout></val></propSet>` +
    `<propSet><name>snapshot</name><val><currentSnapshot type="VirtualMachineSnapshot">snapshot-1</currentSnapshot><rootSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-1</snapshot><name>before-upgrade</name><description></description><createTime>${snapIso}</createTime><state>poweredOff</state><quiesced>false</quiesced></rootSnapshotList></val></propSet></objects>` +
    `<objects><obj type="VirtualMachine">vm-2</obj><propSet><name>name</name><val>tmpl</val></propSet><propSet><name>config.template</name><val>true</val></propSet></objects>`;
  let taskSeq = 0;
  const taskResults = new Map<string, string>();
  const envelope = (inner: string) => new Response(`<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`, { status: 200, headers: { "set-cookie": "vmware_soap_session=abc; Path=/" } });
  const fetcher = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const body = typeof init?.body === "string" ? init.body : "";
    if (url.endsWith("/api/session")) return init?.method === "DELETE" ? new Response(null, { status: 204 }) : new Response('"session-token"', { status: 200 });
    if (url.endsWith("/api/vcenter/datastore")) return new Response(JSON.stringify([{ datastore: "datastore-1", name: "ds1" }]), { status: 200 });
    if (url.includes("/api/vcenter/certificate-management/vcenter/tls")) return new Response(JSON.stringify({ valid_to: days(20), subject_dn: "CN=vcenter.test", thumbprint: "VC:TLS" }), { status: 200 });
    const op = /<vim25:([A-Za-z0-9_]+)>/.exec(body)?.[1] ?? "";
    ops.push(op);
    const type = /<vim25:type>([A-Za-z]+)<\/vim25:type>/.exec(body)?.[1] ?? "";
    if (op === "RetrieveServiceContent") return envelope("<returnval><sessionManager>SessionManager</sessionManager><propertyCollector>PropertyCollector</propertyCollector><rootFolder>group-d1</rootFolder><viewManager>ViewManager</viewManager><fileManager>FileManager</fileManager></returnval>");
    if (op === "CreateContainerView") return envelope(`<returnval>view-${type}</returnval>`);
    if (op === "RetrievePropertiesEx" && type === "ContainerView") {
      const view = /view-([A-Za-z]+)/.exec(body)?.[1] ?? "";
      const refs = view === "VirtualMachine" ? ["vm-1", "vm-2"] : view === "HostSystem" ? ["host-1"] : view === "Datacenter" ? ["datacenter-1"] : [];
      return envelope(`<returnval><objects><obj type="ContainerView">view-${view}</obj><propSet><name>view</name><val>${refs.map((r) => `<ManagedObjectReference>${r}</ManagedObjectReference>`).join("")}</val></propSet></objects></returnval>`);
    }
    if (op === "RetrievePropertiesEx" && type === "VirtualMachine") return envelope(`<returnval>${vmObjects}</returnval>`);
    if (op === "RetrievePropertiesEx" && type === "HostSystem") return envelope(`<returnval><objects><obj type="HostSystem">host-1</obj><propSet><name>name</name><val>esxi-01.lab.test</val></propSet><propSet><name>configManager</name><val><dateTimeSystem>dt-1</dateTimeSystem><advancedOption>opt-1</advancedOption><hostAccessManager>acc-1</hostAccessManager><certificateManager>cert-1</certificateManager></val></propSet></objects></returnval>`);
    if (op === "RetrievePropertiesEx" && type === "HostCertificateManager") return envelope(`<returnval><objects><obj type="HostCertificateManager">cert-1</obj><propSet><name>certificateInfo</name><val><subject>CN=esxi-01.lab.test</subject><issuer>CN=VMCA</issuer><notBefore>${oldIso}</notBefore><notAfter>${days(5)}</notAfter><status>expiring</status><thumbprint>AA:BB</thumbprint></val></propSet></objects></returnval>`);
    if (op === "RetrievePropertiesEx" && type === "Datastore") return envelope(`<returnval><objects><obj type="Datastore">datastore-1</obj><propSet><name>browser</name><val>dsbrowser-1</val></propSet></objects></returnval>`);
    if (op === "RetrievePropertiesEx" && type === "Task") {
      const id = /<vim25:obj type="Task">([^<]+)</.exec(body)?.[1] ?? "";
      return envelope(`<returnval><objects><obj type="Task">${id}</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val>${taskResults.get(id) ?? ""}</val></propSet></objects></returnval>`);
    }
    if (op === "SearchDatastore_Task") {
      const folder = (/<vim25:datastorePath>\[ds1\] ?([^<]*)<\/vim25:datastorePath>/.exec(body)?.[1] ?? "").replace(/\/+$/, "");
      searched.push(folder);
      if (failFolders.has(folder)) {
        return new Response(`<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>search of ${folder} failed</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`, { status: 500 });
      }
      const id = `task-${++taskSeq}`;
      const parentOf = (key: string) => (key.includes("/") ? key.slice(0, key.lastIndexOf("/")) : "");
      const folders = Object.keys(files).filter((k) => parentOf(k) === folder).map((k) => `<file xsi:type="FolderFileInfo"><path>${k.slice(k.lastIndexOf("/") + 1)}</path></file>`);
      const plain = (files[folder] ?? []).map(([n, sz]) => `<file xsi:type="FileInfo"><path>${n}</path><fileSize>${sz}</fileSize><modification>${oldIso}</modification></file>`);
      taskResults.set(id, `<HostDatastoreBrowserSearchResults><folderPath>[ds1] ${folder}</folderPath>${[...folders, ...plain].join("")}</HostDatastoreBrowserSearchResults>`);
      return envelope(`<returnval>${id}</returnval>`);
    }
    if (op === "DeleteDatastoreFile_Task") {
      deleted.push(/<vim25:name>([^<]+)<\/vim25:name>/.exec(body)?.[1] ?? "");
      const id = `task-${++taskSeq}`;
      return envelope(`<returnval>${id}</returnval>`);
    }
    if (op === "GenerateCertificateSigningRequest") return envelope(`<returnval>${csr}</returnval>`);
    return envelope("<returnval></returnval>");
  };
  return { fetcher, ops, deleted, files, searched, failFolders };
}

test("Hygiene control plane: fake vCenter orphan VMDKs, snapshot delta size, ESXi + VECS certificate expiry; reap and renew", async () => {
  const vc = fakeVcenter();
  const s = await startServer(new HypervisorDriverRegistry(undefined, vc.fetcher));
  try {
    const hostId = "host-hyg-vc";
    s.db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, 'esxi-01.lab.test', 'vcenter.test', 'esxi-bridge', 'x', 4, 8192, 'vc', ?)").run(hostId, s.ids.cluster_id, new Date().toISOString());
    s.db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id, external_id) VALUES ('ds-hyg-vc', ?, 'ds1', 'VMFS', 100, 50, '/vmfs/volumes/ds1', ?, 'datastore-1')").run(s.ids.datacenter_id, hostId);

    const scan = await s.tool("opensphere_hygiene_scan", { host_id: hostId });
    assert.equal(scan.isError, false, scan.text);
    assert.deepEqual(scan.data.errors, [], scan.text);
    const byKind = (k: string) => (scan.data.findings as Json[]).filter((f) => f.kind === k);

    assert.deepEqual(byKind("orphan_disk").map((f) => f.object_ref).sort(), ["[ds1] vm1/vm1_old.vmdk", "[ds1] zombie/z.vmdk"]);
    const zombie = byKind("orphan_disk").find((f) => f.object_ref === "[ds1] zombie/z.vmdk")!;
    assert.equal(zombie.detail.size_bytes, 500 + 4_000_000 + 600 + 400 + 1_000_000);
    assert.equal((zombie.detail.files as string[]).length, 5);

    const snaps = byKind("snapshot_sprawl");
    assert.equal(snaps.length, 1);
    assert.equal(snaps[0]!.object_ref, `snapshot:vc:${hostId}:vm-1:snapshot-1`);
    assert.equal(snaps[0]!.detail.delta_bytes, 400 + 2_000_000 + 30_000);
    assert.equal(snaps[0]!.detail.snapshot_name, "before-upgrade");

    const certs = byKind("cert_expiry");
    const esxi = certs.find((f) => f.object_ref === `esxi-cert:${hostId}:host-1`)!;
    assert.equal(esxi.severity, "critical");
    assert.equal(esxi.remediation.action, "renew_certificate");
    const vecs = certs.find((f) => f.object_ref === `vcenter-tls:${hostId}`)!;
    assert.equal(vecs.severity, "warning");
    assert.equal(vecs.remediation.action, "manual");
    const manual = await s.tool("opensphere_hygiene_remediate", { finding_id: vecs.id, dry_run: true });
    assert.equal(manual.data.valid, false, manual.text);

    // reap: plan -> confirm; every file of the unit is deleted through DeleteDatastoreFile_Task
    const plan = await s.tool("opensphere_hygiene_remediate", { finding_id: zombie.id, dry_run: true });
    assert.equal(plan.data.valid, true, plan.text);
    assert.equal(vc.deleted.length, 0);
    const done = await s.tool("opensphere_hygiene_remediate", { finding_id: zombie.id, confirm_token: plan.data.plan.confirm_token });
    assert.equal(done.isError, false, done.text);
    assert.deepEqual([...vc.deleted].sort(), ["[ds1] zombie/z-000001-delta.vmdk", "[ds1] zombie/z-000001.vmdk", "[ds1] zombie/z-ctk.vmdk", "[ds1] zombie/z-flat.vmdk", "[ds1] zombie/z.vmdk"]);

    // 1-click renewal: OpenCA signs the ESXi CSR and the host certificate is installed
    const cplan = await s.tool("opensphere_hygiene_remediate", { finding_id: esxi.id, dry_run: true });
    assert.equal(cplan.data.valid, true, cplan.text);
    const renewed = await s.tool("opensphere_hygiene_remediate", { finding_id: esxi.id, confirm_token: cplan.data.plan.confirm_token });
    assert.equal(renewed.isError, false, renewed.text);
    assert.ok(vc.ops.includes("GenerateCertificateSigningRequest"));
    assert.ok(vc.ops.includes("InstallServerCertificate"));
  } finally {
    await s.app.close();
  }
});

test("Hygiene: an orphan below the crawl depth limit stays open until a complete crawl no longer finds it", async () => {
  const vc = fakeVcenter();
  const s = await startServer(new HypervisorDriverRegistry(undefined, vc.fetcher));
  try {
    const hostId = "host-hyg-vc";
    s.db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, 'esxi-01.lab.test', 'vcenter.test', 'esxi-bridge', 'x', 4, 8192, 'vc', ?)").run(hostId, s.ids.cluster_id, new Date().toISOString());
    s.db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id, external_id) VALUES ('ds-hyg-vc', ?, 'ds1', 'VMFS', 100, 50, '/vmfs/volumes/ds1', ?, 'datastore-1')").run(s.ids.datacenter_id, hostId);
    const openOrphans = async () => {
      const listed = await s.tool("opensphere_hygiene_findings", { kind: "orphan_disk" });
      return (listed.data.items as Json[]).map((f) => f.object_ref).sort();
    };

    await s.tool("opensphere_hygiene_scan", { host_id: hostId });
    assert.deepEqual(await openOrphans(), ["[ds1] vm1/vm1_old.vmdk", "[ds1] zombie/z.vmdk"]);

    // the orphan's folder now sits one level below what the crawl visits
    vc.files["deep/a/b/c/d"] = vc.files.zombie!;
    delete vc.files.zombie;
    for (const folder of ["deep", "deep/a", "deep/a/b", "deep/a/b/c"]) vc.files[folder] = [];
    const partial = await s.tool("opensphere_hygiene_scan", { host_id: hostId });
    assert.match((partial.data.skipped as string[]).join("\n"), /datastore ds1 crawl truncated/);
    assert.equal(partial.data.resolved, 0, "a crawl that skipped folders proves nothing about what it did not find");
    assert.deepEqual(await openOrphans(), ["[ds1] vm1/vm1_old.vmdk", "[ds1] zombie/z.vmdk"]);

    // the folder is really gone and the crawl is complete again
    for (const folder of Object.keys(vc.files)) if (folder.startsWith("deep")) delete vc.files[folder];
    const complete = await s.tool("opensphere_hygiene_scan", { host_id: hostId });
    assert.deepEqual(complete.data.skipped, []);
    assert.equal(complete.data.resolved, 1);
    assert.deepEqual(await openOrphans(), ["[ds1] vm1/vm1_old.vmdk"]);
  } finally {
    await s.app.close();
  }
});

test("Hygiene: a failed folder search fails the datastore crawl and no search starts after it", async () => {
  const vc = fakeVcenter();
  for (const folder of Object.keys(vc.files)) delete vc.files[folder];
  for (let i = 0; i < 12; i++) {
    const top = `f${String(i).padStart(2, "0")}`;
    vc.files[top] = [];
    vc.files[`${top}/sub`] = [["x.vmdk", 1]];
  }
  vc.failFolders.add("f02");
  const transport = new HypervisorDriverRegistry(undefined, vc.fetcher).getEsxiAdapter().transport;
  const host = { id: "host-hyg-vc", name: "esxi-01.lab.test", address: "vcenter.test", driver: "esxi-bridge" as const, cpu_cores: 4, memory_mb: 8192, hypervisor_version: "vc" };

  await assert.rejects(() => browseDatastoreTreeWithMeta(transport, host, "ds1"), /search of f02 failed/);
  // the root and the six folders that had their turn were searched; the six still waiting and every subfolder were not
  const atFailure = [...vc.searched];
  assert.deepEqual([...atFailure].sort(), ["", "f00", "f01", "f02", "f03", "f04", "f05"]);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(vc.searched, atFailure, "nothing is still searching once the crawl has failed");
});

test("Hygiene scheduler: periodic scans run on an interval and stop cleanly", async () => {
  let runs = 0;
  const stop = startHygieneScheduler(async () => { runs++; }, 20);
  await new Promise((r) => setTimeout(r, 90));
  stop();
  const seen = runs;
  assert.ok(seen >= 2, `ran ${seen} times`);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(runs, seen);
});
