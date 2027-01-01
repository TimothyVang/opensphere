// hostd storage-native snapshots (Ceph RBD / ZFS zvol, guest fs-freeze via QGA) and QEMU dirty-bitmap incremental
// backups. Every external command is captured by an argv recorder and QEMU is an in-process fake QMP socket: no real
// rbd, zfs, qemu-img or QEMU is executed.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { startFakeQmp, type FakeQmpCommand, type FakeQmpServer } from "./fakes/fake-qmp.js";
import { diskBackend, nativeSnapshotDeps } from "../apps/hostd/src/native-snapshot.js";
import { backupStreamDeps } from "../apps/hostd/src/backup-stream.js";

type Call = { cmd: string; args: string[] };

function vmRecord(id: string, over: Record<string, unknown>): Record<string, unknown> {
  return {
    id,
    name: id,
    guest_os: "linux",
    vcpus: 1,
    memory_mb: 512,
    disk_gb: 10,
    disk_path: "",
    mac_address: "52:54:00:00:00:01",
    vnc_display: 1,
    vnc_port: 5901,
    vnc_backend: "127.0.0.1:5901",
    qmp_socket: path.join(os.tmpdir(), `${id}-missing.qmp`),
    power_state: "poweredOff",
    pid: null,
    accel: "tcg",
    arch: "x86_64",
    created_at: new Date().toISOString(),
    ...over,
  };
}

async function waitJob(base: string, auth: Record<string, string>, route: string): Promise<Record<string, unknown>> {
  for (let i = 0; i < 200; i++) {
    const r = await fetch(`${base}${route}`, { headers: auth });
    const j = (await r.json()) as Record<string, unknown>;
    if (j.status !== "running") return j;
    await new Promise((res) => setTimeout(res, 10));
  }
  throw new Error(`job ${route} never finished`);
}

test("diskBackend classifies Ceph RBD, ZFS zvol and file (qcow2) disks", () => {
  assert.deepEqual(diskBackend("rbd:pool1/vm-a"), { kind: "rbd", pool: "pool1", image: "vm-a", spec: "pool1/vm-a" });
  assert.deepEqual(diskBackend("/dev/zvol/tank/vms/vm-b"), { kind: "zvol", dataset: "tank/vms/vm-b" });
  assert.deepEqual(diskBackend("/var/lib/opensphere-hostd/disks/vm-c.qcow2"), { kind: "file" });
  assert.throws(() => diskBackend("rbd:pool1/../x"), /invalid RBD/);
});

test("hostd: RBD/ZFS snapshots use rbd snap / zfs snapshot argv with QGA fs-freeze; QEMU dirty-bitmap backups over QMP", async (t) => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-bsnap-"));
  const log: string[] = [];
  const calls: Call[] = [];
  const origSnapRun = nativeSnapshotDeps.run;
  const origQga = nativeSnapshotDeps.qgaSocketFor;
  const origBkRun = backupStreamDeps.run;
  const origQemuImg = backupStreamDeps.qemuImgBin;

  const qga: FakeQmpServer = await startFakeQmp(
    (c) => {
      log.push(`qga:${c.execute}`);
      if (c.execute === "guest-fsfreeze-freeze") return { return: 2 };
      if (c.execute === "guest-fsfreeze-thaw") return { return: 2 };
      return undefined;
    },
    { greeting: false },
  );

  const bitmaps = new Map<string, { name: string; count: number; granularity: number; persistent: boolean }>();
  const qmp: FakeQmpServer = await startFakeQmp((c: FakeQmpCommand) => {
    log.push(`qmp:${c.execute}`);
    const a = c.arguments ?? {};
    switch (c.execute) {
      case "query-block":
        return {
          return: [{ device: "", qdev: "vdisk0", inserted: { "node-name": "disk0", "dirty-bitmaps": [...bitmaps.values()] } }],
        };
      case "blockdev-add":
      case "blockdev-del":
        return { return: {} };
      case "transaction": {
        const actions = (a.actions as Array<{ type: string; data: Record<string, unknown> }>) ?? [];
        let job = "";
        for (const act of actions) {
          if (act.type === "block-dirty-bitmap-add") bitmaps.set(String(act.data.name), { name: String(act.data.name), count: 0, granularity: 65536, persistent: Boolean(act.data.persistent) });
          if (act.type === "blockdev-backup") job = String(act.data["job-id"]);
        }
        return { return: {}, events: job ? [{ event: "BLOCK_JOB_COMPLETED", data: { device: job, len: 10737418240, offset: 10737418240, speed: 0, type: "backup" } }] : [] };
      }
      case "blockdev-backup":
        return { return: {}, events: [{ event: "BLOCK_JOB_COMPLETED", data: { device: String(a["job-id"]), len: 1048576, offset: 1048576, speed: 0, type: "backup" } }] };
      default:
        return undefined;
    }
  });

  nativeSnapshotDeps.qgaSocketFor = (vm) => (vm.id === "vm-zfs" ? qga.path : null);
  nativeSnapshotDeps.run = async (cmd, args) => {
    calls.push({ cmd, args });
    log.push(`run:${path.basename(cmd)} ${args.join(" ")}`);
    if (args[0] === "snap" && args[1] === "ls") return { stdout: JSON.stringify([{ id: 4, name: "gold", size: 1, protected: "true" }]), stderr: "" };
    if (args[0] === "get" && args.includes("guid")) return { stdout: "12345678\n", stderr: "" };
    return { stdout: "", stderr: "" };
  };
  backupStreamDeps.qemuImgBin = () => "qemu-img";
  backupStreamDeps.run = async (cmd, args) => {
    calls.push({ cmd, args });
    log.push(`run:${cmd} ${args.join(" ")}`);
    if (args[0] === "info") return { stdout: JSON.stringify({ "virtual-size": 10737418240, format: "qcow2" }), stderr: "" };
    if (args[0] === "create") fs.writeFileSync(args[args.length - 2]!, Buffer.alloc(4096));
    if (args[0] === "convert") {
      const dest = args[args.length - 1]!;
      if (!dest.startsWith("rbd:") && !dest.startsWith("/dev/")) fs.writeFileSync(dest, Buffer.alloc(8192));
    }
    return { stdout: "", stderr: "" };
  };

  // Stand-in QEMU process: hostd checks liveness with signal 0 and kills it on close().
  const idle = spawn(process.execPath, [path.join(import.meta.dirname, "fakes", "idle-child.mjs")], { stdio: "ignore" });
  const fakePid = idle.pid!;
  const qcowDisk = path.join(stateDir, "disks", "vm-q.qcow2");
  fs.mkdirSync(path.dirname(qcowDisk), { recursive: true });
  fs.writeFileSync(qcowDisk, Buffer.alloc(1024));
  fs.writeFileSync(
    path.join(stateDir, "vms.json"),
    JSON.stringify([
      vmRecord("vm-rbd", { disk_path: "rbd:pool1/vm-rbd-disk" }),
      vmRecord("vm-zfs", { disk_path: "/dev/zvol/tank/vms/vm-zfs", pid: fakePid, power_state: "poweredOn", qmp_socket: qmp.path }),
      vmRecord("vm-q", { disk_path: qcowDisk, pid: fakePid, power_state: "poweredOn", qmp_socket: qmp.path }),
    ]),
  );

  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "bsnap-a", stateDir, datastores: {} });
  const port = await hostd.listen();
  const base = `http://127.0.0.1:${port}`;
  const auth = { Authorization: "Bearer t0k", "Content-Type": "application/json" };
  const post = (route: string, body: unknown) => fetch(`${base}${route}`, { method: "POST", headers: auth, body: JSON.stringify(body) });

  t.after(async () => {
    nativeSnapshotDeps.run = origSnapRun;
    nativeSnapshotDeps.qgaSocketFor = origQga;
    backupStreamDeps.run = origBkRun;
    backupStreamDeps.qemuImgBin = origQemuImg;
    await hostd.close();
    idle.kill();
    await qmp.close();
    await qga.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  });

  // ---- Ceph RBD (stopped VM): snap create + protect, rollback, unprotect + rm ----
  let r = await post("/host/v1/vms/vm-rbd/snapshots", { name: "gold", protect: true });
  assert.equal(r.status, 201, await r.clone().text());
  const rbdCreate = (await r.json()) as Record<string, unknown>;
  assert.equal(rbdCreate.backend, "rbd");
  assert.equal(rbdCreate.protected, true);
  assert.deepEqual(calls.map((c) => c.args), [
    ["snap", "create", "pool1/vm-rbd-disk@gold"],
    ["snap", "protect", "pool1/vm-rbd-disk@gold"],
    ["snap", "ls", "--format", "json", "pool1/vm-rbd-disk"],
  ]);
  calls.length = 0;
  r = await post("/host/v1/vms/vm-rbd/snapshots/gold/revert", {});
  assert.equal(r.status, 200);
  assert.deepEqual(calls.map((c) => c.args), [["snap", "rollback", "--no-progress", "pool1/vm-rbd-disk@gold"]]);
  calls.length = 0;
  r = await fetch(`${base}/host/v1/vms/vm-rbd/snapshots/gold`, { method: "DELETE", headers: auth });
  assert.equal(r.status, 200);
  assert.deepEqual(calls.map((c) => c.args), [
    ["snap", "ls", "--format", "json", "pool1/vm-rbd-disk"],
    ["snap", "unprotect", "pool1/vm-rbd-disk@gold"],
    ["snap", "rm", "--no-progress", "pool1/vm-rbd-disk@gold"],
  ]);

  // ---- ZFS zvol (running VM): freeze -> zfs snapshot -> thaw; revert refused while running ----
  calls.length = 0;
  log.length = 0;
  r = await post("/host/v1/vms/vm-zfs/snapshots", { name: "pre-patch" });
  assert.equal(r.status, 201, await r.clone().text());
  const zfsCreate = (await r.json()) as Record<string, unknown>;
  assert.equal(zfsCreate.backend, "zfs");
  assert.equal(zfsCreate.quiesced, true);
  assert.deepEqual(log, ["qga:guest-fsfreeze-freeze", "run:zfs snapshot tank/vms/vm-zfs@pre-patch", "qga:guest-fsfreeze-thaw",
    "run:zfs get -Hp -o value guid tank/vms/vm-zfs@pre-patch"]);
  r = await post("/host/v1/vms/vm-zfs/snapshots/pre-patch/revert", {});
  assert.equal(r.status, 409);
  calls.length = 0;
  r = await fetch(`${base}/host/v1/vms/vm-zfs/snapshots/pre-patch`, { method: "DELETE", headers: auth });
  assert.equal(r.status, 200);
  assert.deepEqual(calls.map((c) => c.args), [["destroy", "tank/vms/vm-zfs@pre-patch"]]);
  r = await post("/host/v1/vms/vm-zfs/snapshots", { name: "bad;name" });
  assert.equal(r.status, 400);

  // ---- QEMU dirty-bitmap backups on a running qcow2 VM ----
  calls.length = 0;
  qmp.commands.length = 0;
  r = await post("/host/v1/vms/vm-q/backup/export", { point_id: "p1", mode: "full" });
  assert.equal(r.status, 202, await r.clone().text());
  let job = await waitJob(base, auth, "/host/v1/vms/vm-q/backup/export/bk-p1");
  assert.equal(job.status, "complete", String(job.error));
  assert.equal(job.bitmap, "os-cbt-p1");
  const p1Path = path.join(stateDir, "backups", "vm-q", "disk0", "p1.qcow2");
  assert.equal(job.target_path, p1Path);
  assert.deepEqual(calls.map((c) => [c.cmd, ...c.args]), [
    ["qemu-img", "info", "-U", "--output=json", qcowDisk],
    ["qemu-img", "create", "-q", "-f", "qcow2", p1Path, "10737418240"],
  ]);
  const addTgt = qmp.commands.find((c) => c.execute === "blockdev-add")!;
  assert.deepEqual(addTgt.arguments, { driver: "qcow2", "node-name": "os-bk-p1", file: { driver: "file", filename: p1Path } });
  const txn = qmp.commands.find((c) => c.execute === "transaction")!;
  assert.deepEqual(txn.arguments, {
    actions: [
      { type: "block-dirty-bitmap-add", data: { node: "disk0", name: "os-cbt-p1", persistent: true } },
      { type: "blockdev-backup", data: { "job-id": "bk-p1", device: "disk0", target: "os-bk-p1", sync: "full" } },
    ],
  });
  assert.ok(qmp.commands.some((c) => c.execute === "blockdev-del" && c.arguments?.["node-name"] === "os-bk-p1"));

  // incremental against the bitmap: target qcow2 backed by the parent point, sync=incremental
  bitmaps.get("os-cbt-p1")!.count = 1048576;
  calls.length = 0;
  qmp.commands.length = 0;
  r = await post("/host/v1/vms/vm-q/backup/export", { point_id: "p2", mode: "incremental", parent_point_id: "p1", bitmap: "os-cbt-p1" });
  assert.equal(r.status, 202, await r.clone().text());
  job = await waitJob(base, auth, "/host/v1/vms/vm-q/backup/export/bk-p2");
  assert.equal(job.status, "complete", String(job.error));
  assert.equal(job.dirty_bytes, 1048576);
  const p2Path = path.join(stateDir, "backups", "vm-q", "disk0", "p2.qcow2");
  assert.deepEqual(calls.map((c) => [c.cmd, ...c.args]), [
    ["qemu-img", "info", "-U", "--output=json", qcowDisk],
    ["qemu-img", "create", "-q", "-f", "qcow2", "-b", p1Path, "-F", "qcow2", p2Path, "10737418240"],
  ]);
  assert.deepEqual(qmp.commands.find((c) => c.execute === "blockdev-add")!.arguments, {
    driver: "qcow2",
    "node-name": "os-bk-p2",
    file: { driver: "file", filename: p2Path },
    backing: null,
  });
  assert.deepEqual(qmp.commands.find((c) => c.execute === "blockdev-backup")!.arguments, {
    "job-id": "bk-p2",
    device: "disk0",
    target: "os-bk-p2",
    sync: "incremental",
    bitmap: "os-cbt-p1",
  });

  // bitmaps listing over QMP
  r = await fetch(`${base}/host/v1/vms/vm-q/backup/bitmaps`, { headers: auth });
  assert.equal(r.status, 200);
  const bl = (await r.json()) as { items: Array<{ name: string; dirty_bytes: number }> };
  assert.ok(bl.items.some((b) => b.name === "os-cbt-p1"));

  // a missing bitmap (e.g. non-persistent bitmap lost across a QEMU restart) is a 409: the chain needs a new full
  r = await post("/host/v1/vms/vm-q/backup/export", { point_id: "p3", mode: "incremental", parent_point_id: "p2", bitmap: "os-cbt-gone" });
  assert.equal(r.status, 409);
  // unknown parent point
  r = await post("/host/v1/vms/vm-q/backup/export", { point_id: "p4", mode: "incremental", parent_point_id: "nope", bitmap: "os-cbt-p1" });
  assert.equal(r.status, 404);
  // restore refused while the VM runs
  r = await post("/host/v1/vms/vm-q/backup/restore", { point_id: "p2" });
  assert.equal(r.status, 409);

  // ---- stopped RBD VM: offline full via qemu-img convert, then restore of the chain into the RBD image ----
  calls.length = 0;
  r = await post("/host/v1/vms/vm-rbd/backup/export", { point_id: "r1", mode: "full" });
  assert.equal(r.status, 202);
  job = await waitJob(base, auth, "/host/v1/vms/vm-rbd/backup/export/bk-r1");
  assert.equal(job.status, "complete", String(job.error));
  assert.equal(job.bitmap, null, "raw RBD cannot hold a persistent bitmap; the next point is a full");
  const r1Path = path.join(stateDir, "backups", "vm-rbd", "disk0", "r1.qcow2");
  assert.deepEqual(calls.map((c) => [c.cmd, ...c.args]), [["qemu-img", "convert", "-O", "qcow2", "rbd:pool1/vm-rbd-disk", r1Path]]);
  r = await post("/host/v1/vms/vm-rbd/backup/export", { point_id: "r2", mode: "incremental", parent_point_id: "r1", bitmap: "os-cbt-r1" });
  assert.equal(r.status, 409, "incremental needs a running QEMU with the bitmap");
  calls.length = 0;
  r = await post("/host/v1/vms/vm-rbd/backup/restore", { point_id: "r1" });
  assert.equal(r.status, 202);
  job = await waitJob(base, auth, "/host/v1/vms/vm-rbd/backup/restore/rs-r1");
  assert.equal(job.status, "complete", String(job.error));
  assert.deepEqual(calls.map((c) => [c.cmd, ...c.args]), [["qemu-img", "convert", "-n", "-O", "raw", r1Path, "rbd:pool1/vm-rbd-disk"]]);
});
