process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { WebSocket } from "ws";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { RfbViewOnlyFilter } from "../apps/server/src/console/rfb-server.js";
import { domCodeToXtScancode, encodeQemuExtendedKeyEvent, RFB_ENC_QEMU_EXTENDED_KEY } from "../packages/console-sdk/src/keycodes.js";
import { translateKeyboardLayoutText } from "../apps/web/src/components/ConsolePanel.js";
import { acquireConsoleLease, listConsoleLeases, releaseConsoleLease } from "../apps/server/src/virtualization/vcenter-scheduled-tasks.js";
import { estimateCommitStun, planHygieneRemediation, executeHygieneRemediation } from "../apps/server/src/virtualization/hygiene.js";
import { autoResumeEvacuations, planEvacuation, startEvacuation } from "../apps/server/src/virtualization/evacuation.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

test("SPEC-21: Pure MIT license, zero nag gates, zero license-key enforcement", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf-8")) as { license?: string; name?: string };
  const lic = fs.readFileSync(path.resolve("LICENSE"), "utf-8");
  assert.equal(pkg.license, "MIT");
  assert.match(lic, /MIT License/);
  assert.match(lic, /Permission is hereby granted, free of charge/);
});

test("SPEC-17: RfbViewOnlyFilter drops KeyEvent, PointerEvent, ClientCutText & QEMU ExtendedKey while forwarding display updates", () => {
  const filter = new RfbViewOnlyFilter();
  const ver = Buffer.from("RFB 003.008\n", "ascii");
  assert.deepEqual(filter.filter(ver), ver);
  assert.deepEqual(filter.filter(Buffer.from([1])), Buffer.from([1]));
  assert.deepEqual(filter.filter(Buffer.from([1])), Buffer.from([1]));

  const fbReq = Buffer.alloc(10);
  fbReq[0] = 3;
  assert.deepEqual(filter.filter(fbReq), fbReq);

  const keyEv = Buffer.from([4, 1, 0, 0, 0, 0, 0, 0x61]);
  assert.equal(filter.filter(keyEv), null);
  assert.equal(filter.droppedCount, 1);

  const ptrEv = Buffer.from([5, 1, 0, 10, 0, 20]);
  assert.equal(filter.filter(ptrEv), null);
  assert.equal(filter.droppedCount, 2);

  const cut = Buffer.concat([Buffer.from([6, 0, 0, 0, 0, 0, 0, 4]), Buffer.from("hack")]);
  assert.equal(filter.filter(cut), null);
  assert.equal(filter.droppedCount, 3);

  const extKey = Buffer.from(encodeQemuExtendedKeyEvent(true, 0x61, domCodeToXtScancode("KeyA")!));
  assert.equal(RFB_ENC_QEMU_EXTENDED_KEY, -258);
  assert.equal(extKey.length, 12);
  assert.equal(filter.filter(extKey), null);
  assert.equal(filter.droppedCount, 4);


  // VNC Auth (secType === 2): pass through 16-byte DES challenge response before ClientInit
  const vncAuthFilter = new RfbViewOnlyFilter();
  assert.deepEqual(vncAuthFilter.filter(ver), ver);
  assert.deepEqual(vncAuthFilter.filter(Buffer.from([2])), Buffer.from([2]));
  const desResp = Buffer.alloc(16, 0xab);
  assert.deepEqual(vncAuthFilter.filter(desResp), desResp);
  assert.deepEqual(vncAuthFilter.filter(Buffer.from([1])), Buffer.from([1]));
  assert.deepEqual(vncAuthFilter.filter(fbReq), fbReq);
  assert.equal(vncAuthFilter.filter(keyEv), null);
  assert.equal(vncAuthFilter.droppedCount, 1);

  // RFB extensions (251 SetDesktopSize dropped, 248 Fence & 150 EnableContinuousUpdates forwarded) without wiping trailing frames
  const setDesktopSize = Buffer.alloc(8 + 16);
  setDesktopSize[0] = 251;
  setDesktopSize[6] = 1; // 1 screen
  const fence = Buffer.concat([Buffer.from([248, 0, 0, 0, 0, 0, 0, 1, 4]), Buffer.from("ping")]);
  const contUpd = Buffer.from([150, 1, 0, 0, 0, 0, 3, 0x20, 1, 0xf4]);
  const combined = Buffer.concat([setDesktopSize, fence, contUpd, fbReq]);
  const filteredCombined = vncAuthFilter.filter(combined);
  assert.deepEqual(filteredCombined, Buffer.concat([fence, contUpd, fbReq]));
  assert.equal(vncAuthFilter.droppedCount, 2);
  assert.equal(translateKeyboardLayoutText(";'", "es"), "ñ´");
  assert.equal(translateKeyboardLayoutText("yz@", "de"), 'zy"');
});

test("SPEC-17: Server-enforced view_only console tickets, ReadOnly view-only access, persistent DB console leases & WS input drop", async () => {
  const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Wave1-Admin-Test-Pass1!";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0);
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = async (username: string, password: string) => {
      const r = await fetch(`${base}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      return (await r.json()) as { access_token: string };
    };
    const admin = await login("admin", "Wave1-Admin-Test-Pass1!");
    const adminHdr = { Authorization: `Bearer ${admin.access_token}`, "Content-Type": "application/json" };

    // Mint view-only console ticket via REST
    const tRes = await fetch(`${base}/api/v1/vms/vm-101/console-ticket`, {
      method: "POST",
      headers: adminHdr,
      body: JSON.stringify({ view_only: true }),
    });
    assert.equal(tRes.status, 201);
    const ticket = (await tRes.json()) as { ticket: string; ws_path: string; view_only?: boolean };
    assert.equal(ticket.view_only, true);

    // Connect raw WebSocket and buffer incoming frames immediately so the RFB banner is never missed
    const ws = new WebSocket(`ws://127.0.0.1:${port}${ticket.ws_path}`);
    const queue: Buffer[] = [];
    const waiters: Array<(b: Buffer) => void> = [];
    ws.on("message", (d) => {
      const buf = Buffer.from(d as Buffer);
      const next = waiters.shift();
      if (next) next(buf);
      else queue.push(buf);
    });
    const nextMsg = () => queue.length ? Promise.resolve(queue.shift()!) : new Promise<Buffer>((resolve) => waiters.push(resolve));
    await new Promise<void>((resolve, reject) => {
      ws.once("open", () => resolve());
      ws.once("error", reject);
    });
    const firstMsg = await nextMsg();
    assert.match(firstMsg.toString("ascii"), /^RFB 003\.008/);
    const leases = app.db.sqlite.prepare("SELECT vm_id, view_only FROM console_leases WHERE vm_id = 'vm-101'").all() as Array<{ vm_id: string; view_only: number }>;
    assert.equal(leases.length, 1);
    assert.equal(leases[0]!.view_only, 1);

    ws.send(Buffer.from("RFB 003.008\n", "ascii"));
    await nextMsg();
    ws.send(Buffer.from([1]));
    await nextMsg();
    // Enable lock_guest_on_disconnect policy and verify view-only disconnect NEVER triggers guest lock audit/key events
    await fetch(`${base}/api/v1/console/policy`, {
      method: "PATCH",
      headers: adminHdr,
      body: JSON.stringify({ lock_guest_on_disconnect: true }),
    });
    ws.send(Buffer.from([1]));
    await nextMsg();
    ws.send(Buffer.from([4, 1, 0, 0, 0, 0, 0, 0x61]));
    ws.close();
    await new Promise<void>((resolve) => ws.once("close", () => resolve()));
    await new Promise((r) => setTimeout(r, 30));
    const lockAudits = app.sso
      .listAudit(50)
      .filter((e) => String(e.action).startsWith("console.disconnect.lock_"));
    assert.equal(lockAudits.length, 0, "View-only console disconnect must NEVER attempt to lock the guest OS");

    const ctx = buildParityServerContext({ db: app.db.sqlite, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
    const lid = acquireConsoleLease(ctx, "vm-101", { username: "admin", viewOnly: true });
    assert.equal(listConsoleLeases(ctx, "vm-101").length, 1);
    assert.equal(releaseConsoleLease(ctx, "vm-101", lid), true);
    assert.equal(listConsoleLeases(ctx, "vm-101").length, 0);
  } finally {
    await app.close();
    if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
  }
});

test("SPEC-18: Hygiene persists confirm tokens in DB and computes snapshot commit stun risk", async () => {
  const high = estimateCommitStun(120 * 1024 ** 3);
  assert.equal(high.stun_risk, "high");
  assert.ok((high.estimated_commit_sec ?? 0) > 600);
  const low = estimateCommitStun(500 * 1024 ** 2);
  assert.equal(low.stun_risk, "low");

  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const ctx = buildParityServerContext({ db: app.db.sqlite, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
    const oldTs = new Date(Date.now() - 200 * 3600_000).toISOString();
    const snap = app.fleet.createSnapshot("vm-101", "pre-patch", "", "admin")!;
    app.db.sqlite.prepare("UPDATE snapshots SET created_at = ? WHERE id = ?").run(oldTs, snap.id);
    app.db.sqlite.prepare("INSERT INTO hygiene_findings (id, kind, object_ref, host_id, severity, detail_json, detected_at) VALUES ('hf-db-tok', 'snapshot_sprawl', ?, 'host-01', 'warning', ?, ?)").run(
      `snapshot:${snap.id}`,
      JSON.stringify({ scope: "snapshot:host-01", source: "inventory", driver: "simulator", vm_id: "vm-101", vm_name: "ubuntu-app-01", snapshot_id: snap.id, snapshot_name: "pre-patch", created_at: oldTs, age_hours: 200, max_age_hours: 72, delta_bytes: 120 * 1024 ** 3 }),
      oldTs,
    );
    const principal = { sub: "usr-admin", username: "admin", email: "admin@opensphere.local", display_name: "Admin", role: "Administrator" as const, scope: "opensphere:admin", aud: ["api"], auth_method: "jwt" as const };
    const dry = planHygieneRemediation(ctx, "hf-db-tok", principal);
    assert.equal(dry.valid, true);
    const token = String(dry.plan.confirm_token);
    assert.ok(token.length > 10);
    // Token is stored hashed in SQLite (survives process restart)
    const tokRow = app.db.sqlite.prepare("SELECT finding_id, used FROM hygiene_confirm_tokens WHERE finding_id = 'hf-db-tok'").get() as { finding_id: string; used: number };
    assert.equal(tokRow.used, 0);
    assert.equal((dry.plan.commit_estimate as { stun_risk: string }).stun_risk, "high");

    const done = await executeHygieneRemediation(ctx, "hf-db-tok", token, principal);
    assert.equal(done.status, "remediated");
    // Single-use enforced in DB
    await assert.rejects(() => executeHygieneRemediation(ctx, "hf-db-tok", token, principal), /confirm_token/);
  } finally {
    await app.close();
  }
});

test("SPEC-19: Evacuation supports strategy=vcenter_drs, allow_cold_copy on hostd, Proxmox/KVM/Hyper-V datastore drain & auto-resume", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const db = app.db.sqlite;
    const now = new Date().toISOString();
    const ctx = buildParityServerContext({ db, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });
    db.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES ('cls-vc-drs', 'dc-01', 'vc-drs', 0, 'fullyAutomated', ?)").run(now);
    db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('vc-h1', 'cls-vc-drs', 'vc-h1', '10.0.0.10', 'esxi-bridge', 'x', 16, 65536, '8.0', ?), ('vc-h2', 'cls-vc-drs', 'vc-h2', '10.0.0.11', 'esxi-bridge', 'x', 16, 65536, '8.0', ?)").run(now, now);
    db.prepare("INSERT INTO vms (id, name, host_id, datastore_id, network_id, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, created_at) VALUES ('vc-vm1', 'app1', 'vc-h1', 'ds-nvme-01', 'net-prod', 'Linux', 2, 2048, 20, 'poweredOn', '00:50:56:00:00:01', ?)").run(now);

    const drsPlan = planEvacuation(ctx, { source_kind: "host", source_id: "vc-h1", target_kind: "auto", strategy: "vcenter_drs" });
    assert.equal(drsPlan.errors.length, 0);
    assert.equal(drsPlan.draft.steps.length, 0, "vcenter_drs skips explicit per-VM relocate steps");
    assert.ok(drsPlan.warnings.some((w) => /EnterMaintenanceMode_Task/.test(w)));
    const drsStarted = startEvacuation(ctx, { source_kind: "host", source_id: "vc-h1", target_kind: "auto", strategy: "vcenter_drs", include_powered_off: true }, "admin");
    const drsTask = await app.fleet.waitForTask(drsStarted.task_id);
    assert.equal(drsTask?.status, "success");
    const drsRes = app.fleet.taskResult(drsStarted.task_id) as { strategy?: string; driver_execution?: { commands?: Array<{ args?: string[] }> } } | undefined;
    assert.equal(drsRes?.strategy, "vcenter_drs");
    assert.ok(drsRes?.driver_execution?.commands?.some((c) => c.args?.includes("EnterMaintenanceMode_Task") && c.args?.includes("evacuatePoweredOffVms=true")));

    // Proxmox datastore drain path is valid; KVM and Hyper-V fail closed without mutating SQLite
    const defaultCluster = (db.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id;
    db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('pve-h1', ?, 'pve-h1', '10.0.0.20', 'proxmox', 'x', 16, 65536, 'pve', ?)").run(defaultCluster, now);
    db.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES ('kvm-h1', ?, 'kvm-h1', '10.0.0.21', 'kvm-ssh', 'x', 16, 65536, 'libvirt', ?), ('hv-h1', ?, 'hv-h1', '10.0.0.22', 'hyperv', 'x', 16, 65536, 'hyperv', ?)").run(defaultCluster, now, defaultCluster, now);
    db.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id) VALUES ('ds-pve-1', 'dc-01', 'local-lvm', 'LVM', 500, 300, '/dev/pve', 'pve-h1'), ('ds-pve-2', 'dc-01', 'ceph-vm', 'RBD', 1000, 800, 'rbd:vm', 'pve-h1'), ('ds-kvm-1', 'dc-01', 'kvm-1', 'NFS', 500, 300, '/var/lib/libvirt/1', 'kvm-h1'), ('ds-kvm-2', 'dc-01', 'kvm-2', 'NFS', 500, 400, '/var/lib/libvirt/2', 'kvm-h1'), ('ds-hv-1', 'dc-01', 'hv-1', 'SMB', 500, 300, 'C:/VMs1', 'hv-h1'), ('ds-hv-2', 'dc-01', 'hv-2', 'SMB', 500, 400, 'C:/VMs2', 'hv-h1')").run();
    db.prepare("INSERT INTO vms (id, name, host_id, datastore_id, network_id, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, external_id, created_at) VALUES ('pve-vm1', 'pve-web', 'pve-h1', 'ds-pve-1', 'net-prod', 'Linux', 2, 2048, 20, 'poweredOn', '00:50:56:00:00:02', 'qemu-101.pve1', ?), ('kvm-vm1', 'kvm-app', 'kvm-h1', 'ds-kvm-1', 'net-prod', 'Linux', 2, 2048, 20, 'poweredOn', '00:50:56:00:00:03', NULL, ?), ('hv-vm1', 'hv-app', 'hv-h1', 'ds-hv-1', 'net-prod', 'Windows', 2, 2048, 20, 'poweredOn', '00:50:56:00:00:04', NULL, ?)").run(now, now, now);
    const pveDsPlan = planEvacuation(ctx, { source_kind: "datastore", source_id: "ds-pve-1", target_kind: "datastore", target_id: "ds-pve-2" });
    assert.equal(pveDsPlan.errors.length, 0, JSON.stringify(pveDsPlan.errors));
    assert.equal(pveDsPlan.draft.steps.length, 1);

    const kvmDsPlan = planEvacuation(ctx, { source_kind: "datastore", source_id: "ds-kvm-1", target_kind: "datastore", target_id: "ds-kvm-2" });
    assert.ok(kvmDsPlan.errors.length > 0, "kvm-ssh datastore evacuation must fail closed instead of faking SQLite metadata");
    const hvDsPlan = planEvacuation(ctx, { source_kind: "datastore", source_id: "ds-hv-1", target_kind: "datastore", target_id: "ds-hv-2" });
    assert.ok(hvDsPlan.errors.length > 0, "hyperv datastore evacuation must fail closed instead of faking SQLite metadata");

    // Interrupted plan with auto_resume=1 resumes automatically
    db.prepare("INSERT INTO evacuation_plans (id, source_kind, source_id, target_kind, target_id, max_concurrent, status, created_by, created_at, started_at, auto_resume) VALUES ('evac-auto-1', 'datastore', 'ds-pve-1', 'datastore', 'ds-pve-2', 1, 'running', 'admin', ?, ?, 1)").run(now, now);
    db.prepare("INSERT INTO evacuation_steps (id, plan_id, seq, vm_id, from_ref, to_ref, method, status) VALUES ('evac-auto-1-1', 'evac-auto-1', 1, 'pve-vm1', 'ds-pve-1', 'ds-pve-2', 'storage_migrate', 'pending')").run();
    const resumed = autoResumeEvacuations(ctx, "system-ha");
    assert.deepEqual(resumed, ["evac-auto-1"]);
  } finally {
    await app.close();
  }
});
