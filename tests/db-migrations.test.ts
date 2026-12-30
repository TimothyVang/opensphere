// This suite runs the server on file databases and relies on the test fixtures (sample hosts, VMs, library items).
process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import { applyNumberedMigrations } from "../apps/server/src/db/migrations.js";

test("Migration: pre-hostd databases get the hostd driver without losing hosts or VMs", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-migrate-"));
  const file = path.join(dir, "old.sqlite");
  const prev = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Migration-Test-Admin-1";
  try {
    new OpenSphereDB(file).close();

    // Downgrade `hosts` to the constraint shipped before the hostd driver existed.
    const raw = new DatabaseSync(file);
    const sql = (raw.prepare("SELECT sql FROM sqlite_master WHERE name = 'hosts'").get() as { sql: string }).sql;
    const counts = {
      hosts: (raw.prepare("SELECT COUNT(*) n FROM hosts").get() as { n: number }).n,
      vms: (raw.prepare("SELECT COUNT(*) n FROM vms").get() as { n: number }).n,
    };
    assert.ok(counts.hosts > 0 && counts.vms > 0, "seeded data to carry over");
    raw.exec("PRAGMA foreign_keys = OFF");
    raw.exec(sql.replace("CREATE TABLE hosts (", "CREATE TABLE hosts_old (").replace("'simulator', 'hostd', ", "'simulator', "));
    raw.exec("INSERT INTO hosts_old SELECT * FROM hosts; DROP TABLE hosts; ALTER TABLE hosts_old RENAME TO hosts;");
    assert.ok(!(raw.prepare("SELECT sql FROM sqlite_master WHERE name = 'hosts'").get() as { sql: string }).sql.includes("'hostd'"));
    raw.close();

    const db = new OpenSphereDB(file);
    db.close();

    const after = new DatabaseSync(file);
    const upgraded = (after.prepare("SELECT sql FROM sqlite_master WHERE name = 'hosts'").get() as { sql: string }).sql;
    assert.ok(upgraded.includes("'hostd'"), "hosts.driver CHECK now allows hostd");
    assert.equal((after.prepare("SELECT COUNT(*) n FROM hosts").get() as { n: number }).n, counts.hosts);
    assert.equal((after.prepare("SELECT COUNT(*) n FROM vms").get() as { n: number }).n, counts.vms);
    assert.deepEqual(after.prepare("PRAGMA foreign_key_check").all(), []);
    after.exec("PRAGMA foreign_keys = ON");
    const cluster = (after.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id;
    after
      .prepare(
        "INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, ?, ?, 'hostd', 'x', 4, 4096, 'qemu', ?)",
      )
      .run("host-mig", cluster, "mig-hostd", "127.0.0.1:8445", new Date().toISOString());
    after.close();

    // Second open is a no-op.
    new OpenSphereDB(file).close();
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Migration: pre-lease database without lease_expires_at or host_id columns upgrades cleanly with all indexes", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-migrate-lease-"));
  const file = path.join(dir, "legacy.sqlite");
  const prev = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Migration-Test-Admin-2";
  try {
    new OpenSphereDB(file).close();
    const raw = new DatabaseSync(file);
    raw.exec("DROP INDEX IF EXISTS idx_vms_lease_due");
    raw.exec("ALTER TABLE vms DROP COLUMN lease_expires_at");
    raw.exec("ALTER TABLE vms DROP COLUMN lease_action");
    raw.exec("ALTER TABLE vms DROP COLUMN lease_snapshot_id");
    raw.close();

    const db = new OpenSphereDB(file);
    const idx = db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_vms_lease_due'").get() as { name?: string } | undefined;
    assert.equal(idx?.name, "idx_vms_lease_due");
    db.close();
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const WORKFLOW_TABLES = ["proxmox_endpoints", "evacuation_plans", "evacuation_steps", "guest_exec_results", "hygiene_findings", "backup_chains"];

test("Migration 0001 operator_workflows: creates the workflow tables once, and pre-proxmox databases accept proxmox hosts", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-migrate-0001-"));
  const file = path.join(dir, "workflows.sqlite");
  const prev = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "Migration-Test-Admin-3";
  try {
    new OpenSphereDB(file).close();

    // Simulate a database from before migration 0001 and before the proxmox driver.
    const raw = new DatabaseSync(file);
    const tables = (raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((r) => r.name);
    for (const t of WORKFLOW_TABLES) assert.ok(tables.includes(t), `${t} exists on a fresh database`);
    assert.deepEqual(raw.prepare("SELECT id, name FROM schema_migrations").all().map((r) => ({ ...r })), [{ id: 1, name: "operator_workflows" }, { id: 2, name: "vm_isolation" }, { id: 3, name: "enterprise_readiness" }]);
    const hostCount = (raw.prepare("SELECT COUNT(*) n FROM hosts").get() as { n: number }).n;
    const sql = (raw.prepare("SELECT sql FROM sqlite_master WHERE name = 'hosts'").get() as { sql: string }).sql;
    raw.exec("PRAGMA foreign_keys = OFF");
    for (const t of WORKFLOW_TABLES) raw.exec(`DROP TABLE ${t}`);
    raw.exec("DROP TABLE schema_migrations");
    raw.exec(sql.replace("CREATE TABLE hosts (", "CREATE TABLE hosts_old (").replace(", 'proxmox'", ""));
    raw.exec("INSERT INTO hosts_old SELECT * FROM hosts; DROP TABLE hosts; ALTER TABLE hosts_old RENAME TO hosts;");
    assert.ok(!(raw.prepare("SELECT sql FROM sqlite_master WHERE name = 'hosts'").get() as { sql: string }).sql.includes("'proxmox'"));
    raw.close();

    new OpenSphereDB(file).close();

    const after = new DatabaseSync(file);
    after.exec("PRAGMA foreign_keys = ON");
    const upgraded = (after.prepare("SELECT sql FROM sqlite_master WHERE name = 'hosts'").get() as { sql: string }).sql;
    assert.ok(upgraded.includes("'proxmox'") && upgraded.includes("'hostd'"), "hosts.driver CHECK allows proxmox");
    // The rebuild drops and renames `hosts`; its indexes must survive the same open, not only the next restart.
    const hostIdx = (after.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'hosts'").all() as Array<{ name: string }>).map((r) => r.name);
    for (const idx of ["idx_hosts_cluster", "idx_hosts_driver"]) assert.ok(hostIdx.includes(idx), `${idx} recreated after the hosts rebuild`);
    assert.equal((after.prepare("SELECT COUNT(*) n FROM hosts").get() as { n: number }).n, hostCount);
    const after_tables = (after.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((r) => r.name);
    for (const t of WORKFLOW_TABLES) assert.ok(after_tables.includes(t), `${t} recreated by migration 0001`);
    assert.equal((after.prepare("SELECT COUNT(*) n FROM schema_migrations WHERE id = 1").get() as { n: number }).n, 1);

    const now = new Date().toISOString();
    const cluster = (after.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id;
    after
      .prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, ?, ?, 'proxmox', 'x', 4, 4096, 'pve', ?)")
      .run("host-pve", cluster, "pve-01", "10.0.0.20", now);
    after
      .prepare("INSERT INTO proxmox_endpoints (id, name, host_id, api_url, token_id, secret_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run("pve-ep-1", "lab-pve", "host-pve", "https://10.0.0.20:8006", "root@pam!opensphere", "env:PVE_TOKEN", now);
    assert.equal((after.prepare("SELECT status FROM proxmox_endpoints WHERE id = 'pve-ep-1'").get() as { status: string }).status, "unknown");

    // Constraints the features rely on.
    assert.throws(() =>
      after
        .prepare("INSERT INTO evacuation_plans (id, source_kind, source_id, target_kind, max_concurrent, created_by, created_at) VALUES ('ev-0', 'host', 'h', 'auto', 0, 'admin', ?)")
        .run(now),
    );
    after
      .prepare("INSERT INTO evacuation_plans (id, source_kind, source_id, target_kind, created_by, created_at) VALUES ('ev-1', 'datastore', 'ds-1', 'datastore', 'admin', ?)")
      .run(now);
    after
      .prepare("INSERT INTO evacuation_steps (id, plan_id, seq, vm_id, from_ref, to_ref, method) VALUES ('st-1', 'ev-1', 1, 'vm-1', 'ds-1', 'ds-2', 'storage_migrate')")
      .run();
    after.exec("DELETE FROM evacuation_plans WHERE id = 'ev-1'");
    assert.equal((after.prepare("SELECT COUNT(*) n FROM evacuation_steps").get() as { n: number }).n, 0, "steps cascade with their plan");
    const finding = after.prepare("INSERT INTO hygiene_findings (id, kind, object_ref, severity, detected_at) VALUES (?, 'snapshot_sprawl', 'snap-1', 'warning', ?)");
    finding.run("hf-1", now);
    assert.throws(() => finding.run("hf-2", now), "one finding per (kind, object_ref)");
    assert.throws(() => after.prepare("INSERT INTO guest_exec_results (id, vm_id, agent_kind, command, actor, started_at) VALUES ('g1', 'vm-1', 'ssh', '[]', 'a', ?)").run(now));
    after
      .prepare("INSERT INTO backup_chains (id, vm_id, kind, base_id, change_source, change_id, bytes, created_at) VALUES ('bk-1', 'vm-1', 'full', 'bk-1', 'qemu-dirty-bitmap', 'os-bitmap-1', 1024, ?)")
      .run(now);
    assert.deepEqual(after.prepare("PRAGMA foreign_key_check").all(), []);
    after.close();

    // Third open applies nothing new.
    const db = new OpenSphereDB(file);
    assert.deepEqual(applyNumberedMigrations(db.sqlite), []);
    db.close();
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Numbered migrations: ids must increase, and a failing migration rolls back and is not recorded", () => {
  const raw = new DatabaseSync(":memory:");
  try {
    assert.throws(() => applyNumberedMigrations(raw, [{ id: 2, name: "b", up: "SELECT 1" }, { id: 2, name: "c", up: "SELECT 1" }]), /strictly increasing/);
    assert.throws(() => applyNumberedMigrations(raw, [{ id: 5, name: "bad", up: "CREATE TABLE t5 (x INTEGER); INSERT INTO nope VALUES (1);" }]));
    assert.equal(raw.prepare("SELECT name FROM sqlite_master WHERE name = 't5'").get(), undefined, "partial DDL rolled back");
    assert.equal((raw.prepare("SELECT COUNT(*) n FROM schema_migrations WHERE id = 5").get() as { n: number }).n, 0);
    assert.deepEqual(applyNumberedMigrations(raw, [{ id: 5, name: "good", up: "CREATE TABLE t5 (x INTEGER)" }]), [5]);
    assert.deepEqual(applyNumberedMigrations(raw, [{ id: 5, name: "good", up: "CREATE TABLE t5 (x INTEGER)" }]), []);
  } finally {
    raw.close();
  }
});
