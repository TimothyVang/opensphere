import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { hashPassword } from "../sso/crypto.js";
import { createRootCaCertificate, issueInternalCertificate } from "../sso/pki.js";
import { encryptAtRest } from "../sso/rbac.js";
import { applyNumberedMigrations } from "./migrations.js";
import { getEmbeddedSchemaSql } from "../embedded-vfs.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface IdempotencyRecord {
  key: string;
  method: string;
  path: string;
  status: number;
  response_json: string;
  created_at: string;
  expires_at: string;
}

export class OpenSphereDB {
  public readonly sqlite: DatabaseSync;
  private lastIdemPurgeMs = 0;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.sqlite = new DatabaseSync(dbPath);
    try {
      this.sqlite.exec("PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -32768;");
      const schemaPath = path.join(__dirname, "schema.sql");
      const schema = fs.existsSync(schemaPath) ? fs.readFileSync(schemaPath, "utf-8") : getEmbeddedSchemaSql();
      this.sqlite.exec(schema);
      this.runMigrations();
      this.upgradeHostsDriverCheck(schema);
      this.upgradeBackupsDropCascade(schema);
      this.upgradeTasksStatusCheck(schema);
      applyNumberedMigrations(this.sqlite);
      this.runPostMigrationColumns();
      const fixtures = dbPath === ":memory:" || process.env.OPENSPHERE_TEST_FIXTURES === "1";
      this.seedIfEmpty(dbPath === ":memory:", fixtures);
      if (!fixtures) this.removeLeftoverFixtures();
    } catch (err) {
      try {
        this.sqlite.close();
      } catch {
        /* best-effort close on failed init */
      }
      throw err;
    }
  }

  /**
   * Databases created by earlier releases were seeded with demo objects (fake hosts, VMs, datastores, networks, library
   * items, placeholder sign-in providers, rules). Remove the ones that are still exactly as seeded and that nothing real
   * uses; anything renamed, enabled or referenced is kept.
   */
  private removeLeftoverFixtures(): void {
    const run = (sql: string, ...args: unknown[]): number => {
      try {
        return Number(this.sqlite.prepare(sql).run(...(args as never[])).changes ?? 0);
      } catch {
        return 0;
      }
    };
    const seedHash = (s: string) => crypto.createHash("sha256").update(s).digest("hex");
    let n = 0;
    const idps: Array<[string, string]> = [
      ["idp-entra", "https://login.microsoftonline.com/<tenant-id>/v2.0"],
      ["idp-okta", "https://<org>.okta.com/oauth2/default"],
      ["idp-keycloak", "https://sso.internal.local/realms/infra"],
    ];
    for (const [id, issuer] of idps) n += run("DELETE FROM idp_providers WHERE id = ? AND issuer_url = ? AND enabled = 0", id, issuer);
    const items: Array<[string, string]> = [
      ["cl-ubuntu24", "ubuntu-24.04-ova"],
      ["cl-photon5", "photon-5.0-ova"],
      ["cl-flare", "flarevm-ovf"],
      ["cl-win2022", "win2022-iso"],
    ];
    for (const [id, h] of items) n += run("DELETE FROM content_items WHERE id = ? AND sha256 = ?", id, seedHash(h));
    const vms: Array<[string, string]> = [
      ["vm-101", "ubuntu-app-01"],
      ["vm-102", "win2022-dc-01"],
      ["vm-103", "k8s-worker-01"],
      ["vm-104", "flare-analysis-01"],
      ["vm-105", "elastic-siem-01"],
    ];
    for (const [id, name] of vms) {
      if (!this.sqlite.prepare("SELECT 1 FROM vms WHERE id = ? AND name = ? AND host_id IN ('host-01','host-02','host-03') AND external_id IS NULL").get(id, name)) continue;
      run("DELETE FROM snapshots WHERE vm_id = ?", id);
      n += run("DELETE FROM vms WHERE id = ?", id);
    }
    n += run("DELETE FROM affinity_rules WHERE id = 'aff-ha-01' AND name = 'Separate API Gateway & Domain Controller'");
    for (const [id, name] of [
      ["dfw-01", "Block Air-Gapped Sandbox Egress"],
      ["dfw-02", "Allow HTTPS to Prod Apps"],
      ["dfw-03", "Allow Admin SSH/HTTPS from Mgmt Subnet"],
      ["dfw-04", "Allow Internal Cluster Telemetry"],
    ])
      n += run("DELETE FROM firewall_rules WHERE id = ? AND name = ?", id, name);
    for (const [id, name] of [
      ["rp-prod-tier0", "Production-Tier0"],
      ["rp-sec-range", "Security-Range-Isolated"],
    ])
      n += run("DELETE FROM resource_pools WHERE id = ? AND name = ?", id, name);
    for (const [id, name] of [
      ["host-01", "esx-node-01.lab.local"],
      ["host-02", "esx-node-02.lab.local"],
      ["host-03", "kvm-arm-03.lab.local"],
    ])
      n += run("DELETE FROM hosts WHERE id = ? AND name = ? AND NOT EXISTS (SELECT 1 FROM vms WHERE host_id = hosts.id)", id, name);
    n += run("DELETE FROM certificates WHERE common_name = 'esx-node-01.lab.local' AND cert_type = 'host_mtls'");
    for (const [id, name] of [
      ["ds-nvme-01", "nvme-tier0-pool"],
      ["ds-nfs-01", "shared-nfs-iso"],
      ["ds-sec-01", "isolated-detonation-vg"],
    ])
      n += run("DELETE FROM datastores WHERE id = ? AND name = ? AND NOT EXISTS (SELECT 1 FROM vms WHERE datastore_id = datastores.id)", id, name);
    for (const [id, name] of [
      ["net-mgmt", "DPortGroup-Management"],
      ["net-prod", "DPortGroup-Prod-Apps"],
      ["net-k8s", "DPortGroup-Workload-K8s"],
      ["net-airgap", "DPortGroup-Isolated-Sandbox"],
    ])
      n += run(
        "DELETE FROM networks WHERE id = ? AND name = ? AND NOT EXISTS (SELECT 1 FROM vms WHERE network_id = networks.id) AND NOT EXISTS (SELECT 1 FROM firewall_rules WHERE network_id = networks.id)",
        id,
        name,
      );
    for (const [id, name] of [
      ["cls-prod", "Prod-Compute"],
      ["cls-sec", "Security-Range"],
    ])
      n += run(
        "DELETE FROM clusters WHERE id = ? AND name = ? AND NOT EXISTS (SELECT 1 FROM hosts WHERE cluster_id = clusters.id) AND NOT EXISTS (SELECT 1 FROM resource_pools WHERE cluster_id = clusters.id)",
        id,
        name,
      );
    if (n > 0) console.error(`[release] removed ${n} leftover demo objects seeded by an earlier version`);
  }

  close(): void {
    this.sqlite.close();
  }

  /**
   * Databases created before the `hostd` (or `proxmox`) driver existed have a `hosts.driver CHECK (... )` without it, so
   * those hosts cannot be registered. SQLite cannot alter a CHECK constraint, so rebuild `hosts` from the current schema.sql
   * definition, keeping every row (and the `vms` rows that reference them).
   */
  private upgradeHostsDriverCheck(schema: string): void {
    const row = this.sqlite.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'hosts'").get() as { sql: string } | undefined;
    if (!row || (row.sql.includes("'hostd'") && row.sql.includes("'proxmox'"))) return;
    const ddl = /CREATE TABLE IF NOT EXISTS hosts \([\s\S]*?\n\);/.exec(schema)?.[0];
    if (!ddl) throw new Error("hosts table definition not found in schema.sql");
    const newCols = new Set(
      (this.sqlite.prepare("PRAGMA table_info(hosts)").all() as Array<{ name: string }>).map((c) => c.name),
    );
    this.sqlite.exec("PRAGMA foreign_keys = OFF");
    try {
      this.sqlite.exec("BEGIN IMMEDIATE");
      try {
        this.sqlite.exec(ddl.replace("CREATE TABLE IF NOT EXISTS hosts (", "CREATE TABLE hosts_upgrade ("));
        const target = new Set((this.sqlite.prepare("PRAGMA table_info(hosts_upgrade)").all() as Array<{ name: string }>).map((c) => c.name));
        const cols = [...newCols].filter((c) => target.has(c)).map((c) => `"${c}"`).join(", ");
        this.sqlite.exec(`INSERT INTO hosts_upgrade (${cols}) SELECT ${cols} FROM hosts`);
        this.sqlite.exec("DROP TABLE hosts");
        this.sqlite.exec("ALTER TABLE hosts_upgrade RENAME TO hosts");
        // DROP TABLE took the table's indexes with it; recreate them from schema.sql.
        this.recreateIndexes(schema, "hosts");
        const broken = this.sqlite.prepare("PRAGMA foreign_key_check").all();
        if (broken.length) throw new Error(`hosts upgrade would break ${broken.length} foreign key reference(s)`);
        this.sqlite.exec("COMMIT");
      } catch (err) {
        this.sqlite.exec("ROLLBACK");
        throw err;
      }
    } finally {
      this.sqlite.exec("PRAGMA foreign_keys = ON");
    }
  }

  /**
   * VM backups must survive deleting the source VM so operators can restore a deleted VM. Databases created with the
   * earlier `vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE` definition are rebuilt from schema.sql without
   * the cascading foreign key, preserving every backup row.
   */
  private upgradeBackupsDropCascade(schema: string): void {
    const row = this.sqlite.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'backups'").get() as { sql: string } | undefined;
    if (!row || !/ON DELETE CASCADE/i.test(row.sql)) return;
    const ddl = /CREATE TABLE IF NOT EXISTS backups \([\s\S]*?\n\);/.exec(schema)?.[0];
    if (!ddl) throw new Error("backups table definition not found in schema.sql");
    const existingCols = new Set(
      (this.sqlite.prepare("PRAGMA table_info(backups)").all() as Array<{ name: string }>).map((c) => c.name),
    );
    this.sqlite.exec("PRAGMA foreign_keys = OFF");
    try {
      this.sqlite.exec("BEGIN IMMEDIATE");
      try {
        this.sqlite.exec(ddl.replace("CREATE TABLE IF NOT EXISTS backups (", "CREATE TABLE backups_upgrade ("));
        const target = new Set((this.sqlite.prepare("PRAGMA table_info(backups_upgrade)").all() as Array<{ name: string }>).map((c) => c.name));
        const cols = [...existingCols].filter((c) => target.has(c)).map((c) => `"${c}"`).join(", ");
        this.sqlite.exec(`INSERT INTO backups_upgrade (${cols}) SELECT ${cols} FROM backups`);
        this.sqlite.exec("DROP TABLE backups");
        this.sqlite.exec("ALTER TABLE backups_upgrade RENAME TO backups");
        // DROP TABLE took the table's indexes with it; recreate them from schema.sql.
        this.recreateIndexes(schema, "backups");
        const broken = this.sqlite.prepare("PRAGMA foreign_key_check").all();
        if (broken.length) throw new Error(`backups upgrade would break ${broken.length} foreign key reference(s)`);
        this.sqlite.exec("COMMIT");
      } catch (err) {
        this.sqlite.exec("ROLLBACK");
        throw err;
      }
    } finally {
      this.sqlite.exec("PRAGMA foreign_keys = ON");
    }
  }

  /** Upgrade `tasks.status` CHECK constraint on pre-M0003 databases to include queued/cancelling/cancelled/retrying. */
  private upgradeTasksStatusCheck(schema: string): void {
    const row = this.sqlite.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tasks'").get() as { sql: string } | undefined;
    if (!row || row.sql.includes("'queued'")) return;
    const ddl = /CREATE TABLE IF NOT EXISTS tasks \([\s\S]*?\n\);/.exec(schema)?.[0];
    if (!ddl) throw new Error("tasks table definition not found in schema.sql");
    const existingCols = new Set((this.sqlite.prepare("PRAGMA table_info(tasks)").all() as Array<{ name: string }>).map((c) => c.name));
    this.sqlite.exec("BEGIN IMMEDIATE");
    try {
      this.sqlite.exec(ddl.replace("CREATE TABLE IF NOT EXISTS tasks (", "CREATE TABLE tasks_upgrade ("));
      const target = new Set((this.sqlite.prepare("PRAGMA table_info(tasks_upgrade)").all() as Array<{ name: string }>).map((c) => c.name));
      const cols = [...existingCols].filter((c) => target.has(c)).map((c) => `"${c}"`).join(", ");
      this.sqlite.exec(`INSERT INTO tasks_upgrade (${cols}) SELECT ${cols} FROM tasks`);
      this.sqlite.exec("DROP TABLE tasks");
      this.sqlite.exec("ALTER TABLE tasks_upgrade RENAME TO tasks");
      this.recreateIndexes(schema, "tasks");
      this.sqlite.exec("COMMIT");
    } catch (err) {
      this.sqlite.exec("ROLLBACK");
      throw err;
    }
  }

  private runPostMigrationColumns(): void {
    const ensureColumn = (table: string, column: string, ddlType: string) => {
      const cols = this.sqlite.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
      if (cols.length && !cols.some((c) => c.name === column)) {
        this.sqlite.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${ddlType}`);
      }
    };
    ensureColumn("console_tickets", "view_only", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("console_settings", "allow_readonly_view_only", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("clusters", "evc_mode", "TEXT NOT NULL DEFAULT 'host-passthrough'");
    ensureColumn("clusters", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("hosts", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("hosts", "disk_kbps", "REAL NOT NULL DEFAULT 0");
    ensureColumn("hosts", "net_kbps", "REAL NOT NULL DEFAULT 0");
    ensureColumn("vms", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("vms", "pve_node", "TEXT");
    ensureColumn("vms", "disk_kbps", "REAL NOT NULL DEFAULT 0");
    ensureColumn("vms", "net_kbps", "REAL NOT NULL DEFAULT 0");
    ensureColumn("vms", "disks_json", "TEXT");
    ensureColumn("datastores", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("networks", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("tasks", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("tasks", "external_task_ref", "TEXT");
    ensureColumn("tasks", "checkpoint_json", "TEXT");
    ensureColumn("tasks", "attempt", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("tasks", "max_attempts", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("tasks", "result_json", "TEXT");
    ensureColumn("audit_events", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("audit_events", "hash_version", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("users", "disabled", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("users", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    ensureColumn("users", "groups_json", "TEXT NOT NULL DEFAULT '[]'");
    ensureColumn("backup_chains", "repo_id", "TEXT");
    ensureColumn("backup_chains", "manifest_json", "TEXT");
    ensureColumn("backup_chains", "immutable_until", "TEXT");
    ensureColumn("backup_chains", "sha256", "TEXT");
    ensureColumn("backup_chains", "quiesced", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("evacuation_plans", "auto_resume", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("evacuation_plans", "strategy", "TEXT NOT NULL DEFAULT 'explicit_relocate'");
    const now = new Date().toISOString();
    this.sqlite.prepare("INSERT OR IGNORE INTO tenants (id, name, description, created_at) VALUES ('default', 'Default Tenant', 'Primary built-in tenant', ?)").run(now);
  }

  /** Re-run every `CREATE INDEX IF NOT EXISTS ... ON <table>(...)` statement of schema.sql (after a table rebuild). */
  private recreateIndexes(schema: string, table: string): void {
    const re = new RegExp(String.raw`CREATE (?:UNIQUE )?INDEX IF NOT EXISTS \w+ ON ${table}\s*\([^;]*\);`, "g");
    for (const stmt of schema.match(re) ?? []) this.sqlite.exec(stmt);
  }

  private runMigrations(): void {
    // Migration-safe creation of Sprint 1 security & idempotency tables on pre-existing DBs
    this.sqlite.exec(`
      CREATE TABLE IF NOT EXISTS scheduled_tasks (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, action TEXT NOT NULL,
        target_id TEXT NOT NULL DEFAULT '', schedule_type TEXT NOT NULL,
        schedule_config TEXT NOT NULL, action_config TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1, next_run_at TEXT, last_run_at TEXT,
        last_error TEXT, vcenter_host_id TEXT, vcenter_task_ref TEXT, created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_scheduled_tasks_due ON scheduled_tasks(enabled, next_run_at);
      CREATE TABLE IF NOT EXISTS console_settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        max_concurrent_per_vm INTEGER NOT NULL DEFAULT 4,
        lock_guest_on_disconnect INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS signing_keys (
        kid TEXT PRIMARY KEY,
        purpose TEXT NOT NULL CHECK (purpose IN ('oidc_rs256', 'pki_root_ca')),
        algorithm TEXT NOT NULL DEFAULT 'RS256',
        public_pem TEXT NOT NULL,
        private_pem TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'previous', 'retired')) DEFAULT 'active',
        created_at TEXT NOT NULL,
        rotated_at TEXT
      );
      CREATE TABLE IF NOT EXISTS idempotency_keys (
        key TEXT PRIMARY KEY,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);
      CREATE TABLE IF NOT EXISTS webauthn_challenges (
        challenge TEXT PRIMARY KEY,
        type TEXT NOT NULL CHECK (type IN ('registration', 'authentication')),
        user_id TEXT,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oidc_federation_states (
        state TEXT PRIMARY KEY,
        idp_id TEXT NOT NULL,
        nonce TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
    `);

    const ensureColumn = (table: string, column: string, ddlType: string) => {
      const cols = this.sqlite.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
      if (!cols.some((c) => c.name === column)) {
        this.sqlite.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${ddlType}`);
      }
    };

    ensureColumn("certificates", "revoked_at", "TEXT");
    ensureColumn("idp_providers", "client_secret", "TEXT");
    ensureColumn("vms", "external_id", "TEXT");
    ensureColumn("vms", "managed_by", "TEXT");
    ensureColumn("vms", "owner", "TEXT");
    ensureColumn("vms", "vm_group", "TEXT");
    ensureColumn("vms", "consolidation_needed", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("vms", "boot_firmware", "TEXT NOT NULL DEFAULT 'bios'");
    ensureColumn("vms", "secure_boot", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("hosts", "external_id", "TEXT");
    ensureColumn("hosts", "cpu_mhz", "INTEGER NOT NULL DEFAULT 2400");
    ensureColumn("hosts", "tls_fingerprint", "TEXT");
    ensureColumn("hosts", "vendor", "TEXT NOT NULL DEFAULT ''");
    ensureColumn("hosts", "model", "TEXT NOT NULL DEFAULT ''");
    ensureColumn("datastores", "external_id", "TEXT");
    ensureColumn("datastores", "host_id", "TEXT");
    ensureColumn("datastores", "accessible", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("networks", "external_id", "TEXT");
    ensureColumn("networks", "host_id", "TEXT");
    ensureColumn("networks", "network_type", "TEXT NOT NULL DEFAULT 'STANDARD_PORTGROUP'");
    ensureColumn("snapshots", "external_id", "TEXT");
    ensureColumn("snapshots", "include_memory", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("snapshots", "quiesced", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("content_items", "external_id", "TEXT");
    ensureColumn("content_items", "library_id", "TEXT");
    ensureColumn("content_items", "library_name", "TEXT");
    ensureColumn("content_items", "host_id", "TEXT");
    ensureColumn("content_items", "ovf_xml", "TEXT");
    ensureColumn("backups", "archive_path", "TEXT");
    ensureColumn("vms", "hardware_version", "TEXT NOT NULL DEFAULT 'vmx-21'");
    ensureColumn("vms", "folder_ref", "TEXT");
    ensureColumn("vms", "storage_policy_id", "TEXT");
    ensureColumn("resource_pools", "cpu_reservation_mhz", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn("resource_pools", "cpu_expandable", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("resource_pools", "memory_limit_mb", "INTEGER NOT NULL DEFAULT -1");
    ensureColumn("resource_pools", "memory_expandable", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("resource_pools", "external_id", "TEXT");
    ensureColumn("vms", "lease_expires_at", "TEXT");
    ensureColumn("vms", "lease_action", "TEXT");
    ensureColumn("vms", "lease_snapshot_id", "TEXT");
    this.sqlite.exec(`
      CREATE INDEX IF NOT EXISTS idx_datastores_host_ext ON datastores(host_id, external_id);
      CREATE INDEX IF NOT EXISTS idx_networks_host_ext ON networks(host_id, external_id);
      CREATE INDEX IF NOT EXISTS idx_vms_host_ext ON vms(host_id, external_id);
      CREATE INDEX IF NOT EXISTS idx_vms_lease_due ON vms(lease_expires_at) WHERE lease_expires_at IS NOT NULL;
    `);
    ensureColumn("resource_pools", "host_id", "TEXT");
    ensureColumn("affinity_rules", "mandatory", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn("affinity_rules", "external_id", "TEXT");
    ensureColumn("affinity_rules", "host_id", "TEXT");
    // Auto-sort rules: a VM's owner (person) and group (purpose) when none is set on the VM itself.
    this.sqlite.exec(`
      CREATE TABLE IF NOT EXISTS vm_sort_rules (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('owner', 'group')),
        pattern TEXT NOT NULL,
        value TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 100,
        created_by TEXT NOT NULL DEFAULT 'system',
        created_at TEXT NOT NULL
      );
    `);
    if ((this.sqlite.prepare("SELECT COUNT(*) AS n FROM vm_sort_rules").get() as { n: number }).n === 0) {
      const now = new Date().toISOString();
      const seed = this.sqlite.prepare("INSERT INTO vm_sort_rules (id, kind, pattern, value, priority, created_at) VALUES (?, 'group', ?, ?, ?, ?)");
      seed.run("rule-templates", "template", "Templates", 30, now);
      seed.run("rule-security-onion", "^so(manager|search|sensor|receiver|fleet)", "Security Onion", 40, now);
      seed.run("rule-demo-lab", "^demo-", "Demo lab", 50, now);
    }
  }

  purgeExpiredIdempotencyRecords(): number {
    const nowIso = new Date().toISOString();
    const res = this.sqlite.prepare("DELETE FROM idempotency_keys WHERE expires_at <= ?").run(nowIso);
    return Number(res.changes ?? 0);
  }

  getIdempotencyRecord(key: string): IdempotencyRecord | null {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    if (nowMs - this.lastIdemPurgeMs >= 60_000) {
      this.lastIdemPurgeMs = nowMs;
      this.sqlite.prepare("DELETE FROM idempotency_keys WHERE expires_at <= ?").run(nowIso);
    }
    const row = this.sqlite
      .prepare(`
        SELECT key, method, path, status, response_json, created_at, expires_at
        FROM idempotency_keys
        WHERE key = ? AND expires_at > ?
      `)
      .get(key, nowIso) as unknown as IdempotencyRecord | undefined;
    return row ?? null;
  }

  saveIdempotencyRecord(
    key: string,
    method: string,
    reqPath: string,
    status: number,
    responseJson: string | unknown,
    ttlSeconds = 86_400,
  ): IdempotencyRecord {
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresIso = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
    const serialized = typeof responseJson === "string" ? responseJson : JSON.stringify(responseJson);

    this.sqlite.prepare("DELETE FROM idempotency_keys WHERE expires_at <= ?").run(nowIso);
    this.sqlite
      .prepare(`
        INSERT INTO idempotency_keys (key, method, path, status, response_json, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
          method=excluded.method,
          path=excluded.path,
          status=excluded.status,
          response_json=excluded.response_json,
          created_at=excluded.created_at,
          expires_at=excluded.expires_at
      `)
      .run(key, method, reqPath, status, serialized, nowIso, expiresIso);

    return {
      key,
      method,
      path: reqPath,
      status,
      response_json: serialized,
      created_at: nowIso,
      expires_at: expiresIso,
    };
  }

  private seedIfEmpty(inMemory: boolean, fixtures: boolean): void {
    const existing = this.sqlite.prepare("SELECT COUNT(*) as c FROM users").get() as { c: number };
    if (existing.c > 0) return;

    const now = new Date().toISOString();

    // Credentials: in-memory (test/dev) databases keep fixed, well-known values. Persisted databases get
    // random first-run credentials (unless overridden by env) that are printed once to stderr.
    const generated: Array<{ kind: "user" | "client"; name: string; secret: string; env?: string }> = [];
    const credential = (kind: "user" | "client", name: string, devValue: string, envVar?: string): string => {
      const fromEnv = envVar ? process.env[envVar] : undefined;
      if (fromEnv) return fromEnv;
      if (inMemory) return devValue;
      const secret = crypto.randomBytes(18).toString("base64url");
      generated.push({ kind, name, secret, env: envVar });
      return secret;
    };

    // 1. Seed default users (Admin, Operator, ConsoleOnly, ReadOnly)
    const adminPass = credential("user", "admin", "OpenSphere!2026", "OPENSPHERE_ADMIN_PASSWORD");
    const insertUser = this.sqlite.prepare(`
      INSERT INTO users (id, username, email, display_name, password_hash, role, totp_enabled, status, idp_source, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 0, 'active', 'local', ?)
    `);
    insertUser.run("usr-admin", "admin", "admin@opensphere.local", "Platform Administrator", hashPassword(adminPass), "Administrator", now);
    insertUser.run("usr-operator", "operator", "operator@opensphere.local", "SRE Operator", hashPassword(credential("user", "operator", "Operator!2026")), "Operator", now);
    insertUser.run("usr-analyst", "analyst", "analyst@opensphere.local", "Security Analyst", hashPassword(credential("user", "analyst", "Analyst!2026")), "ConsoleOnly", now);
    insertUser.run("usr-auditor", "auditor", "auditor@opensphere.local", "Compliance Auditor", hashPassword(credential("user", "auditor", "Auditor!2026")), "ReadOnly", now);

    // 2. Seed built-in OIDC clients (Web UI SPA + CLI / Terraform)
    const insertClient = this.sqlite.prepare(`
      INSERT INTO oidc_clients (client_id, client_name, client_secret_hash, redirect_uris, grant_types, scopes, pkce_required, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertClient.run(
      "opensphere-web",
      "OpenSphere Web Console",
      null,
      JSON.stringify(["http://127.0.0.1:8443/callback", "http://localhost:8443/callback", "http://localhost:5173/callback"]),
      JSON.stringify(["authorization_code", "refresh_token"]),
      "openid profile email groups opensphere:admin",
      1,
      now,
    );
    insertClient.run(
      "opensphere-automation",
      "Automation & Terraform Client",
      hashPassword(credential("client", "opensphere-automation", "opensphere-dev-client-secret")),
      JSON.stringify(["http://127.0.0.1:8999/callback"]),
      JSON.stringify(["authorization_code", "client_credentials"]),
      "openid profile opensphere:api",
      1,
      now,
    );

    // 3. Seed external OIDC IdP federation templates
    const insertIdp = this.sqlite.prepare(`
      INSERT INTO idp_providers (id, name, provider_type, issuer_url, client_id, scopes, role_claim, enabled, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    // Placeholder templates are test fixtures only; a real install starts with no sign-in providers.
    if (fixtures) {
      insertIdp.run("idp-entra", "Microsoft Entra ID (OIDC)", "entra-id", "https://login.microsoftonline.com/<tenant-id>/v2.0", "opensphere-entra-app", "openid profile email groups", "groups", 0, now);
      insertIdp.run("idp-okta", "Okta Workforce Identity", "okta", "https://<org>.okta.com/oauth2/default", "opensphere-okta-app", "openid profile email groups", "groups", 0, now);
      insertIdp.run("idp-keycloak", "Keycloak / Authentik (Self-Hosted)", "keycloak", "https://sso.internal.local/realms/infra", "opensphere-kc", "openid profile email roles", "realm_access.roles", 0, now);
    }

    // 4. Seed OpenCA Root CA (persisting its RSA private key in signing_keys) + CA-signed Service & Host certificates
    const rootBundle = createRootCaCertificate("OpenSphere Root CA", ["ca.opensphere.local"], 3650);
    const rootJwk = rootBundle.signer.publicKey.export({ format: "jwk" }) as Record<string, unknown>;
    const rootKid = `ca-${rootBundle.record.id}`;
    this.sqlite
      .prepare(`
        INSERT INTO signing_keys (kid, purpose, algorithm, public_pem, private_pem, public_jwk, status, created_at)
        VALUES (?, 'pki_root_ca', 'RS256', ?, ?, ?, 'active', ?)
      `)
      .run(rootKid, rootBundle.publicKeyPem, encryptAtRest(rootBundle.privateKeyPem), JSON.stringify({ ...rootJwk, kid: rootKid, use: "sig" }), now);

    const apiCert = issueInternalCertificate(
      "opensphere-api.local",
      "service_tls",
      ["localhost", "127.0.0.1", "opensphere.local"],
      365,
      rootBundle.signer,
    );
    const insertCert = this.sqlite.prepare(`
      INSERT INTO certificates (id, common_name, cert_type, serial_hex, fingerprint_sha256, sans, pem_cert, not_before, not_after, revoked, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    `);
    // A host certificate for the fixture host exists only in test databases.
    const fixtureCerts = fixtures
      ? [issueInternalCertificate("esx-node-01.lab.local", "host_mtls", ["esx-node-01.lab.local", "192.0.2.24"], 365, rootBundle.signer)]
      : [];
    for (const c of [rootBundle.record, apiCert, ...fixtureCerts]) {
      insertCert.run(c.id, c.common_name, c.cert_type, c.serial_hex, c.fingerprint_sha256, JSON.stringify(c.sans), c.pem_cert, c.not_before, c.not_after, now);
    }

    if (!fixtures) {
      // A real install starts empty: one datacenter and one cluster to enroll hosts into. Inventory, datastores and
      // networks come from the hypervisors themselves.
      this.sqlite.prepare("INSERT INTO datacenters (id, name, region, created_at) VALUES (?, ?, ?, ?)").run("dc-01", "Datacenter", "", now);
      this.sqlite.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES (?, ?, ?, ?, ?, ?)").run("cls-default", "dc-01", "Cluster", 0, "manual", now);
      this.seedAgentClientAndGenesis(insertClient, credential, now);
      this.printGenerated(generated);
      return;
    }

    // ---- Everything below is a test fixture (in-memory databases only). ----
    // 5. Seed Datacenter, Clusters, Hosts, Datastores, Networks
    this.sqlite.prepare("INSERT INTO datacenters (id, name, region, created_at) VALUES (?, ?, ?, ?)").run("dc-01", "Primary-DC", "us-central-lab", now);

    const insertCluster = this.sqlite.prepare("INSERT INTO clusters (id, datacenter_id, name, ha_enabled, drs_mode, created_at) VALUES (?, ?, ?, ?, ?, ?)");
    insertCluster.run("cls-prod", "dc-01", "Prod-Compute", 1, "fullyAutomated", now);
    insertCluster.run("cls-sec", "dc-01", "Security-Range", 1, "partiallyAutomated", now);

    const insertHost = this.sqlite.prepare(`
      INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, cpu_usage_pct, memory_mb, memory_used_mb, status, maintenance_mode, hypervisor_version, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected', 0, ?, ?)
    `);
    insertHost.run("host-01", "cls-prod", "esx-node-01.lab.local", "192.0.2.24", "simulator", "AMD EPYC 9554 64-Core", 64, 24.5, 262144, 73728, "OpenSphere HV 1.0 (ESXi 8.0.3-compat)", now);
    insertHost.run("host-02", "cls-prod", "esx-node-02.lab.local", "192.0.2.25", "simulator", "AMD EPYC 9554 64-Core", 64, 18.2, 262144, 49152, "OpenSphere HV 1.0 (ESXi 8.0.3-compat)", now);
    insertHost.run("host-03", "cls-sec", "kvm-arm-03.lab.local", "203.0.113.87", "kvm-ssh", "NVIDIA Grace ARM64 20-Core", 20, 31.0, 122880, 40960, "KVM/QEMU 9.1 + Libvirt", now);

    const insertDs = this.sqlite.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES (?, ?, ?, ?, ?, ?, ?)");
    insertDs.run("ds-nvme-01", "dc-01", "nvme-tier0-pool", "NVMe-oF", 8192, 6120, "/vmfs/volumes/nvme-tier0-pool");
    insertDs.run("ds-nfs-01", "dc-01", "shared-nfs-iso", "NFSv4.1", 16384, 11840, "/vmfs/volumes/shared-nfs-iso");
    insertDs.run("ds-sec-01", "dc-01", "isolated-detonation-vg", "VMFS-6", 4096, 3310, "/vmfs/volumes/isolated-detonation-vg");

    const insertNet = this.sqlite.prepare("INSERT INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated) VALUES (?, ?, ?, ?, ?, ?, ?)");
    insertNet.run("net-mgmt", "dc-01", "DPortGroup-Management", "DVS-Core-01", 10, "192.0.2.0/24", 0);
    insertNet.run("net-prod", "dc-01", "DPortGroup-Prod-Apps", "DVS-Core-01", 100, "10.20.100.0/24", 0);
    insertNet.run("net-k8s", "dc-01", "DPortGroup-Workload-K8s", "DVS-Core-01", 110, "10.20.110.0/24", 0);
    insertNet.run("net-airgap", "dc-01", "DPortGroup-Isolated-Sandbox", "DVS-Range-Isolated", 999, "192.168.99.0/24", 1);

    // 6. Seed VMs
    const insertVm = this.sqlite.prepare(`
      INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, tools_status, is_template, notes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'toolsOk', 0, ?, ?)
    `);
    insertVm.run("vm-101", "host-01", "ds-nvme-01", "net-prod", "ubuntu-app-01", "Ubuntu 24.04 LTS (64-bit)", 4, 8192, 80, "poweredOn", "10.20.100.11", "00:50:56:a1:10:01", 19.4, 42.0, "Primary API gateway workload", now);
    insertVm.run("vm-102", "host-01", "ds-nvme-01", "net-mgmt", "win2022-dc-01", "Windows Server 2022 (64-bit)", 4, 16384, 120, "poweredOn", "192.0.2.50", "00:50:56:a1:10:02", 14.8, 58.5, "Active Directory & lab DNS", now);
    insertVm.run("vm-103", "host-02", "ds-nvme-01", "net-k8s", "k8s-worker-01", "Photon OS 5.0 (64-bit)", 8, 32768, 200, "poweredOn", "10.20.110.21", "00:50:56:a1:10:03", 36.2, 64.0, "Kubernetes workload node", now);
    insertVm.run("vm-104", "host-03", "ds-sec-01", "net-airgap", "flare-analysis-01", "Windows 11 Enterprise (FLARE-VM)", 8, 16384, 160, "poweredOff", null, "00:50:56:a1:10:04", 0, 0, "Air-gapped static reverse engineering guest", now);
    insertVm.run("vm-105", "host-02", "ds-nfs-01", "net-prod", "elastic-siem-01", "Ubuntu 24.04 LTS (64-bit)", 8, 24576, 500, "poweredOn", "10.20.100.40", "00:50:56:a1:10:05", 28.7, 71.2, "Telemetry & security hunt index", now);

    // 7. Seed initial snapshots
    const insertSnap = this.sqlite.prepare(`
      INSERT INTO snapshots (id, vm_id, parent_id, name, description, power_state, vcpus, memory_mb, is_current, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertSnap.run("snap-101-1", "vm-101", null, "clean-baseline", "Post-hardening baseline with OpenSphere guest agent", "poweredOn", 4, 8192, 1, now);
    insertSnap.run("snap-104-1", "vm-104", null, "gold-offline-image", "Clean FLARE-VM golden state before sample staging", "poweredOff", 8, 16384, 1, now);

    // 8. Seed Content Library items (OVF/OVA/ISO templates)
    const insertItem = this.sqlite.prepare(`
      INSERT INTO content_items (id, name, item_type, guest_os, size_mb, default_vcpus, default_memory_mb, default_disk_gb, sha256, description, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertItem.run("cl-ubuntu24", "ubuntu-24.04-cloudimg.ova", "ova", "Ubuntu 24.04 LTS (64-bit)", 640, 2, 4096, 40, crypto.createHash("sha256").update("ubuntu-24.04-ova").digest("hex"), "Minimal hardened Ubuntu 24.04 cloud-init OVA", now);
    insertItem.run("cl-photon5", "photon-5.0-minimal.ova", "ova", "Photon OS 5.0 (64-bit)", 410, 2, 2048, 32, crypto.createHash("sha256").update("photon-5.0-ova").digest("hex"), "Lightweight container host OVA", now);
    insertItem.run("cl-flare", "flarevm-offline-template.ovf", "ovf", "Windows 11 Enterprise (FLARE-VM)", 18400, 8, 16384, 160, crypto.createHash("sha256").update("flarevm-ovf").digest("hex"), "Isolated static analysis template with no NIC", now);
    insertItem.run("cl-win2022", "windows-server-2022-eval.iso", "iso", "Windows Server 2022 (64-bit)", 5120, 4, 8192, 80, crypto.createHash("sha256").update("win2022-iso").digest("hex"), "Windows Server 2022 installer ISO", now);

    // 8b. Seed Resource Pools, Affinity Rules and OpenSDN DFW rules (fixtures)
    const insertRp = this.sqlite.prepare(`
      INSERT INTO resource_pools (id, cluster_id, name, cpu_shares, cpu_limit_mhz, memory_shares, memory_reservation_mb, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertRp.run("rp-prod-tier0", "cls-prod", "Production-Tier0", 8000, -1, 32768, 16384, now);
    insertRp.run("rp-sec-range", "cls-sec", "Security-Range-Isolated", 4000, 12000, 16384, 8192, now);

    this.sqlite
      .prepare(`
        INSERT INTO affinity_rules (id, cluster_id, name, rule_type, vm_ids, enabled, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
      `)
      .run("aff-ha-01", "cls-prod", "Separate API Gateway & Domain Controller", "anti-affinity", JSON.stringify(["vm-101", "vm-102"]), now);

    const insertDfw = this.sqlite.prepare(`
      INSERT INTO firewall_rules (id, network_id, priority, name, direction, action, protocol, src_cidr, dst_cidr, port_range, enabled, hits, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
    `);
    insertDfw.run("dfw-01", "net-airgap", 10, "Block Air-Gapped Sandbox Egress", "EGRESS", "DENY", "ANY", "192.168.99.0/24", "0.0.0.0/0", "*", now);
    insertDfw.run("dfw-02", "net-prod", 20, "Allow HTTPS to Prod Apps", "INGRESS", "ALLOW", "TCP", "0.0.0.0/0", "10.20.100.0/24", "443,8443", now);
    insertDfw.run("dfw-03", "net-mgmt", 30, "Allow Admin SSH/HTTPS from Mgmt Subnet", "INGRESS", "ALLOW", "TCP", "192.0.2.0/24", "192.0.2.0/24", "22,443", now);
    insertDfw.run("dfw-04", null, 50, "Allow Internal Cluster Telemetry", "BOTH", "ALLOW", "TCP", "10.20.0.0/16", "10.20.0.0/16", "9090,9100", now);

    this.seedAgentClientAndGenesis(insertClient, credential, now);
    this.printGenerated(generated);
  }

  /** AI agent OAuth2 client and the audit chain's genesis event (every database). */
  private seedAgentClientAndGenesis(
    insertClient: ReturnType<DatabaseSync["prepare"]>,
    credential: (kind: "user" | "client", name: string, devValue: string, envVar?: string) => string,
    now: string,
  ): void {
    insertClient.run(
      "opensphere-ai-agent",
      "Autonomous AI Agent (MCP + OAuth2)",
      hashPassword(credential("client", "opensphere-ai-agent", "opensphere-agent-secret-2026", "OPENSPHERE_AGENT_CLIENT_SECRET")),
      JSON.stringify(["http://127.0.0.1:8999/callback"]),
      JSON.stringify(["client_credentials"]),
      "openid opensphere:api opensphere:mcp",
      0,
      now,
    );
    const genesisHash = crypto.createHash("sha256").update(`GENESIS|${now}|opensphere.bootstrap`).digest("hex");
    this.sqlite
      .prepare(`
        INSERT INTO audit_events (id, timestamp, actor, action, resource, outcome, ip, metadata, prev_hash, event_hash)
        VALUES (?, ?, 'system', 'platform.bootstrap', 'opensphere', 'success', '127.0.0.1', '{}', '0000000000000000000000000000000000000000000000000000000000000000', ?)
      `)
      .run("aud-genesis", now, genesisHash);
  }

  private printGenerated(generated: Array<{ kind: "user" | "client"; name: string; secret: string; env?: string }>): void {
    if (generated.length > 0) {
      const lines = [
        "",
        "================ OpenSphere first-run credentials ================",
        "Random credentials were generated for this new database. They are shown ONCE",
        "and are not stored in plain text; record them now and rotate as needed.",
        ...generated.map((g) => `  ${g.kind === "user" ? "user  " : "client"} ${g.name.padEnd(24)} ${g.secret}`),
        "Override on first run with OPENSPHERE_ADMIN_PASSWORD (admin) and",
        "OPENSPHERE_AGENT_CLIENT_SECRET (opensphere-ai-agent client).",
        "==================================================================",
        "",
      ];
      console.error(lines.join("\n"));
    }
  }
}

export { OpenSphereDB as OpenSphereDb };
