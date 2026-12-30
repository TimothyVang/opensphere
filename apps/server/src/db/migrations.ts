/**
 * Numbered, run-once schema migrations.
 *
 * `schema.sql` describes the base schema and `OpenSphereDB.runMigrations` keeps older databases compatible with
 * `CREATE TABLE IF NOT EXISTS` / `ensureColumn`. New tables for a feature go here instead: each entry runs once, in
 * id order, inside its own transaction, and is recorded in `schema_migrations`. Never edit or renumber a shipped
 * entry; append a new one.
 */
import type { DatabaseSync } from "node:sqlite";

export interface NumberedMigration {
  /** Strictly increasing, never reused. */
  readonly id: number;
  readonly name: string;
  /** DDL executed once. */
  readonly up: string;
}

/**
 * 0001 — operator workflows (docs/research/operator-workflows-reddit-gap-audit.md):
 * Proxmox VE endpoints, host/datastore evacuation, guest-agent exec, day-2 hygiene findings, incremental backup chains.
 */
const M0001_OPERATOR_WORKFLOWS = `
CREATE TABLE IF NOT EXISTS proxmox_endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  -- hosts row that represents this PVE node/cluster in the inventory (driver = 'proxmox'), once registered
  host_id TEXT REFERENCES hosts(id) ON DELETE SET NULL,
  -- https://pve.example:8006 (the client appends /api2/json)
  api_url TEXT NOT NULL,
  -- PVE API token id: user@realm!tokenname
  token_id TEXT NOT NULL,
  -- where the token secret lives (e.g. env:NAME); the secret itself is never stored in this table
  secret_ref TEXT NOT NULL,
  -- pinned server certificate SHA-256 fingerprint (AA:BB:...), NULL = use the system trust store
  tls_fingerprint TEXT,
  default_node TEXT,
  status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'connected', 'error')),
  last_error TEXT,
  last_seen_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evacuation_plans (
  id TEXT PRIMARY KEY,
  source_kind TEXT NOT NULL CHECK (source_kind IN ('host', 'datastore')),
  source_id TEXT NOT NULL,
  -- 'auto' lets the planner pick a target per VM (target_id NULL)
  target_kind TEXT NOT NULL CHECK (target_kind IN ('host', 'datastore', 'auto')),
  target_id TEXT,
  max_concurrent INTEGER NOT NULL DEFAULT 1 CHECK (max_concurrent BETWEEN 1 AND 16),
  -- per-move bandwidth cap; NULL = unlimited
  bandwidth_limit_mbps INTEGER CHECK (bandwidth_limit_mbps IS NULL OR bandwidth_limit_mbps BETWEEN 1 AND 100000),
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'running', 'completed', 'failed', 'cancelled')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS idx_evacuation_plans_source ON evacuation_plans(source_kind, source_id, status);

CREATE TABLE IF NOT EXISTS evacuation_steps (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES evacuation_plans(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  vm_id TEXT NOT NULL,
  -- host id or datastore id the VM moves from / to
  from_ref TEXT NOT NULL,
  to_ref TEXT NOT NULL,
  method TEXT NOT NULL CHECK (method IN ('live_migrate', 'storage_migrate', 'cold_migrate')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed', 'skipped')),
  -- tasks.id of the migration this step started
  task_id TEXT,
  error TEXT,
  started_at TEXT,
  finished_at TEXT,
  UNIQUE (plan_id, seq)
);

CREATE TABLE IF NOT EXISTS guest_exec_results (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL,
  agent_kind TEXT NOT NULL CHECK (agent_kind IN ('qemu-ga', 'vmware-tools', 'simulator')),
  -- JSON array argv, e.g. ["/bin/ip","-j","addr"]; never a shell string
  command TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'exited', 'timeout', 'failed')),
  exit_code INTEGER,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  -- 1 when stdout/stderr were cut at the capture limit
  truncated INTEGER NOT NULL DEFAULT 0,
  actor TEXT NOT NULL,
  task_id TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_guest_exec_vm ON guest_exec_results(vm_id, started_at);

CREATE TABLE IF NOT EXISTS hygiene_findings (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('snapshot_sprawl', 'orphan_disk', 'cert_expiry')),
  -- stable reference of the object: snapshot id, "[datastore] path/file.vmdk", certificate serial/thumbprint
  object_ref TEXT NOT NULL,
  host_id TEXT,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  detail_json TEXT NOT NULL DEFAULT '{}',
  detected_at TEXT NOT NULL,
  resolved_at TEXT,
  -- a rescan updates the existing finding instead of adding a duplicate
  UNIQUE (kind, object_ref)
);
CREATE INDEX IF NOT EXISTS idx_hygiene_open ON hygiene_findings(resolved_at, severity);

CREATE TABLE IF NOT EXISTS backup_chains (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL,
  disk_key TEXT NOT NULL DEFAULT 'disk0',
  kind TEXT NOT NULL CHECK (kind IN ('full', 'incremental')),
  -- the full backup this chain starts from (equals id for a full)
  base_id TEXT NOT NULL,
  -- previous point in the chain (NULL for a full)
  parent_id TEXT,
  change_source TEXT NOT NULL DEFAULT 'none' CHECK (change_source IN ('qemu-dirty-bitmap', 'vsphere-cbt', 'none')),
  -- QEMU dirty-bitmap name or vSphere CBT changeId this point was taken at; the next incremental reads changes since it
  change_id TEXT,
  bytes INTEGER NOT NULL DEFAULT 0,
  archive_path TEXT,
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'complete', 'failed')),
  created_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_chains_vm ON backup_chains(vm_id, disk_key, created_at);
CREATE INDEX IF NOT EXISTS idx_backup_chains_base ON backup_chains(base_id);
`;

/** 0002 — EDR VM isolation: reversible NIC + DFW quarantine records. */
const M0002_VM_ISOLATION = `
CREATE TABLE IF NOT EXISTS vm_isolation_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vm_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('isolated', 'released', 'failed')),
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,
  nic_mode TEXT NOT NULL CHECK (nic_mode IN ('disconnect', 'dfw_only')),
  pre_nic_states_json TEXT NOT NULL DEFAULT '[]',
  dfw_rule_ids_json TEXT NOT NULL DEFAULT '[]',
  isolated_at TEXT NOT NULL,
  released_at TEXT,
  plan_sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vm_isolation_vm ON vm_isolation_records(vm_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_vm_isolation_active ON vm_isolation_records(vm_id) WHERE status = 'isolated';
`;

/** 0003 — Enterprise readiness tables across SPEC-01..SPEC-22. */
const M0003_ENTERPRISE_READINESS = `
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  max_vcpus INTEGER NOT NULL DEFAULT 512,
  max_memory_mb INTEGER NOT NULL DEFAULT 1048576,
  max_storage_gb INTEGER NOT NULL DEFAULT 51200,
  max_vms INTEGER NOT NULL DEFAULT 500,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rbac_roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  permissions_json TEXT NOT NULL DEFAULT '[]',
  is_system INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rbac_bindings (
  id TEXT PRIMARY KEY,
  principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'group', 'token')),
  principal_id TEXT NOT NULL,
  role_id TEXT NOT NULL REFERENCES rbac_roles(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'tenant', 'cluster', 'folder', 'host', 'vm')),
  scope_id TEXT NOT NULL DEFAULT '*',
  propagate INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  UNIQUE (principal_type, principal_id, role_id, scope_type, scope_id)
);
CREATE INDEX IF NOT EXISTS idx_rbac_bindings_principal ON rbac_bindings(principal_type, principal_id);
CREATE INDEX IF NOT EXISTS idx_rbac_bindings_scope ON rbac_bindings(scope_type, scope_id);

CREATE TABLE IF NOT EXISTS idp_role_mappings (
  id TEXT PRIMARY KEY,
  idp_id TEXT NOT NULL,
  external_group TEXT NOT NULL,
  role_id TEXT NOT NULL,
  scope_type TEXT NOT NULL DEFAULT 'global',
  scope_id TEXT NOT NULL DEFAULT '*',
  vcenter_role_id INTEGER,
  created_at TEXT NOT NULL,
  UNIQUE (idp_id, external_group, scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS control_plane_leases (
  lease_name TEXT PRIMARY KEY,
  holder_id TEXT NOT NULL,
  acquired_at TEXT NOT NULL,
  renewed_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  epoch INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS console_leases (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  view_only INTEGER NOT NULL DEFAULT 0,
  acquired_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_console_leases_vm ON console_leases(vm_id, expires_at);

CREATE TABLE IF NOT EXISTS hygiene_confirm_tokens (
  token_hash TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  plan_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hygiene_scans (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  host_id TEXT,
  scanned_at TEXT NOT NULL,
  findings_count INTEGER NOT NULL DEFAULT 0,
  resolved_count INTEGER NOT NULL DEFAULT 0,
  errors_json TEXT NOT NULL DEFAULT '[]',
  skipped_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS metric_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  entity_type TEXT NOT NULL CHECK (entity_type IN ('host', 'vm', 'datastore')),
  entity_id TEXT NOT NULL,
  recorded_at TEXT NOT NULL,
  cpu_pct REAL NOT NULL DEFAULT 0,
  mem_pct REAL NOT NULL DEFAULT 0,
  disk_kbps REAL NOT NULL DEFAULT 0,
  net_kbps REAL NOT NULL DEFAULT 0,
  free_gb REAL,
  source TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX IF NOT EXISTS idx_metric_samples_entity_ts ON metric_samples(entity_type, entity_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS metric_rollups (
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  bucket TEXT NOT NULL CHECK (bucket IN ('1m', '5m', '1h')),
  bucket_start TEXT NOT NULL,
  samples INTEGER NOT NULL DEFAULT 1,
  cpu_avg REAL NOT NULL DEFAULT 0,
  cpu_max REAL NOT NULL DEFAULT 0,
  mem_avg REAL NOT NULL DEFAULT 0,
  mem_max REAL NOT NULL DEFAULT 0,
  disk_avg REAL NOT NULL DEFAULT 0,
  net_avg REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (entity_type, entity_id, bucket, bucket_start)
);

CREATE TABLE IF NOT EXISTS alert_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  metric TEXT NOT NULL,
  entity_type TEXT NOT NULL CHECK (entity_type IN ('host', 'vm', 'datastore', 'cluster', 'system')),
  comparator TEXT NOT NULL CHECK (comparator IN ('gt', 'gte', 'lt', 'lte', 'eq')),
  threshold REAL NOT NULL,
  for_seconds INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  enabled INTEGER NOT NULL DEFAULT 1,
  channel_ids_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_instances (
  id TEXT PRIMARY KEY,
  rule_id TEXT NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
  entity_id TEXT NOT NULL,
  entity_name TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK (state IN ('ok', 'pending', 'firing', 'acknowledged', 'silenced', 'resolved')),
  severity TEXT NOT NULL,
  value REAL,
  message TEXT NOT NULL DEFAULT '',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  resolved_at TEXT,
  acknowledged_by TEXT,
  silenced_until TEXT,
  UNIQUE (rule_id, entity_id)
);

CREATE TABLE IF NOT EXISTS notification_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('webhook', 'slack', 'pagerduty', 'smtp', 'alertmanager')),
  endpoint TEXT NOT NULL,
  secret_enc TEXT,
  config_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drs_cluster_policies (
  cluster_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL DEFAULT 'recommend' CHECK (mode IN ('off', 'recommend', 'automated')),
  interval_sec INTEGER NOT NULL DEFAULT 300,
  min_imbalance_pct REAL NOT NULL DEFAULT 15,
  min_improvement_pct REAL NOT NULL DEFAULT 5,
  vm_cooldown_sec INTEGER NOT NULL DEFAULT 1800,
  max_moves_per_interval INTEGER NOT NULL DEFAULT 2,
  stable_ticks INTEGER NOT NULL DEFAULT 2,
  smoothing_alpha REAL NOT NULL DEFAULT 0.5,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drs_runtime_state (
  cluster_id TEXT PRIMARY KEY,
  smoothed_json TEXT NOT NULL DEFAULT '{}',
  streaks_json TEXT NOT NULL DEFAULT '{}',
  cooldowns_json TEXT NOT NULL DEFAULT '{}',
  last_tick_json TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drs_decision_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id TEXT NOT NULL,
  recorded_at TEXT NOT NULL,
  action TEXT NOT NULL,
  vm_id TEXT,
  from_host_id TEXT,
  to_host_id TEXT,
  basis TEXT NOT NULL DEFAULT 'live',
  imbalance_before REAL,
  imbalance_after REAL,
  detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_drs_history_cluster ON drs_decision_history(cluster_id, id DESC);

CREATE TABLE IF NOT EXISTS backup_repositories (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('s3', 'nfs', 'smb', 'remote-hostd', 'local-dir', 'pbs')),
  endpoint TEXT NOT NULL,
  bucket_or_path TEXT NOT NULL DEFAULT '',
  credentials_enc TEXT,
  encryption_key_enc TEXT,
  immutable_default_days INTEGER NOT NULL DEFAULT 0,
  object_lock_mode TEXT CHECK (object_lock_mode IS NULL OR object_lock_mode IN ('GOVERNANCE', 'COMPLIANCE')),
  compression TEXT NOT NULL DEFAULT 'zstd' CHECK (compression IN ('none', 'gzip', 'zstd')),
  dedup_enabled INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'ready',
  last_verified_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  repo_id TEXT NOT NULL REFERENCES backup_repositories(id) ON DELETE CASCADE,
  selector_json TEXT NOT NULL DEFAULT '{}',
  schedule_cron TEXT NOT NULL DEFAULT '0 2 * * *',
  quiesce_mode TEXT NOT NULL DEFAULT 'best_effort' CHECK (quiesce_mode IN ('required', 'best_effort', 'off')),
  keep_last INTEGER NOT NULL DEFAULT 7,
  keep_daily INTEGER NOT NULL DEFAULT 7,
  keep_weekly INTEGER NOT NULL DEFAULT 4,
  keep_monthly INTEGER NOT NULL DEFAULT 6,
  immutable_days INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_run_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pbs_endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  api_url TEXT NOT NULL,
  token_id TEXT NOT NULL,
  secret_ref TEXT NOT NULL,
  tls_fingerprint TEXT,
  datastore TEXT NOT NULL,
  namespace TEXT NOT NULL DEFAULT '',
  pve_endpoint_id TEXT,
  status TEXT NOT NULL DEFAULT 'unknown',
  last_seen_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cluster_upgrade_plans (
  id TEXT PRIMARY KEY,
  cluster_id TEXT NOT NULL,
  target_version TEXT NOT NULL,
  strategy TEXT NOT NULL DEFAULT 'rolling',
  max_unavailable INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'running', 'paused', 'completed', 'failed', 'rolled_back')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error TEXT
);

CREATE TABLE IF NOT EXISTS cluster_upgrade_steps (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES cluster_upgrade_plans(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  host_id TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT 'pending',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed', 'rolled_back', 'skipped')),
  evacuation_plan_id TEXT,
  detail_json TEXT NOT NULL DEFAULT '{}',
  started_at TEXT,
  finished_at TEXT,
  error TEXT,
  UNIQUE (plan_id, seq)
);

CREATE TABLE IF NOT EXISTS host_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  driver_scope TEXT NOT NULL DEFAULT 'all',
  spec_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_profile_compliance (
  profile_id TEXT NOT NULL REFERENCES host_profiles(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('compliant', 'drifted', 'error')),
  diff_json TEXT NOT NULL DEFAULT '[]',
  checked_at TEXT NOT NULL,
  PRIMARY KEY (profile_id, host_id)
);

CREATE TABLE IF NOT EXISTS acme_config (
  id TEXT PRIMARY KEY,
  directory_url TEXT NOT NULL,
  email TEXT NOT NULL,
  challenge_type TEXT NOT NULL CHECK (challenge_type IN ('http-01', 'dns-01')),
  dns_provider TEXT,
  account_key_enc TEXT,
  account_url TEXT,
  auto_renew_days INTEGER NOT NULL DEFAULT 30,
  enabled INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS san_targets (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL,
  protocol TEXT NOT NULL CHECK (protocol IN ('iscsi', 'fc', 'nvmeof')),
  portal_or_wwpn TEXT NOT NULL,
  iqn_or_nqn TEXT NOT NULL,
  chap_user TEXT,
  chap_secret_enc TEXT,
  multipath_wwid TEXT,
  status TEXT NOT NULL DEFAULT 'connected',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS durable_kv (
  namespace TEXT NOT NULL,
  key TEXT NOT NULL,
  value_json TEXT NOT NULL,
  expires_at TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (namespace, key)
);
CREATE INDEX IF NOT EXISTS idx_durable_kv_exp ON durable_kv(namespace, expires_at);
`;

export const NUMBERED_MIGRATIONS: readonly NumberedMigration[] = [
  { id: 1, name: "operator_workflows", up: M0001_OPERATOR_WORKFLOWS },
  { id: 2, name: "vm_isolation", up: M0002_VM_ISOLATION },
  { id: 3, name: "enterprise_readiness", up: M0003_ENTERPRISE_READINESS },
];

/** Applies every migration not yet recorded in `schema_migrations`; returns the ids it applied. */
export function applyNumberedMigrations(db: DatabaseSync, migrations: readonly NumberedMigration[] = NUMBERED_MIGRATIONS): number[] {
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
  )`);
  const done = new Set((db.prepare("SELECT id FROM schema_migrations").all() as Array<{ id: number }>).map((r) => Number(r.id)));
  const applied: number[] = [];
  let last = 0;
  for (const m of migrations) {
    if (!Number.isInteger(m.id) || m.id <= last) throw new Error(`schema migrations must have strictly increasing ids (at ${m.id})`);
    last = m.id;
    if (done.has(m.id)) continue;
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(m.up);
      db.prepare("INSERT INTO schema_migrations (id, name, applied_at) VALUES (?, ?, ?)").run(m.id, m.name, new Date().toISOString());
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
    applied.push(m.id);
  }
  return applied;
}
