PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -32768;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  email TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('Administrator', 'Operator', 'ConsoleOnly', 'ReadOnly')),
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  idp_source TEXT NOT NULL DEFAULT 'local',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT UNIQUE NOT NULL,
  label TEXT NOT NULL,
  public_key_spki TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '["internal","hybrid"]',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('registration', 'authentication')),
  user_id TEXT,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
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

CREATE TABLE IF NOT EXISTS oidc_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  client_secret_hash TEXT,
  redirect_uris TEXT NOT NULL,
  grant_types TEXT NOT NULL,
  scopes TEXT NOT NULL,
  pkce_required INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
  code TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  code_challenge TEXT,
  code_challenge_method TEXT,
  nonce TEXT,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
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

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  revoked_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idp_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider_type TEXT NOT NULL,
  issuer_url TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT,
  scopes TEXT NOT NULL DEFAULT 'openid profile email groups',
  role_claim TEXT NOT NULL DEFAULT 'groups',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  token_prefix TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL,
  expires_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
  id TEXT PRIMARY KEY,
  common_name TEXT NOT NULL,
  cert_type TEXT NOT NULL CHECK (cert_type IN ('root_ca', 'host_mtls', 'service_tls', 'oidc_signing')),
  serial_hex TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  sans TEXT NOT NULL,
  pem_cert TEXT NOT NULL,
  not_before TEXT NOT NULL,
  not_after TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS datacenters (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  region TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clusters (
  id TEXT PRIMARY KEY,
  datacenter_id TEXT NOT NULL REFERENCES datacenters(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  ha_enabled INTEGER NOT NULL DEFAULT 1,
  drs_mode TEXT NOT NULL DEFAULT 'fullyAutomated',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS resource_pools (
  id TEXT PRIMARY KEY,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  cpu_shares INTEGER NOT NULL DEFAULT 4000,
  cpu_limit_mhz INTEGER NOT NULL DEFAULT -1,
  memory_shares INTEGER NOT NULL DEFAULT 16384,
  memory_reservation_mb INTEGER NOT NULL DEFAULT 0,
  cpu_reservation_mhz INTEGER NOT NULL DEFAULT 0,
  cpu_expandable INTEGER NOT NULL DEFAULT 1,
  memory_limit_mb INTEGER NOT NULL DEFAULT -1,
  memory_expandable INTEGER NOT NULL DEFAULT 1,
  external_id TEXT,
  host_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS affinity_rules (
  id TEXT PRIMARY KEY,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  rule_type TEXT NOT NULL CHECK (rule_type IN ('affinity', 'anti-affinity')),
  vm_ids TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  mandatory INTEGER NOT NULL DEFAULT 1,
  external_id TEXT,
  host_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
  id TEXT PRIMARY KEY,
  cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name TEXT UNIQUE NOT NULL,
  address TEXT NOT NULL,
  driver TEXT NOT NULL CHECK (driver IN ('simulator', 'hostd', 'kvm-ssh', 'hyperv', 'esxi-bridge', 'proxmox')),
  external_id TEXT,
  cpu_model TEXT NOT NULL,
  cpu_cores INTEGER NOT NULL,
  cpu_mhz INTEGER NOT NULL DEFAULT 2400,
  cpu_usage_pct REAL NOT NULL DEFAULT 12.0,
  memory_mb INTEGER NOT NULL,
  memory_used_mb INTEGER NOT NULL DEFAULT 4096,
  status TEXT NOT NULL DEFAULT 'connected',
  maintenance_mode INTEGER NOT NULL DEFAULT 0,
  hypervisor_version TEXT NOT NULL,
  vendor TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  tls_fingerprint TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS datastores (
  id TEXT PRIMARY KEY,
  datacenter_id TEXT NOT NULL REFERENCES datacenters(id) ON DELETE CASCADE,
  name TEXT UNIQUE NOT NULL,
  ds_type TEXT NOT NULL,
  capacity_gb INTEGER NOT NULL,
  free_gb INTEGER NOT NULL,
  mount_path TEXT NOT NULL,
  external_id TEXT,
  host_id TEXT,
  accessible INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS networks (
  id TEXT PRIMARY KEY,
  datacenter_id TEXT NOT NULL REFERENCES datacenters(id) ON DELETE CASCADE,
  name TEXT UNIQUE NOT NULL,
  switch_name TEXT NOT NULL,
  vlan_id INTEGER NOT NULL DEFAULT 0,
  cidr TEXT NOT NULL,
  isolated INTEGER NOT NULL DEFAULT 0,
  external_id TEXT,
  host_id TEXT,
  network_type TEXT NOT NULL DEFAULT 'STANDARD_PORTGROUP'
);

CREATE TABLE IF NOT EXISTS firewall_rules (
  id TEXT PRIMARY KEY,
  network_id TEXT REFERENCES networks(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL,
  name TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('INGRESS', 'EGRESS', 'BOTH')),
  action TEXT NOT NULL CHECK (action IN ('ALLOW', 'DENY')),
  protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'ICMP', 'ANY')),
  src_cidr TEXT NOT NULL DEFAULT '0.0.0.0/0',
  dst_cidr TEXT NOT NULL DEFAULT '0.0.0.0/0',
  port_range TEXT NOT NULL DEFAULT '*',
  enabled INTEGER NOT NULL DEFAULT 1,
  hits INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vms (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hosts(id),
  datastore_id TEXT NOT NULL REFERENCES datastores(id),
  network_id TEXT NOT NULL REFERENCES networks(id),
  resource_pool_id TEXT REFERENCES resource_pools(id),
  name TEXT NOT NULL,
  guest_os TEXT NOT NULL,
  vcpus INTEGER NOT NULL,
  memory_mb INTEGER NOT NULL,
  disk_gb INTEGER NOT NULL,
  power_state TEXT NOT NULL CHECK (power_state IN ('poweredOn', 'poweredOff', 'suspended')),
  ip_address TEXT,
  mac_address TEXT NOT NULL,
  cpu_usage_pct REAL NOT NULL DEFAULT 0,
  memory_usage_pct REAL NOT NULL DEFAULT 0,
  tools_status TEXT NOT NULL DEFAULT 'toolsOk',
  is_template INTEGER NOT NULL DEFAULT 0,
  vnc_backend TEXT,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  external_id TEXT,
  managed_by TEXT,
  owner TEXT,
  vm_group TEXT,
  consolidation_needed INTEGER NOT NULL DEFAULT 0,
  boot_firmware TEXT NOT NULL DEFAULT 'bios',
  secure_boot INTEGER NOT NULL DEFAULT 0,
  hardware_version TEXT NOT NULL DEFAULT 'vmx-21',
  folder_ref TEXT,
  storage_policy_id TEXT,
  lease_expires_at TEXT,
  lease_action TEXT,
  lease_snapshot_id TEXT
);

CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
  parent_id TEXT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  power_state TEXT NOT NULL,
  vcpus INTEGER NOT NULL,
  memory_mb INTEGER NOT NULL,
  is_current INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  external_id TEXT,
  include_memory INTEGER NOT NULL DEFAULT 0,
  quiesced INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS backups (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL,
  vm_name TEXT NOT NULL,
  policy TEXT NOT NULL DEFAULT 'on-demand',
  size_mb INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  snapshot_state TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'completed',
  created_at TEXT NOT NULL,
  archive_path TEXT
);

CREATE TABLE IF NOT EXISTS scheduled_tasks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  action TEXT NOT NULL,
  target_id TEXT NOT NULL DEFAULT '',
  schedule_type TEXT NOT NULL,
  schedule_config TEXT NOT NULL,
  action_config TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  next_run_at TEXT,
  last_run_at TEXT,
  last_error TEXT,
  vcenter_host_id TEXT,
  vcenter_task_ref TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scheduled_tasks_due ON scheduled_tasks(enabled, next_run_at);
CREATE TABLE IF NOT EXISTS console_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  max_concurrent_per_vm INTEGER NOT NULL DEFAULT 4,
  lock_guest_on_disconnect INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS content_items (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  item_type TEXT NOT NULL CHECK (item_type IN ('ovf', 'ova', 'iso', 'template')),
  guest_os TEXT NOT NULL,
  size_mb INTEGER NOT NULL,
  default_vcpus INTEGER NOT NULL,
  default_memory_mb INTEGER NOT NULL,
  default_disk_gb INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  external_id TEXT,
  library_id TEXT,
  library_name TEXT,
  host_id TEXT,
  ovf_xml TEXT
);

CREATE TABLE IF NOT EXISTS console_tickets (
  ticket TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  view_only INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_name TEXT NOT NULL,
  actor TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'cancelling', 'cancelled', 'retrying', 'success', 'error')),
  progress INTEGER NOT NULL DEFAULT 100,
  detail TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  timestamp TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  outcome TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '127.0.0.1',
  metadata TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webauthn_creds_user ON webauthn_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_signing_keys_purpose_status ON signing_keys(purpose, status);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_clusters_dc ON clusters(datacenter_id);
CREATE INDEX IF NOT EXISTS idx_resource_pools_cluster ON resource_pools(cluster_id);
CREATE INDEX IF NOT EXISTS idx_affinity_rules_cluster ON affinity_rules(cluster_id);
CREATE INDEX IF NOT EXISTS idx_hosts_cluster ON hosts(cluster_id);
CREATE INDEX IF NOT EXISTS idx_hosts_driver ON hosts(driver);
CREATE INDEX IF NOT EXISTS idx_datastores_dc ON datastores(datacenter_id);
CREATE INDEX IF NOT EXISTS idx_networks_dc ON networks(datacenter_id);
CREATE INDEX IF NOT EXISTS idx_firewall_enabled_prio ON firewall_rules(enabled, priority, created_at);
CREATE INDEX IF NOT EXISTS idx_vms_host_id ON vms(host_id);
CREATE INDEX IF NOT EXISTS idx_vms_datastore_id ON vms(datastore_id);
CREATE INDEX IF NOT EXISTS idx_vms_network_id ON vms(network_id);
CREATE INDEX IF NOT EXISTS idx_vms_power_state ON vms(power_state);
CREATE INDEX IF NOT EXISTS idx_snapshots_vm_created ON snapshots(vm_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_backups_vm_created ON backups(vm_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_console_tickets_vm_used ON console_tickets(vm_id, used);
CREATE INDEX IF NOT EXISTS idx_tasks_started_at ON tasks(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC);
