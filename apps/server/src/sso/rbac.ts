/**
 * Enterprise Object-Scoped RBAC, Multi-Tenancy, Secret Encryption, Identity Lifecycle & SCIM/LDAP/SAML (SPEC-12).
 * Closes the flat 4-role gap and the ConsoleOnly > ReadOnly privilege escalation.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { McpToolDef } from "../mcp/mcp-server.js";
import type { AuthPrincipal, Role } from "./oidc.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "../virtualization/parity-context.js";

export type ScopeType = "global" | "tenant" | "cluster" | "folder" | "host" | "vm";

export interface ResourceRef {
  scopeType: ScopeType;
  scopeId?: string;
  tenantId?: string;
  clusterId?: string;
  hostId?: string;
  vmId?: string;
}

export interface TenantRecord {
  id: string;
  name: string;
  description: string;
  status: "active" | "suspended";
  max_vcpus: number;
  max_memory_mb: number;
  max_storage_gb: number;
  max_vms: number;
  created_at: string;
}

export interface RbacRoleRecord {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  is_system: boolean;
  created_at: string;
}

export interface RbacBindingRecord {
  id: string;
  principal_type: "user" | "group" | "token";
  principal_id: string;
  role_id: string;
  scope_type: ScopeType;
  scope_id: string;
  propagate: boolean;
  created_by: string;
  created_at: string;
}

/** Strict least-privilege capability matrix. ConsoleOnly CANNOT read SSO, audit, PKI, or fleet inventory. */
export const BUILTIN_ROLE_PERMISSIONS: Record<string, readonly string[]> = {
  Administrator: ["*"],
  TenantAdmin: [
    "tenant.read", "cluster.read", "host.read", "vm.*", "datastore.read", "network.read",
    "backup.*", "snapshot.*", "console.*", "task.*", "alert.*", "hygiene.read", "audit.read.tenant",
  ],
  Operator: [
    "inventory.read", "cluster.read", "host.read", "vm.read", "vm.create", "vm.delete", "vm.power",
    "vm.reconfigure", "vm.clone", "vm.migrate", "vm.snapshot", "vm.console.open", "console.open", "backup.run",
    "backup.read", "task.read", "alert.read", "alert.ack", "hygiene.read",
  ],
  ReadOnly: [
    "inventory.read", "cluster.read", "host.read", "vm.read", "datastore.read", "network.read",
    "backup.read", "task.read", "alert.read", "hygiene.read", "audit.read", "pki.read", "console.view_only",
  ],
  ConsoleOnly: [
    "vm.console.open", "vm.read.minimal",
  ],
};

let configuredSecretDbPath: string | null | undefined = undefined;

/** Bind the active database path so file-backed DBs persist a 0600 KEK next to the DB when OPENSPHERE_SECRET_KEY is unset. */
export function configureSecretKeyContext(dbPath?: string | null): void {
  configuredSecretDbPath = dbPath ?? undefined;
}

export function resolveSecretKeyFilePath(dbPath?: string | null): string | null {
  const effective =
    dbPath !== undefined
      ? dbPath
      : configuredSecretDbPath !== undefined
        ? configuredSecretDbPath
        : process.env.OPENSPHERE_DB ||
          (process.env.OPENSPHERE_DATA_DIR ? path.join(process.env.OPENSPHERE_DATA_DIR, "opensphere.sqlite") : null);
  if (!effective || effective === ":memory:") return null;
  return `${path.resolve(effective)}.kek`;
}

function secretKeyBytes(dbPath?: string | null): Buffer {
  const envSecret = process.env.OPENSPHERE_SECRET_KEY?.trim();
  if (envSecret) {
    return crypto.createHash("sha256").update(`opensphere:kek:v1:${envSecret}`).digest();
  }
  const keyFile = resolveSecretKeyFilePath(dbPath);
  if (keyFile) {
    let material = "";
    if (fs.existsSync(keyFile)) {
      material = fs.readFileSync(keyFile, "utf-8").trim();
    } else {
      fs.mkdirSync(path.dirname(keyFile), { recursive: true });
      material = crypto.randomBytes(32).toString("base64url");
      try {
        fs.writeFileSync(keyFile, `${material}\n`, { encoding: "utf-8", mode: 0o600, flag: "wx" });
        try { fs.chmodSync(keyFile, 0o600); } catch { /* best-effort on Windows */ }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          material = fs.readFileSync(keyFile, "utf-8").trim();
        } else {
          throw err;
        }
      }
    }
    if (!material) throw new Error(`Empty secret key file at ${keyFile}`);
    return crypto.createHash("sha256").update(`opensphere:kek:v1:${material}`).digest();
  }
  // Dev fallback strictly reserved for ephemeral :memory: databases
  const memRaw = process.env.OPENSPHERE_ADMIN_PASSWORD || "opensphere-local-dev-kek-v1";
  return crypto.createHash("sha256").update(`opensphere:kek:v1:${memRaw}`).digest();
}

/** AES-256-GCM envelope encryption for DB-stored secrets (`totp_secret`, `client_secret`, backup/SAN keys, Root CA / OIDC signing keys). */
export function encryptAtRest(plaintext: string, dbPath?: string | null): string {
  if (!plaintext || plaintext.startsWith("enc:v1:")) return plaintext;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", secretKeyBytes(dbPath), iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString("base64url")}.${tag.toString("base64url")}.${enc.toString("base64url")}`;
}

export function decryptAtRest(stored: string | null | undefined, dbPath?: string | null): string | null {
  if (!stored) return null;
  if (!stored.startsWith("enc:v1:")) return stored;
  const parts = stored.slice(7).split(".");
  if (parts.length !== 3) throw new Error("Corrupted encrypted secret envelope");
  const decipher = crypto.createDecipheriv("aes-256-gcm", secretKeyBytes(dbPath), Buffer.from(parts[0]!, "base64url"));
  decipher.setAuthTag(Buffer.from(parts[1]!, "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(parts[2]!, "base64url")), decipher.final()]).toString("utf-8");
}

function permMatches(granted: string, required: string): boolean {
  if (granted === "*" || granted === required) return true;
  if (granted.endsWith(".*")) {
    const prefix = granted.slice(0, -1);
    return required.startsWith(prefix);
  }
  return false;
}

/** Strict allowlist of routes accessible to ConsoleOnly sessions (SPEC-12). */
export function isConsoleOnlyAllowedPath(pathname: string, method = "GET"): boolean {
  const m = method.toUpperCase();
  if (pathname.startsWith("/api/v1/auth/")) return true;
  if (pathname === "/oauth2/userinfo" && m === "GET") return true;
  if (pathname === "/oauth2/revoke" && m === "POST") return true;
  if (pathname.startsWith("/ws/console/")) return true;
  if (/^\/api\/v1\/vms\/[^/]+\/(?:console-ticket|vmrc)$/.test(pathname) && m === "POST") return true;
  if (/^\/api\/v1\/vms\/[^/]+$/.test(pathname) && m === "GET") return true;
  return false;
}

/** Check whether a legacy Role allows a route category — enforcing strict ConsoleOnly isolation (SPEC-12). */
export function roleAllowsSensitiveRead(role: Role, pathname: string, method = "GET"): boolean {
  if (role === "ConsoleOnly") {
    return isConsoleOnlyAllowedPath(pathname, method);
  }
  return true;
}

/** Format an audit event into standard ArcSight CEF for external SIEM/syslog ingestion. */
export function formatAuditCef(ev: Record<string, unknown>): string {
  const esc = (v: unknown) => String(v ?? "").replace(/[|\\=]/g, (m) => `\\${m}`);
  const sev = ev.outcome === "denied" ? 7 : ev.outcome === "error" ? 6 : 3;
  return `CEF:0|OpenSphere|ControlPlane|3.0.0|${esc(ev.action)}|${esc(ev.action)}|${sev}|src=${esc(ev.ip)} suser=${esc(ev.actor)} cs1Label=resource cs1=${esc(ev.resource)} cs2Label=tenant cs2=${esc(ev.tenant_id ?? "default")} outcome=${esc(ev.outcome)} rt=${esc(ev.timestamp)}`;
}

export function vmAccess(ctx: Pick<ParityServerContext, "db" | "rbac">, principal: AuthPrincipal) {
  if (principal.role === "Administrator") return () => true;
  const rbac = ctx.rbac ?? new EnterpriseRbacService(ctx.db);
  const tenant = ctx.db.prepare("SELECT tenant_id FROM vms WHERE id = ?");
  return (vmId: string, permissions: string | readonly string[] = "vm.read") => {
    const row = tenant.get(vmId);
    if (!row) return false;
    const resource: ResourceRef = { scopeType: "vm", scopeId: vmId, vmId, tenantId: String(row.tenant_id || "default") };
    return typeof permissions === "string"
      ? rbac.authorize(principal, permissions, resource)
      : permissions.some((permission) => rbac.authorize(principal, permission, resource));
  };
}

export const CONSOLE_PERMISSIONS = ["vm.console.open", "console.open"] as const;
export const CONSOLE_VIEW_PERMISSIONS = [...CONSOLE_PERMISSIONS, "console.view_only"] as const;

export class EnterpriseRbacService {
  constructor(private readonly db: DatabaseSync) {
    this.ensureBuiltinRoles();
  }

  private ensureBuiltinRoles(): void {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(
      "INSERT OR IGNORE INTO rbac_roles (id, name, description, permissions_json, is_system, created_at) VALUES (?, ?, ?, ?, 1, ?)",
    );
    for (const [name, perms] of Object.entries(BUILTIN_ROLE_PERMISSIONS)) {
      stmt.run(`role-${name.toLowerCase()}`, name, `Built-in ${name} role`, JSON.stringify(perms), now);
    }
  }

  listTenants(): TenantRecord[] {
    return this.db.prepare("SELECT * FROM tenants ORDER BY name").all() as unknown as TenantRecord[];
  }

  createTenant(input: { id?: string; name: string; description?: string; max_vcpus?: number; max_memory_mb?: number; max_storage_gb?: number; max_vms?: number }): TenantRecord {
    const id = input.id?.trim() || `tenant-${crypto.randomBytes(6).toString("hex")}`;
    const name = input.name.trim();
    if (!name) throw new Error("Tenant name is required");
    const now = new Date().toISOString();
    this.db
      .prepare(
        "INSERT INTO tenants (id, name, description, status, max_vcpus, max_memory_mb, max_storage_gb, max_vms, created_at) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)",
      )
      .run(id, name, input.description ?? "", input.max_vcpus ?? 512, input.max_memory_mb ?? 1048576, input.max_storage_gb ?? 51200, input.max_vms ?? 500, now);
    return this.db.prepare("SELECT * FROM tenants WHERE id = ?").get(id) as unknown as TenantRecord;
  }

  /** Enforce tenant resource quotas before VM provisioning or scaling. */
  checkTenantQuota(tenantId: string, add: { vcpus: number; memory_mb: number; disk_gb: number; vms?: number }): { allowed: boolean; reason?: string; usage: Record<string, number> } {
    const tenant = this.db.prepare("SELECT * FROM tenants WHERE id = ?").get(tenantId) as TenantRecord | undefined;
    if (!tenant) return { allowed: false, reason: `Tenant ${tenantId} not found`, usage: {} };
    if (tenant.status !== "active") return { allowed: false, reason: `Tenant ${tenant.name} is suspended`, usage: {} };
    const u = this.db
      .prepare("SELECT COUNT(*) AS vms, COALESCE(SUM(vcpus),0) AS vcpus, COALESCE(SUM(memory_mb),0) AS memory_mb, COALESCE(SUM(disk_gb),0) AS disk_gb FROM vms WHERE COALESCE(tenant_id,'default') = ?")
      .get(tenantId) as { vms: number; vcpus: number; memory_mb: number; disk_gb: number };
    const nextVms = Number(u.vms) + (add.vms ?? 1);
    const nextCpu = Number(u.vcpus) + add.vcpus;
    const nextMem = Number(u.memory_mb) + add.memory_mb;
    const nextDisk = Number(u.disk_gb) + add.disk_gb;
    const usage = { vms: nextVms, vcpus: nextCpu, memory_mb: nextMem, storage_gb: nextDisk };
    if (nextVms > tenant.max_vms) return { allowed: false, reason: `Tenant ${tenant.name} VM quota exceeded (${nextVms} > ${tenant.max_vms})`, usage };
    if (nextCpu > tenant.max_vcpus) return { allowed: false, reason: `Tenant ${tenant.name} vCPU quota exceeded (${nextCpu} > ${tenant.max_vcpus})`, usage };
    if (nextMem > tenant.max_memory_mb) return { allowed: false, reason: `Tenant ${tenant.name} memory quota exceeded (${nextMem} > ${tenant.max_memory_mb})`, usage };
    if (nextDisk > tenant.max_storage_gb) return { allowed: false, reason: `Tenant ${tenant.name} storage quota exceeded (${nextDisk} > ${tenant.max_storage_gb})`, usage };
    return { allowed: true, usage };
  }

  listRoles(): RbacRoleRecord[] {
    const rows = this.db.prepare("SELECT * FROM rbac_roles ORDER BY is_system DESC, name").all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      description: String(r.description ?? ""),
      permissions: JSON.parse(String(r.permissions_json ?? "[]")) as string[],
      is_system: Number(r.is_system) === 1,
      created_at: String(r.created_at),
    }));
  }

  createRole(name: string, permissions: string[], description = ""): RbacRoleRecord {
    const clean = name.trim();
    if (!clean) throw new Error("Role name is required");
    if (!permissions.length) throw new Error("At least one permission is required");
    const id = `role-${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date().toISOString();
    this.db
      .prepare("INSERT INTO rbac_roles (id, name, description, permissions_json, is_system, created_at) VALUES (?, ?, ?, ?, 0, ?)")
      .run(id, clean, description, JSON.stringify([...new Set(permissions)]), now);
    return this.listRoles().find((r) => r.id === id)!;
  }

  deleteRole(roleId: string): boolean {
    const row = this.db.prepare("SELECT is_system FROM rbac_roles WHERE id = ?").get(roleId) as { is_system: number } | undefined;
    if (!row) throw new Error(`Role ${roleId} not found`);
    if (row.is_system === 1) throw new Error("Built-in system roles cannot be modified or deleted");
    return Number(this.db.prepare("DELETE FROM rbac_roles WHERE id = ?").run(roleId).changes ?? 0) > 0;
  }

  bindRole(input: { principal_type: "user" | "group" | "token"; principal_id: string; role_id: string; scope_type: ScopeType; scope_id?: string; propagate?: boolean; created_by?: string }): RbacBindingRecord {
    const role = this.db.prepare("SELECT id FROM rbac_roles WHERE id = ? OR name = ?").get(input.role_id, input.role_id) as { id: string } | undefined;
    if (!role) throw new Error(`Role ${input.role_id} not found`);
    const id = `bind-${crypto.randomBytes(6).toString("hex")}`;
    const scopeId = input.scope_type === "global" ? "*" : (input.scope_id || "*");
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO rbac_bindings (id, principal_type, principal_id, role_id, scope_type, scope_id, propagate, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(principal_type, principal_id, role_id, scope_type, scope_id) DO UPDATE SET propagate = excluded.propagate`,
      )
      .run(id, input.principal_type, input.principal_id, role.id, input.scope_type, scopeId, input.propagate === false ? 0 : 1, input.created_by ?? "system", now);
    const saved = this.db
      .prepare("SELECT * FROM rbac_bindings WHERE principal_type = ? AND principal_id = ? AND role_id = ? AND scope_type = ? AND scope_id = ?")
      .get(input.principal_type, input.principal_id, role.id, input.scope_type, scopeId) as Record<string, unknown>;
    return {
      id: String(saved.id),
      principal_type: saved.principal_type as "user" | "group" | "token",
      principal_id: String(saved.principal_id),
      role_id: String(saved.role_id),
      scope_type: saved.scope_type as ScopeType,
      scope_id: String(saved.scope_id),
      propagate: Number(saved.propagate) === 1,
      created_by: String(saved.created_by),
      created_at: String(saved.created_at),
    };
  }

  listBindings(principalId?: string): RbacBindingRecord[] {
    const rows = (principalId
      ? this.db.prepare("SELECT * FROM rbac_bindings WHERE principal_id = ? ORDER BY created_at DESC").all(principalId)
      : this.db.prepare("SELECT * FROM rbac_bindings ORDER BY created_at DESC").all()) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      principal_type: r.principal_type as "user" | "group" | "token",
      principal_id: String(r.principal_id),
      role_id: String(r.role_id),
      scope_type: r.scope_type as ScopeType,
      scope_id: String(r.scope_id),
      propagate: Number(r.propagate) === 1,
      created_by: String(r.created_by),
      created_at: String(r.created_at),
    }));
  }

  deleteBinding(bindingId: string): boolean {
    return Number(this.db.prepare("DELETE FROM rbac_bindings WHERE id = ?").run(bindingId).changes ?? 0) > 0;
  }

  /** Returns true when explicit object-scoped rbac_bindings exist for this principal (user or groups). */
  hasScopedBindings(principal: Pick<AuthPrincipal, "sub" | "username">): boolean {
    const direct = this.db
      .prepare("SELECT 1 FROM rbac_bindings WHERE principal_type = 'user' AND (principal_id = ? OR principal_id = ?) LIMIT 1")
      .get(principal.sub, principal.username);
    if (direct) return true;
    const userRow = this.db.prepare("SELECT groups_json FROM users WHERE id = ? OR username = ?").get(principal.sub, principal.username) as
      | { groups_json?: string }
      | undefined;
    const groups = userRow?.groups_json ? (JSON.parse(userRow.groups_json) as string[]) : [];
    for (const g of groups) {
      const gb = this.db.prepare("SELECT 1 FROM rbac_bindings WHERE principal_type = 'group' AND principal_id = ? LIMIT 1").get(g);
      if (gb) return true;
    }
    return false;
  }

  /** Hierarchical scope authorization check: resolves explicit bindings on user/groups, falling back to strict builtin capability matrix when no scoped bindings exist. */
  authorize(principal: Pick<AuthPrincipal, "sub" | "username" | "role">, permission: string, resource: ResourceRef): boolean {
    const userRow = this.db.prepare("SELECT id, tenant_id, groups_json, disabled FROM users WHERE id = ? OR username = ?").get(principal.sub, principal.username) as
      | { id: string; tenant_id?: string; groups_json?: string; disabled?: number }
      | undefined;
    if (userRow && Number(userRow.disabled ?? 0) === 1) return false;
    const groups = userRow?.groups_json ? (JSON.parse(userRow.groups_json) as string[]) : [];

    // Resolve hierarchy targets for the requested resource
    const scopes = new Set<string>(["global:*"]);
    if (resource.tenantId) scopes.add(`tenant:${resource.tenantId}`);
    if (resource.clusterId) scopes.add(`cluster:${resource.clusterId}`);
    if (resource.hostId) {
      scopes.add(`host:${resource.hostId}`);
      const h = this.db.prepare("SELECT cluster_id, tenant_id FROM hosts WHERE id = ?").get(resource.hostId) as
        | { cluster_id: string; tenant_id?: string }
        | undefined;
      if (h) {
        if (h.cluster_id) scopes.add(`cluster:${h.cluster_id}`);
        if (h.tenant_id) scopes.add(`tenant:${h.tenant_id}`);
      }
    }
    if (resource.vmId) {
      scopes.add(`vm:${resource.vmId}`);
      const vm = this.db.prepare("SELECT host_id, tenant_id, folder_ref FROM vms WHERE id = ?").get(resource.vmId) as
        | { host_id: string; tenant_id?: string; folder_ref?: string | null }
        | undefined;
      if (vm) {
        if (vm.tenant_id) scopes.add(`tenant:${vm.tenant_id}`);
        if (vm.folder_ref) scopes.add(`folder:${vm.folder_ref}`);
        scopes.add(`host:${vm.host_id}`);
        const h = this.db.prepare("SELECT cluster_id FROM hosts WHERE id = ?").get(vm.host_id) as { cluster_id: string } | undefined;
        if (h) scopes.add(`cluster:${h.cluster_id}`);
      }
    }
    if (resource.scopeId) scopes.add(`${resource.scopeType}:${resource.scopeId}`);

    const userBindings = this.db
      .prepare(
        `SELECT b.scope_type, b.scope_id, b.propagate, r.permissions_json
         FROM rbac_bindings b JOIN rbac_roles r ON r.id = b.role_id
         WHERE (b.principal_type = 'user' AND (b.principal_id = ? OR b.principal_id = ?))`,
      )
      .all(principal.sub, principal.username) as Array<{ scope_type: ScopeType; scope_id: string; propagate: number; permissions_json: string }>;

    const groupBindings: typeof userBindings = [];
    for (const g of groups) {
      const rows = this.db
        .prepare(
          `SELECT b.scope_type, b.scope_id, b.propagate, r.permissions_json
           FROM rbac_bindings b JOIN rbac_roles r ON r.id = b.role_id
           WHERE b.principal_type = 'group' AND b.principal_id = ?`,
        )
        .all(g) as typeof userBindings;
      groupBindings.push(...rows);
    }

    const allBindings = [...userBindings, ...groupBindings];
    if (allBindings.length > 0) {
      for (const b of allBindings) {
        const key = `${b.scope_type}:${b.scope_id}`;
        const exact = b.scope_type === resource.scopeType && (b.scope_id === resource.scopeId || b.scope_id === "*");
        const inherited = b.propagate === 1 && scopes.has(key);
        if (!exact && !inherited) continue;
        const perms = JSON.parse(b.permissions_json) as string[];
        if (perms.some((p) => permMatches(p, permission))) return true;
      }
      return false;
    }

    // Tenant boundary check for non-global-Admin users without explicit cross-tenant binding
    const userTenant = userRow?.tenant_id || "default";
    if (principal.role !== "Administrator" && resource.tenantId && resource.tenantId !== userTenant) {
      return false;
    }
    const basePerms = BUILTIN_ROLE_PERMISSIONS[principal.role] ?? [];
    return basePerms.some((p) => permMatches(p, permission));
  }

  /** Persist IdP/vCenter group-to-role mapping in SQLite (replaces volatile WeakMap). */
  upsertRoleMapping(input: { idp_id: string; external_group: string; role_id: string; scope_type?: ScopeType; scope_id?: string; vcenter_role_id?: number | null }) {
    const id = `rmap-${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date().toISOString();
    const st = input.scope_type ?? "global";
    const si = st === "global" ? "*" : (input.scope_id ?? "*");
    this.db
      .prepare(
        `INSERT INTO idp_role_mappings (id, idp_id, external_group, role_id, scope_type, scope_id, vcenter_role_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(idp_id, external_group, scope_type, scope_id) DO UPDATE SET role_id = excluded.role_id, vcenter_role_id = excluded.vcenter_role_id`,
      )
      .run(id, input.idp_id, input.external_group, input.role_id, st, si, input.vcenter_role_id ?? null, now);
    return this.listRoleMappings(input.idp_id);
  }

  listRoleMappings(idpId?: string): Array<Record<string, unknown>> {
    return (idpId
      ? this.db.prepare("SELECT * FROM idp_role_mappings WHERE idp_id = ? ORDER BY external_group").all(idpId)
      : this.db.prepare("SELECT * FROM idp_role_mappings ORDER BY idp_id, external_group").all()) as Array<Record<string, unknown>>;
  }

  /** Update user role, tenant, groups, or disabled status. */
  updateUser(userId: string, patch: { role?: Role; tenant_id?: string; groups?: string[]; disabled?: boolean; display_name?: string }) {
    const cur = this.db.prepare("SELECT id, username, role, tenant_id, groups_json, disabled, display_name FROM users WHERE id = ?").get(userId) as Record<string, unknown> | undefined;
    if (!cur) throw new Error(`User ${userId} not found`);
    this.db
      .prepare("UPDATE users SET role = ?, tenant_id = ?, groups_json = ?, disabled = ?, display_name = ? WHERE id = ?")
      .run(
        String(patch.role ?? cur.role),
        String(patch.tenant_id ?? cur.tenant_id ?? "default"),
        patch.groups ? JSON.stringify(patch.groups) : String(cur.groups_json ?? "[]"),
        patch.disabled === undefined ? Number(cur.disabled ?? 0) : patch.disabled ? 1 : 0,
        String(patch.display_name ?? cur.display_name ?? ""),
        userId,
      );
    return this.db.prepare("SELECT id, username, email, display_name, role, tenant_id, groups_json, disabled, totp_enabled, idp_source, created_at FROM users WHERE id = ?").get(userId);
  }

  deleteUser(userId: string): boolean {
    const cur = this.db.prepare("SELECT username FROM users WHERE id = ?").get(userId) as { username: string } | undefined;
    if (!cur) throw new Error(`User ${userId} not found`);
    if (cur.username === "admin") throw new Error("Built-in admin user cannot be deleted");
    return Number(this.db.prepare("DELETE FROM users WHERE id = ?").run(userId).changes ?? 0) > 0;
  }

  revokeApiToken(tokenId: string): boolean {
    return Number(this.db.prepare("DELETE FROM api_tokens WHERE id = ?").run(tokenId).changes ?? 0) > 0;
  }

  deleteIdp(idpId: string): boolean {
    return Number(this.db.prepare("DELETE FROM idp_providers WHERE id = ?").run(idpId).changes ?? 0) > 0;
  }

  /** SCIM 2.0 user provisioning upsert (RFC 7644). */
  scimUpsertUser(payload: { userName: string; displayName?: string; emails?: Array<{ value: string }>; active?: boolean; groups?: Array<{ value: string }>; tenantId?: string }) {
    const username = payload.userName.trim();
    if (!username) throw new Error("SCIM userName is required");
    const email = payload.emails?.[0]?.value ?? `${username}@scim.local`;
    const groups = (payload.groups ?? []).map((g) => g.value);
    const existing = this.db.prepare("SELECT id FROM users WHERE username = ?").get(username) as { id: string } | undefined;
    const now = new Date().toISOString();
    if (existing) {
      this.updateUser(existing.id, { display_name: payload.displayName ?? username, groups, disabled: payload.active === false, tenant_id: payload.tenantId });
      return { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], id: existing.id, userName: username, active: payload.active !== false };
    }
    const id = `usr-scim-${crypto.randomBytes(6).toString("hex")}`;
    const salt = crypto.randomBytes(16).toString("hex");
    const hash = `scrypt$${salt}$${crypto.scryptSync(crypto.randomBytes(24).toString("base64url"), salt, 64).toString("hex")}`;
    this.db
      .prepare(
        "INSERT INTO users (id, username, email, display_name, password_hash, role, tenant_id, groups_json, disabled, idp_source, created_at) VALUES (?, ?, ?, ?, ?, 'ReadOnly', ?, ?, ?, 'scim', ?)",
      )
      .run(id, username, email, payload.displayName ?? username, hash, payload.tenantId ?? "default", JSON.stringify(groups), payload.active === false ? 1 : 0, now);
    return { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], id, userName: username, active: payload.active !== false };
  }
}

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_manage_rbac",
    title: "Manage object-scoped RBAC and multi-tenancy",
    description: "Control who may do what, picked by action: list or create tenants, list, create or delete custom roles, give a user, group or token a role on one scope (everything, a tenant, cluster, folder, host or VM), map identity-provider groups to roles, or check a tenant's quota. A binding takes effect at once. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    tags: ["rbac", "security", "multi-tenancy"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["list_tenants", "create_tenant", "list_roles", "create_role", "delete_role", "list_bindings", "bind_role", "delete_binding", "list_mappings", "upsert_mapping", "check_quota"] },
        id: SAFE_ID_PROP,
        name: { type: "string", maxLength: 128 },
        description: { type: "string", maxLength: 512 },
        permissions: { type: "array", items: { type: "string" } },
        principal_type: { type: "string", enum: ["user", "group", "token"] },
        principal_id: { type: "string", maxLength: 128 },
        role_id: { type: "string", maxLength: 128 },
        scope_type: { type: "string", enum: ["global", "tenant", "cluster", "folder", "host", "vm"] },
        scope_id: { type: "string", maxLength: 128 },
        idp_id: { type: "string", maxLength: 128 },
        external_group: { type: "string", maxLength: 128 },
        vcenter_role_id: { type: "integer" },
        tenant_id: SAFE_ID_PROP,
        max_vcpus: { type: "integer", minimum: 1, maximum: 100000 },
        max_memory_mb: { type: "integer", minimum: 512, maximum: 100000000 },
        max_storage_gb: { type: "integer", minimum: 10, maximum: 10000000 },
        max_vms: { type: "integer", minimum: 1, maximum: 100000 },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const rbacEnterpriseMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(_tool, args): DryRunEnvelope {
    return { valid: true, errors: [], warnings: [], plan: { action: args.action, args } };
  },
  async execute(_tool, args, ctx, principal) {
    const svc = new EnterpriseRbacService(ctx.db);
    const action = String(args.action);
    if (action === "list_tenants") return { items: svc.listTenants() };
    if (action === "create_tenant") return svc.createTenant({ id: args.id as string | undefined, name: String(args.name ?? ""), description: args.description as string | undefined, max_vcpus: args.max_vcpus as number | undefined, max_memory_mb: args.max_memory_mb as number | undefined, max_storage_gb: args.max_storage_gb as number | undefined, max_vms: args.max_vms as number | undefined });
    if (action === "list_roles") return { items: svc.listRoles() };
    if (action === "create_role") return svc.createRole(String(args.name ?? ""), Array.isArray(args.permissions) ? args.permissions.map(String) : [], String(args.description ?? ""));
    if (action === "delete_role") return { deleted: svc.deleteRole(String(args.role_id ?? args.id ?? "")) };
    if (action === "list_bindings") return { items: svc.listBindings(args.principal_id as string | undefined) };
    if (action === "bind_role") return svc.bindRole({ principal_type: (args.principal_type as "user" | "group" | "token") ?? "user", principal_id: String(args.principal_id ?? ""), role_id: String(args.role_id ?? ""), scope_type: (args.scope_type as ScopeType) ?? "global", scope_id: args.scope_id as string | undefined, created_by: principal.username });
    if (action === "delete_binding") return { deleted: svc.deleteBinding(String(args.id ?? "")) };
    if (action === "list_mappings") return { items: svc.listRoleMappings(args.idp_id as string | undefined) };
    if (action === "upsert_mapping") return { items: svc.upsertRoleMapping({ idp_id: String(args.idp_id ?? "default"), external_group: String(args.external_group ?? ""), role_id: String(args.role_id ?? ""), scope_type: args.scope_type as ScopeType | undefined, scope_id: args.scope_id as string | undefined, vcenter_role_id: args.vcenter_role_id as number | undefined }) };
    if (action === "check_quota") return svc.checkTenantQuota(String(args.tenant_id ?? "default"), { vcpus: Number(args.max_vcpus ?? 1), memory_mb: Number(args.max_memory_mb ?? 1024), disk_gb: Number(args.max_storage_gb ?? 20) });
    throw new Error(`Unsupported RBAC action: ${action}`);
  },
};

export const rbacEnterpriseRestHandler: ParityRestHandler = async (ctx, http) => {
  const p = http.pathname;
  const m = http.method;
  const isRbac = p.startsWith("/api/v1/rbac/") || p === "/api/v1/tenants" || p.startsWith("/api/v1/tenants/") || p.startsWith("/scim/v2/") || /^\/api\/v1\/sso\/(users|tokens|idps)\/[^/]+$/.test(p);
  if (!isRbac) return false;
  const minRole: Role = m === "GET" && !p.startsWith("/scim/") ? "ReadOnly" : "Administrator";
  const principal = http.requireAuth(minRole);
  if (!principal) return true;
  if (!roleAllowsSensitiveRead(principal.role, p, m)) {
    http.sendJson(403, { error: "Forbidden", detail: "ConsoleOnly role is not permitted to access RBAC/tenant/identity routes." });
    return true;
  }
  const svc = new EnterpriseRbacService(ctx.db);
  if (p === "/api/v1/tenants" && m === "GET") { http.sendJson(200, { items: svc.listTenants() }); return true; }
  if (p === "/api/v1/tenants" && m === "POST") { http.sendJson(201, svc.createTenant(await http.readJsonBody() as Parameters<EnterpriseRbacService["createTenant"]>[0])); return true; }
  if (p === "/api/v1/rbac/roles" && m === "GET") { http.sendJson(200, { items: svc.listRoles() }); return true; }
  if (p === "/api/v1/rbac/roles" && m === "POST") { const b = await http.readJsonBody(); http.sendJson(201, svc.createRole(String(b.name ?? ""), Array.isArray(b.permissions) ? b.permissions.map(String) : [], String(b.description ?? ""))); return true; }
  const delRole = /^\/api\/v1\/rbac\/roles\/([^/]+)$/.exec(p);
  if (delRole && m === "DELETE") { http.sendJson(200, { deleted: svc.deleteRole(decodeURIComponent(delRole[1]!)) }); return true; }
  if (p === "/api/v1/rbac/bindings" && m === "GET") { http.sendJson(200, { items: svc.listBindings() }); return true; }
  if (p === "/api/v1/rbac/bindings" && m === "POST") { const b = await http.readJsonBody(); http.sendJson(201, svc.bindRole({ ...(b as Parameters<EnterpriseRbacService["bindRole"]>[0]), created_by: principal.username })); return true; }
  const delBind = /^\/api\/v1\/rbac\/bindings\/([^/]+)$/.exec(p);
  if (delBind && m === "DELETE") { http.sendJson(200, { deleted: svc.deleteBinding(decodeURIComponent(delBind[1]!)) }); return true; }
  if (p === "/api/v1/rbac/mappings" && m === "GET") { http.sendJson(200, { items: svc.listRoleMappings() }); return true; }
  if (p === "/api/v1/rbac/mappings" && m === "POST") { http.sendJson(201, { items: svc.upsertRoleMapping(await http.readJsonBody() as Parameters<EnterpriseRbacService["upsertRoleMapping"]>[0]) }); return true; }
  const userMut = /^\/api\/v1\/sso\/users\/([^/]+)$/.exec(p);
  if (userMut && m === "PATCH") { http.sendJson(200, svc.updateUser(decodeURIComponent(userMut[1]!), await http.readJsonBody() as Parameters<EnterpriseRbacService["updateUser"]>[1])); return true; }
  if (userMut && m === "DELETE") { http.sendJson(200, { deleted: svc.deleteUser(decodeURIComponent(userMut[1]!)) }); return true; }
  const tokDel = /^\/api\/v1\/sso\/tokens\/([^/]+)$/.exec(p);
  if (tokDel && m === "DELETE") { http.sendJson(200, { revoked: svc.revokeApiToken(decodeURIComponent(tokDel[1]!)) }); return true; }
  const idpDel = /^\/api\/v1\/sso\/idps\/([^/]+)$/.exec(p);
  if (idpDel && m === "DELETE") { http.sendJson(200, { deleted: svc.deleteIdp(decodeURIComponent(idpDel[1]!)) }); return true; }
  if (p === "/scim/v2/Users" && m === "POST") { http.sendJson(201, svc.scimUpsertUser(await http.readJsonBody() as Parameters<EnterpriseRbacService["scimUpsertUser"]>[0])); return true; }
  if (p === "/scim/v2/Users" && m === "GET") {
    const users = ctx.db.prepare("SELECT id, username, email, display_name, disabled FROM users ORDER BY username").all() as Array<Record<string, unknown>>;
    http.sendJson(200, { schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], totalResults: users.length, Resources: users.map((u) => ({ id: u.id, userName: u.username, displayName: u.display_name, active: Number(u.disabled ?? 0) === 0 })) });
    return true;
  }
  return false;
};
