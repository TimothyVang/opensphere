import crypto from "node:crypto";
import { decryptAtRest, encryptAtRest } from "./rbac.js";
import type { DatabaseSync } from "node:sqlite";
import {
  buildTotpUri,
  createRsaSigningKeyPair,
  exportSigningKeyPairToPem,
  generateTotpSecret,
  hashPassword,
  importRsaSigningKeyPairFromPem,
  importWebAuthnPublicKey,
  signJwtRs256,
  verifyExternalJwtWithJwk,
  verifyJwtRs256Any,
  verifyPassword,
  verifyPkceS256,
  verifyTotpCode,
  verifyWebAuthnSignature,
  type SigningKeyPair,
} from "./crypto.js";

/** GitHub OAuth 2.0 endpoints (GitHub is not an OIDC provider). Overridable for GitHub Enterprise Server and tests. */
const GITHUB_OAUTH = {
  get authorize() {
    return `${(process.env.OPENSPHERE_GITHUB_URL ?? "https://github.com").replace(/\/+$/, "")}/login/oauth/authorize`;
  },
  get token() {
    return `${(process.env.OPENSPHERE_GITHUB_URL ?? "https://github.com").replace(/\/+$/, "")}/login/oauth/access_token`;
  },
  get api() {
    return (process.env.OPENSPHERE_GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, "");
  },
  scopes: "read:user user:email",
};

const GUEST_AUDIT_ACTIONS = ["guest.exec", "guest.set_static_ip", "console.disconnect.lock_verified"];

function guestAuditMetadata(raw: unknown): Record<string, unknown> {
  const safe: Record<string, unknown> = {};
  if (raw && typeof raw === "object") {
    for (const key of ["exec_id", "agent", "argc", "status", "exit_code", "simulator", "method", "guest_lock_verified"] as const) {
      const value = (raw as Record<string, unknown>)[key];
      if (typeof value === "number" || typeof value === "string" || typeof value === "boolean") safe[key] = value;
    }
  }
  return safe;
}

export type Role = "Administrator" | "Operator" | "ConsoleOnly" | "ReadOnly";

export interface AuthPrincipal {
  sub: string;
  username: string;
  email: string;
  display_name: string;
  role: Role;
  auth_method: "jwt" | "api_token";
  /** JWT `aud`; resource-indicator audiences (…/mcp, …/a2a) restrict where the token is accepted. */
  audience?: string | string[];
  /** OAuth scopes granted to the token, when it carries a `scope` claim. */
  scopes?: string[];
}

export type ProtectedResource = "mcp" | "a2a" | "api";

/**
 * RFC 8707 / MCP enterprise-managed auth: a token audience-restricted to a resource is valid only there.
 * Tokens whose audience is not a resource URL of this issuer (client ids, "opensphere-web", the issuer
 * itself) predate resource indicators and stay valid everywhere.
 */
export function audienceAllows(principal: AuthPrincipal, resource: ProtectedResource, issuer: string): boolean {
  if (principal.audience !== undefined) {
    const auds = Array.isArray(principal.audience) ? principal.audience : [principal.audience];
    const restricted = auds.filter((a) => a === `${issuer}/mcp` || a === `${issuer}/a2a`);
    if (restricted.length > 0 && !restricted.includes(`${issuer}/${resource}`)) return false;
  }
  return scopeAllows(principal, resource);
}

/**
 * Scope enforcement for tokens carrying a `scope` claim: opensphere:admin, opensphere:api, or
 * opensphere:readonly reach the API and agent protocols (subject to RBAC); opensphere:mcp alone
 * reaches only MCP and A2A. Tokens without a `scope` claim predate scoped issuance and rely on role.
 */
export function scopeAllows(principal: AuthPrincipal, resource: ProtectedResource): boolean {
  if (principal.scopes === undefined) return true;
  const own = principal.scopes.filter((s) => s.startsWith("opensphere:"));
  if (own.includes("opensphere:admin") || own.includes("opensphere:api") || own.includes("opensphere:readonly")) return true;
  return own.includes("opensphere:mcp") && resource !== "api";
}

export interface UserRow {
  id: string;
  username: string;
  email: string;
  display_name: string;
  password_hash: string;
  role: Role;
  totp_secret: string | null;
  totp_enabled: number;
  status: string;
  idp_source: string;
  created_at: string;
}

export interface WebAuthnChallengeResult {
  challenge: string;
  type: "registration" | "authentication";
  user_id: string | null;
  expires_at: string;
}

export interface WebAuthnAssertionInput {
  challenge: string;
  credentialId: string;
  authenticatorDataB64Url: string;
  clientDataJsonB64Url: string;
  signatureB64Url: string;
  expectedOrigin?: string;
  expectedRpId?: string;
}

export interface ExternalFederationStartResult {
  idp_id: string;
  state: string;
  nonce: string;
  authorizeUrl: string;
  expires_at: string;
}

export interface ExternalFederationCompleteInput {
  idpId: string;
  code: string;
  state: string;
  redirectUri: string;
}

export interface SigningKeyRotationResult {
  active_kid: string;
  previous_kids: string[];
  jwks: Record<string, unknown>;
}

const ROLE_RANK: Record<Role, number> = {
  ReadOnly: 1,
  ConsoleOnly: 2,
  Operator: 3,
  Administrator: 4,
};

export const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const ID_JAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag";
/** draft-ietf-oauth-identity-assertion-authz-grant-06 section 3.1: the ID-JAG JOSE header typ. */
export const ID_JAG_TYP = "oauth-id-jag+jwt";
/** Local policy (draft section 4.4.4 leaves the bound to the Resource AS): longest ID-JAG lifetime accepted. */
const ID_JAG_MAX_LIFETIME_SEC = 600;
const ID_JAG_CLOCK_SKEW_SEC = 60;

/**
 * RFC 6749 section 5.2 token-endpoint error. `error` and `description` are safe to return to the client;
 * `reason` is a short internal code for the audit log only.
 */
export class OAuthTokenError extends Error {
  constructor(
    public readonly error: string,
    public readonly status: number,
    public readonly description: string,
    public readonly reason: string = error,
  ) {
    super(description);
    this.name = "OAuthTokenError";
  }
}

export interface IdJagExchangeInput {
  assertion: string;
  /** Client authentication taken from client_secret_basic or client_secret_post. */
  clientId: string;
  clientSecret: string;
  /** Optional token-request `scope` parameter; narrows what the ID-JAG asks for. */
  scope?: string;
}

export function hasRole(principal: Pick<AuthPrincipal, "role">, minRole: Role): boolean {
  if (principal.role === "ConsoleOnly") {
    return minRole === "ConsoleOnly";
  }
  return ROLE_RANK[principal.role] >= ROLE_RANK[minRole];
}

function normalizeSourceIp(sourceIp?: string): string {
  const clean = sourceIp?.trim();
  return clean && clean.length > 0 ? clean : "127.0.0.1";
}

function extractClaimPath(claims: Record<string, unknown>, pathExpr: string): unknown {
  if (!pathExpr) return undefined;
  if (Object.prototype.hasOwnProperty.call(claims, pathExpr)) {
    return claims[pathExpr];
  }
  let cur: unknown = claims;
  for (const seg of pathExpr.split(".")) {
    if (cur && typeof cur === "object" && Object.prototype.hasOwnProperty.call(cur, seg)) {
      cur = (cur as Record<string, unknown>)[seg];
    } else {
      return undefined;
    }
  }
  return cur;
}

function mapClaimValueToRole(claimValue: unknown): Role {
  const values: string[] = [];
  if (typeof claimValue === "string") {
    values.push(claimValue);
  } else if (Array.isArray(claimValue)) {
    for (const v of claimValue) {
      if (typeof v === "string") values.push(v);
    }
  }

  let best: Role = "ReadOnly";
  for (const raw of values) {
    const v = raw.trim().toLowerCase();
    let candidate: Role = "ReadOnly";
    if (
      v === "administrator" ||
      v === "admin" ||
      v === "opensphere-admin" ||
      v === "opensphere-admins" ||
      v === "opensphere:admin" ||
      v.endsWith(":admin") ||
      v.includes("administrator")
    ) {
      candidate = "Administrator";
    } else if (
      v === "operator" ||
      v === "sre" ||
      v === "opensphere-operator" ||
      v === "opensphere-operators" ||
      v === "opensphere:operator" ||
      v.includes("operator")
    ) {
      candidate = "Operator";
    } else if (
      v === "consoleonly" ||
      v === "console-only" ||
      v === "console" ||
      v === "analyst" ||
      v.includes("console")
    ) {
      candidate = "ConsoleOnly";
    }
    if (ROLE_RANK[candidate] > ROLE_RANK[best]) {
      best = candidate;
    }
  }
  return best;
}

async function fetchJsonWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 8000,
): Promise<Record<string, unknown>> {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported federation URL protocol '${parsed.protocol}'`);
  }
  const res = await fetch(parsed.toString(), {
    ...init,
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Remote OIDC request to ${parsed.origin}${parsed.pathname} failed with HTTP ${res.status}${text ? `: ${text.slice(0, 200)}` : ""}`);
  }
  return (await res.json()) as Record<string, unknown>;
}

const PROOF_FAILURES = 10;
const PROOF_WINDOW_MS = 15 * 60_000;
const tooManyAttempts = (lockMs: number) => ({
  code: "too_many_attempts",
  detail: `Too many failed attempts. Try again in ${Math.ceil(lockMs / 60_000)} min.`,
});

export class SsoService {
  public keyPair!: SigningKeyPair;
  private verificationKeys: SigningKeyPair[] = [];
  private readonly dbFilePath: string | null;
  /** Times of recent failed password or TOTP checks, per account and client address. */
  private readonly failedProofs = new Map<string, number[]>();

  constructor(private db: DatabaseSync) {
    this.dbFilePath = this.detectDbFilePath();
    this.ensureSecurityTables();
    this.loadOrCreateSigningKeys();
  }

  private detectDbFilePath(): string | null {
    try {
      const rows = this.db.prepare("PRAGMA database_list").all() as Array<{ name?: string; file?: string }>;
      const main = rows.find((r) => r.name === "main");
      return main?.file && main.file.length > 0 ? main.file : ":memory:";
    } catch {
      return null;
    }
  }
  private ensureSecurityTables(): void {
    this.db.exec(`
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
      CREATE TABLE IF NOT EXISTS webauthn_challenges (
        challenge TEXT PRIMARY KEY,
        type TEXT NOT NULL CHECK (type IN ('registration', 'authentication')),
        user_id TEXT,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS federated_identities (
        idp_id TEXT NOT NULL,
        remote_sub TEXT NOT NULL,
        user_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (idp_id, remote_sub)
      );
      CREATE TABLE IF NOT EXISTS id_jag_used_jti (
        issuer TEXT NOT NULL,
        jti TEXT NOT NULL,
        client_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT NOT NULL,
        PRIMARY KEY (issuer, jti)
      );
      CREATE TABLE IF NOT EXISTS mcp_signin_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,
        signed_in INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS mcp_signin_grants (
        token_hash TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        grant_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        role TEXT NOT NULL,
        session_version INTEGER NOT NULL,
        code_challenge TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_mcp_signin_grants_grant ON mcp_signin_grants(grant_id);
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
    const addColumn = (table: string, column: string, ddl: string) => {
      const cols = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
      if (!cols.some((c) => c.name === column)) this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${ddl}`);
    };
    addColumn("oidc_federation_states", "code_verifier", "TEXT");
    // Who may sign in through a provider ("a@x.com, @domain.com=Operator, github:login=Administrator, *") and the role
    // when an entry names none. Google, Microsoft and GitHub providers are deny-by-default without entries.
    addColumn("idp_providers", "allowed_identities", "TEXT");
    addColumn("idp_providers", "default_role", "TEXT");
    addColumn("users", "session_version", "INTEGER NOT NULL DEFAULT 0");
    this.db.exec(`
      CREATE TRIGGER IF NOT EXISTS users_invalidate_sessions
      AFTER UPDATE OF role, disabled, status ON users
      WHEN OLD.role IS NOT NEW.role OR OLD.disabled IS NOT NEW.disabled OR OLD.status IS NOT NEW.status
      BEGIN
        UPDATE users SET session_version = session_version + 1 WHERE id = NEW.id;
      END;
      -- Tasks and audit entries of an MCP client carry "agent:<username>"; an account named like that could pass for one.
      CREATE TRIGGER IF NOT EXISTS users_reserved_agent_prefix
      BEFORE INSERT ON users
      WHEN NEW.username LIKE 'agent:%'
      BEGIN
        SELECT RAISE(ABORT, 'Usernames cannot start with "agent:"');
      END;
    `);
  }

  private loadOrCreateSigningKeys(): void {
    const rows = this.db
      .prepare(`
        SELECT kid, public_pem, private_pem, public_jwk, status
        FROM signing_keys
        WHERE purpose = 'oidc_rs256' AND status IN ('active', 'previous')
        ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, created_at DESC
      `)
      .all() as Array<{
        kid: string;
        public_pem: string;
        private_pem: string;
        public_jwk: string;
        status: string;
      }>;

    const loaded: SigningKeyPair[] = [];
    let activeKey: SigningKeyPair | null = null;

    for (const r of rows) {
      const jwk = r.public_jwk ? (JSON.parse(r.public_jwk) as Record<string, unknown>) : undefined;
      const decryptedPem = decryptAtRest(r.private_pem, this.dbFilePath) ?? r.private_pem;
      if (!r.private_pem.startsWith("enc:v1:")) {
        this.db.prepare("UPDATE signing_keys SET private_pem = ? WHERE kid = ?").run(encryptAtRest(decryptedPem, this.dbFilePath), r.kid);
      }
      const kp = importRsaSigningKeyPairFromPem(r.kid, r.public_pem, decryptedPem, jwk);
      loaded.push(kp);
      if (r.status === "active" && !activeKey) {
        activeKey = kp;
      }
    }

    if (!activeKey) {
      const generated = createRsaSigningKeyPair();
      const serialized = exportSigningKeyPairToPem(generated);
      const now = new Date().toISOString();
      this.db
        .prepare(`
          INSERT INTO signing_keys (kid, purpose, algorithm, public_pem, private_pem, public_jwk, status, created_at)
          VALUES (?, 'oidc_rs256', 'RS256', ?, ?, ?, 'active', ?)
        `)
        .run(serialized.kid, serialized.publicPem, encryptAtRest(serialized.privatePem, this.dbFilePath), JSON.stringify(serialized.publicJwk), now);
      activeKey = generated;
      loaded.unshift(generated);
    }

    this.keyPair = activeKey;
    this.verificationKeys = loaded;
  }

  rotateSigningKey(actor = "system", sourceIp = "127.0.0.1"): SigningKeyRotationResult {
    const now = new Date().toISOString();
    // Retire older previous keys, demote active key to previous so already-issued tokens still verify cleanly
    this.db
      .prepare("UPDATE signing_keys SET status = 'retired', rotated_at = COALESCE(rotated_at, ?) WHERE purpose = 'oidc_rs256' AND status = 'previous'")
      .run(now);
    this.db
      .prepare("UPDATE signing_keys SET status = 'previous', rotated_at = ? WHERE purpose = 'oidc_rs256' AND status = 'active'")
      .run(now);

    const nextKp = createRsaSigningKeyPair();
    const serialized = exportSigningKeyPairToPem(nextKp);
    this.db
      .prepare(`
        INSERT INTO signing_keys (kid, purpose, algorithm, public_pem, private_pem, public_jwk, status, created_at)
        VALUES (?, 'oidc_rs256', 'RS256', ?, ?, ?, 'active', ?)
      `)
      .run(serialized.kid, serialized.publicPem, encryptAtRest(serialized.privatePem, this.dbFilePath), JSON.stringify(serialized.publicJwk), now);
    this.loadOrCreateSigningKeys();
    const previousKids = this.verificationKeys.filter((k) => k.kid !== this.keyPair.kid).map((k) => k.kid);
    this.recordAudit(actor, "oidc.key_rotate", this.keyPair.kid, "success", { previous_kids: previousKids }, sourceIp);

    return {
      active_kid: this.keyPair.kid,
      previous_kids: previousKids,
      jwks: this.jwksDocument(),
    };
  }

  discoveryDocument(issuer: string): Record<string, unknown> {
    return {
      issuer,
      authorization_endpoint: `${issuer}/oauth2/authorize`,
      token_endpoint: `${issuer}/oauth2/token`,
      userinfo_endpoint: `${issuer}/oauth2/userinfo`,
      revocation_endpoint: `${issuer}/oauth2/revoke`,
      registration_endpoint: `${issuer}/oauth2/register`,
      authorization_response_iss_parameter_supported: true,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      scopes_supported: ["openid", "profile", "email", "groups", "opensphere:api", "opensphere:mcp", "opensphere:admin"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      code_challenge_methods_supported: ["S256"],
      grant_types_supported: ["authorization_code", "client_credentials", "refresh_token", JWT_BEARER_GRANT_TYPE],
      // draft-ietf-oauth-identity-assertion-authz-grant-06 section 7: Resource AS advertises the ID-JAG grant profile.
      authorization_grant_profiles_supported: [ID_JAG_GRANT_PROFILE],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "preferred_username", "email", "name", "role"],
    };
  }

  jwksDocument(): Record<string, unknown> {
    return { keys: this.verificationKeys.map((k) => k.publicJwk) };
  }

  private verifiedAudit: { seq: number; hash: string; count: number } | null = null;
  private lastTokenTouchMs = new Map<string, number>();

  recordAudit(
    actor: string,
    action: string,
    resource: string,
    outcome: "success" | "denied" | "error",
    metadata: Record<string, unknown> = {},
    sourceIp = "127.0.0.1",
    tenantId = "default",
  ): void {
    const ip = normalizeSourceIp(sourceIp);
    const prev = this.db.prepare("SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").get() as
      | { seq: number; event_hash: string }
      | undefined;
    const prevHash = prev?.event_hash ?? "0".repeat(64);
    const id = `aud-${crypto.randomUUID().slice(0, 12)}`;
    const ts = new Date().toISOString();
    const metaJson = JSON.stringify(GUEST_AUDIT_ACTIONS.includes(action) ? guestAuditMetadata(metadata) : metadata);
    const eventHash = crypto
      .createHash("sha256")
      .update(`${prevHash}|${id}|${ts}|${actor}|${action}|${resource}|${outcome}|${ip}|${tenantId}|${metaJson}`)
      .digest("hex");

    const res = this.db
      .prepare(`
        INSERT INTO audit_events (id, timestamp, actor, action, resource, outcome, ip, tenant_id, hash_version, metadata, prev_hash, event_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?)
      `)
      .run(id, ts, actor, action, resource, outcome, ip, tenantId, metaJson, prevHash, eventHash);

    if (this.verifiedAudit && prev && prev.seq === this.verifiedAudit.seq && prev.event_hash === this.verifiedAudit.hash) {
      this.verifiedAudit = {
        seq: Number(res.lastInsertRowid),
        hash: eventHash,
        count: this.verifiedAudit.count + 1,
      };
    } else if (!prev && (!this.verifiedAudit || this.verifiedAudit.count === 0)) {
      this.verifiedAudit = {
        seq: Number(res.lastInsertRowid),
        hash: eventHash,
        count: 1,
      };
    }
  }

  listAudit(limit = 100): Array<Record<string, unknown>> {
    return this.db.prepare("SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?").all(limit) as Array<Record<string, unknown>>;
  }

  queryAudit(filter: { actor?: string; action?: string; tenantId?: string; from?: string; to?: string; limit?: number; offset?: number; guestVmIds?: string[] } = {}): { items: Array<Record<string, unknown>>; total: number } {
    const conds: string[] = [];
    const params: unknown[] = [];
    if (filter.actor) { conds.push("actor = ?"); params.push(filter.actor); }
    if (filter.action) { conds.push("action = ?"); params.push(filter.action); }
    if (filter.tenantId) { conds.push("COALESCE(tenant_id, 'default') = ?"); params.push(filter.tenantId); }
    if (filter.from) { conds.push("timestamp >= ?"); params.push(filter.from); }
    if (filter.to) { conds.push("timestamp <= ?"); params.push(filter.to); }
    if (filter.guestVmIds) {
      conds.push(`(action NOT IN (${GUEST_AUDIT_ACTIONS.map(() => "?").join(", ")}) OR resource IN (SELECT value FROM json_each(?)))`);
      params.push(...GUEST_AUDIT_ACTIONS, JSON.stringify(filter.guestVmIds));
    }
    const where = conds.length ? `WHERE ${conds.join(" AND ")}` : "";
    const limit = Math.max(1, Math.min(1000, filter.limit ?? 100));
    const offset = Math.max(0, filter.offset ?? 0);
    const total = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM audit_events ${where}`).get(...(params as never[])) as { n: number }).n);
    const items = this.db.prepare(`SELECT * FROM audit_events ${where} ORDER BY seq DESC LIMIT ? OFFSET ?`).all(...(params as never[]), limit, offset) as Array<Record<string, unknown>>;
    if (filter.guestVmIds) {
      for (const item of items) {
        if (GUEST_AUDIT_ACTIONS.includes(String(item.action))) {
          item.metadata = JSON.stringify(guestAuditMetadata(JSON.parse(String(item.metadata))));
        }
      }
    }
    return { items, total };
  }

  /** Always verifies full chain integrity across all rows (supporting v1 legacy and v2 ip+tenant hashes). */
  verifyAuditChain(_full = true): { valid: boolean; checked: number; broken_seq?: number } {
    const rows = this.db.prepare("SELECT * FROM audit_events ORDER BY seq ASC").all() as Array<Record<string, unknown>>;
    let prev = "0".repeat(64);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i]!;
      if (i === 0 && r.id === "aud-genesis") {
        prev = String(r.event_hash);
        continue;
      }
      if (String(r.prev_hash) !== prev) {
        this.verifiedAudit = null;
        return { valid: false, checked: i, broken_seq: Number(r.seq) };
      }
      const hv = Number(r.hash_version ?? 1);
      const preimage = hv >= 2
        ? `${r.prev_hash}|${r.id}|${r.timestamp}|${r.actor}|${r.action}|${r.resource}|${r.outcome}|${r.ip ?? "127.0.0.1"}|${r.tenant_id ?? "default"}|${r.metadata}`
        : `${r.prev_hash}|${r.id}|${r.timestamp}|${r.actor}|${r.action}|${r.resource}|${r.outcome}|${r.metadata}`;
      const expected = crypto.createHash("sha256").update(preimage).digest("hex");
      if (expected !== String(r.event_hash)) {
        this.verifiedAudit = null;
        return { valid: false, checked: i, broken_seq: Number(r.seq) };
      }
      prev = expected;
    }
    const lastSeq = rows.length > 0 ? Number(rows[rows.length - 1]!.seq) : 0;
    this.verifiedAudit = { seq: lastSeq, hash: prev, count: rows.length };
    return { valid: true, checked: rows.length };
  }

  /** Milliseconds until this account may try again from this address, or 0. */
  private proofLockMs(key: string): number {
    const recent = (this.failedProofs.get(key) ?? []).filter((at) => Date.now() - at < PROOF_WINDOW_MS);
    return recent.length < PROOF_FAILURES ? 0 : recent[0] + PROOF_WINDOW_MS - Date.now();
  }

  private proofFailed(key: string) {
    const now = Date.now();
    const recent = (this.failedProofs.get(key) ?? []).filter((at) => now - at < PROOF_WINDOW_MS);
    // re-inserted so the map stays ordered by latest failure and expired entries are at the front
    this.failedProofs.delete(key);
    for (const [other, times] of this.failedProofs) {
      if (now - times[times.length - 1] < PROOF_WINDOW_MS) break;
      this.failedProofs.delete(other);
    }
    this.failedProofs.set(key, [...recent, now]);
  }

  authenticateCredentials(
    username: string,
    password: string,
    totpCode?: string,
    sourceIp = "127.0.0.1",
  ): { ok: true; user: UserRow } | { ok: false; code: string; detail: string } {
    const user = this.db
      .prepare("SELECT * FROM users WHERE (username = ? OR email = ?) AND status = 'active' AND COALESCE(disabled, 0) = 0")
      .get(username, username) as UserRow | undefined;
    const proofKey = `${user?.id ?? username}|${sourceIp}`;
    const lockMs = this.proofLockMs(proofKey);
    if (lockMs) return { ok: false, ...tooManyAttempts(lockMs) };
    if (!user || !verifyPassword(password, user.password_hash)) {
      this.proofFailed(proofKey);
      this.recordAudit(username || "anonymous", "auth.login", "sso", "denied", { reason: "invalid_credentials" }, sourceIp);
      return { ok: false, code: "invalid_credentials", detail: "Invalid username or password." };
    }
    if (user.totp_enabled === 1 && user.totp_secret) {
      if (!totpCode) {
        return { ok: false, code: "mfa_required", detail: "TOTP multi-factor code required." };
      }
      const decryptedTotp = decryptAtRest(user.totp_secret, this.dbFilePath) ?? user.totp_secret;
      if (!verifyTotpCode(decryptedTotp, totpCode)) {
        this.proofFailed(proofKey);
        this.recordAudit(user.username, "auth.mfa", "sso", "denied", { reason: "invalid_totp" }, sourceIp);
        return { ok: false, code: "invalid_mfa", detail: "Invalid or expired TOTP code." };
      }
    }
    this.failedProofs.delete(proofKey);
    this.recordAudit(user.username, "auth.login", "sso", "success", { role: user.role, mfa: Boolean(user.totp_enabled) }, sourceIp);
    return { ok: true, user };
  }

  /** Re-checks the password (and TOTP code, if enrolled) behind a live session. A session alone cannot pass. */
  confirmIdentity(userId: string, proof: Record<string, unknown>, sourceIp = "127.0.0.1"): { code: string; detail: string } | null {
    const password = typeof proof.confirm_password === "string" ? proof.confirm_password : "";
    if (!password) return { code: "confirmation_required", detail: "Enter your OpenSphere password to confirm this change." };
    const user = this.db
      .prepare("SELECT * FROM users WHERE id = ? AND status = 'active' AND COALESCE(disabled, 0) = 0")
      .get(userId) as UserRow | undefined;
    const proofKey = `${userId}|${sourceIp}`;
    const lockMs = this.proofLockMs(proofKey);
    if (lockMs) return tooManyAttempts(lockMs);
    const refuse = (code: string, detail: string) => {
      this.proofFailed(proofKey);
      this.recordAudit(user?.username ?? userId, "auth.confirm", "sso", "denied", { reason: code }, sourceIp);
      return { code, detail };
    };
    if (!user || !verifyPassword(password, user.password_hash)) {
      return refuse("invalid_credentials", user && user.idp_source !== "local"
        ? "Password not accepted. Accounts that only sign in through an identity provider have no OpenSphere password; sign in with a local administrator account to confirm this change."
        : "Password not accepted.");
    }
    if (user.totp_enabled === 1 && user.totp_secret) {
      const code = typeof proof.confirm_totp_code === "string" ? proof.confirm_totp_code : "";
      if (!code) return { code: "mfa_required", detail: "Enter the 6-digit code from your authenticator app." };
      if (!verifyTotpCode(decryptAtRest(user.totp_secret, this.dbFilePath) ?? user.totp_secret, code)) {
        return refuse("invalid_mfa", "Invalid or expired authenticator code.");
      }
    }
    this.failedProofs.delete(proofKey);
    return null;
  }

  activeSessionUser(id: string) {
    return this.db.prepare("SELECT role, session_version FROM users WHERE id = ? AND status = 'active' AND COALESCE(disabled, 0) = 0")
      .get(id) as { role: Role; session_version: number } | undefined;
  }

  issueTokensForUser(user: UserRow, issuer: string, audience = "opensphere-web", nonce?: string) {
    const current = this.activeSessionUser(user.id);
    if (!current || current.role !== user.role) throw new Error("User session is no longer active");
    const claims: Record<string, unknown> = {
      iss: issuer,
      sub: user.id,
      aud: audience,
      preferred_username: user.username,
      email: user.email,
      name: user.display_name,
      role: user.role,
      session_version: current.session_version,
    };
    if (nonce) claims.nonce = nonce;
    const access_token = signJwtRs256({ ...claims, token_use: "access" }, this.keyPair, 3600);
    const id_token = signJwtRs256({ ...claims, token_use: "id" }, this.keyPair, 3600);
    return {
      token_type: "Bearer",
      expires_in: 3600,
      access_token,
      id_token,
      user: this.sanitizeUser(user),
    };
  }

  /** Access token for a browser sign-in by an MCP client. It stops working as soon as the sign-in is revoked. */
  signMcpAccessToken(grant: { userId: string; role: Role; grantId: string; clientId: string; scope: string }, issuer: string, ttlSeconds: number): string {
    const session = this.activeSessionUser(grant.userId);
    const user = this.db.prepare("SELECT * FROM users WHERE id = ?").get(grant.userId) as UserRow | undefined;
    if (!session || !user || !hasRole(session, grant.role)) throw new Error("User session is no longer active");
    return signJwtRs256(
      {
        iss: issuer,
        sub: user.id,
        aud: `${issuer}/mcp`,
        client_id: grant.clientId,
        preferred_username: user.username,
        email: user.email,
        name: user.display_name,
        role: grant.role,
        scope: grant.scope,
        grant_id: grant.grantId,
        session_version: session.session_version,
        token_use: "access",
      },
      this.keyPair,
      ttlSeconds,
    );
  }

  createAuthCode(params: {
    client_id: string;
    user_id: string;
    redirect_uri: string;
    scope: string;
    code_challenge?: string;
    code_challenge_method?: string;
    nonce?: string;
  }): { code: string } {
    const client = this.db.prepare("SELECT * FROM oidc_clients WHERE client_id = ?").get(params.client_id) as Record<string, unknown> | undefined;
    if (!client) throw new Error("Unknown OIDC client_id");
    const allowedUris = JSON.parse(String(client.redirect_uris)) as string[];
    if (!allowedUris.includes(params.redirect_uri)) {
      throw new Error("redirect_uri is not registered for this OIDC client");
    }
    if (client.pkce_required && (!params.code_challenge || params.code_challenge_method !== "S256")) {
      throw new Error("PKCE S256 code_challenge is required");
    }
    const code = crypto.randomBytes(24).toString("base64url");
    const expiresAt = new Date(Date.now() + 120_000).toISOString();
    this.db
      .prepare(`
        INSERT INTO oidc_auth_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, expires_at, used)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
      `)
      .run(
        code,
        params.client_id,
        params.user_id,
        params.redirect_uri,
        params.scope,
        params.code_challenge ?? null,
        params.code_challenge_method ?? null,
        params.nonce ?? null,
        expiresAt,
      );
    return { code };
  }

  exchangeAuthCode(
    params: { code: string; client_id: string; redirect_uri: string; code_verifier?: string },
    issuer: string,
    sourceIp = "127.0.0.1",
  ) {
    const row = this.db.prepare("SELECT * FROM oidc_auth_codes WHERE code = ?").get(params.code) as Record<string, unknown> | undefined;
    if (!row || Number(row.used) === 1) throw new Error("Authorization code invalid or already used");
    if (new Date(String(row.expires_at)).getTime() < Date.now()) throw new Error("Authorization code expired");
    if (String(row.client_id) !== params.client_id || String(row.redirect_uri) !== params.redirect_uri) {
      throw new Error("client_id or redirect_uri mismatch");
    }
    if (row.code_challenge) {
      if (!params.code_verifier || !verifyPkceS256(params.code_verifier, String(row.code_challenge))) {
        throw new Error("PKCE S256 verification failed");
      }
    }
    this.db.prepare("UPDATE oidc_auth_codes SET used = 1 WHERE code = ?").run(params.code);
    const user = this.db.prepare("SELECT * FROM users WHERE id = ?").get(String(row.user_id)) as UserRow | undefined;
    if (!user) throw new Error("User not found");
    this.recordAudit(user.username, "oidc.token_exchange", params.client_id, "success", {}, sourceIp);
    return this.issueTokensForUser(user, issuer, params.client_id, row.nonce ? String(row.nonce) : undefined);
  }

  issueClientCredentialsToken(clientId: string, clientSecret: string, scope: string | undefined, issuer: string, sourceIp = "127.0.0.1") {
    const client = this.db.prepare("SELECT * FROM oidc_clients WHERE client_id = ?").get(clientId) as Record<string, unknown> | undefined;
    if (!client || !client.client_secret_hash) throw new Error("Invalid client credentials");
    const grants = JSON.parse(String(client.grant_types || "[]")) as string[];
    if (!grants.includes("client_credentials")) throw new Error("Client is not authorized for client_credentials grant");
    if (!verifyPassword(clientSecret, String(client.client_secret_hash))) {
      this.recordAudit(clientId, "oidc.client_credentials", clientId, "denied", { reason: "bad_secret" }, sourceIp);
      throw new Error("Invalid client credentials");
    }
    const clientScopes = new Set(typeof client.scopes === "string" ? client.scopes.split(/\s+/).filter(Boolean) : []);
    const requested = typeof scope === "string" ? scope.split(/\s+/).filter(Boolean) : [];
    const granted = [...new Set((requested.length > 0 ? requested : [...clientScopes]).filter((s) => clientScopes.has(s)))];
    if (granted.length === 0) {
      this.recordAudit(clientId, "oidc.client_credentials", clientId, "denied", { reason: "invalid_scope", requested: scope }, sourceIp);
      throw new OAuthTokenError("invalid_scope", 400, "None of the requested scopes are allowed for this client.", "no_allowed_scope");
    }
    const grantedScope = granted.join(" ");
    const role: Role = granted.includes("opensphere:admin") ? "Administrator" : granted.includes("opensphere:readonly") ? "ReadOnly" : "Operator";
    const access_token = signJwtRs256(
      {
        iss: issuer,
        sub: `client:${clientId}`,
        aud: clientId,
        preferred_username: clientId,
        email: `${clientId}@agents.opensphere.local`,
        name: String(client.client_name),
        role,
        scope: grantedScope,
        token_use: "access",
      },
      this.keyPair,
      1800,
    );
    this.recordAudit(clientId, "oidc.client_credentials", clientId, "success", { role, scope: grantedScope }, sourceIp);
    return { token_type: "Bearer", expires_in: 1800, scope: grantedScope, role, access_token };
  }

  revokeJwt(rawToken: string, actor: string, sourceIp = "127.0.0.1"): boolean {
    const payload = verifyJwtRs256Any(rawToken, this.verificationKeys);
    if (!payload || !payload.jti) return false;
    const now = new Date().toISOString();
    const exp = typeof payload.exp === "number" ? new Date(payload.exp * 1000).toISOString() : new Date(Date.now() + 3600_000).toISOString();
    this.db.prepare("INSERT OR IGNORE INTO revoked_tokens (jti, revoked_at, expires_at) VALUES (?, ?, ?)").run(String(payload.jti), now, exp);
    this.recordAudit(actor, "oauth2.revoke", String(payload.jti), "success", {}, sourceIp);
    return true;
  }

  // ---- Real WebAuthn Passkey Challenge, Registration & Cryptographic Assertion Verification ----

  createWebAuthnChallenge(
    type: "registration" | "authentication",
    userId?: string,
    ttlSeconds = 300,
  ): WebAuthnChallengeResult {
    const now = new Date();
    this.db.prepare("DELETE FROM webauthn_challenges WHERE expires_at <= ?").run(now.toISOString());
    const challenge = crypto.randomBytes(32).toString("base64url");
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
    this.db
      .prepare(`
        INSERT INTO webauthn_challenges (challenge, type, user_id, expires_at, used, created_at)
        VALUES (?, ?, ?, ?, 0, ?)
      `)
      .run(challenge, type, userId ?? null, expiresAt, now.toISOString());
    return {
      challenge,
      type,
      user_id: userId ?? null,
      expires_at: expiresAt,
    };
  }

  registerPasskey(
    userId: string,
    label: string,
    credentialId: string,
    publicKeySpki: string,
    actor: string,
    options?: {
      challenge?: string;
      signCount?: number;
      transports?: string[];
      sourceIp?: string;
    },
  ) {
    if (options?.challenge) {
      const chRow = this.db
        .prepare("SELECT * FROM webauthn_challenges WHERE challenge = ?")
        .get(options.challenge) as Record<string, unknown> | undefined;
      if (!chRow || Number(chRow.used) === 1 || String(chRow.type) !== "registration") {
        throw new Error("WebAuthn registration challenge is invalid or already used");
      }
      if (new Date(String(chRow.expires_at)).getTime() <= Date.now()) {
        throw new Error("WebAuthn registration challenge has expired");
      }
      if (chRow.user_id && String(chRow.user_id) !== userId) {
        throw new Error("WebAuthn registration challenge does not match user");
      }
      this.db.prepare("UPDATE webauthn_challenges SET used = 1 WHERE challenge = ?").run(options.challenge);
    }

    // Parse & canonicalize real SPKI/JWK/PEM public keys (tolerate legacy placeholder for backward compat)
    let storedPublicKey = publicKeySpki;
    if (publicKeySpki && publicKeySpki !== "COSE_EC2_ES256") {
      const parsedKey = importWebAuthnPublicKey(publicKeySpki);
      storedPublicKey = parsedKey.export({ format: "pem", type: "spki" }).toString();
    }

    const id = `pk-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const initialSignCount = Number.isInteger(options?.signCount) && (options?.signCount ?? 0) >= 0 ? options!.signCount! : 0;
    const transportsJson = JSON.stringify(options?.transports ?? ["internal", "hybrid"]);

    this.db
      .prepare(`
        INSERT INTO webauthn_credentials (id, user_id, credential_id, label, public_key_spki, sign_count, transports, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(id, userId, credentialId, label, storedPublicKey, initialSignCount, transportsJson, now);
    this.recordAudit(actor, "webauthn.register", id, "success", { label, credential_id: credentialId }, options?.sourceIp);
    return this.db
      .prepare("SELECT id, user_id, credential_id, label, sign_count, transports, created_at FROM webauthn_credentials WHERE id = ?")
      .get(id);
  }

  verifyWebAuthnAssertion(
    input: WebAuthnAssertionInput,
    issuer = "http://127.0.0.1:8443",
    sourceIp = "127.0.0.1",
  ) {
    // 1. Validate challenge exists, is single-use, matches authentication type, and is not expired
    const chRow = this.db
      .prepare("SELECT * FROM webauthn_challenges WHERE challenge = ?")
      .get(input.challenge) as Record<string, unknown> | undefined;
    if (!chRow || Number(chRow.used) === 1 || String(chRow.type) !== "authentication") {
      this.recordAudit("webauthn", "webauthn.assert", input.credentialId, "denied", { reason: "invalid_or_used_challenge" }, sourceIp);
      throw new Error("WebAuthn authentication challenge is invalid or already used");
    }
    if (new Date(String(chRow.expires_at)).getTime() <= Date.now()) {
      this.db.prepare("UPDATE webauthn_challenges SET used = 1 WHERE challenge = ?").run(input.challenge);
      this.recordAudit("webauthn", "webauthn.assert", input.credentialId, "denied", { reason: "expired_challenge" }, sourceIp);
      throw new Error("WebAuthn authentication challenge has expired");
    }
    // Consume challenge immediately (single-use)
    this.db.prepare("UPDATE webauthn_challenges SET used = 1 WHERE challenge = ?").run(input.challenge);

    // 2. Decode & validate clientDataJSON
    const clientDataBytes = Buffer.from(input.clientDataJsonB64Url, "base64url");
    let clientData: Record<string, unknown>;
    try {
      clientData = JSON.parse(clientDataBytes.toString("utf-8")) as Record<string, unknown>;
    } catch {
      throw new Error("WebAuthn clientDataJSON is not valid JSON");
    }
    if (clientData.type !== "webauthn.get") {
      throw new Error(`Invalid WebAuthn clientDataJSON type '${String(clientData.type)}' (expected 'webauthn.get')`);
    }
    const cdChallenge = typeof clientData.challenge === "string" ? clientData.challenge : "";
    const expectedBuf = Buffer.from(input.challenge, "utf-8");
    const actualBuf = Buffer.from(cdChallenge, "utf-8");
    if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
      throw new Error("WebAuthn clientDataJSON challenge mismatch");
    }
    if (input.expectedOrigin && clientData.origin !== input.expectedOrigin) {
      throw new Error(`WebAuthn origin mismatch: got '${String(clientData.origin)}', expected '${input.expectedOrigin}'`);
    }

    // 3. Decode & validate authenticatorData (32-byte rpIdHash + 1-byte flags + 4-byte big-endian signCount)
    const authData = Buffer.from(input.authenticatorDataB64Url, "base64url");
    if (authData.length < 37) {
      throw new Error("WebAuthn authenticatorData is shorter than 37 bytes");
    }
    const flags = authData[32];
    if ((flags & 0x01) === 0) {
      throw new Error("WebAuthn authenticatorData User Present (UP) flag is not set");
    }
    if (input.expectedRpId) {
      const expectedRpHash = crypto.createHash("sha256").update(input.expectedRpId).digest();
      if (!crypto.timingSafeEqual(authData.subarray(0, 32), expectedRpHash)) {
        throw new Error("WebAuthn rpIdHash mismatch");
      }
    }
    const newSignCount = authData.readUInt32BE(33);

    // 4. Load credential + user
    const cred = this.db
      .prepare("SELECT * FROM webauthn_credentials WHERE credential_id = ?")
      .get(input.credentialId) as Record<string, unknown> | undefined;
    if (!cred) {
      this.recordAudit("webauthn", "webauthn.assert", input.credentialId, "denied", { reason: "unknown_credential" }, sourceIp);
      throw new Error("WebAuthn credential not found");
    }
    if (chRow.user_id && String(chRow.user_id) !== String(cred.user_id)) {
      this.recordAudit("webauthn", "webauthn.assert", input.credentialId, "denied", { reason: "user_mismatch" }, sourceIp);
      throw new Error("WebAuthn credential does not belong to challenged user");
    }
    const user = this.db
      .prepare("SELECT * FROM users WHERE id = ? AND status = 'active'")
      .get(String(cred.user_id)) as UserRow | undefined;
    if (!user) {
      throw new Error("WebAuthn credential user is inactive or not found");
    }

    // 5. Monotonic sign_count replay check
    const prevSignCount = Number(cred.sign_count ?? 0);
    if (newSignCount <= prevSignCount) {
      this.recordAudit(
        user.username,
        "webauthn.assert",
        String(cred.id),
        "denied",
        { reason: "sign_count_replay", prev_sign_count: prevSignCount, received_sign_count: newSignCount },
        sourceIp,
      );
      throw new Error(`WebAuthn sign_count replay detected (received ${newSignCount}, expected > ${prevSignCount})`);
    }

    // 6. Verify cryptographic signature over authenticatorData || SHA256(clientDataJSON)
    const publicKey = importWebAuthnPublicKey(String(cred.public_key_spki));
    const sigBuf = Buffer.from(input.signatureB64Url, "base64url");
    const sigValid = verifyWebAuthnSignature(publicKey, authData, clientDataBytes, sigBuf);
    if (!sigValid) {
      this.recordAudit(user.username, "webauthn.assert", String(cred.id), "denied", { reason: "invalid_signature" }, sourceIp);
      throw new Error("WebAuthn assertion cryptographic signature verification failed");
    }

    // 7. Persist advanced sign_count and issue real OpenSphere OIDC tokens
    this.db.prepare("UPDATE webauthn_credentials SET sign_count = ? WHERE id = ?").run(newSignCount, String(cred.id));
    this.recordAudit(
      user.username,
      "webauthn.assert",
      String(cred.id),
      "success",
      { credential_id: input.credentialId, sign_count: newSignCount },
      sourceIp,
    );

    const tokens = this.issueTokensForUser(user, issuer);
    return {
      ...tokens,
      credential_id: input.credentialId,
      sign_count: newSignCount,
    };
  }

  listPasskeys(userId: string) {
    return this.db
      .prepare("SELECT id, user_id, credential_id, label, sign_count, transports, created_at FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC")
      .all(userId);
  }

  /**
   * JIT-provision (or update) the local user for a verified federated identity and map its role claim.
   * With `restrictToIdp`, an existing account that was not provisioned by this IdP (for example a local
   * account with a colliding email) is never taken over, and a non-active account is not reactivated.
   */
  private jitProvisionFederatedUser(
    idpId: string,
    verifiedClaims: Record<string, unknown>,
    roleClaimPath: string,
    remoteSub: string,
    opts: { restrictToIdp?: boolean; role?: Role } = {},
  ): { user: UserRow; mappedRole: Role } {
    const rawRoleClaim = extractClaimPath(verifiedClaims, roleClaimPath);
    const mappedRole = opts.role ?? mapClaimValueToRole(rawRoleClaim);

    const rawEmail = typeof verifiedClaims.email === "string" && verifiedClaims.email.trim() ? verifiedClaims.email.trim() : null;
    const rawPreferred =
      typeof verifiedClaims.preferred_username === "string" && verifiedClaims.preferred_username.trim()
        ? verifiedClaims.preferred_username.trim()
        : rawEmail
          ? rawEmail.split("@")[0]
          : `fed_${crypto.createHash("sha256").update(`${idpId}:${remoteSub}`).digest("hex").slice(0, 12)}`;
    const email = rawEmail ?? `${rawPreferred}@${idpId}.federated.local`;
    const displayName =
      typeof verifiedClaims.name === "string" && verifiedClaims.name.trim() ? verifiedClaims.name.trim() : rawPreferred;

    const denied = () => new OAuthTokenError("access_denied", 400, "The asserted identity cannot be mapped to an OpenSphere account.", "account_not_federated");
    // The IdP's (issuer, sub) pair is the identity; email and username are only display attributes.
    const link = this.db.prepare("SELECT user_id FROM federated_identities WHERE idp_id = ? AND remote_sub = ?").get(idpId, remoteSub) as { user_id: string } | undefined;
    let user = link ? (this.db.prepare("SELECT * FROM users WHERE id = ?").get(link.user_id) as UserRow | undefined) : undefined;
    if (link && opts.restrictToIdp && (!user || String(user.status) !== "active")) throw denied();

    if (!user) {
      const existing = this.db.prepare("SELECT * FROM users WHERE email = ? OR username = ?").get(email, rawPreferred) as UserRow | undefined;
      if (existing && opts.restrictToIdp) {
        // Only adopt an unlinked account this same IdP created before identities were linked by sub,
        // and only on an exact email match. Never a local, other-IdP, already-linked, or inactive account.
        const alreadyLinked = this.db.prepare("SELECT 1 FROM federated_identities WHERE user_id = ?").get(existing.id);
        const adoptable = String(existing.idp_source) === idpId && String(existing.status) === "active" && !alreadyLinked && rawEmail !== null && existing.email === rawEmail;
        if (!adoptable) throw denied();
      }
      user = existing;
    }
    if (user) {
      if (!this.activeSessionUser(user.id)) throw denied();
      this.db
        .prepare("UPDATE users SET display_name = ?, role = ?, idp_source = ? WHERE id = ?")
        .run(displayName, mappedRole, idpId, user.id);
      user = this.db.prepare("SELECT * FROM users WHERE id = ?").get(user.id) as unknown as UserRow;
    } else {
      const id = `usr-${crypto.randomUUID().slice(0, 8)}`;
      const now = new Date().toISOString();
      const unguessablePassword = crypto.randomBytes(32).toString("hex");
      this.db
        .prepare(`
          INSERT INTO users (id, username, email, display_name, password_hash, role, totp_enabled, status, idp_source, created_at)
          VALUES (?, ?, ?, ?, ?, ?, 0, 'active', ?, ?)
        `)
        .run(id, rawPreferred, email, displayName, hashPassword(unguessablePassword), mappedRole, idpId, now);
      user = this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as unknown as UserRow;
    }
    this.db
      .prepare("INSERT OR IGNORE INTO federated_identities (idp_id, remote_sub, user_id, created_at) VALUES (?, ?, ?, ?)")
      .run(idpId, remoteSub, user.id, new Date().toISOString());

    return { user, mappedRole };
  }

  // ---- Identity Assertion JWT Authorization Grant (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant-06) ----

  /** Admin helper: allow a registered confidential client to use an extra grant type (e.g. the ID-JAG jwt-bearer grant). */
  allowClientGrant(clientId: string, grantType: string, actor = "system", sourceIp = "127.0.0.1"): string[] {
    const client = this.db.prepare("SELECT grant_types FROM oidc_clients WHERE client_id = ?").get(clientId) as { grant_types: string } | undefined;
    if (!client) throw new Error("Unknown OIDC client_id");
    const grants = JSON.parse(String(client.grant_types || "[]")) as string[];
    if (!grants.includes(grantType)) grants.push(grantType);
    this.db.prepare("UPDATE oidc_clients SET grant_types = ? WHERE client_id = ?").run(JSON.stringify(grants), clientId);
    this.recordAudit(actor, "oidc.client_grant_allow", clientId, "success", { grant_type: grantType }, sourceIp);
    return grants;
  }

  /**
   * Exchange an ID-JAG (RFC 7523 jwt-bearer assertion) for an OpenSphere access token.
   * Throws OAuthTokenError with an RFC 6749 error code; every outcome is audit-logged without the assertion or secret.
   */
  async exchangeIdJag(input: IdJagExchangeInput, issuer: string, sourceIp = "127.0.0.1") {
    const audit: Record<string, unknown> = { grant_type: JWT_BEARER_GRANT_TYPE, client_id: input.clientId || null };
    try {
      const result = await this.exchangeIdJagInner(input, issuer, audit);
      this.recordAudit(result.username, "oauth2.id_jag", input.clientId, "success", audit, sourceIp);
      return result.response;
    } catch (err) {
      const e =
        err instanceof OAuthTokenError
          ? err
          : new OAuthTokenError("invalid_grant", 400, "The identity assertion could not be validated.", "verification_failed");
      this.recordAudit(input.clientId || "anonymous", "oauth2.id_jag", input.clientId || "unknown", "denied", { ...audit, error: e.error, reason: e.reason }, sourceIp);
      throw e;
    }
  }

  private async exchangeIdJagInner(input: IdJagExchangeInput, issuer: string, audit: Record<string, unknown>) {
    const invalidGrant = (reason: string, description = "The identity assertion is invalid.") =>
      new OAuthTokenError("invalid_grant", 400, description, reason);

    // 1. Client authentication (draft 4.4: MUST reject unauthenticated, non-sender-constrained requests with invalid_client).
    if (!input.clientId || !input.clientSecret) {
      throw new OAuthTokenError("invalid_client", 401, "Client authentication is required.", "missing_client_auth");
    }
    const client = this.db.prepare("SELECT * FROM oidc_clients WHERE client_id = ?").get(input.clientId) as Record<string, unknown> | undefined;
    if (!client || !client.client_secret_hash || !verifyPassword(input.clientSecret, String(client.client_secret_hash))) {
      throw new OAuthTokenError("invalid_client", 401, "Client authentication failed.", "bad_client_credentials");
    }
    const grants = JSON.parse(String(client.grant_types || "[]")) as string[];
    if (!grants.includes(JWT_BEARER_GRANT_TYPE)) {
      throw new OAuthTokenError("unauthorized_client", 400, "The client is not authorized to use this grant type.", "grant_not_allowed");
    }

    // 2. Parse the JWT (unverified) only to route on header + iss; nothing is trusted until the signature verifies.
    const assertion = input.assertion.trim();
    if (!assertion) throw new OAuthTokenError("invalid_request", 400, "The assertion parameter is required.", "missing_assertion");
    const parts = assertion.split(".");
    if (parts.length !== 3) throw invalidGrant("malformed_jwt");
    let header: Record<string, unknown>;
    let unverified: Record<string, unknown>;
    try {
      header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf-8")) as Record<string, unknown>;
      unverified = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8")) as Record<string, unknown>;
    } catch {
      throw invalidGrant("malformed_jwt");
    }
    if (!header || typeof header !== "object" || !unverified || typeof unverified !== "object") throw invalidGrant("malformed_jwt");
    const alg = String(header.alg ?? "");
    audit.alg = alg;
    if (alg !== "RS256" && alg !== "ES256") throw invalidGrant("unsupported_alg");
    // RFC 7515 4.1.9: typ is case-insensitive and may carry the "application/" prefix.
    const typ = String(header.typ ?? "").toLowerCase().replace(/^application\//, "");
    if (typ !== ID_JAG_TYP) throw invalidGrant("wrong_typ");
    if (header.crit !== undefined) throw invalidGrant("unsupported_crit");

    // 3. Trust: iss must be an enabled external IdP already configured for federation.
    const claimedIss = typeof unverified.iss === "string" ? unverified.iss.replace(/\/+$/, "") : "";
    if (!claimedIss) throw invalidGrant("missing_iss");
    audit.iss = claimedIss;
    const idps = this.db.prepare("SELECT * FROM idp_providers WHERE enabled = 1").all() as Array<Record<string, unknown>>;
    const idp = idps.find((r) => String(r.issuer_url).replace(/\/+$/, "") === claimedIss);
    if (!idp) throw invalidGrant("untrusted_issuer");
    const idpId = String(idp.id);
    audit.idp_id = idpId;

    // 4. Keys from the issuer's metadata jwks_uri (draft 4.4.1), then signature + iss + aud + exp/nbf.
    let keys: Array<Record<string, unknown>>;
    let discoveredIssuer: string;
    try {
      const discovery = await fetchJsonWithTimeout(`${claimedIss}/.well-known/openid-configuration`);
      discoveredIssuer = String(discovery.issuer || "").replace(/\/+$/, "");
      const jwksUri = String(discovery.jwks_uri || "");
      if (discoveredIssuer !== claimedIss || !jwksUri) throw new Error("issuer metadata mismatch");
      const jwks = await fetchJsonWithTimeout(jwksUri, { headers: { Accept: "application/json" } });
      keys = Array.isArray(jwks.keys) ? (jwks.keys as Array<Record<string, unknown>>) : [];
    } catch {
      throw new OAuthTokenError("invalid_grant", 400, "The assertion issuer's keys could not be retrieved.", "issuer_metadata_unavailable");
    }
    if (keys.length === 0) throw invalidGrant("issuer_jwks_empty");

    // draft 4.4.1: an array aud MUST contain exactly one element, the Resource AS issuer.
    if (Array.isArray(unverified.aud) && unverified.aud.length !== 1) throw invalidGrant("aud_not_single");
    let claims: Record<string, unknown>;
    try {
      claims = verifyExternalJwtWithJwk(assertion, keys, {
        expectedIssuer: discoveredIssuer,
        expectedAudience: issuer,
        clockSkewSec: ID_JAG_CLOCK_SKEW_SEC,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      const reason = /audience/i.test(msg)
        ? "wrong_aud"
        : /expired/i.test(msg)
          ? "expired"
          : /nbf/i.test(msg)
            ? "not_yet_valid"
            : /issuer/i.test(msg)
              ? "wrong_iss"
              : "bad_signature";
      throw invalidGrant(reason);
    }

    // 5. Required claims (draft 3.1): iss, sub, aud, client_id, jti, exp, iat.
    const now = Math.floor(Date.now() / 1000);
    const sub = typeof claims.sub === "string" ? claims.sub : "";
    const jti = typeof claims.jti === "string" ? claims.jti : "";
    const exp = claims.exp as number;
    const iat = claims.iat;
    if (!sub) throw invalidGrant("missing_sub");
    if (!jti || jti.length > 256) throw invalidGrant("missing_jti");
    if (typeof iat !== "number" || !Number.isFinite(iat)) throw invalidGrant("missing_iat");
    if (iat > now + ID_JAG_CLOCK_SKEW_SEC) throw invalidGrant("iat_in_future");
    if (exp - iat > ID_JAG_MAX_LIFETIME_SEC || exp - now > ID_JAG_MAX_LIFETIME_SEC + ID_JAG_CLOCK_SKEW_SEC) {
      throw invalidGrant("lifetime_exceeds_policy");
    }
    // draft 4.4.1: client_id MUST identify the authenticated client.
    if (typeof claims.client_id !== "string" || claims.client_id !== input.clientId) throw invalidGrant("client_id_mismatch");
    audit.jti = jti;

    // 6. resource (optional): every value must be a resource this AS governs; the token is restricted to them.
    const governed = new Set([issuer, `${issuer}/mcp`, `${issuer}/a2a`]);
    let resources: string[] = [];
    if (claims.resource !== undefined) {
      const raw = Array.isArray(claims.resource) ? claims.resource : [claims.resource];
      if (raw.length === 0 || raw.some((r) => typeof r !== "string")) throw invalidGrant("bad_resource");
      resources = (raw as string[]).map((r) => r.replace(/\/+$/, ""));
      if (resources.some((r) => !governed.has(r))) throw invalidGrant("resource_not_governed");
    }

    // 7. Scope = (ID-JAG scope, narrowed by the token-request scope when given) intersected with the client's registered scopes.
    const split = (v: unknown) => (typeof v === "string" ? v.split(/\s+/).filter(Boolean) : []);
    const clientScopes = new Set(split(client.scopes));
    let requested = claims.scope !== undefined ? split(claims.scope) : [...clientScopes];
    if (input.scope !== undefined && input.scope.trim()) {
      const narrowed = new Set(split(input.scope));
      requested = requested.filter((s) => narrowed.has(s));
    }
    const granted = [...new Set(requested.filter((s) => clientScopes.has(s)))];
    if (granted.length === 0) {
      throw new OAuthTokenError("invalid_scope", 400, "None of the requested scopes are allowed for this client.", "no_allowed_scope");
    }
    const scope = granted.join(" ");

    // 8. Replay: accept each (iss, jti) once until it expires.
    const nowIso = new Date().toISOString();
    this.db.prepare("DELETE FROM id_jag_used_jti WHERE expires_at <= ?").run(nowIso);
    const inserted = this.db
      .prepare("INSERT OR IGNORE INTO id_jag_used_jti (issuer, jti, client_id, expires_at, used_at) VALUES (?, ?, ?, ?, ?)")
      .run(claimedIss, jti, input.clientId, new Date((exp + ID_JAG_CLOCK_SKEW_SEC + 60) * 1000).toISOString(), nowIso);
    if (Number(inserted.changes) !== 1) throw invalidGrant("jti_replay");

    // 9. Map the subject to a local user with the existing JIT + role-claim mapping (no takeover of other accounts).
    const roleClaimPath = String(idp.role_claim || "groups");
    const { user, mappedRole } = this.jitProvisionFederatedUser(idpId, claims, roleClaimPath, sub, { restrictToIdp: true });
    // An Administrator role is only carried by a token that was granted opensphere:admin.
    const role: Role = mappedRole === "Administrator" && !granted.includes("opensphere:admin") ? "Operator" : mappedRole;
    const current = this.activeSessionUser(user.id);
    if (!current || current.role !== mappedRole) throw invalidGrant("account_not_active");

    const expiresIn = 3600;
    const access_token = signJwtRs256(
      {
        iss: issuer,
        sub: user.id,
        aud: resources.length === 0 ? issuer : resources.length === 1 ? resources[0] : resources,
        client_id: input.clientId,
        preferred_username: user.username,
        email: user.email,
        name: user.display_name,
        role,
        scope,
        token_use: "access",
        idp: idpId,
        session_version: current.session_version,
      },
      this.keyPair,
      expiresIn,
    );
    Object.assign(audit, { remote_sub: sub, role, scope, resource: resources });
    // draft 4.4.2: include granted scope; SHOULD NOT return a refresh token.
    return {
      username: user.username,
      response: { token_type: "Bearer", access_token, expires_in: expiresIn, scope },
    };
  }

  // ---- Real Outbound External OIDC Federation ----

  async startExternalFederation(
    idpId: string,
    redirectUri: string,
    ttlSeconds = 300,
  ): Promise<ExternalFederationStartResult> {
    const idp = this.db.prepare("SELECT * FROM idp_providers WHERE id = ?").get(idpId) as Record<string, unknown> | undefined;
    if (!idp) throw new Error(`External IdP '${idpId}' not found`);
    if (Number(idp.enabled) !== 1) throw new Error(`External IdP '${idpId}' is disabled`);

    const isGithub = String(idp.provider_type) === "github";
    let authEndpoint = GITHUB_OAUTH.authorize;
    if (!isGithub) {
      const issuerBase = String(idp.issuer_url).replace(/\/+$/, "");
      const discovery = await fetchJsonWithTimeout(`${issuerBase}/.well-known/openid-configuration`);
      authEndpoint = String(discovery.authorization_endpoint || "");
      if (!authEndpoint) {
        throw new Error(`External IdP '${idpId}' discovery document missing authorization_endpoint`);
      }
    }

    const now = new Date();
    this.db.prepare("DELETE FROM oidc_federation_states WHERE expires_at <= ?").run(now.toISOString());

    const state = crypto.randomBytes(24).toString("base64url");
    const nonce = crypto.randomBytes(24).toString("base64url");
    const codeVerifier = crypto.randomBytes(32).toString("base64url");
    const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();

    this.db
      .prepare(`
        INSERT INTO oidc_federation_states (state, idp_id, nonce, redirect_uri, expires_at, used, created_at, code_verifier)
        VALUES (?, ?, ?, ?, ?, 0, ?, ?)
      `)
      .run(state, idpId, nonce, redirectUri, expiresAt, now.toISOString(), codeVerifier);

    const authorizeUrl = new URL(authEndpoint);
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("client_id", String(idp.client_id));
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("scope", String(idp.scopes || (isGithub ? GITHUB_OAUTH.scopes : "openid profile email")));
    authorizeUrl.searchParams.set("state", state);
    if (!isGithub) authorizeUrl.searchParams.set("nonce", nonce);
    // PKCE S256 on every outbound flow (Google, Microsoft and GitHub all support it).
    authorizeUrl.searchParams.set("code_challenge", codeChallenge);
    authorizeUrl.searchParams.set("code_challenge_method", "S256");

    return {
      idp_id: idpId,
      state,
      nonce,
      authorizeUrl: authorizeUrl.toString(),
      expires_at: expiresAt,
    };
  }

  async completeExternalFederation(
    params: ExternalFederationCompleteInput,
    issuer = "http://127.0.0.1:8443",
    sourceIp = "127.0.0.1",
  ) {
    const stateRow = this.db
      .prepare("SELECT * FROM oidc_federation_states WHERE state = ?")
      .get(params.state) as Record<string, unknown> | undefined;
    if (!stateRow || Number(stateRow.used) === 1) {
      throw new Error("External OIDC federation state is invalid or already used");
    }
    if (new Date(String(stateRow.expires_at)).getTime() <= Date.now()) {
      this.db.prepare("UPDATE oidc_federation_states SET used = 1 WHERE state = ?").run(params.state);
      throw new Error("External OIDC federation state has expired");
    }
    if (String(stateRow.idp_id) !== params.idpId || String(stateRow.redirect_uri) !== params.redirectUri) {
      throw new Error("External OIDC federation state idpId or redirectUri mismatch");
    }
    // Consume state immediately (single-use CSRF protection)
    this.db.prepare("UPDATE oidc_federation_states SET used = 1 WHERE state = ?").run(params.state);

    const idp = this.db.prepare("SELECT * FROM idp_providers WHERE id = ?").get(params.idpId) as Record<string, unknown> | undefined;
    if (!idp || Number(idp.enabled) !== 1) {
      throw new Error(`External IdP '${params.idpId}' is not found or disabled`);
    }

    let verifiedClaims: Record<string, unknown>;
    let discoveredIssuer: string;
    if (String(idp.provider_type) === "github") {
      verifiedClaims = await this.githubIdentity(idp, params, stateRow);
      discoveredIssuer = "https://github.com";
    } else {
      const issuerBase = String(idp.issuer_url).replace(/\/+$/, "");
      const discovery = await fetchJsonWithTimeout(`${issuerBase}/.well-known/openid-configuration`);
      const tokenEndpoint = String(discovery.token_endpoint || "");
      const jwksUri = String(discovery.jwks_uri || "");
      discoveredIssuer = String(discovery.issuer || issuerBase);
      if (!tokenEndpoint || !jwksUri) {
        throw new Error(`External IdP '${params.idpId}' discovery document missing token_endpoint or jwks_uri`);
      }
      if (discoveredIssuer.replace(/\/+$/, "") !== issuerBase) {
        throw new Error(`External IdP '${params.idpId}' discovery issuer '${discoveredIssuer}' does not match configured '${issuerBase}'`);
      }

      const form = new URLSearchParams({
        grant_type: "authorization_code",
        code: params.code,
        redirect_uri: params.redirectUri,
        client_id: String(idp.client_id),
      });
      if (idp.client_secret) {
        form.set("client_secret", decryptAtRest(String(idp.client_secret), this.dbFilePath) ?? String(idp.client_secret));
      }
      if (stateRow.code_verifier) form.set("code_verifier", String(stateRow.code_verifier));

      const tokenResponse = await fetchJsonWithTimeout(tokenEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: form.toString(),
      });
      const idToken = typeof tokenResponse.id_token === "string" ? tokenResponse.id_token : "";
      if (!idToken) {
        throw new Error(`External IdP '${params.idpId}' token response did not include an id_token`);
      }

      const jwksResponse = await fetchJsonWithTimeout(jwksUri, {
        headers: { Accept: "application/json" },
      });
      const keys = Array.isArray(jwksResponse.keys) ? (jwksResponse.keys as Array<Record<string, unknown>>) : [];
      if (keys.length === 0) {
        throw new Error(`External IdP '${params.idpId}' JWKS endpoint returned no keys`);
      }

      verifiedClaims = verifyExternalJwtWithJwk(idToken, keys, {
        expectedIssuer: discoveredIssuer,
        expectedAudience: String(idp.client_id),
        expectedNonce: String(stateRow.nonce),
      });

    }

    const remoteSub = String(verifiedClaims.sub || "");
    if (!remoteSub) {
      throw new Error("Verified remote identity is missing 'sub'");
    }
    const allow = this.matchAllowedIdentity(idp, verifiedClaims);
    if (!allow.allowed) {
      this.recordAudit(String(verifiedClaims.email ?? verifiedClaims.preferred_username ?? remoteSub), "oidc.federation_login", params.idpId, "denied", { reason: "not on the provider's allowed list" }, sourceIp);
      throw new OAuthTokenError("access_denied", 400, "This account is not on the allowed list for this sign-in provider.", "account_not_allowed");
    }
    const roleClaimPath = String(idp.role_claim || "groups");
    // Same no-takeover rule as ID-JAG: a federated login never claims a local or other-IdP account by email.
    const { user, mappedRole } = this.jitProvisionFederatedUser(params.idpId, verifiedClaims, roleClaimPath, remoteSub, { restrictToIdp: true, role: allow.role });

    this.recordAudit(
      user.username,
      "oidc.federation_login",
      params.idpId,
      "success",
      { issuer: discoveredIssuer, remote_sub: remoteSub, role: mappedRole, role_claim: roleClaimPath },
      sourceIp,
    );

    const session = this.issueTokensForUser(user, issuer);
    return {
      ...session,
      idp_id: params.idpId,
      remote_sub: remoteSub,
      mapped_role: mappedRole,
    };
  }

  /** GitHub is OAuth 2.0, not OIDC: exchange the code, then read the user and their verified primary email. */
  private async githubIdentity(idp: Record<string, unknown>, params: ExternalFederationCompleteInput, stateRow: Record<string, unknown>) {
    const form = new URLSearchParams({ client_id: String(idp.client_id), code: params.code, redirect_uri: params.redirectUri });
    if (idp.client_secret) form.set("client_secret", decryptAtRest(String(idp.client_secret), this.dbFilePath) ?? String(idp.client_secret));
    if (stateRow.code_verifier) form.set("code_verifier", String(stateRow.code_verifier));
    const tok = await fetchJsonWithTimeout(GITHUB_OAUTH.token, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
    });
    const accessToken = typeof tok.access_token === "string" ? tok.access_token : "";
    if (!accessToken) throw new Error(`GitHub token exchange failed: ${String(tok.error_description || tok.error || "no access_token")}`);
    const gh = { Authorization: `Bearer ${accessToken}`, Accept: "application/vnd.github+json", "User-Agent": "OpenSphere", "X-GitHub-Api-Version": "2022-11-28" };
    const u = await fetchJsonWithTimeout(`${GITHUB_OAUTH.api}/user`, { headers: gh });
    if (!u.id || !u.login) throw new Error("GitHub /user returned no id/login");
    let email: string | null = null;
    try {
      const emails = (await fetchJsonWithTimeout(`${GITHUB_OAUTH.api}/user/emails`, { headers: gh })) as unknown as Array<{ email: string; primary: boolean; verified: boolean }>;
      email = (Array.isArray(emails) ? emails : []).find((e) => e.primary && e.verified)?.email ?? null;
    } catch {
      email = null;
    }
    return { sub: String(u.id), preferred_username: String(u.login), name: String(u.name || u.login), email, email_verified: Boolean(email), github_login: String(u.login) };
  }

  /**
   * Who may sign in through a provider. Entries (comma or newline separated), each optionally "=Role":
   * "*" anyone, "@example.com" a verified email domain, "user@example.com" a verified email, "github:login" a GitHub
   * user. Google/Microsoft/GitHub providers with no entries deny everyone; other OIDC IdPs keep their role-claim mapping.
   */
  matchAllowedIdentity(idp: Record<string, unknown>, claims: Record<string, unknown>): { allowed: boolean; role?: Role } {
    const raw = String(idp.allowed_identities ?? "").trim();
    const publicProvider = ["google", "microsoft", "github"].includes(String(idp.provider_type));
    if (!raw) return publicProvider ? { allowed: false } : { allowed: true };
    const roles: Role[] = ["Administrator", "Operator", "ConsoleOnly", "ReadOnly"];
    const fallback = roles.includes(String(idp.default_role) as Role) ? (String(idp.default_role) as Role) : "ReadOnly";
    const msIssuer = String(idp.issuer_url);
    const msTenantSpecific = String(idp.provider_type) !== "microsoft" || !/\/(common|organizations|consumers)\/v2\.0\/?$/i.test(msIssuer);
    const verifiedEmail =
      typeof claims.email === "string" && claims.email && (claims.email_verified === true || claims.email_verified === "true" || (String(idp.provider_type) === "microsoft" && msTenantSpecific))
        ? claims.email.toLowerCase()
        : String(idp.provider_type) === "microsoft" && msTenantSpecific && typeof claims.preferred_username === "string"
          ? claims.preferred_username.toLowerCase()
          : null;
    const login = typeof claims.github_login === "string" ? claims.github_login.toLowerCase() : null;
    for (const entry of raw.split(/[,\n]+/).map((e) => e.trim()).filter(Boolean)) {
      const [who, roleRaw] = entry.split("=").map((x) => x.trim());
      const role = roles.find((r) => r.toLowerCase() === String(roleRaw ?? "").toLowerCase()) ?? fallback;
      const w = who.toLowerCase();
      const hit =
        w === "*" ||
        (w.startsWith("github:") && login !== null && w.slice(7) === login) ||
        (w.startsWith("@") && verifiedEmail !== null && verifiedEmail.endsWith(w)) ||
        (w.includes("@") && !w.startsWith("@") && verifiedEmail === w);
      if (hit) return { allowed: true, role };
    }
    return { allowed: false };
  }

  private readonly loginHandoffs = new Map<string, { session: Record<string, unknown>; expires: number }>();

  /** Browser sign-in: park the session under a one-time code (60 s) so tokens never travel in a URL. */
  createLoginHandoff(session: Record<string, unknown>): string {
    const now = Date.now();
    for (const [k, v] of this.loginHandoffs) if (v.expires < now) this.loginHandoffs.delete(k);
    const code = crypto.randomBytes(24).toString("base64url");
    this.loginHandoffs.set(code, { session, expires: now + 60_000 });
    return code;
  }

  redeemLoginHandoff(code: string): Record<string, unknown> | null {
    const h = this.loginHandoffs.get(code);
    this.loginHandoffs.delete(code);
    return h && h.expires >= Date.now() ? h.session : null;
  }

  /** Enabled sign-in providers for the login page (no secrets). */
  listSignInProviders() {
    return (this.db.prepare("SELECT id, name, provider_type FROM idp_providers WHERE enabled = 1 ORDER BY name").all() as Array<Record<string, unknown>>).map((r) => ({
      id: String(r.id),
      name: String(r.name),
      provider_type: String(r.provider_type),
    }));
  }

  verifyBearer(authHeader?: string): AuthPrincipal | null {
    if (!authHeader) return null;
    const m = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!m) return null;
    const raw = m[1].trim();

    // 1. Personal API token (osp_...)
    if (raw.startsWith("osp_")) {
      const h = crypto.createHash("sha256").update(raw).digest("hex");
      const tok = this.db
        .prepare(`
          SELECT t.id as tok_id, t.role as tok_role, t.expires_at, u.id, u.username, u.email, u.display_name, u.role as user_role
          FROM api_tokens t JOIN users u ON t.user_id = u.id
          WHERE t.token_hash = ? AND u.status = 'active' AND COALESCE(u.disabled, 0) = 0
        `)
        .get(h) as Record<string, unknown> | undefined;
      if (!tok || !hasRole({ role: tok.user_role as Role }, tok.tok_role as Role)) return null;
      if (tok.expires_at && new Date(String(tok.expires_at)).getTime() < Date.now()) return null;
      const tokId = String(tok.tok_id);
      const nowMs = Date.now();
      if (nowMs - (this.lastTokenTouchMs.get(tokId) ?? 0) >= 60_000) {
        this.lastTokenTouchMs.set(tokId, nowMs);
        this.db.prepare("UPDATE api_tokens SET last_used_at = ? WHERE id = ?").run(new Date(nowMs).toISOString(), tokId);
      }
      return {
        sub: String(tok.id),
        username: String(tok.username),
        email: String(tok.email),
        display_name: String(tok.display_name),
        role: String(tok.tok_role) as Role,
        auth_method: "api_token",
      };
    }

    // 2. RS256 OIDC JWT (verifies against active AND previous signing keys in JWKS)
    const payload = verifyJwtRs256Any(raw, this.verificationKeys);
    if (!payload || typeof payload.sub !== "string" || !payload.sub || payload.token_use === "id") return null;
    const role = String(payload.role ?? "ReadOnly") as Role;
    if (!Object.hasOwn(ROLE_RANK, role)) return null;
    // Client-credentials grants are not user sessions. Browser federation and ID-JAG both provision a user.
    if (!payload.sub.startsWith("client:")) {
      const current = this.activeSessionUser(payload.sub);
      if (!current || current.session_version !== (payload.session_version ?? 0)) return null;
      const narrowedFederatedGrant = typeof payload.idp === "string" && current.role === "Administrator" && role === "Operator";
      // A browser sign-in may carry less than the user's own role, and ends when its grant is revoked.
      const narrowedSignIn = typeof payload.grant_id === "string" && hasRole(current, role);
      if (current.role !== role && !narrowedFederatedGrant && !narrowedSignIn) return null;
      if (payload.grant_id !== undefined && !this.db.prepare("SELECT 1 FROM mcp_signin_grants WHERE grant_id = ?").get(String(payload.grant_id))) return null;
    }
    if (payload.jti) {
      const revoked = this.db.prepare("SELECT 1 FROM revoked_tokens WHERE jti = ?").get(String(payload.jti));
      if (revoked) return null;
    }
    return {
      sub: String(payload.sub),
      username: String(payload.preferred_username ?? ""),
      email: String(payload.email ?? ""),
      display_name: String(payload.name ?? ""),
      role,
      auth_method: "jwt",
      audience: typeof payload.aud === "string" || Array.isArray(payload.aud) ? (payload.aud as string | string[]) : undefined,
      scopes: typeof payload.scope === "string" ? payload.scope.split(/\s+/).filter(Boolean) : undefined,
    };
  }

  beginTotpEnrollment(userId: string): { secret: string; otpauth_uri: string } {
    const user = this.db.prepare("SELECT * FROM users WHERE id = ?").get(userId) as UserRow | undefined;
    if (!user) throw new Error("User not found");
    const secret = generateTotpSecret();
    this.db.prepare("UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?").run(encryptAtRest(secret, this.dbFilePath), userId);
    return { secret, otpauth_uri: buildTotpUri(user.username, secret) };
  }

  confirmTotpEnrollment(userId: string, code: string, sourceIp = "127.0.0.1"): boolean {
    const user = this.db.prepare("SELECT * FROM users WHERE id = ?").get(userId) as UserRow | undefined;
    if (!user || !user.totp_secret) return false;
    if (!verifyTotpCode(decryptAtRest(user.totp_secret, this.dbFilePath) ?? user.totp_secret, code)) return false;
    this.db.prepare("UPDATE users SET totp_enabled = 1 WHERE id = ?").run(userId);
    this.recordAudit(user.username, "mfa.totp_enabled", user.id, "success", {}, sourceIp);
    return true;
  }

  createUser(
    input: { username: string; email: string; display_name: string; password: string; role: Role },
    actor: string,
    sourceIp = "127.0.0.1",
  ) {
    const id = `usr-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO users (id, username, email, display_name, password_hash, role, totp_enabled, status, idp_source, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 0, 'active', 'local', ?)
      `)
      .run(id, input.username, input.email, input.display_name, hashPassword(input.password), input.role, now);
    this.recordAudit(actor, "user.create", id, "success", { username: input.username, role: input.role }, sourceIp);
    return this.sanitizeUser(this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as unknown as UserRow);
  }

  listUsers() {
    const rows = this.db.prepare("SELECT * FROM users ORDER BY created_at ASC").all() as unknown as UserRow[];
    return rows.map((u) => this.sanitizeUser(u));
  }

  createApiToken(userId: string, name: string, role: Role, actor: string, ttlDays = 90, sourceIp = "127.0.0.1") {
    const raw = `osp_${crypto.randomBytes(28).toString("base64url")}`;
    const tokenHash = crypto.createHash("sha256").update(raw).digest("hex");
    const id = `tok-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date();
    const exp = new Date(now.getTime() + ttlDays * 86_400_000).toISOString();
    this.db
      .prepare(`
        INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, role, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(id, userId, name, raw.slice(0, 12), tokenHash, role, exp, now.toISOString());
    this.recordAudit(actor, "token.create", id, "success", { name, role }, sourceIp);
    return { id, name, role, token: raw, token_prefix: raw.slice(0, 12), expires_at: exp };
  }

  listApiTokens(userId: string) {
    return this.db
      .prepare("SELECT id, name, token_prefix, role, expires_at, last_used_at, created_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC")
      .all(userId);
  }

  listIdps() {
    const rows = this.db.prepare("SELECT * FROM idp_providers ORDER BY name ASC").all() as Array<Record<string, unknown>>;
    return rows.map((r) => {
      const { client_secret, ...rest } = r;
      return { ...rest, has_client_secret: Boolean(client_secret) };
    });
  }

  upsertIdp(
    input: {
      id?: string;
      name: string;
      provider_type: string;
      issuer_url: string;
      client_id: string;
      client_secret?: string;
      scopes?: string;
      role_claim?: string;
      enabled?: boolean;
      allowed_identities?: string;
      default_role?: string;
      tenant?: string;
    },
    actor: string,
    sourceIp = "127.0.0.1",
  ) {
    const id = input.id || `idp-${crypto.randomUUID().slice(0, 8)}`;
    // Presets: issuer and scopes for the well-known providers.
    if (input.provider_type === "google") {
      input = { ...input, issuer_url: input.issuer_url || "https://accounts.google.com", scopes: input.scopes || "openid email profile", role_claim: input.role_claim || "none" };
    } else if (input.provider_type === "microsoft") {
      const tenant = String(input.tenant || "").trim();
      if (!input.issuer_url && !/^[A-Za-z0-9.-]{3,64}$/.test(tenant)) throw new Error("Microsoft needs your tenant id or domain (single-tenant issuer)");
      input = { ...input, issuer_url: input.issuer_url || `https://login.microsoftonline.com/${tenant}/v2.0`, scopes: input.scopes || "openid email profile", role_claim: input.role_claim || "roles" };
    } else if (input.provider_type === "github") {
      input = { ...input, issuer_url: "https://github.com", scopes: input.scopes || GITHUB_OAUTH.scopes, role_claim: input.role_claim || "none" };
    }
    if (input.default_role && !["Administrator", "Operator", "ConsoleOnly", "ReadOnly"].includes(input.default_role)) throw new Error("default_role must be Administrator, Operator, ConsoleOnly or ReadOnly");
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO idp_providers (id, name, provider_type, issuer_url, client_id, client_secret, scopes, role_claim, enabled, created_at, allowed_identities, default_role)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          allowed_identities=COALESCE(excluded.allowed_identities, idp_providers.allowed_identities),
          default_role=COALESCE(excluded.default_role, idp_providers.default_role),
          name=excluded.name,
          provider_type=excluded.provider_type,
          issuer_url=excluded.issuer_url,
          client_id=excluded.client_id,
          client_secret=COALESCE(excluded.client_secret, idp_providers.client_secret),
          scopes=excluded.scopes,
          role_claim=excluded.role_claim,
          enabled=excluded.enabled
      `)
      .run(
        id,
        input.name,
        input.provider_type,
        input.issuer_url,
        input.client_id,
        input.client_secret ? encryptAtRest(input.client_secret, this.dbFilePath) : null,
        input.scopes || "openid profile email groups",
        input.role_claim || "groups",
        input.enabled ? 1 : 0,
        now,
        input.allowed_identities ?? null,
        input.default_role ?? null,
      );
    this.recordAudit(actor, "idp.upsert", id, "success", { name: input.name, issuer_url: input.issuer_url }, sourceIp);
    const row = this.db.prepare("SELECT * FROM idp_providers WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    if (!row) return row;
    const { client_secret, ...rest } = row;
    return { ...rest, has_client_secret: Boolean(client_secret) };
  }

  private sanitizeUser(u: UserRow) {
    return {
      id: u.id,
      username: u.username,
      email: u.email,
      display_name: u.display_name,
      role: u.role,
      totp_enabled: Boolean(u.totp_enabled),
      status: u.status,
      idp_source: u.idp_source,
      created_at: u.created_at,
    };
  }
}

export { SsoService as OidcService };
