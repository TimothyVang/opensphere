import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { verifyPkceS256 } from "./crypto.js";
import { hasRole, OAuthTokenError, type Role, type SsoService, type UserRow } from "./oidc.js";

/**
 * Browser sign-in for remote MCP clients such as ChatGPT: dynamic client registration (RFC 7591), an
 * authorization-code page with PKCE, and rotating refresh tokens. Tokens reach only `<issuer>/mcp`.
 */

export const MCP_SIGNIN_SCOPE = "opensphere:mcp";
const CODE_TTL_MS = 120_000;
const REFRESH_TTL_MS = 30 * 86_400_000;
const ACCESS_TTL_S = 1800;
const UNUSED_CLIENT_TTL_MS = 86_400_000;
const MAX_UNUSED_CLIENTS = 500;
const MAX_REGISTRATIONS_PER_HOUR = 30;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** What the person signing in allows the client to do. Administrator is never handed to a client. */
export type SignInAccess = "view" | "operate";

interface ClientRow {
  client_id: string;
  client_name: string;
  redirect_uris: string;
}

interface GrantRow {
  token_hash: string;
  kind: "code" | "refresh";
  grant_id: string;
  client_id: string;
  user_id: string;
  redirect_uri: string;
  role: Role;
  session_version: number;
  code_challenge: string;
  expires_at: number;
  used: number;
}

export interface SignInRequest {
  clientId: string;
  clientName: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
}

export type SignInCheck =
  /** The client or its redirect address is not known: tell the person, never redirect. */
  | { kind: "reject"; message: string }
  | { kind: "redirect"; location: string }
  | { kind: "ok"; request: SignInRequest };

const sha256 = (value: string) => crypto.createHash("sha256").update(value).digest("hex");
const field = (params: Record<string, unknown>, name: string): string => {
  const value = params[name];
  return typeof value === "string" ? value : "";
};

function validRedirectUri(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 2000 || value.includes("#") || !URL.canParse(value)) return false;
  const url = new URL(value);
  if (url.username || url.password) return false;
  return url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname));
}

/** RFC 8252 7.3: an app on this computer may listen on a different port each time. */
const withoutLoopbackPort = (uri: string): string => {
  const url = new URL(uri);
  if (url.protocol === "http:") url.port = "";
  return url.href;
};

export class McpSignIn {
  private readonly registrations = new Map<string, number[]>();

  constructor(
    private readonly db: DatabaseSync,
    private readonly sso: SsoService,
  ) {}

  register(body: Record<string, unknown>, sourceIp: string): Record<string, unknown> {
    const now = Date.now();
    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length < 1 || uris.length > 10 || !uris.every(validRedirectUri)) {
      throw new OAuthTokenError("invalid_redirect_uri", 400, "redirect_uris must list 1 to 10 https addresses, or http addresses on this computer.");
    }
    const recent = (this.registrations.get(sourceIp) ?? []).filter((at) => now - at < 3_600_000);
    if (recent.length >= MAX_REGISTRATIONS_PER_HOUR) {
      throw new OAuthTokenError("temporarily_unavailable", 429, "Too many client registrations from this address. Try again in an hour.");
    }
    // Clients someone signed in with are kept: ChatGPT reuses its client_id for the life of the connection.
    this.db
      .prepare(`
        DELETE FROM mcp_signin_clients WHERE signed_in = 0 AND (created_at < ? OR client_id NOT IN
          (SELECT client_id FROM mcp_signin_clients WHERE signed_in = 0 ORDER BY created_at DESC LIMIT ?))
      `)
      .run(now - UNUSED_CLIENT_TTL_MS, MAX_UNUSED_CLIENTS - 1);
    if (this.registrations.size > 1000) this.registrations.clear();
    this.registrations.set(sourceIp, [...recent, now]);

    const clientId = `mcp-${crypto.randomBytes(18).toString("base64url")}`;
    const name = field(body, "client_name").replace(/[\p{C}\s]+/gu, " ").trim().slice(0, 80) || "Unnamed client";
    this.db
      .prepare("INSERT INTO mcp_signin_clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)")
      .run(clientId, name, JSON.stringify(uris), now);
    this.sso.recordAudit(clientId, "oauth.client_register", clientId, "success", { client_name: name, redirect_uris: uris }, sourceIp);
    return {
      client_id: clientId,
      client_id_issued_at: Math.floor(now / 1000),
      client_name: name,
      redirect_uris: uris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: MCP_SIGNIN_SCOPE,
    };
  }

  check(params: Record<string, unknown>, issuer: string): SignInCheck {
    const client = this.db
      .prepare("SELECT client_id, client_name, redirect_uris FROM mcp_signin_clients WHERE client_id = ?")
      .get(field(params, "client_id")) as ClientRow | undefined;
    if (!client) return { kind: "reject", message: "This app is not registered with OpenSphere. Remove the connection in the app and add it again." };
    const redirectUri = field(params, "redirect_uri");
    const registered = JSON.parse(client.redirect_uris) as string[];
    if (!validRedirectUri(redirectUri) || !registered.some((uri) => withoutLoopbackPort(uri) === withoutLoopbackPort(redirectUri))) {
      return { kind: "reject", message: "The return address in this link is not the one the app registered. Nothing was shared." };
    }
    const state = field(params, "state");
    const fail = (error: string, description: string): SignInCheck => ({
      kind: "redirect",
      location: this.returnTo(redirectUri, { error, error_description: description, state, iss: issuer }),
    });
    if (field(params, "response_type") !== "code") return fail("unsupported_response_type", "Only response_type=code is supported.");
    const codeChallenge = field(params, "code_challenge");
    if (field(params, "code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) {
      return fail("invalid_request", "PKCE with an S256 code_challenge is required.");
    }
    const resource = field(params, "resource");
    if (resource && resource !== `${issuer}/mcp`) return fail("invalid_target", `The only resource offered here is ${issuer}/mcp.`);
    return { kind: "ok", request: { clientId: client.client_id, clientName: client.client_name, redirectUri, state, codeChallenge } };
  }

  deny(request: SignInRequest, issuer: string): string {
    return this.returnTo(request.redirectUri, { error: "access_denied", state: request.state, iss: issuer });
  }

  /** The person signed in and agreed: returns where to send the browser. */
  approve(request: SignInRequest, user: UserRow, access: SignInAccess, issuer: string, sourceIp: string): string | null {
    const session = this.sso.activeSessionUser(user.id);
    const wanted: Role = access === "operate" ? "Operator" : "ReadOnly";
    if (!session || !hasRole(session, "ReadOnly")) return null;
    const role = hasRole(session, wanted) ? wanted : "ReadOnly";
    const code = this.store("code", {
      grant_id: crypto.randomUUID(),
      client_id: request.clientId,
      user_id: user.id,
      redirect_uri: request.redirectUri,
      role,
      session_version: session.session_version,
      code_challenge: request.codeChallenge,
    });
    this.db.prepare("UPDATE mcp_signin_clients SET signed_in = 1 WHERE client_id = ?").run(request.clientId);
    this.sso.recordAudit(user.username, "oauth.signin", request.clientId, "success", { client_name: request.clientName, role }, sourceIp);
    return this.returnTo(request.redirectUri, { code, state: request.state, iss: issuer });
  }

  /** Whether an authorization code or refresh token was issued by this sign-in. */
  owns(token: unknown): token is string {
    return typeof token === "string" && /^mcp[cr]_/.test(token);
  }

  redeem(kind: GrantRow["kind"], body: Record<string, unknown>, issuer: string, sourceIp: string): Record<string, unknown> {
    const invalid = (why: string) => new OAuthTokenError("invalid_grant", 400, why);
    const row = this.find(field(body, kind === "code" ? "code" : "refresh_token"));
    if (!row || row.kind !== kind) throw invalid("The code or token is not valid. Sign in again.");
    if (row.client_id !== field(body, "client_id")) throw invalid("The code or token was issued to another client.");
    // A second use means the value leaked, so everything issued from that sign-in stops working.
    if (this.db.prepare("UPDATE mcp_signin_grants SET used = 1 WHERE token_hash = ? AND used = 0").run(row.token_hash).changes !== 1) {
      this.revokeGrant(row.grant_id);
      this.sso.recordAudit(row.client_id, "oauth.token_reuse", row.client_id, "denied", { kind }, sourceIp);
      throw invalid("The code or token was already used. Sign in again.");
    }
    if (row.expires_at < Date.now()) throw invalid("The code or token has expired. Sign in again.");
    const resource = field(body, "resource");
    if (resource && resource !== `${issuer}/mcp`) throw new OAuthTokenError("invalid_target", 400, `The only resource offered here is ${issuer}/mcp.`);
    if (kind === "code") {
      if (row.redirect_uri !== field(body, "redirect_uri")) throw invalid("redirect_uri does not match the sign-in request.");
      if (!verifyPkceS256(field(body, "code_verifier"), row.code_challenge)) throw invalid("The PKCE code_verifier does not match.");
    }
    const session = this.sso.activeSessionUser(row.user_id);
    if (!session || session.session_version !== row.session_version || !hasRole(session, row.role)) {
      this.revokeGrant(row.grant_id);
      throw invalid("The account changed since this sign-in. Sign in again.");
    }
    const refreshToken = this.store("refresh", row);
    const accessToken = this.sso.signMcpAccessToken(
      { userId: row.user_id, role: row.role, grantId: row.grant_id, clientId: row.client_id, scope: MCP_SIGNIN_SCOPE },
      issuer,
      ACCESS_TTL_S,
    );
    return { token_type: "Bearer", expires_in: ACCESS_TTL_S, scope: MCP_SIGNIN_SCOPE, access_token: accessToken, refresh_token: refreshToken };
  }

  /** RFC 7009: holding the refresh token is enough to end the sign-in it belongs to. */
  revoke(refreshToken: string, sourceIp: string): void {
    const row = this.find(refreshToken);
    if (!row) return;
    this.revokeGrant(row.grant_id);
    this.sso.recordAudit(row.client_id, "oauth.revoke", row.client_id, "success", {}, sourceIp);
  }

  private revokeGrant(grantId: string): void {
    this.db.prepare("DELETE FROM mcp_signin_grants WHERE grant_id = ?").run(grantId);
  }

  private find(token: string): GrantRow | undefined {
    return this.db.prepare("SELECT * FROM mcp_signin_grants WHERE token_hash = ?").get(sha256(token)) as GrantRow | undefined;
  }

  private store(
    kind: GrantRow["kind"],
    grant: Pick<GrantRow, "grant_id" | "client_id" | "user_id" | "redirect_uri" | "role" | "session_version" | "code_challenge">,
  ): string {
    const now = Date.now();
    this.db.prepare("DELETE FROM mcp_signin_grants WHERE expires_at < ?").run(now - ACCESS_TTL_S * 1000);
    const token = `${kind === "code" ? "mcpc" : "mcpr"}_${crypto.randomBytes(32).toString("base64url")}`;
    this.db
      .prepare(`
        INSERT INTO mcp_signin_grants (token_hash, kind, grant_id, client_id, user_id, redirect_uri, role, session_version, code_challenge, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        sha256(token),
        kind,
        grant.grant_id,
        grant.client_id,
        grant.user_id,
        grant.redirect_uri,
        grant.role,
        grant.session_version,
        grant.code_challenge,
        now + (kind === "code" ? CODE_TTL_MS : REFRESH_TTL_MS),
      );
    return token;
  }

  private returnTo(redirectUri: string, params: Record<string, string>): string {
    const url = new URL(redirectUri);
    for (const [key, value] of Object.entries(params)) if (value) url.searchParams.set(key, value);
    return url.href;
  }
}

const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const PAGE_STYLE = `
:root{color-scheme:dark light;--canvas:#0b0e11;--surface:#11161b;--field:#171e25;--fg:#e8eef2;--muted:#b8c4ce;--line:#3f4a54;--accent:#1ed6b5;--accent-fg:#061915;--err:#f87171}
@media (prefers-color-scheme:light){:root{--canvas:#f3f6f8;--surface:#fff;--field:#fff;--fg:#0e1419;--muted:#44525e;--line:#7b8a96;--accent:#0b6f5e;--accent-fg:#fff;--err:#b42318}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;background:var(--canvas);color:var(--fg);font:16px/1.5 "Schibsted Grotesk",Arial,system-ui,sans-serif}
main{width:100%;max-width:440px;background:var(--surface);border:1px solid var(--line);border-radius:3px;padding:28px}
.brand{margin:0 0 20px;font-weight:700}
h1{margin:0 0 8px;font-size:24px;line-height:1.25;overflow-wrap:anywhere}
p{margin:0 0 16px;color:var(--muted);overflow-wrap:anywhere}
p strong{color:var(--fg)}
.error{color:var(--err);font-weight:600}
label{display:block;margin:0 0 16px;font-weight:600}
input[type=text],input[type=password]{display:block;width:100%;min-height:44px;margin-top:6px;padding:8px 12px;font:inherit;color:var(--fg);background:var(--field);border:1px solid var(--line);border-radius:2px}
fieldset{margin:0 0 20px;padding:0;border:0}
legend{padding:0;margin:0 0 4px;font-weight:600}
.choice{display:flex;gap:12px;align-items:flex-start;margin:0;padding:8px 0;font-weight:400;min-height:44px}
.choice input{width:20px;height:20px;margin:2px 0 0;flex:none;accent-color:var(--accent)}
.choice small{display:block;font-size:14px;color:var(--muted)}
.actions{display:flex;gap:12px}
button{flex:1;min-height:44px;padding:8px 16px;font:inherit;font-weight:700;border-radius:2px;cursor:pointer;color:var(--fg);background:transparent;border:1px solid var(--line)}
button.primary{color:var(--accent-fg);background:var(--accent);border-color:var(--accent)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}`;
const STYLE_HASH = crypto.createHash("sha256").update(PAGE_STYLE).digest("base64");

/** `formTarget` is where the sign-in may redirect to: browsers apply form-action to the redirect as well. */
export function signInPageHeaders(formTarget?: string): Record<string, string> {
  let formAction = "'none'";
  if (formTarget) {
    const url = new URL(formTarget);
    // A CSP source cannot name an IPv6 address.
    formAction = `'self' ${url.hostname.startsWith("[") ? url.protocol : url.origin}`;
  }
  return {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": `default-src 'none'; style-src 'sha256-${STYLE_HASH}'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
  };
}

const page = (title: string, body: string) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>${PAGE_STYLE}</style></head><body><main><p class="brand">OpenSphere</p>${body}</main></body></html>`;

export const signInErrorPage = (message: string) => page("Cannot sign in", `<h1>Cannot sign in</h1><p>${escapeHtml(message)}</p>`);

export function signInPage(request: SignInRequest, entered: { username?: string; access?: SignInAccess; error?: string } = {}): string {
  const hidden = {
    response_type: "code",
    client_id: request.clientId,
    redirect_uri: request.redirectUri,
    state: request.state,
    code_challenge: request.codeChallenge,
    code_challenge_method: "S256",
  };
  const choice = (value: SignInAccess, label: string, detail: string) =>
    `<label class="choice"><input type="radio" name="access" value="${value}"${(entered.access ?? "view") === value ? " checked" : ""}><span>${label}<small>${detail}</small></span></label>`;
  return page(
    "Sign in to OpenSphere",
    `<h1>Connect ${escapeHtml(request.clientName)}</h1>
<p>Signing in sends you back to <strong>${escapeHtml(new URL(request.redirectUri).host)}</strong>. Continue only if you started this from there.</p>
${entered.error ? `<p class="error" role="alert">${escapeHtml(entered.error)}</p>` : ""}
<form method="post" action="/oauth2/authorize">
${Object.entries(hidden).map(([name, value]) => `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`).join("")}
<label>Username<input type="text" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" value="${escapeHtml(entered.username ?? "")}"></label>
<label>Password<input type="password" name="password" autocomplete="current-password"></label>
<label>Authenticator code, if you use one<input type="text" name="totp_code" inputmode="numeric" autocomplete="one-time-code"></label>
<fieldset><legend>What it may do</legend>
${choice("view", "Look only", "See VMs, hosts and tasks. It cannot change anything.")}
${choice("operate", "Look and change VMs", "Also start, stop, snapshot, create and delete VMs your account can manage.")}
</fieldset>
<div class="actions"><button class="primary" name="decision" value="allow">Sign in</button><button name="decision" value="deny">Cancel</button></div>
</form>`,
  );
}
