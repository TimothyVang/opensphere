/**
 * Built-in RFC 8555 ACME v2 Auto-Renewal Client + OpenCA PKI REST/MCP Module + Zero-Downtime TLS Hot-Reload Hook (SPEC-16).
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { PkiService } from "./pki.js";
import { decryptAtRest, encryptAtRest } from "./rbac.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
} from "../virtualization/parity-context.js";

export interface AcmeDirectory {
  newNonce: string;
  newAccount: string;
  newOrder: string;
  revokeCert?: string;
}

export type AcmeFetch = (url: string, init?: RequestInit) => Promise<Response>;

const http01Challenges = new Map<string, string>();
type TlsReloaderFn = (material: { key: string; cert: string; ca?: string }) => { reloaded: boolean; serial?: string; persisted?: boolean };
let tlsReloader: TlsReloaderFn | null = null;

export function registerTlsReloader(fn: TlsReloaderFn | null, onlyIfCurrent?: TlsReloaderFn): void {
  if (onlyIfCurrent && tlsReloader !== onlyIfCurrent) return;
  tlsReloader = fn;
}

export function getHttp01ChallengeResponse(token: string): string | null {
  return http01Challenges.get(token) ?? null;
}

function b64u(buf: Buffer | string): string {
  return Buffer.from(buf).toString("base64url");
}

function jwkThumbprint(pubJwk: Record<string, unknown>): string {
  const canonical = JSON.stringify({ crv: pubJwk.crv, kty: pubJwk.kty, x: pubJwk.x, y: pubJwk.y });
  return crypto.createHash("sha256").update(canonical).digest("base64url");
}

/** RFC 8555 ACME v2 client supporting Let's Encrypt, Step-CA, Pebble, and internal ACME directories over ES256 JWS. */
export class AcmeClient {
  private readonly privateKey: crypto.KeyObject;
  private readonly publicJwk: Record<string, unknown>;
  private accountUrl: string | null = null;
  private directory: AcmeDirectory | null = null;

  constructor(
    private readonly directoryUrl: string,
    private readonly fetchFn: AcmeFetch = (u, i) => fetch(u, i),
    existingPem?: string,
    accountUrl?: string | null,
  ) {
    if (existingPem) {
      this.privateKey = crypto.createPrivateKey(existingPem);
    } else {
      const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      this.privateKey = pair.privateKey;
    }
    this.publicJwk = crypto.createPublicKey(this.privateKey).export({ format: "jwk" }) as Record<string, unknown>;
    this.accountUrl = accountUrl ?? null;
  }

  exportAccountKeyPem(): string {
    return this.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  }

  keyAuthorization(token: string): string {
    return `${token}.${jwkThumbprint(this.publicJwk)}`;
  }

  async discover(): Promise<AcmeDirectory> {
    if (this.directory) return this.directory;
    const res = await this.fetchFn(this.directoryUrl);
    if (!res.ok) throw new Error(`ACME directory fetch failed: HTTP ${res.status}`);
    this.directory = (await res.json()) as AcmeDirectory;
    return this.directory;
  }

  private async fetchNonce(): Promise<string> {
    const dir = await this.discover();
    const res = await this.fetchFn(dir.newNonce, { method: "HEAD" });
    const nonce = res.headers.get("replay-nonce");
    if (!nonce) throw new Error("ACME server did not return Replay-Nonce");
    return nonce;
  }

  private async signedPost<T = Record<string, unknown>>(url: string, payload: unknown): Promise<{ data: T; headers: Headers }> {
    const nonce = await this.fetchNonce();
    const protectedObj: Record<string, unknown> = { alg: "ES256", nonce, url };
    if (this.accountUrl) protectedObj.kid = this.accountUrl;
    else protectedObj.jwk = this.publicJwk;
    const prot = b64u(JSON.stringify(protectedObj));
    const pay = payload === "" ? "" : b64u(JSON.stringify(payload));
    const sig = crypto.sign("sha256", Buffer.from(`${prot}.${pay}`), { key: this.privateKey, dsaEncoding: "ieee-p1363" });
    const body = JSON.stringify({ protected: prot, payload: pay, signature: b64u(sig) });
    const res = await this.fetchFn(url, { method: "POST", headers: { "Content-Type": "application/jose+json" }, body });
    if (!res.ok) throw new Error(`ACME POST ${url} failed: HTTP ${res.status}`);
    const text = await res.text();
    let data: T;
    try { data = JSON.parse(text) as T; } catch { data = text as unknown as T; }
    return { data, headers: res.headers };
  }

  async ensureAccount(email: string): Promise<string> {
    if (this.accountUrl) return this.accountUrl;
    const dir = await this.discover();
    const { headers } = await this.signedPost(dir.newAccount, { termsOfServiceAgreed: true, contact: [`mailto:${email}`] });
    const loc = headers.get("location");
    if (!loc) throw new Error("ACME newAccount did not return Location header");
    this.accountUrl = loc;
    return loc;
  }

  /** Complete an ACME HTTP-01 or DNS-01 order end-to-end (with RFC 8555 authz & finalize polling) and return the issued certificate PEM chain. */
  async orderCertificate(opts: {
    email: string;
    domains: string[];
    csrDerBase64Url: string;
    challengeType: "http-01" | "dns-01";
    onDnsChallenge?: (domain: string, txtValue: string) => Promise<void>;
    pollIntervalMs?: number;
    maxPolls?: number;
  }): Promise<{ cert_pem: string; order_status: string; domains: string[] }> {
    const dir = await this.discover();
    await this.ensureAccount(opts.email);
    const { data: order, headers: orderHeaders } = await this.signedPost<{ authorizations?: string[]; finalize?: string; certificate?: string; status?: string }>(dir.newOrder, {
      identifiers: opts.domains.map((d) => ({ type: "dns", value: d })),
    });
    const orderUrl = orderHeaders.get("location");
    const maxPolls = Math.max(1, opts.maxPolls ?? 30);
    const pollDelay = (headers?: Headers): number => {
      if (opts.pollIntervalMs !== undefined) return Math.max(1, opts.pollIntervalMs);
      const ra = headers?.get("retry-after");
      const secs = ra ? Number(ra) : NaN;
      return Number.isFinite(secs) && secs > 0 ? Math.min(secs * 1000, 10_000) : 500;
    };
    const tokensSet: string[] = [];
    try {
      for (const authzUrl of order.authorizations ?? []) {
        const { data: authz } = await this.signedPost<{ status?: string; identifier?: { value?: string }; challenges?: Array<{ type: string; url: string; token: string }> }>(authzUrl, "");
        if (authz.status === "valid") continue;
        const ch = (authz.challenges ?? []).find((c) => c.type === opts.challengeType);
        if (!ch) throw new Error(`ACME authorization missing ${opts.challengeType} challenge`);
        const keyAuth = this.keyAuthorization(ch.token);
        if (opts.challengeType === "http-01") {
          http01Challenges.set(ch.token, keyAuth);
          tokensSet.push(ch.token);
        } else if (opts.onDnsChallenge) {
          const txt = crypto.createHash("sha256").update(keyAuth).digest("base64url");
          await opts.onDnsChallenge(authz.identifier?.value ?? opts.domains[0]!, txt);
        }
        const { data: chResp, headers: chHeaders } = await this.signedPost<{ status?: string; error?: unknown }>(ch.url, {});
        if (chResp.status === "invalid") {
          throw new Error(`ACME challenge failed: ${JSON.stringify(chResp.error ?? chResp)}`);
        }
        // RFC 8555 §7.5.1: poll authorization URL until status transitions to "valid"
        if (chResp.status !== "valid") {
          let authStatus = chResp.status ?? "pending";
          let lastHeaders: Headers | undefined = chHeaders;
          for (let attempt = 0; attempt < maxPolls && authStatus !== "valid"; attempt++) {
            await new Promise((r) => setTimeout(r, pollDelay(lastHeaders)));
            const polled = await this.signedPost<{ status?: string; error?: unknown }>(authzUrl, "");
            lastHeaders = polled.headers;
            authStatus = polled.data.status ?? "pending";
            if (authStatus === "invalid" || authStatus === "revoked" || authStatus === "expired" || authStatus === "deactivated") {
              throw new Error(`ACME authorization ${authzUrl} became ${authStatus}: ${JSON.stringify(polled.data.error ?? polled.data)}`);
            }
          }
          if (authStatus !== "valid") {
            throw new Error(`ACME authorization ${authzUrl} timed out in status '${authStatus}'`);
          }
        }
      }
      if (!order.finalize) throw new Error("ACME order missing finalize URL");
      const finInit = await this.signedPost<{ status?: string; certificate?: string; error?: unknown }>(order.finalize, { csr: opts.csrDerBase64Url });
      let fin = finInit.data;
      let finHeaders: Headers | undefined = finInit.headers;
      const pollOrderUrl = finInit.headers.get("location") || orderUrl || order.finalize;
      // RFC 8555 §7.4: poll order URL until status is "valid" and certificate URL is populated
      for (let attempt = 0; attempt < maxPolls && (fin.status !== "valid" || !fin.certificate); attempt++) {
        if (fin.status === "invalid") {
          throw new Error(`ACME order finalize failed: ${JSON.stringify(fin.error ?? fin)}`);
        }
        await new Promise((r) => setTimeout(r, pollDelay(finHeaders)));
        const polled = await this.signedPost<{ status?: string; certificate?: string; error?: unknown }>(pollOrderUrl, "");
        fin = polled.data;
        finHeaders = polled.headers;
      }
      if (fin.status === "invalid") {
        throw new Error(`ACME order finalize failed: ${JSON.stringify(fin.error ?? fin)}`);
      }
      if (!fin.certificate) throw new Error(`ACME finalize did not return certificate URL (status=${fin.status ?? "unknown"})`);
      const { data: certPem } = await this.signedPost<string>(fin.certificate, "");
      return { cert_pem: String(certPem), order_status: fin.status ?? "valid", domains: opts.domains };
    } finally {
      for (const t of tokensSet) http01Challenges.delete(t);
    }
  }
}

export function getAcmeConfig(db: DatabaseSync) {
  const row = db.prepare("SELECT id, directory_url, email, challenge_type, dns_provider, account_url, auto_renew_days, enabled, updated_at FROM acme_config WHERE id = 'default'").get() as Record<string, unknown> | undefined;
  return row ?? null;
}

export function saveAcmeConfig(db: DatabaseSync, input: { directory_url: string; email: string; challenge_type: "http-01" | "dns-01"; dns_provider?: string; auto_renew_days?: number; enabled?: boolean; account_key_pem?: string; account_url?: string }) {
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO acme_config (id, directory_url, email, challenge_type, dns_provider, account_key_enc, account_url, auto_renew_days, enabled, updated_at)
     VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET directory_url = excluded.directory_url, email = excluded.email, challenge_type = excluded.challenge_type, dns_provider = excluded.dns_provider, account_key_enc = COALESCE(excluded.account_key_enc, acme_config.account_key_enc), account_url = COALESCE(excluded.account_url, acme_config.account_url), auto_renew_days = excluded.auto_renew_days, enabled = excluded.enabled, updated_at = excluded.updated_at`,
  ).run(
    input.directory_url.trim(),
    input.email.trim(),
    input.challenge_type,
    input.dns_provider ?? null,
    input.account_key_pem ? encryptAtRest(input.account_key_pem) : null,
    input.account_url ?? null,
    input.auto_renew_days ?? 30,
    input.enabled === false ? 0 : 1,
    now,
  );
  return getAcmeConfig(db);
}

const PKI_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_pki_manage",
    title: "Manage OpenCA PKI, CSR signing, CRL/OCSP, ACME & TLS hot-reload",
    description: "List certificates, sign CSRs with selectable cert_type, issue leaf certs with one-time private keys, revoke certs, fetch RFC 5280 PEM CRL or OCSP status, configure ACME v2, and hot-reload server TLS context without restart.",
    minRole: "Administrator",
    mutating: true,
    tags: ["pki", "security", "certificates", "acme"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["list", "sign_csr", "issue", "revoke", "crl_pem", "trust_bundle", "ocsp_check", "acme_get", "acme_configure", "hot_reload_tls"] },
        id: SAFE_ID_PROP,
        csr_pem: { type: "string", maxLength: 32768 },
        common_name: { type: "string", maxLength: 253 },
        cert_type: { type: "string", enum: ["host_mtls", "service_tls", "oidc_signing", "root_ca"] },
        sans: { type: "array", items: { type: "string" } },
        validity_days: { type: "integer", minimum: 1, maximum: 3650 },
        serial_or_fingerprint: { type: "string", maxLength: 128 },
        directory_url: { type: "string", maxLength: 512 },
        email: { type: "string", maxLength: 256 },
        challenge_type: { type: "string", enum: ["http-01", "dns-01"] },
        auto_renew_days: { type: "integer", minimum: 1, maximum: 90 },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const pkiEnterpriseMcpModule: ParityMcpModule = {
  tools: PKI_TOOLS,
  planDryRun(_tool, args): DryRunEnvelope {
    return { valid: true, errors: [], warnings: [], plan: { action: args.action } };
  },
  async execute(_tool, args, ctx, principal) {
    const pki = new PkiService(ctx.db);
    const action = String(args.action);
    if (action === "list") return { items: pki.listCertificates() };
    if (action === "sign_csr") {
      return pki.signCsr(String(args.csr_pem ?? ""), {
        common_name: args.common_name as string | undefined,
        cert_type: (args.cert_type as "host_mtls" | "service_tls" | "oidc_signing" | undefined) ?? "host_mtls",
        sans: Array.isArray(args.sans) ? args.sans.map(String) : undefined,
        validity_days: args.validity_days as number | undefined,
      }, principal.username);
    }
    if (action === "issue") {
      return pki.issue(
        String(args.common_name ?? "opensphere.local"),
        (args.cert_type as "host_mtls" | "service_tls" | "oidc_signing" | "root_ca") ?? "service_tls",
        Array.isArray(args.sans) ? args.sans.map(String) : [String(args.common_name ?? "opensphere.local")],
        Number(args.validity_days ?? 365),
      );
    }
    if (action === "revoke") return { revoked: pki.revoke(String(args.id ?? "")) };
    if (action === "crl_pem") return { crl_pem: pki.getCrlPem() };
    if (action === "trust_bundle") return { ca_bundle_pem: pki.getTrustBundlePem() };
    if (action === "ocsp_check") return pki.checkOcsp(String(args.serial_or_fingerprint ?? ""));
    if (action === "acme_get") return { config: getAcmeConfig(ctx.db) };
    if (action === "acme_configure") {
      return saveAcmeConfig(ctx.db, {
        directory_url: String(args.directory_url ?? ""),
        email: String(args.email ?? ""),
        challenge_type: (args.challenge_type as "http-01" | "dns-01") ?? "http-01",
        auto_renew_days: args.auto_renew_days as number | undefined,
      });
    }
    if (action === "hot_reload_tls") {
      const issued = pki.issue(String(args.common_name ?? "opensphere.local"), "service_tls", Array.isArray(args.sans) ? args.sans.map(String) : ["localhost", "127.0.0.1"], Number(args.validity_days ?? 365));
      const reloaded = tlsReloader && issued.private_key_pem ? tlsReloader({ key: issued.private_key_pem, cert: issued.pem_cert, ca: pki.getTrustBundlePem() }) : { reloaded: false };
      return { certificate_id: issued.id, serial_hex: issued.serial_hex, fingerprint_sha256: issued.fingerprint_sha256, ...reloaded };
    }
    throw new Error(`Unsupported PKI action: ${action}`);
  },
};

export const pkiEnterpriseRestHandler: ParityRestHandler = async (ctx, http) => {
  const p = http.pathname;
  const m = http.method;
  const acmeCh = /^\/\.well-known\/acme-challenge\/([A-Za-z0-9_-]{8,128})$/.exec(p);
  if (acmeCh && m === "GET") {
    const val = getHttp01ChallengeResponse(acmeCh[1]!);
    if (!val) {
      http.res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      http.res.end("Challenge not found");
      return true;
    }
    http.res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Length": String(Buffer.byteLength(val, "utf-8")),
      "Cache-Control": "no-store",
    });
    http.res.end(val);
    return true;
  }
  const isPki = p === "/api/v1/pki/csr" || p === "/api/v1/pki/crl.pem" || p === "/api/v1/pki/crl.der" || p === "/api/v1/pki/ocsp" || p === "/api/v1/pki/trust-bundle.pem" || p === "/api/v1/pki/acme" || p === "/api/v1/pki/tls/reload";
  if (!isPki) return false;
  const pki = new PkiService(ctx.db);
  const acceptHeader = String(http.req.headers.accept ?? "");
  const wantsJson = /\bapplication\/json\b/i.test(acceptHeader);
  if (p === "/api/v1/pki/crl.pem" && m === "GET") {
    const pem = pki.getCrlPem();
    if (wantsJson) {
      http.sendJson(200, { crl_pem: pem });
    } else {
      http.res.writeHead(200, {
        "Content-Type": "application/x-pem-file",
        "Content-Length": String(Buffer.byteLength(pem, "utf-8")),
        "Cache-Control": "no-store",
      });
      http.res.end(pem);
    }
    return true;
  }
  if (p === "/api/v1/pki/crl.der" && m === "GET") {
    const der = pki.getCrlDer();
    if (wantsJson) {
      http.sendJson(200, { crl_der_base64: der.toString("base64") });
    } else {
      http.res.writeHead(200, {
        "Content-Type": "application/pkix-crl",
        "Content-Length": String(der.length),
        "Cache-Control": "no-store",
      });
      http.res.end(der);
    }
    return true;
  }
  if (p === "/api/v1/pki/trust-bundle.pem" && m === "GET") { http.sendJson(200, { ca_bundle_pem: pki.getTrustBundlePem() }); return true; }
  if (p === "/api/v1/pki/ocsp" && m === "GET") {
    const serial = http.url.searchParams.get("serial") ?? http.url.searchParams.get("serial_hex") ?? http.url.searchParams.get("serial_or_fingerprint") ?? "";
    http.sendJson(200, pki.checkOcsp(serial));
    return true;
  }
  if (p === "/api/v1/pki/ocsp" && m === "POST") {
    const body = await http.readJsonBody();
    http.sendJson(200, pki.checkOcsp(String(body.serial_or_fingerprint ?? body.serial_hex ?? "")));
    return true;
  }
  const principal = http.requireAuth(m === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  if (p === "/api/v1/pki/csr" && m === "POST") {
    const b = await http.readJsonBody();
    const signed = pki.signCsr(String(b.csr_pem ?? ""), {
      common_name: b.common_name as string | undefined,
      cert_type: (b.cert_type as "host_mtls" | "service_tls" | "oidc_signing" | undefined) ?? "host_mtls",
      sans: Array.isArray(b.sans) ? b.sans.map(String) : undefined,
      validity_days: typeof b.validity_days === "number" ? b.validity_days : undefined,
    }, principal.username);
    ctx.sso.recordAudit(principal.username, "pki.sign_csr", signed.id, "success", { cert_type: signed.cert_type, serial_hex: signed.serial_hex }, http.clientIp);
    http.sendJson(201, signed);
    return true;
  }
  if (p === "/api/v1/pki/acme" && m === "GET") { http.sendJson(200, { config: getAcmeConfig(ctx.db) }); return true; }
  if (p === "/api/v1/pki/acme" && (m === "PUT" || m === "POST")) {
    const b = await http.readJsonBody();
    http.sendJson(200, { config: saveAcmeConfig(ctx.db, b as Parameters<typeof saveAcmeConfig>[1]) });
    return true;
  }
  if (p === "/api/v1/pki/tls/reload" && m === "POST") {
    const b = await http.readJsonBody();
    const hasExplicit = typeof b.cert_pem === "string" || typeof b.key_pem === "string";
    if (hasExplicit) {
      const certPem = typeof b.cert_pem === "string" && b.cert_pem.trim() ? `${b.cert_pem.trim()}\n` : "";
      const keyPem = typeof b.key_pem === "string" && b.key_pem.trim() ? `${b.key_pem.trim()}\n` : "";
      const caPem = typeof b.ca_pem === "string" && b.ca_pem.trim() ? `${b.ca_pem.trim()}\n` : pki.getTrustBundlePem();
      if (!certPem || !keyPem) {
        http.sendProblem(400, "Invalid TLS material", "Both cert_pem and key_pem are required when supplying explicit TLS material.");
        return true;
      }
      const x509 = new crypto.X509Certificate(certPem);
      const reloaded = tlsReloader ? tlsReloader({ key: keyPem, cert: certPem, ca: caPem }) : { reloaded: false };
      ctx.sso.recordAudit(principal.username, "pki.tls.hot_reload", x509.serialNumber, "success", { serial_hex: x509.serialNumber, explicit: true, reloaded: reloaded.reloaded, persisted: reloaded.persisted ?? false }, http.clientIp);
      http.sendJson(200, { serial_hex: x509.serialNumber, explicit: true, ...reloaded });
      return true;
    }
    const issued = pki.issue(String(b.common_name ?? "opensphere.local"), "service_tls", Array.isArray(b.sans) ? b.sans.map(String) : ["localhost", "127.0.0.1"], Number(b.validity_days ?? 365));
    const reloaded = tlsReloader && issued.private_key_pem ? tlsReloader({ key: issued.private_key_pem, cert: issued.pem_cert, ca: pki.getTrustBundlePem() }) : { reloaded: false };
    ctx.sso.recordAudit(principal.username, "pki.tls.hot_reload", issued.id, "success", { serial_hex: issued.serial_hex, reloaded: reloaded.reloaded, persisted: reloaded.persisted ?? false }, http.clientIp);
    http.sendJson(200, { certificate_id: issued.id, serial_hex: issued.serial_hex, ...reloaded });
    return true;
  }
  return false;
};

export function loadDecryptedAcmeKey(db: DatabaseSync): string | null {
  const row = db.prepare("SELECT account_key_enc FROM acme_config WHERE id = 'default'").get() as { account_key_enc?: string | null } | undefined;
  return decryptAtRest(row?.account_key_enc);
}
