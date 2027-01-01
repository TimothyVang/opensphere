import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Download,
  ExternalLink,
  Fingerprint,
  Key,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import { AddSignInProvider } from "./AddSignInProvider";
import { VcenterRbacPanel } from "./VcenterRbacPanel";
import { LinkedModePanel } from "./LinkedModePanel";

interface SsoSecurityViewProps {
  token: string;
  currentRole: string;
  hosts?: Array<Record<string, unknown>>;
}

interface CertVerifyStatus {
  valid: boolean;
  verified_by_ca: boolean;
  revoked: boolean;
  is_ca: boolean;
  reason?: string;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function spkiDerToPem(der: ArrayBuffer): string {
  const bytes = new Uint8Array(der);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = btoa(bin);
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
}

export function SsoSecurityView({ token, currentRole, hosts = [] }: SsoSecurityViewProps) {
  const [discovery, setDiscovery] = useState<Record<string, unknown> | null>(null);
  const [jwks, setJwks] = useState<Array<Record<string, unknown>>>([]);
  const [users, setUsers] = useState<Array<Record<string, unknown>>>([]);
  const [idps, setIdps] = useState<Array<Record<string, unknown>>>([]);
  const [certs, setCerts] = useState<Array<Record<string, unknown>>>([]);
  const [certVerifications, setCertVerifications] = useState<Record<string, CertVerifyStatus>>({});
  const [crl, setCrl] = useState<{ revoked_count: number; root_ca_fingerprint_sha256: string } | null>(null);
  const [tokens, setTokens] = useState<Array<Record<string, unknown>>>([]);
  const [passkeys, setPasskeys] = useState<Array<Record<string, unknown>>>([]);
  const [audit, setAudit] = useState<{ chain: { valid: boolean; checked: number }; items: Array<Record<string, unknown>> } | null>(null);
  const [mfaEnroll, setMfaEnroll] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mintedToken, setMintedToken] = useState<string | null>(null);
  const [newCertCn, setNewCertCn] = useState("esx-node-04.lab.local");
  const [passkeyLabel, setPasskeyLabel] = useState("Browser ECDSA P-256 Passkey");
  const [sessionPasskey, setSessionPasskey] = useState<{ credentialId: string; privateKey: CryptoKey; signCount: number } | null>(null);
  const [webauthnStatus, setWebauthnStatus] = useState<string | null>(null);
  const [fedPreview, setFedPreview] = useState<{ idpName: string; authorizeUrl: string; state: string } | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const authHeaders = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

  async function loadAll() {
    const [d, j, u, i, c, crlRes, t, pk, a] = await Promise.all([
      fetch("/.well-known/openid-configuration").then((r) => r.json()),
      fetch("/.well-known/jwks.json").then((r) => r.json()),
      fetch("/api/v1/sso/users", { headers: authHeaders }).then((r) => r.json()),
      fetch("/api/v1/sso/idps", { headers: authHeaders }).then((r) => r.json()),
      fetch("/api/v1/pki/certificates", { headers: authHeaders }).then((r) => r.json()),
      fetch("/api/v1/pki/crl").then((r) => r.json()),
      fetch("/api/v1/sso/tokens", { headers: authHeaders }).then((r) => r.json()),
      fetch("/api/v1/auth/webauthn/credentials", { headers: authHeaders }).then((r) => r.json()),
      fetch("/api/v1/audit", { headers: authHeaders }).then((r) => r.json()),
    ]);
    setDiscovery(d);
    setJwks(j.keys || []);
    setUsers(u.items || []);
    setIdps(i.items || []);
    const certItems = (c.items || []) as Array<Record<string, unknown>>;
    setCerts(certItems);
    setCrl(crlRes);
    setTokens(t.items || []);
    setPasskeys(pk.items || []);
    setAudit(a);

    // Programmatically verify each certificate against OpenCA Root CA (Node crypto.X509Certificate.verify)
    const verifyEntries = await Promise.all(
      certItems
        .filter((item) => typeof (item.pem_cert ?? item.cert_pem) === "string" && Boolean(item.pem_cert ?? item.cert_pem))
        .map(async (item) => {
          const vRes = await fetch("/api/v1/pki/verify", {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({ pem: item.pem_cert ?? item.cert_pem }),
          }).then((r) => r.json());
          return [String(item.id), vRes as CertVerifyStatus] as const;
        }),
    );
    setCertVerifications(Object.fromEntries(verifyEntries));
  }

  useEffect(() => {
    loadAll().finally(() => setLoaded(true));
  }, [token]);

  async function startMfa() {
    const r = await fetch("/api/v1/auth/mfa/enroll", { method: "POST", headers: authHeaders }).then((x) => x.json());
    setMfaEnroll(r);
  }

  async function confirmMfa() {
    const res = await fetch("/api/v1/auth/mfa/confirm", { method: "POST", headers: authHeaders, body: JSON.stringify({ code: mfaCode }) });
    const d = await res.json();
    setMsg(res.ok ? "TOTP MFA enabled for your account." : d.detail || "Invalid code");
    if (res.ok) {
      setMfaEnroll(null);
      setMfaCode("");
      loadAll();
    }
  }

  async function mintPat() {
    const res = await fetch("/api/v1/sso/tokens", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ name: `api-key-${new Date().toISOString().slice(11, 19)}` }),
    });
    const d = await res.json();
    if (res.ok) {
      setMintedToken(d.token);
      loadAll();
    }
  }

  async function rotateRs256Keys() {
    const res = await fetch("/api/v1/sso/keys/rotate", { method: "POST", headers: authHeaders, body: "{}" });
    const d = await res.json();
    if (res.ok) {
      setMsg(`Rotated OIDC RS256 keypair -> active kid ${d.active_kid} (${d.jwks?.keys?.length ?? 0} keys in JWKS).`);
      loadAll();
    } else {
      setMsg(d.detail || "Key rotation failed");
    }
  }

  async function downloadRootCaPem() {
    const pem = await fetch("/api/v1/pki/ca.pem").then((r) => r.text());
    const blob = new Blob([pem], { type: "application/x-pem-file" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "opensphere-root-ca.pem";
    a.click();
    setMsg("Downloaded OpenCA Root CA PEM (opensphere-root-ca.pem)");
  }

  async function downloadChainPem(certId: string, cn: string) {
    const res = await fetch(`/api/v1/pki/certificates/${encodeURIComponent(certId)}/chain.pem`, { headers: authHeaders });
    if (!res.ok) return;
    const pem = await res.text();
    const blob = new Blob([pem], { type: "application/x-pem-file" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${cn}-chain.pem`;
    a.click();
    setMsg(`Downloaded leaf + Root CA chain for ${cn}`);
  }

  async function revokeCert(certId: string, cn: string) {
    const res = await fetch(`/api/v1/pki/certificates/${encodeURIComponent(certId)}/revoke`, {
      method: "POST",
      headers: authHeaders,
      body: "{}",
    });
    if (res.ok) {
      setMsg(`Revoked certificate ${cn} and updated OpenCA CRL`);
      loadAll();
    }
  }

  async function issueCert() {
    const res = await fetch("/api/v1/pki/certificates", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ common_name: newCertCn, cert_type: "host_mtls", sans: [newCertCn] }),
    });
    if (res.ok) {
      setMsg(`Issued Root-CA signed X.509v3 mTLS certificate for ${newCertCn}`);
      loadAll();
    }
  }

  async function registerBrowserPasskey() {
    try {
      const chRes = await fetch("/api/v1/auth/webauthn/challenge", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ type: "registration" }),
      });
      const ch = await chRes.json();
      if (!chRes.ok) throw new Error(ch.detail || "Failed to create registration challenge");

      const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
      const publicKeyPem = spkiDerToPem(spki);
      const credId = `cred_${bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)))}`;

      const regRes = await fetch("/api/v1/auth/webauthn/register", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          label: passkeyLabel.trim() || "ECDSA P-256 Passkey",
          credential_id: credId,
          public_key_spki: publicKeyPem,
          challenge: ch.challenge,
          sign_count: 0,
        }),
      });
      const regData = await regRes.json();
      if (!regRes.ok) throw new Error(regData.detail || "Passkey registration failed");

      setSessionPasskey({ credentialId: credId, privateKey: kp.privateKey, signCount: 0 });
      setWebauthnStatus(`Registered ECDSA P-256 passkey (${credId.slice(0, 14)}…). Ready for cryptographic assertion test.`);
      loadAll();
    } catch (err) {
      setWebauthnStatus(`Passkey error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function verifyPasskeyAssertion() {
    if (!sessionPasskey) {
      setWebauthnStatus("Enroll a browser ECDSA P-256 passkey first to sign a live assertion.");
      return;
    }
    try {
      const chRes = await fetch("/api/v1/auth/webauthn/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "authentication" }),
      });
      const ch = await chRes.json();
      if (!chRes.ok) throw new Error(ch.detail || "Challenge failed");

      const nextCount = sessionPasskey.signCount + 1;
      const clientDataObj = { type: "webauthn.get", challenge: ch.challenge, origin: window.location.origin };
      const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
      const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ch.rp?.id || window.location.hostname)));
      const authData = new Uint8Array(37);
      authData.set(rpIdHash, 0);
      authData[32] = 0x05; // UP + UV
      new DataView(authData.buffer).setUint32(33, nextCount, false);

      const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
      const signedPayload = new Uint8Array(authData.length + clientDataHash.length);
      signedPayload.set(authData, 0);
      signedPayload.set(clientDataHash, authData.length);

      // WebCrypto ECDSA produces IEEE P1363 (r||s); convert to ASN.1 DER for WebAuthn verification
      const rawSig = new Uint8Array(
        await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, sessionPasskey.privateKey, signedPayload),
      );
      const encodeDerInt = (buf: Uint8Array): Uint8Array => {
        let i = 0;
        while (i < buf.length - 1 && buf[i] === 0) i++;
        const trimmed = buf.subarray(i);
        const pad = trimmed[0] >= 0x80 ? new Uint8Array([0, ...trimmed]) : trimmed;
        return new Uint8Array([0x02, pad.length, ...pad]);
      };
      const rDer = encodeDerInt(rawSig.subarray(0, 32));
      const sDer = encodeDerInt(rawSig.subarray(32, 64));
      const derSig = new Uint8Array([0x30, rDer.length + sDer.length, ...rDer, ...sDer]);

      const verifyRes = await fetch("/api/v1/auth/webauthn/authenticate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: ch.challenge,
          credentialId: sessionPasskey.credentialId,
          authenticatorDataB64Url: bytesToBase64Url(authData),
          clientDataJsonB64Url: bytesToBase64Url(clientDataBytes),
          signatureB64Url: bytesToBase64Url(derSig),
          expectedOrigin: window.location.origin,
          expectedRpId: ch.rp?.id || window.location.hostname,
        }),
      });
      const verified = await verifyRes.json();
      if (!verifyRes.ok) throw new Error(verified.detail || "Assertion rejected");

      setSessionPasskey({ ...sessionPasskey, signCount: nextCount });
      setWebauthnStatus(`Verified WebAuthn ECDSA P-256 assertion! sign_count=${verified.sign_count}, issued OIDC JWT for ${verified.user?.username}.`);
      loadAll();
    } catch (err) {
      setWebauthnStatus(`Assertion error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function toggleIdp(idp: Record<string, unknown>) {
    await fetch("/api/v1/sso/idps", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ ...idp, enabled: !idp.enabled }),
    });
    loadAll();
  }

  async function startFederation(idp: Record<string, unknown>) {
    const id = String(idp.id);
    const res = await fetch(`/oauth2/federation/${encodeURIComponent(id)}/start`);
    const data = await res.json();
    if (!res.ok) {
      setMsg(`Federation start (${String(idp.name)}): ${data.detail || "Unable to reach remote OIDC discovery endpoint"}`);
      return;
    }
    setFedPreview({ idpName: String(idp.name), authorizeUrl: data.authorizeUrl, state: data.state });
  }

  const [issuerCopied, setIssuerCopied] = useState<boolean | null>(null);
  const copyIssuer = async (issuer: string) => {
    try {
      // Browsers leave out the clipboard API on plain HTTP addresses other than localhost, so this can throw.
      await navigator.clipboard.writeText(issuer);
      setIssuerCopied(true);
    } catch {
      setIssuerCopied(false);
    }
  };

  const verifiedCount = Object.values(certVerifications).filter((v) => v.valid).length;

  if (!loaded) return <div className="card os-gen-muted os-view-loading" role="status">Loading view…</div>;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {msg && <div className="badge ok" style={{ borderRadius: 6, padding: "8px 12px" }}>{msg}</div>}

      <div className="kpi-grid">
        <div className="card kpi-wide">
          <div className="section-label" style={{ padding: 0 }}>OIDC Issuer &amp; RS256 Keys</div>
          <div className="row" style={{ marginTop: 6 }}>
            <span className="mono" style={{ flex: "1 1 100%", minWidth: 0, fontSize: 12.5, overflowWrap: "anywhere" }}>{String(discovery?.issuer || "…")}</span>
            {typeof discovery?.issuer === "string" && (
              <button type="button" className="btn" onClick={() => void copyIssuer(String(discovery.issuer))}>Copy issuer</button>
            )}
            <span role="status" style={{ fontSize: 12, color: issuerCopied === false ? "var(--status-err)" : "var(--status-ok)" }}>
              {issuerCopied === null ? "" : issuerCopied ? "Copied" : "Copy blocked by the browser. Select the URL and copy it by hand."}
            </span>
          </div>
          <div className="between" style={{ marginTop: 8 }}>
            <span className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>
              Active kid: {String(jwks[0]?.kid || "…").slice(0, 14)} ({jwks.length} JWKS)
            </span>
            {currentRole === "Administrator" && (
              <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={rotateRs256Keys}>
                <RefreshCw size={12} /> Rotate RS256 Key
              </button>
            )}
          </div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>OpenCA X.509v3 Trust</div>
          <div className="row" style={{ marginTop: 6 }}>
            <span className="badge ok" data-testid="openca-verified-badge">
              <CheckCircle2 size={13} /> {verifiedCount} / {certs.length} CA-Verified
            </span>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>CRL: {crl?.revoked_count ?? 0} revoked</span>
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={downloadRootCaPem}>
              <Download size={12} /> Root CA PEM
            </button>
          </div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>Audit Hash Chain</div>
          <div className="row" style={{ marginTop: 6 }}>
            <span className={`badge ${audit?.chain.valid ? "ok" : "err"}`}>
              <ShieldCheck size={13} /> {audit?.chain.valid ? "Verified Intact" : "Chain Broken"}
            </span>
            <span className="mono" style={{ fontSize: 12 }}>{audit?.chain.checked ?? 0} events</span>
          </div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>MFA &amp; API Tokens</div>
          <div className="row" style={{ marginTop: 8 }}>
            <button className="btn" style={{ padding: "5px 9px", fontSize: 12 }} onClick={startMfa}><Lock size={12} /> TOTP MFA</button>
            <button className="btn primary" style={{ padding: "5px 9px", fontSize: 12 }} onClick={mintPat}><Key size={12} /> Mint PAT</button>
          </div>
        </div>
      </div>

      {mfaEnroll && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <strong>Complete TOTP MFA Enrollment (RFC 6238)</strong>
          <div className="mono" style={{ fontSize: 12, color: "var(--fg-secondary)", wordBreak: "break-all" }}>
            Secret: {mfaEnroll.secret}<br />
            URI: {mfaEnroll.otpauth_uri}
          </div>
          <div className="row">
            <input aria-label="6-digit code" className="input mono" placeholder="6-digit code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} maxLength={6} />
            <button className="btn primary" onClick={confirmMfa}>Verify &amp; Enable</button>
          </div>
        </div>
      )}

      {mintedToken && (
        <div className="card">
          <div style={{ fontSize: 12, color: "var(--fg-secondary)", marginBottom: 6 }}>New Personal API Token (shown once):</div>
          <code className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{mintedToken}</code>
        </div>
      )}

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div className="between">
          <div className="row">
            <Fingerprint size={16} />
            <strong>WebAuthn FIDO2 Passkeys (ECDSA P-256 / RS256 + Monotonic Sign-Count)</strong>
          </div>
          <span className="badge neutral">{passkeys.length} enrolled</span>
        </div>
        <div className="row">
          <input aria-label="Passkey label"
            className="input"
            value={passkeyLabel}
            onChange={(e) => setPasskeyLabel(e.target.value)}
            placeholder="Passkey label"
            style={{ flex: "1 1 230px", maxWidth: 420 }}
          />
          <button className="btn primary" onClick={registerBrowserPasskey}>
            <Plus size={13} /> Add passkey
          </button>
          <button className="btn" onClick={verifyPasskeyAssertion} disabled={!sessionPasskey}>
            <ShieldCheck size={13} /> Test passkey
          </button>
        </div>
        {webauthnStatus && (
          <div className="badge ok" style={{ borderRadius: 6, padding: "6px 10px" }}>{webauthnStatus}</div>
        )}
        {passkeys.length > 0 && (
          <table className="table">
            <thead><tr><th>Label</th><th>Credential ID</th><th>Sign Count</th><th>Created</th></tr></thead>
            <tbody>
              {passkeys.map((pk) => (
                <tr key={String(pk.id)}>
                  <td><strong>{String(pk.label)}</strong></td>
                  <td className="mono" style={{ fontSize: 11.5 }}>{String(pk.credential_id)}</td>
                  <td className="mono">{String(pk.sign_count)}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{String(pk.created_at).slice(0, 19).replace("T", " ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 10 }}>
          <div className="row"><Users size={15} /> <strong>Users &amp; RBAC Directory</strong></div>
          <span className="badge neutral">{users.length} accounts · Your role: {currentRole}</span>
        </div>
        <table className="table">
          <thead><tr><th>Username</th><th>Email</th><th>Role</th><th>MFA</th><th>Source</th></tr></thead>
          <tbody>
            {users.map((u) => (
              <tr key={String(u.id)}>
                <td className="mono">{String(u.username)}</td>
                <td>{String(u.email)}</td>
                <td><span className="badge neutral">{String(u.role)}</span></td>
                <td><span className={`badge ${u.totp_enabled ? "ok" : "warn"}`}>{u.totp_enabled ? "TOTP Enabled" : "Password Only"}</span></td>
                <td className="mono">{String(u.idp_source)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div className="between">
          <div className="row"><Shield size={15} /> <strong>External Enterprise OIDC Federation</strong></div>
          <span className="badge neutral">Google · Microsoft · GitHub · Okta · Keycloak</span>
        </div>
        <table className="table">
          <thead><tr><th>Provider</th><th>Issuer URL</th><th>Who may sign in</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            {idps.length === 0 && (
              <tr><td colSpan={5} style={{ color: "var(--fg-muted)" }}>No outside sign-in providers yet. Everyone signs in with a local account.</td></tr>
            )}
            {idps.map((i) => (
              <tr key={String(i.id)}>
                <td><strong>{String(i.name)}</strong></td>
                <td className="mono" style={{ fontSize: 12 }}>{String(i.issuer_url)}</td>
                <td className="mono" style={{ fontSize: 11.5 }}>{i.allowed_identities ? String(i.allowed_identities) : ["google", "microsoft", "github"].includes(String(i.provider_type)) ? "nobody (add entries)" : `role claim: ${String(i.role_claim)}`}</td>
                <td><span className={`badge ${i.enabled ? "ok" : "neutral"}`}>{i.enabled ? "Enabled" : "Disabled"}</span></td>
                <td className="row">
                  {Boolean(i.enabled) && (
                    <button className="btn" onClick={() => startFederation(i)} title="Start outbound OIDC authorization flow">
                      <ExternalLink size={12} /> Start OIDC Login
                    </button>
                  )}
                  {currentRole === "Administrator" && (
                    <button className="btn" onClick={() => toggleIdp(i)}>{i.enabled ? "Disable" : "Enable"}</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {currentRole === "Administrator" && <AddSignInProvider headers={authHeaders as Record<string, string>} onSaved={loadAll} />}
        {fedPreview && (
          <div style={{ background: "var(--bg-canvas)", padding: 10, borderRadius: 6, fontSize: 12 }}>
            <div className="between">
              <strong>{fedPreview.idpName} Authorization URL ready</strong>
              <a className="btn primary" href={fedPreview.authorizeUrl} target="_blank" rel="noreferrer">
                <ExternalLink size={12} /> Open IdP Redirect
              </a>
            </div>
            <div className="mono" style={{ marginTop: 6, wordBreak: "break-all", color: "var(--fg-muted)" }}>
              {fedPreview.authorizeUrl}
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 10 }}>
          <div className="row">
            <strong>OpenCA Internal X.509v3 PKI (replaces VMCA / VECS)</strong>
            <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={downloadRootCaPem}>
              <Download size={12} /> ca.pem
            </button>
          </div>
          {currentRole === "Administrator" && (
            <div className="row">
              <input aria-label="Host certificate common name" className="input mono" value={newCertCn} onChange={(e) => setNewCertCn(e.target.value)} />
              <button className="btn primary" onClick={issueCert}><Plus size={13} /> Issue Host Cert</button>
            </div>
          )}
        </div>
        <table className="table">
          <thead><tr><th>Common Name</th><th>Type</th><th>CA Chain Verify</th><th>SHA-256 Fingerprint</th><th>Expires</th><th>Actions</th></tr></thead>
          <tbody>
            {certs.map((c) => {
              const id = String(c.id);
              const v = certVerifications[id];
              const isRoot = c.cert_type === "root_ca";
              return (
                <tr key={id}>
                  <td className="mono">{String(c.common_name)}</td>
                  <td><span className="badge neutral">{String(c.cert_type)}</span></td>
                  <td>
                    {v ? (
                      <span className={`badge ${v.valid ? "ok" : "err"}`}>
                        {v.valid ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />}
                        {v.valid ? (v.is_ca ? "Root CA Valid" : "CA-Signed Valid") : v.revoked ? "Revoked" : v.reason || "Invalid"}
                      </span>
                    ) : (
                      <span className="badge neutral">Checking…</span>
                    )}
                  </td>
                  <td className="mono" style={{ fontSize: 11 }}>{String(c.fingerprint_sha256).slice(0, 28)}…</td>
                  <td className="mono" style={{ fontSize: 12 }}>{String(c.not_after).slice(0, 10)}</td>
                  <td className="row">
                    <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={() => downloadChainPem(id, String(c.common_name))}>
                      <Download size={11} /> Chain
                    </button>
                    {currentRole === "Administrator" && !isRoot && !v?.revoked && (
                      <button className="btn danger" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={() => revokeCert(id, String(c.common_name))}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 10 }}>
          <strong>Cryptographic Audit Trail (Latest {audit?.items.length ?? 0})</strong>
          <span className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>Active API tokens: {tokens.length}</span>
        </div>
        <table className="table">
          <thead><tr><th>Timestamp</th><th>Actor</th><th>IP</th><th>Action</th><th>Resource</th><th>Outcome</th><th>Hash</th></tr></thead>
          <tbody>
            {(audit?.items || []).slice(0, 20).map((ev) => (
              <tr key={String(ev.id)}>
                <td className="mono" style={{ fontSize: 11.5 }}>{String(ev.timestamp).slice(11, 19)}Z</td>
                <td className="mono">{String(ev.actor)}</td>
                <td className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{String(ev.ip || "127.0.0.1")}</td>
                <td className="mono">{String(ev.action)}</td>
                <td className="mono">{String(ev.resource)}</td>
                <td><span className={`badge ${ev.outcome === "success" ? "ok" : "err"}`}>{String(ev.outcome)}</span></td>
                <td className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>{String(ev.event_hash).slice(0, 14)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <VcenterRbacPanel token={token} hosts={hosts} currentRole={currentRole} />
      <LinkedModePanel token={token} currentRole={currentRole} />
    </div>
  );
}
