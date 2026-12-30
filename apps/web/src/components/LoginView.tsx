import React, { useEffect, useState } from "react";
import { KeyRound, Lock } from "lucide-react";
import { DesktopClusterPill, DesktopWindowCaption, useDesktopState } from "../desktop/DesktopShellControls";
import { isNativeDesktop, sendWindowAction } from "../desktop/desktopBridge";

interface LoginViewProps {
  onAuthenticated: (token: string, user: Record<string, unknown>) => void;
}

export function LoginView({ onAuthenticated }: LoginViewProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaPrompt, setMfaPrompt] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<Array<{ id: string; name: string; provider_type: string }>>([]);
  const [desktopState, setDesktopState] = useDesktopState();

  // Outside-account sign-in: list enabled providers, and finish a sign-in that just came back from one.
  useEffect(() => {
    fetch("/api/v1/auth/providers")
      .then((r) => (r.ok ? r.json() : { items: [] }))
      .then((d) => setProviders(Array.isArray(d.items) ? d.items : []))
      .catch(() => setProviders([]));
    const params = new URLSearchParams(window.location.search);
    const code = params.get("fedlogin");
    const failed = params.get("fedlogin_error");
    if (code || failed) window.history.replaceState(null, "", window.location.pathname);
    if (failed) setError(failed);
    if (code) {
      setBusy(true);
      fetch("/api/v1/auth/federation/handoff", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) })
        .then(async (r) => {
          const data = await r.json();
          if (!r.ok) throw new Error(data.detail || "Sign-in failed");
          onAuthenticated(data.access_token, data.user);
        })
        .catch((err) => setError(err instanceof Error ? err.message : "Sign-in failed"))
        .finally(() => setBusy(false));
    }
    // Once per page load: the parent passes a new onAuthenticated on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const providerLabel = (t: string, name: string) => (t === "google" ? "Google" : t === "microsoft" ? "Microsoft" : t === "github" ? "GitHub" : name);

  async function submitLocal(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, totp_code: totpCode || undefined }),
      });
      const data = await res.json();
      if (!res.ok) {
        if (data.code === "mfa_required") {
          setMfaPrompt(true);
          setError("Enter the 6-digit TOTP code from your authenticator.");
        } else {
          setError(data.detail || "Sign-in failed.");
        }
        return;
      }
      onAuthenticated(data.access_token, data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error");
    } finally {
      setBusy(false);
    }
  }

  async function submitOidcPkce() {
    setBusy(true);
    setError(null);
    try {
      // Real RFC 7636 PKCE S256 Authorization Code flow against OpenSphere's built-in OIDC server
      const bytes = new Uint8Array(32);
      crypto.getRandomValues(bytes);
      const verifier = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      const challenge = btoa(String.fromCharCode(...new Uint8Array(digest))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const redirectUri = `${window.location.origin}/callback`;

      const authRes = await fetch("/oauth2/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: "opensphere-web",
          redirect_uri: redirectUri,
          scope: "openid profile email groups opensphere:admin",
          code_challenge: challenge,
          code_challenge_method: "S256",
          username,
          password,
          totp_code: totpCode || undefined,
        }),
      });
      const authData = await authRes.json();
      if (!authRes.ok) {
        if (authData.code === "mfa_required") setMfaPrompt(true);
        setError(authData.detail || "OIDC authorize failed");
        return;
      }

      const tokRes = await fetch("/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          grant_type: "authorization_code",
          client_id: "opensphere-web",
          redirect_uri: redirectUri,
          code: authData.code,
          code_verifier: verifier,
        }),
      });
      const tokData = await tokRes.json();
      if (!tokRes.ok) {
        setError(tokData.detail || "OIDC token exchange failed");
        return;
      }
      onAuthenticated(tokData.access_token, tokData.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "OIDC error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      {isNativeDesktop() && (
        <header
          className="os-login-topbar"
          onMouseDown={(e) => {
            if (e.button === 0 && e.target === e.currentTarget) void sendWindowAction("startDrag");
          }}
          onDoubleClick={(e) => {
            if (e.target === e.currentTarget) void sendWindowAction("toggleMaximize");
          }}
        >
          <div className="row" style={{ gap: 10 }}>
            <span className="mono" style={{ fontSize: 12, fontWeight: 600, letterSpacing: "0.06em" }}>OPENSPHERE</span>
            <DesktopClusterPill
              state={desktopState}
              onStateChange={setDesktopState}
              onClusterSwitched={(saved) => {
                if (saved) onAuthenticated(saved.access_token, saved.user);
                else window.location.reload();
              }}
            />
          </div>
          <DesktopWindowCaption state={desktopState} onStateChange={setDesktopState} />
        </header>
      )}
      <form className="login-card" onSubmit={submitLocal}>
        <div className="row">
          <div className="brand-mark" aria-hidden="true">
            <svg aria-hidden="true" width="24" height="24" viewBox="0 0 48 48">
              <rect width="48" height="48" rx="3" fill="#0e1419" stroke="#22303c" strokeWidth="1.5" />
              <path fill="var(--brand-accent)" d="M10.63 17.2A15 15 0 0 1 37.37 17.2ZM9.44 20.4H23.3L20.5 27.6H9.44A15 15 0 0 1 9.44 20.4ZM26.9 20.4H38.56A15 15 0 0 1 38.56 27.6H24.1ZM37.37 30.8A15 15 0 0 1 10.63 30.8Z" />
            </svg>
          </div>
          <div>
            <h1 className="os-page-h1" style={{ fontSize: 19 }}>Sign in to OpenSphere</h1>
            <div className="mono" style={{ color: "var(--fg-muted)", fontSize: 11, letterSpacing: "0.06em", textTransform: "uppercase" }}>Multi-Hypervisor Fabric · OIDC 1.0 · PKCE S256 · TOTP MFA</div>
          </div>
        </div>

        <div className="field">
          <label htmlFor="os-user">Username or email</label>
          <input id="os-user" className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
        </div>

        <div className="field">
          <label htmlFor="os-pass">Password</label>
          <input id="os-pass" className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </div>

        {mfaPrompt && (
          <div className="field">
            <label htmlFor="os-totp">Authenticator 6-digit TOTP</label>
            <input id="os-totp" className="input mono" placeholder="000000" value={totpCode} onChange={(e) => setTotpCode(e.target.value)} maxLength={6} />
          </div>
        )}

        {error && <div className="badge err" style={{ borderRadius: 6, padding: "8px 10px" }}>{error}</div>}

        <div className="row" style={{ marginTop: 4 }}>
          <button type="submit" className="btn primary" disabled={busy} style={{ flex: 1, justifyContent: "center" }}>
            <Lock size={14} /> {busy ? "Signing in…" : "Sign in"}
          </button>
          <button type="button" className="btn" disabled={busy} onClick={submitOidcPkce} title="Run full RFC 7636 OIDC Authorization Code + PKCE S256 flow">
            <KeyRound size={14} /> OIDC PKCE
          </button>
        </div>

        {providers.length > 0 && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 6 }}>
            <div style={{ textAlign: "center", fontSize: 12, color: "var(--fg-muted)" }}>or</div>
            {providers.map((p) => (
              <a
                key={p.id}
                className="btn"
                style={{ justifyContent: "center" }}
                href={`/oauth2/federation/${encodeURIComponent(p.id)}/start?redirect=1`}
                aria-disabled={busy}
              >
                Continue with {providerLabel(p.provider_type, p.name)}
              </a>
            ))}
          </div>
        )}
      </form>
    </div>
  );
}
