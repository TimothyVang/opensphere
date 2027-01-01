import { Plus } from "lucide-react";
import { useState } from "react";

const TYPES = [
  { value: "google", label: "Google", help: "Google Cloud console → APIs & Services → Credentials → OAuth client (Web application)." },
  { value: "microsoft", label: "Microsoft", help: "Entra ID → App registrations → New registration (Web platform). Use your tenant id or domain." },
  { value: "github", label: "GitHub", help: "GitHub → Settings → Developer settings → OAuth Apps → New OAuth App." },
  { value: "oidc", label: "Other OIDC (Okta, Keycloak, …)", help: "Any OpenID Connect provider with a discovery document." },
];

/** Admin form: add Google / Microsoft / GitHub / OIDC sign-in for the console, with a deny-by-default allowlist. */
export function AddSignInProvider(props: { headers: Record<string, string>; onSaved: () => void }) {
  const [type, setType] = useState("google");
  const [id, setId] = useState("google");
  const [name, setName] = useState("Google");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [tenant, setTenant] = useState("");
  const [issuer, setIssuer] = useState("");
  const [allowed, setAllowed] = useState("");
  const [defaultRole, setDefaultRole] = useState("ReadOnly");
  const [msg, setMsg] = useState<string | null>(null);
  const meta = TYPES.find((t) => t.value === type)!;
  const callback = `${window.location.origin}/oauth2/federation/${encodeURIComponent(id || type)}/callback`;

  const pick = (t: string) => {
    setType(t);
    setId(t);
    setName(TYPES.find((x) => x.value === t)!.label.replace(/ \(.*/, ""));
  };

  async function save() {
    setMsg(null);
    const res = await fetch("/api/v1/sso/idps", {
      method: "POST",
      headers: props.headers,
      body: JSON.stringify({
        id: id.trim(),
        name: name.trim(),
        provider_type: type,
        client_id: clientId.trim(),
        ...(clientSecret ? { client_secret: clientSecret } : {}),
        ...(type === "microsoft" ? { tenant: tenant.trim() } : {}),
        ...(type === "oidc" ? { issuer_url: issuer.trim() } : { issuer_url: "" }),
        allowed_identities: allowed.trim(),
        default_role: defaultRole,
        enabled: true,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return setMsg(`Error: ${data.detail || res.statusText}`);
    setClientSecret("");
    setMsg(`Saved. Users on the allowed list can now use “Continue with ${name}” on the sign-in page.`);
    props.onSaved();
  }

  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10, background: "var(--bg-canvas)" }}>
      <strong>Add sign-in provider</strong>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        {TYPES.map((t) => (
          <button key={t.value} className={`btn ${type === t.value ? "primary" : ""}`} onClick={() => pick(t.value)}>
            {t.label}
          </button>
        ))}
      </div>
      <div style={{ fontSize: 12, color: "var(--fg-muted)" }}>{meta.help}</div>
      <div className="field">
        <label htmlFor="add-sign-in-provider-redirect-callback-url-to-register-with-the-provider">Redirect / callback URL to register with the provider</label>
        <input id="add-sign-in-provider-redirect-callback-url-to-register-with-the-provider" className="input mono" readOnly value={callback} onFocus={(e) => e.currentTarget.select()} />
      </div>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <div className="field" style={{ flex: 1, minWidth: 140 }}>
          <label htmlFor="add-sign-in-provider-id">ID (in the callback URL)</label>
          <input id="add-sign-in-provider-id" className="input mono" value={id} onChange={(e) => setId(e.target.value.replace(/[^A-Za-z0-9_-]/g, ""))} />
        </div>
        <div className="field" style={{ flex: 1, minWidth: 140 }}>
          <label htmlFor="add-sign-in-provider-button-name">Button name</label>
          <input id="add-sign-in-provider-button-name" className="input" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
      </div>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <div className="field" style={{ flex: 1, minWidth: 200 }}>
          <label htmlFor="add-sign-in-provider-client-id">Client ID</label>
          <input id="add-sign-in-provider-client-id" className="input mono" value={clientId} onChange={(e) => setClientId(e.target.value)} />
        </div>
        <div className="field" style={{ flex: 1, minWidth: 200 }}>
          <label htmlFor="add-sign-in-provider-client-secret">Client secret</label>
          <input id="add-sign-in-provider-client-secret" className="input mono" type="password" autoComplete="off" value={clientSecret} onChange={(e) => setClientSecret(e.target.value)} />
        </div>
      </div>
      {type === "microsoft" && (
        <div className="field">
          <label htmlFor="add-sign-in-provider-tenant-id-or-domain">Tenant id or domain (single tenant)</label>
          <input id="add-sign-in-provider-tenant-id-or-domain" className="input mono" placeholder="contoso.onmicrosoft.com" value={tenant} onChange={(e) => setTenant(e.target.value)} />
        </div>
      )}
      {type === "oidc" && (
        <div className="field">
          <label htmlFor="add-sign-in-provider-issuer-url">Issuer URL</label>
          <input id="add-sign-in-provider-issuer-url" className="input mono" placeholder="https://idp.example.com/realms/main" value={issuer} onChange={(e) => setIssuer(e.target.value)} />
        </div>
      )}
      <div className="field">
        <label htmlFor="add-sign-in-provider-who-may-sign-in">Who may sign in (one per line or comma separated; optional “=Role”)</label>
        <textarea id="add-sign-in-provider-who-may-sign-in"
          className="input mono"
          rows={3}
          placeholder={"you@example.com=Administrator\n@yourcompany.com=Operator\ngithub:yourlogin=Administrator"}
          value={allowed}
          onChange={(e) => setAllowed(e.target.value)}
        />
        <div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
          Empty means nobody can sign in with Google, Microsoft or GitHub. Entries: a verified email, @domain, github:login, or * (anyone).
        </div>
      </div>
      <div className="row" style={{ gap: 8, alignItems: "flex-end" }}>
        <div className="field">
          <label htmlFor="add-sign-in-provider-role-when-an-entry-names-none">Role when an entry names none</label>
          <select id="add-sign-in-provider-role-when-an-entry-names-none" className="input" value={defaultRole} onChange={(e) => setDefaultRole(e.target.value)}>
            {["ReadOnly", "ConsoleOnly", "Operator", "Administrator"].map((r) => <option key={r}>{r}</option>)}
          </select>
        </div>
        <button className="btn primary" disabled={!id || !clientId || (type === "microsoft" && !tenant) || (type === "oidc" && !issuer)} onClick={save}>
          <Plus size={13} /> Save provider
        </button>
      </div>
      {msg && <div className={`badge ${msg.startsWith("Error") ? "err" : "ok"}`} style={{ borderRadius: 6, padding: "8px 10px" }}>{msg}</div>}
    </div>
  );
}
