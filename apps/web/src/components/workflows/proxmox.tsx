import React, { useEffect, useState } from "react";
import { Database, RefreshCw, Server } from "lucide-react";
import type { WorkflowPanelProps } from "./types";

interface Endpoint {
  id: string;
  name: string;
  host_id: string | null;
  api_url: string;
  token_id: string;
  secret_ref: string;
  tls_fingerprint: string | null;
  default_node: string | null;
  status: "unknown" | "connected" | "error";
  last_error: string | null;
  last_seen_at: string | null;
}
interface PbsStore { storage: string; active: boolean; total_bytes: number | null; used_bytes: number | null; used_fraction: number | null }
interface Plan { valid: boolean; errors: string[]; warnings: string[] }

const EMPTY = { name: "", cluster_id: "", api_url: "https://", token_id: "", secret_ref: "env:", tls_fingerprint: "", default_node: "" };

function isEndpoint(v: unknown): v is Endpoint {
  const o = v as Record<string, unknown> | null;
  return Boolean(o && typeof o.id === "string" && typeof o.name === "string" && typeof o.api_url === "string");
}

function gib(n: number | null): string {
  return n === null ? "?" : `${(n / 1073741824).toFixed(n >= 100 * 1073741824 ? 0 : 1)} GiB`;
}

const statusBadge: Record<Endpoint["status"], string> = { connected: "badge ok", error: "badge err", unknown: "badge" };

/** Proxmox VE endpoints: enroll (API token from a secret_ref, optional TLS pin), list, sync, PBS status. */
export function ProxmoxWorkflow({ token, isAdmin, clusters, vms, onRefresh, notify }: WorkflowPanelProps) {
  const [items, setItems] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ ...EMPTY, cluster_id: String(clusters[0]?.id ?? "") });
  const [plan, setPlan] = useState<Plan | null>(null);
  const [pbs, setPbs] = useState<Record<string, PbsStore[] | string>>({});

  async function request(method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
    const res = await fetch(path, { method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(method !== "GET" ? { "Idempotency-Key": crypto.randomUUID() } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) throw new Error(String(json.detail || json.error || `HTTP ${res.status}`));
    return json;
  }

  async function load() {
    try {
      const out = await request("GET", "/api/v1/proxmox/endpoints");
      setItems(Array.isArray(out.items) ? out.items.filter(isEndpoint) : []);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, [token]);
  useEffect(() => {
    if (!form.cluster_id && clusters[0]?.id) setForm((f) => ({ ...f, cluster_id: String(clusters[0]!.id) }));
  }, [clusters]);

  function body() {
    return {
      name: form.name.trim(),
      cluster_id: form.cluster_id,
      api_url: form.api_url.trim(),
      token_id: form.token_id.trim(),
      secret_ref: form.secret_ref.trim(),
      ...(form.tls_fingerprint.trim() ? { tls_fingerprint: form.tls_fingerprint.trim() } : {}),
      ...(form.default_node.trim() ? { default_node: form.default_node.trim() } : {}),
    };
  }

  async function validate() {
    setBusy(true);
    try {
      const out = await request("POST", "/api/v1/proxmox/endpoints", { ...body(), dry_run: true });
      setPlan({ valid: out.valid === true, errors: Array.isArray(out.errors) ? out.errors.map(String) : [], warnings: Array.isArray(out.warnings) ? out.warnings.map(String) : [] });
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function enroll() {
    setBusy(true);
    try {
      const out = await request("POST", "/api/v1/proxmox/endpoints", body());
      const sync = (out.sync ?? {}) as Record<string, unknown>;
      notify(`Enrolled ${form.name}: Proxmox VE ${String(out.version ?? "")}, ${Number(sync.imported ?? 0)} guests imported`);
      setForm({ ...EMPTY, cluster_id: form.cluster_id });
      setPlan(null);
      await Promise.all([load(), onRefresh()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function sync(ep: Endpoint) {
    setBusy(true);
    try {
      await request("POST", `/api/v1/proxmox/endpoints/${encodeURIComponent(ep.id)}/sync`);
      notify(`Sync of ${ep.name} started`);
      await Promise.all([load(), onRefresh()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function storage(ep: Endpoint) {
    setBusy(true);
    try {
      const out = await request("GET", `/api/v1/proxmox/endpoints/${encodeURIComponent(ep.id)}/storage`);
      setPbs((p) => ({ ...p, [ep.id]: Array.isArray(out.datastores) ? (out.datastores as PbsStore[]) : [] }));
    } catch (err) {
      setPbs((p) => ({ ...p, [ep.id]: err instanceof Error ? err.message : String(err) }));
    } finally {
      setBusy(false);
      void load();
    }
  }

  const field = (key: keyof typeof EMPTY, label: string, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
      <span className="os-gen-muted" style={{ fontSize: 12 }}>{label}</span>
      <input className="input" value={form[key]} disabled={busy || !isAdmin} onChange={(e) => { setForm({ ...form, [key]: e.target.value }); setPlan(null); }} {...props} />
    </label>
  );
  const guestCount = (hostId: string | null) => (hostId ? vms.filter((v) => v.host_id === hostId).length : 0);

  return (
    <section className="card" aria-labelledby="wf-proxmox-h">
      <div className="row">
        <Server size={16} aria-hidden="true" />
        <strong id="wf-proxmox-h">Proxmox VE endpoints</strong>
        {items.length > 0 && <span className="badge">{items.length}</span>}
      </div>
      <p className="os-gen-muted" style={{ margin: "8px 0" }}>
        Connects over /api2/json with an API token. OpenSphere stores only where the secret lives (env:PVE_NAME on the server), never the secret.
      </p>
      {error && <p className="badge err" role="alert">{error}</p>}

      {loading ? <p className="os-gen-muted">Loading endpoints…</p> : items.length === 0 ? <p className="os-gen-muted">No Proxmox VE endpoints enrolled.</p> : (
        <div style={{ overflowX: "auto" }}>
          <table className="table">
            <thead><tr><th scope="col">Name</th><th scope="col">API</th><th scope="col">Status</th><th scope="col">Guests</th><th scope="col" aria-label="Actions" /></tr></thead>
            <tbody>
              {items.map((ep) => {
                const store = pbs[ep.id];
                return (
                  <tr key={ep.id}>
                    <td>
                      <div>{ep.name}</div>
                      <div className="os-gen-muted mono" style={{ fontSize: 12, overflowWrap: "anywhere" }}>{ep.token_id}</div>
                    </td>
                    <td style={{ minWidth: 0 }}>
                      <div className="mono" style={{ overflowWrap: "anywhere" }}>{ep.api_url}</div>
                      <div className="os-gen-muted" style={{ fontSize: 12 }}>{ep.tls_fingerprint ? "TLS pinned" : "System trust store"}{ep.default_node ? ` · node ${ep.default_node}` : ""}</div>
                    </td>
                    <td>
                      <span className={statusBadge[ep.status]}>{ep.status}</span>
                      {ep.last_error && <div className="os-gen-muted" style={{ fontSize: 12, overflowWrap: "anywhere" }}>{ep.last_error}</div>}
                      {ep.last_seen_at && <div className="os-gen-muted" style={{ fontSize: 12 }}>seen {new Date(ep.last_seen_at).toLocaleString()}</div>}
                    </td>
                    <td>{guestCount(ep.host_id)}</td>
                    <td>
                      <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                        <button className="btn" disabled={busy} onClick={() => void sync(ep)}><RefreshCw size={13} aria-hidden="true" /> Sync</button>
                        <button className="btn" disabled={busy} onClick={() => void storage(ep)}><Database size={13} aria-hidden="true" /> PBS</button>
                      </div>
                      {typeof store === "string" && <div className="badge err" style={{ marginTop: 4 }}>{store}</div>}
                      {Array.isArray(store) && (
                        <ul style={{ margin: "4px 0 0", paddingLeft: 16, fontSize: 12 }}>
                          {store.length === 0 ? <li>No PBS datastores</li> : store.map((s) => (
                            <li key={s.storage}>{s.storage}: {s.active ? `${gib(s.used_bytes)} of ${gib(s.total_bytes)}${s.used_fraction !== null ? ` (${Math.round(s.used_fraction * 100)}%)` : ""}` : "inactive"}</li>
                          ))}
                        </ul>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <form
        style={{ marginTop: 12, display: "grid", gap: 8, gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}
        aria-labelledby="wf-proxmox-enroll-h"
        onSubmit={(e) => { e.preventDefault(); void (plan?.valid ? enroll() : validate()); }}
      >
        <strong id="wf-proxmox-enroll-h" style={{ gridColumn: "1 / -1" }}>Enroll an endpoint</strong>
        {field("name", "Name", { placeholder: "lab-pve", required: true })}
        <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span className="os-gen-muted" style={{ fontSize: 12 }}>Cluster</span>
          <select className="select" value={form.cluster_id} disabled={busy || !isAdmin} onChange={(e) => { setForm({ ...form, cluster_id: e.target.value }); setPlan(null); }}>
            {clusters.map((c) => <option key={String(c.id)} value={String(c.id)}>{String(c.name ?? c.id)}</option>)}
          </select>
        </label>
        {field("api_url", "API URL", { placeholder: "https://pve.example:8006", required: true })}
        {field("token_id", "Token ID", { placeholder: "opensphere@pve!console", required: true, spellCheck: false })}
        {field("secret_ref", "Secret reference", { placeholder: "env:PVE_TOKEN_SECRET", required: true, spellCheck: false })}
        {field("tls_fingerprint", "TLS fingerprint (SHA-256, optional)", { placeholder: "AA:BB:…", spellCheck: false })}
        {field("default_node", "Default node (optional)", { placeholder: "pve1" })}
        <div className="row" style={{ gap: 8, alignSelf: "end", flexWrap: "wrap" }}>
          <button type="button" className="btn" disabled={busy || !isAdmin} title={isAdmin ? undefined : "Administrator role required"} onClick={() => void validate()}>Validate</button>
          <button type="submit" className="btn primary" disabled={busy || !isAdmin || !plan?.valid} title={plan?.valid ? undefined : "Validate first"}>{busy ? "Working…" : "Enroll"}</button>
        </div>
        {plan && (
          <div style={{ gridColumn: "1 / -1" }} role="status">
            {plan.valid ? <span className="badge ok">Ready to enroll</span> : <span className="badge err">Not valid</span>}
            {plan.errors.length > 0 && <ul>{plan.errors.map((e) => <li key={e}>{e}</li>)}</ul>}
            {plan.warnings.length > 0 && <ul className="os-gen-muted">{plan.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
          </div>
        )}
      </form>
    </section>
  );
}
