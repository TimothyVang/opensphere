import React, { useEffect, useState } from "react";
import { RefreshCw, Shield } from "lucide-react";
import type { WorkflowPanelProps } from "./types";

type Kind = "snapshot_sprawl" | "orphan_disk" | "cert_expiry";
type Severity = "info" | "warning" | "critical";
interface Remediation { action: string; label: string; destructive: boolean; reason?: string }
interface Finding {
  id: string;
  kind: Kind;
  object_ref: string;
  host_id: string | null;
  severity: Severity;
  detected_at: string;
  detail: Record<string, unknown>;
  remediation: Remediation;
}
interface LastScan { scanned_at: string; findings: number; resolved: number; errors: string[]; skipped: string[] }
interface Plan { finding: Finding; valid: boolean; errors: string[]; warnings: string[]; plan: Record<string, unknown> }

const GROUPS: Array<{ kind: Kind; title: string; empty: string }> = [
  { kind: "snapshot_sprawl", title: "Forgotten snapshots", empty: "No snapshots past the age limit." },
  { kind: "orphan_disk", title: "Orphaned disks", empty: "No unreferenced disk files." },
  { kind: "cert_expiry", title: "Expiring certificates", empty: "No certificates close to expiry." },
];

function isFinding(v: unknown): v is Finding {
  const o = v as Record<string, unknown> | null;
  return Boolean(o && typeof o.id === "string" && typeof o.kind === "string" && typeof o.object_ref === "string" && o.detail && o.remediation);
}

function bytes(n: unknown): string {
  const v = Number(n);
  if (!Number.isFinite(v) || n === null || n === undefined) return "size unknown";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return `${x >= 10 || i === 0 ? Math.round(x) : x.toFixed(1)} ${units[i]}`;
}

function summary(f: Finding): { title: string; meta: string } {
  const d = f.detail;
  if (f.kind === "snapshot_sprawl") {
    const age = Number(d.age_hours);
    const days = age >= 48 ? `${Math.floor(age / 24)} days` : `${Math.round(age)} h`;
    const delta = d.delta_bytes !== null && d.delta_bytes !== undefined ? `delta ${bytes(d.delta_bytes)}` : d.vm_state_bytes !== undefined ? `state ${bytes(d.vm_state_bytes)}, disk ${bytes(d.disk_file_bytes)}` : "delta size unknown";
    return { title: `${String(d.vm_name ?? "VM")} · ${String(d.snapshot_name ?? "snapshot")}`, meta: `${days} old · ${delta}` };
  }
  if (f.kind === "orphan_disk") {
    const files = Array.isArray(d.files) ? d.files.length : 1;
    return { title: String(d.path ?? f.object_ref), meta: `${bytes(d.size_bytes)} · ${files} file${files === 1 ? "" : "s"}${d.snapshot_chain ? " · snapshot chain" : ""}` };
  }
  const left = Number(d.days_left);
  const when = left < 0 ? `expired ${Math.abs(Math.round(left))} days ago` : `expires in ${Math.max(0, Math.round(left))} days`;
  const what = d.source === "esxi" ? `ESXi ${String(d.esxi_host_name ?? "host")}` : d.source === "vcenter_tls" ? "vCenter machine SSL (VECS)" : `OpenCA ${String(d.common_name ?? "")}`;
  return { title: what, meta: `${when}${d.not_after ? ` · ${String(d.not_after).slice(0, 10)}` : ""}` };
}

const severityBadge: Record<Severity, string> = { critical: "badge err", warning: "badge warn", info: "badge" };

/** Snapshot sprawl, orphaned disks and expiring certificates, with guarded cleanup. Owned by the hygiene feature. */
export function HygieneWorkflow({ token, isAdmin, hosts, onRefresh, notify }: WorkflowPanelProps) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [lastScan, setLastScan] = useState<LastScan | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [hostId, setHostId] = useState("");
  const [maxAge, setMaxAge] = useState("72");
  const [warnDays, setWarnDays] = useState("30");
  const [plan, setPlan] = useState<Plan | null>(null);

  async function request(method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
    const res = await fetch(path, { method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(method !== "GET" ? { "Idempotency-Key": crypto.randomUUID() } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok && !(json.dry_run === true)) throw new Error(String(json.detail || json.error || `HTTP ${res.status}`));
    return json;
  }

  async function load() {
    try {
      const out = await request("GET", "/api/v1/hygiene/findings?limit=500");
      setFindings(Array.isArray(out.items) ? out.items.filter(isFinding) : []);
      setLastScan((out.last_scan as LastScan | null) ?? null);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, [token]);

  async function scan() {
    const hours = Number(maxAge);
    const days = Number(warnDays);
    if (!Number.isInteger(hours) || hours < 1 || hours > 8760 || !Number.isInteger(days) || days < 1 || days > 365) {
      setError("Snapshot age must be 1-8760 hours and certificate window 1-365 days.");
      return;
    }
    setBusy(true);
    setScanning(true);
    try {
      const out = await request("POST", "/api/v1/hygiene/scan", { snapshot_max_age_hours: hours, cert_warn_days: days, ...(hostId ? { host_id: hostId } : {}) });
      const n = Array.isArray(out.findings) ? out.findings.length : 0;
      const errs = Array.isArray(out.errors) ? out.errors.length : 0;
      notify(`Hygiene scan: ${n} open finding${n === 1 ? "" : "s"}, ${Number(out.resolved ?? 0)} resolved${errs ? `, ${errs} error${errs === 1 ? "" : "s"}` : ""}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
      setBusy(false);
    }
  }

  async function prepare(f: Finding) {
    setBusy(true);
    try {
      const out = await request("POST", `/api/v1/hygiene/findings/${encodeURIComponent(f.id)}/remediate`, { dry_run: true });
      setPlan({ finding: f, valid: out.valid === true, errors: Array.isArray(out.errors) ? out.errors.map(String) : [], warnings: Array.isArray(out.warnings) ? out.warnings.map(String) : [], plan: (out.plan as Record<string, unknown>) ?? {} });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!plan?.valid) return;
    setBusy(true);
    try {
      await request("POST", `/api/v1/hygiene/findings/${encodeURIComponent(plan.finding.id)}/remediate`, { confirm_token: plan.plan.confirm_token });
      notify(`${plan.finding.remediation.label}: done`);
      setPlan(null);
      await Promise.all([load(), onRefresh()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setPlan(null);
    } finally {
      setBusy(false);
    }
  }

  const hostName = (id: string | null) => (id ? String(hosts.find((h) => h.id === id)?.name ?? id) : "OpenCA");
  const critical = findings.filter((f) => f.severity === "critical").length;

  return (
    <section className="card" aria-labelledby="wf-hygiene-h">
      <div className="between" style={{ flexWrap: "wrap", gap: 8 }}>
        <div className="row">
          <Shield size={16} aria-hidden="true" />
          <strong id="wf-hygiene-h">Day-2 hygiene</strong>
          {findings.length > 0 && <span className={critical ? "badge err" : "badge warn"}>{findings.length} open{critical ? ` · ${critical} critical` : ""}</span>}
        </div>
        <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
          <label className="row" style={{ gap: 4 }}>Host
            <select className="select" value={hostId} disabled={busy} onChange={(e) => setHostId(e.target.value)}>
              <option value="">All hosts + OpenCA</option>
              {hosts.map((h) => <option key={String(h.id)} value={String(h.id)}>{String(h.name ?? h.id)}</option>)}
            </select>
          </label>
          <label className="row" style={{ gap: 4 }}>Snapshots older than
            <input className="input" style={{ width: 72 }} inputMode="numeric" aria-label="Snapshot age limit in hours" value={maxAge} disabled={busy} onChange={(e) => setMaxAge(e.target.value)} /> h
          </label>
          <label className="row" style={{ gap: 4 }}>Certs within
            <input className="input" style={{ width: 60 }} inputMode="numeric" aria-label="Certificate warning window in days" value={warnDays} disabled={busy} onChange={(e) => setWarnDays(e.target.value)} /> days
          </label>
          <button className="btn primary" disabled={busy} onClick={() => void scan()}><RefreshCw size={13} aria-hidden="true" /> {scanning ? "Scanning…" : busy ? "Working…" : "Scan now"}</button>
        </div>
      </div>

      <p className="os-gen-muted" style={{ margin: "8px 0" }} role="status">
        {scanning
          ? "Scanning every host, datastore and certificate. Crawling vCenter datastores for orphaned disks can take a minute or two; the findings below stay as they were until it ends."
          : lastScan ? `Last scan ${new Date(lastScan.scanned_at).toLocaleString()}: ${lastScan.findings} open, ${lastScan.resolved} resolved.` : "Scans also run every 6 hours on the server."}
      </p>
      {lastScan && lastScan.errors.length > 0 && (
        <details style={{ marginBottom: 8 }}><summary className="badge err">{lastScan.errors.length} source{lastScan.errors.length === 1 ? "" : "s"} failed</summary><ul>{lastScan.errors.map((e) => <li key={e} className="mono">{e}</li>)}</ul></details>
      )}
      {lastScan && lastScan.skipped.length > 0 && (
        <details style={{ marginBottom: 8 }}><summary className="os-gen-muted">{lastScan.skipped.length} source{lastScan.skipped.length === 1 ? "" : "s"} not scanned</summary><ul>{lastScan.skipped.map((e) => <li key={e}>{e}</li>)}</ul></details>
      )}
      {error && <p className="badge err" role="alert">{error}</p>}

      {plan && (
        <div className="card" role="dialog" aria-modal="false" aria-labelledby="wf-hygiene-plan-h" style={{ margin: "8px 0", borderColor: "var(--status-err)" }}>
          <strong id="wf-hygiene-plan-h">{plan.finding.remediation.label}: {summary(plan.finding).title}</strong>
          {plan.errors.length > 0 && <ul>{plan.errors.map((e) => <li key={e} className="badge err">{e}</li>)}</ul>}
          {plan.warnings.length > 0 && <ul>{plan.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
          {Array.isArray(plan.plan.files) && plan.plan.files.length > 0 && (
            <ul className="mono" style={{ fontSize: 12 }}>{(plan.plan.files as unknown[]).map((f) => <li key={String(f)}>{String(f)}</li>)}</ul>
          )}
          {typeof plan.plan.method === "string" && <p>{plan.plan.method}</p>}
          <div className="row" style={{ gap: 8 }}>
            <button className={plan.finding.remediation.destructive ? "btn danger" : "btn primary"} disabled={busy || !plan.valid} onClick={() => void confirm()}>Confirm</button>
            <button className="btn" disabled={busy} onClick={() => setPlan(null)}>Cancel</button>
          </div>
        </div>
      )}

      {loading ? <p className="os-gen-muted">Loading findings…</p> : GROUPS.map((g) => {
        const items = findings.filter((f) => f.kind === g.kind);
        return (
          <div key={g.kind} style={{ marginTop: 12 }}>
            <div className="row"><strong>{g.title}</strong><span className="badge">{items.length}</span>{items.length === 0 && <span className="os-gen-muted">{g.empty}</span>}</div>
            {items.length > 0 && (
              <div style={{ overflowX: "auto" }}>
                <table className="table">
                  <thead><tr><th scope="col">Severity</th><th scope="col">Object</th><th scope="col">Host</th><th scope="col" aria-label="Action" /></tr></thead>
                  <tbody>
                    {items.map((f) => {
                      const s = summary(f);
                      const manual = f.remediation.action === "manual";
                      return (
                        <tr key={f.id}>
                          <td><span className={severityBadge[f.severity]}>{f.severity}</span></td>
                          <td style={{ minWidth: 0, overflowWrap: "anywhere" }}><div className={f.kind === "orphan_disk" ? "mono" : undefined}>{s.title}</div><div className="os-gen-muted" style={{ fontSize: 12 }}>{s.meta}</div></td>
                          <td>{hostName(f.host_id)}</td>
                          <td>
                            {manual
                              ? <span className="os-gen-muted" title={f.remediation.reason}>Manual</span>
                              : <button className={f.remediation.destructive ? "btn danger" : "btn"} disabled={busy || !isAdmin} title={isAdmin ? undefined : "Administrator role required"} onClick={() => void prepare(f)}>{f.remediation.label}</button>}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
}
