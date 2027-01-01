import React, { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowRightLeft, Eye, Play, RefreshCw, RotateCcw, Square } from "lucide-react";
import type { WorkflowPanelProps } from "./types";
import { freeSpaceText } from "../../format";

type Json = Record<string, unknown>;
type Mode = "host" | "datastore";

interface Step {
  seq: number;
  vm_id: string;
  vm_name?: string;
  from_ref: string;
  to_ref: string | null;
  to_name?: string | null;
  method: string;
  status: string;
  reason?: string | null;
  error?: string | null;
  includes?: string[];
}

interface PlanEnvelope {
  valid: boolean;
  errors: string[];
  warnings: string[];
  plan: Json & { steps?: Step[]; host_loads?: Json[]; capacity?: Json };
}

interface PlanView extends Json {
  id: string;
  source_kind: Mode;
  source_id: string;
  source_name: string | null;
  status: string;
  error: string | null;
  steps: Step[];
  counts: Record<string, number>;
  progress_pct: number;
  active: boolean;
  resumable: boolean;
  created_at: string;
}

const STATUS_BADGE: Record<string, string> = {
  done: "ok",
  completed: "ok",
  running: "warn",
  pending: "neutral",
  planned: "neutral",
  skipped: "neutral",
  failed: "err",
  cancelled: "warn",
};

function isPlanEnvelope(v: Json): v is Json & PlanEnvelope {
  return typeof v.valid === "boolean" && Array.isArray(v.errors) && Array.isArray(v.warnings) && typeof v.plan === "object" && v.plan !== null;
}

function badge(status: string) {
  return <span className={`badge ${STATUS_BADGE[status] ?? "neutral"}`}>{status}</span>;
}

/** Evacuate a host or drain a datastore: plan preview, throttle, per-VM live progress. Owned by the evacuation feature. */
export function EvacuationWorkflow({ token, isAdmin, hosts, datastores, vms, onRefresh, notify }: WorkflowPanelProps) {
  const [mode, setMode] = useState<Mode>("host");
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [concurrency, setConcurrency] = useState("2");
  const [bandwidth, setBandwidth] = useState("");
  const [includeOff, setIncludeOff] = useState(false);
  const [preview, setPreview] = useState<PlanEnvelope | null>(null);
  const [current, setCurrent] = useState<PlanView | null>(null);
  const [recent, setRecent] = useState<PlanView[]>([]);
  const [drs, setDrs] = useState<Json | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const request = useCallback(
    async (method: string, path: string, body?: unknown): Promise<Json> => {
      const res = await fetch(path, {
        method,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(method !== "GET" ? { "Idempotency-Key": crypto.randomUUID() } : {}) },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const json = (await res.json().catch(() => ({}))) as Json;
      if (!res.ok) throw new Error(String(json.detail || json.error || `HTTP ${res.status}`));
      return json;
    },
    [token],
  );

  const sources = mode === "host" ? hosts : datastores;
  const sourceRow = sources.find((s) => String(s.id) === source);
  const targets = useMemo(() => {
    if (mode === "datastore") return datastores.filter((d) => String(d.id) !== source);
    return hosts.filter((h) => String(h.id) !== source && (!sourceRow || h.driver === sourceRow.driver) && Number(h.maintenance_mode) !== 1);
  }, [mode, hosts, datastores, source, sourceRow]);
  const vmName = useCallback((id: string) => String(vms.find((v) => String(v.id) === id)?.name ?? id), [vms]);
  const refName = useCallback(
    (id: string | null | undefined) => {
      if (!id) return "-";
      const row = (mode === "host" ? hosts : datastores).find((x) => String(x.id) === id) ?? [...hosts, ...datastores].find((x) => String(x.id) === id);
      return String(row?.name ?? id);
    },
    [mode, hosts, datastores],
  );

  const loadRecent = useCallback(async () => {
    try {
      const [list, loop] = await Promise.all([request("GET", "/api/v1/evacuations?limit=10"), request("GET", "/api/v1/evacuations/drs")]);
      setRecent(Array.isArray(list.items) ? (list.items as PlanView[]) : []);
      setDrs(loop);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [request]);

  useEffect(() => {
    void loadRecent();
  }, [loadRecent]);

  // Live progress: poll the running plan until it settles.
  useEffect(() => {
    if (!current || (current.status !== "running" && !current.active)) return;
    const id = current.id;
    const t = setInterval(() => {
      void request("GET", `/api/v1/evacuations/${encodeURIComponent(id)}`)
        .then((v) => {
          const view = v as PlanView;
          setCurrent(view);
          if (view.status !== "running") {
            notify(`Evacuation ${view.status}: ${view.source_name ?? view.source_id}`);
            void onRefresh();
            void loadRecent();
          }
        })
        .catch(() => undefined);
    }, 1500);
    return () => clearInterval(t);
  }, [current?.id, current?.status, current?.active, request, notify, onRefresh, loadRecent]);

  function body() {
    return {
      source_kind: mode,
      source_id: source,
      ...(target ? { target_kind: mode, target_id: target } : { target_kind: "auto" }),
      max_concurrent: Math.max(1, Math.min(16, Number(concurrency) || 1)),
      ...(bandwidth ? { bandwidth_limit_mbps: Math.max(1, Math.min(100000, Number(bandwidth))) } : {}),
      include_powered_off: mode === "host" ? includeOff : true,
    };
  }

  async function run(label: string, fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await fn();
    } catch (err) {
      setError(`${label}: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  const doPreview = () =>
    run("Preview", async () => {
      const r = await request("POST", "/api/v1/evacuations/plan", body());
      if (!isPlanEnvelope(r)) throw new Error("unexpected plan response");
      setPreview(r);
    });
  const doStart = () =>
    run("Start", async () => {
      const r = await request("POST", "/api/v1/evacuations", body());
      setCurrent(r.plan as PlanView);
      setPreview(null);
      notify(`Evacuation started: ${refName(source)}`);
      void onRefresh();
    });
  const doCancel = (id: string) =>
    run("Cancel", async () => {
      setCurrent((await request("POST", `/api/v1/evacuations/${encodeURIComponent(id)}/cancel`, {})) as PlanView);
    });
  const doResume = (id: string) =>
    run("Resume", async () => {
      const r = await request("POST", `/api/v1/evacuations/${encodeURIComponent(id)}/resume`, {});
      setCurrent(r.plan as PlanView);
    });
  const open = (id: string) =>
    run("Load", async () => {
      setCurrent((await request("GET", `/api/v1/evacuations/${encodeURIComponent(id)}`)) as PlanView);
    });

  const steps = preview?.plan.steps ?? [];
  const drsLast = (drs?.last_tick as Json | null | undefined)?.clusters as Json[] | undefined;

  return (
    <section className="card" aria-labelledby="wf-evacuation-h" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="between">
        <div className="row">
          <ArrowRightLeft size={16} aria-hidden="true" />
          <strong id="wf-evacuation-h">Evacuate host or datastore</strong>
        </div>
        <button className="btn" onClick={() => void loadRecent()} disabled={busy}>
          <RefreshCw size={13} aria-hidden="true" /> Refresh
        </button>
      </div>

      <div className="row" role="tablist" aria-label="Evacuation type">
        {(["host", "datastore"] as const).map((m) => (
          <button
            key={m}
            role="tab"
            aria-selected={mode === m}
            className={`btn${mode === m ? " primary" : ""}`}
            onClick={() => {
              setMode(m);
              setSource("");
              setTarget("");
              setPreview(null);
            }}
          >
            {m === "host" ? "Evacuate Host" : "Evacuate Datastore"}
          </button>
        ))}
      </div>

      <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
        <label className="row" style={{ gap: 6, flexWrap: "nowrap", minWidth: 0, maxWidth: "100%" }}>
          <span className="os-gen-muted">{mode === "host" ? "Host" : "Datastore"}</span>
          <select className="select" style={{ minWidth: 0, maxWidth: "100%" }} value={source} onChange={(e) => { setSource(e.target.value); setTarget(""); setPreview(null); }} aria-label={mode === "host" ? "Host to evacuate" : "Datastore to drain"}>
            <option value="">Select…</option>
            {sources.map((s) => (
              <option key={String(s.id)} value={String(s.id)}>
                {String(s.name)}
                {mode === "host" ? ` (${String(s.driver)}${Number(s.maintenance_mode) === 1 ? ", maintenance" : ""})` : ` (${freeSpaceText(s)})`}
              </option>
            ))}
          </select>
        </label>
        <label className="row" style={{ gap: 6, flexWrap: "nowrap", minWidth: 0, maxWidth: "100%" }}>
          <span className="os-gen-muted">Target</span>
          <select className="select" style={{ minWidth: 0, maxWidth: "100%" }} value={target} onChange={(e) => { setTarget(e.target.value); setPreview(null); }} aria-label="Target">
            <option value="">Auto (live load / most free space)</option>
            {targets.map((t) => (
              <option key={String(t.id)} value={String(t.id)}>{String(t.name)}</option>
            ))}
          </select>
        </label>
        <label className="row" style={{ gap: 6 }}>
          <span className="os-gen-muted">Parallel</span>
          <input className="input mono" type="number" min={1} max={16} value={concurrency} onChange={(e) => setConcurrency(e.target.value)} aria-label="Moves in parallel" style={{ width: 64 }} />
        </label>
        <label className="row" style={{ gap: 6 }}>
          <span className="os-gen-muted">Mbit/s cap</span>
          <input className="input mono" type="number" min={1} max={100000} value={bandwidth} onChange={(e) => setBandwidth(e.target.value)} placeholder="none" aria-label="Bandwidth cap per move in Mbit/s" style={{ width: 96 }} />
        </label>
        {mode === "host" && (
          <label className="row" style={{ gap: 6 }}>
            <input type="checkbox" checked={includeOff} onChange={(e) => setIncludeOff(e.target.checked)} />
            <span>Also move powered-off VMs</span>
          </label>
        )}
        <button className="btn" disabled={busy || !source} onClick={() => void doPreview()}>
          <Eye size={13} aria-hidden="true" /> Preview plan
        </button>
        <button className="btn primary" disabled={busy || !source || !isAdmin || (preview !== null && !preview.valid)} onClick={() => void doStart()} title={isAdmin ? undefined : "Administrator role required"}>
          <Play size={13} aria-hidden="true" /> {mode === "host" ? "Enter maintenance & evacuate" : "Drain datastore"}
        </button>
      </div>

      {error && (
        <div role="alert" className="mono" style={{ fontSize: 12.5, color: "var(--danger, #d14343)", overflowWrap: "anywhere" }}>
          {error}
        </div>
      )}

      {preview && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="row">
            <strong>Plan preview</strong>
            {preview.valid ? <span className="badge ok">valid</span> : <span className="badge err">not valid</span>}
            <span className="os-gen-muted">{steps.filter((s) => s.status === "pending").length} move(s)</span>
          </div>
          {preview.errors.map((e) => (
            <div key={e} className="mono" style={{ fontSize: 12.5, color: "var(--danger, #d14343)", overflowWrap: "anywhere" }}>{e}</div>
          ))}
          {preview.warnings.map((w) => (
            <div key={w} className="os-gen-muted" style={{ fontSize: 12.5, overflowWrap: "anywhere" }}>{w}</div>
          ))}
          {preview.plan.capacity && (
            <div className="os-gen-muted" style={{ fontSize: 12.5 }}>
              Needs {String(preview.plan.capacity.required_gb)} GB{preview.plan.capacity.free_gb !== null ? ` of ${String(preview.plan.capacity.free_gb)} GB free` : ""}
            </div>
          )}
          {Array.isArray(preview.plan.host_loads) && preview.plan.host_loads.length > 0 && (
            <div style={{ overflowX: "auto" }}>
              <table className="table">
                <thead><tr><th>Target host</th><th>Load now</th><th>After plan</th><th>Basis</th></tr></thead>
                <tbody>
                  {preview.plan.host_loads.map((h) => (
                    <tr key={String(h.host_id)}>
                      <td className="mono">{String(h.host_name)}</td>
                      <td className="mono">{String(h.load_score)}%</td>
                      <td className="mono">{String(h.projected_load_score)}%</td>
                      <td>{h.basis === "live" ? <span className="badge ok">live</span> : <span className="badge warn">allocations</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <StepTable steps={steps} vmName={vmName} refName={refName} />
        </div>
      )}

      {current && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }} aria-live="polite">
          <div className="between" style={{ flexWrap: "wrap", gap: 8 }}>
            <div className="row" style={{ flexWrap: "wrap" }}>
              <strong className="mono">{current.id}</strong>
              {badge(current.status)}
              <span className="os-gen-muted">
                {current.source_kind} {current.source_name ?? current.source_id}: {current.counts.done ?? 0} done, {current.counts.running ?? 0} running, {current.counts.failed ?? 0} failed, {current.counts.pending ?? 0} queued
              </span>
            </div>
            <div className="row">
              {current.active && isAdmin && (
                <button className="btn danger" disabled={busy} onClick={() => void doCancel(current.id)}>
                  <Square size={13} aria-hidden="true" /> Cancel
                </button>
              )}
              {current.resumable && isAdmin && (
                <button className="btn primary" disabled={busy} onClick={() => void doResume(current.id)}>
                  <RotateCcw size={13} aria-hidden="true" /> Resume
                </button>
              )}
            </div>
          </div>
          <div role="progressbar" aria-label="Evacuation progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={current.progress_pct} style={{ height: 6, borderRadius: 3, background: "var(--bg-canvas)", overflow: "hidden" }}>
            <div style={{ width: "100%", height: "100%", transform: `scaleX(${current.progress_pct / 100})`, transformOrigin: "left", background: current.status === "failed" ? "var(--danger, #d14343)" : "var(--accent, #3b82f6)", transition: "transform 300ms ease-out" }} />
          </div>
          {current.error && (
            <div className="mono" style={{ fontSize: 12.5, color: current.status === "failed" ? "var(--danger, #d14343)" : "var(--fg-muted)", overflowWrap: "anywhere" }}>{current.error}</div>
          )}
          <StepTable steps={current.steps} vmName={vmName} refName={refName} live />
        </div>
      )}

      {recent.length > 0 && (
        <details>
          <summary>Recent evacuations ({recent.length})</summary>
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead><tr><th>Plan</th><th>Source</th><th>Status</th><th>Progress</th><th /></tr></thead>
              <tbody>
                {recent.map((p) => (
                  <tr key={p.id}>
                    <td className="mono">{p.id}</td>
                    <td>{p.source_kind} {p.source_name ?? p.source_id}</td>
                    <td>{badge(p.status)}</td>
                    <td className="mono">{p.progress_pct}%</td>
                    <td><button className="btn" onClick={() => void open(p.id)}>View</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}

      <div className="os-gen-muted" style={{ fontSize: 12.5 }}>
        OpenDRS loop: {drs?.enabled ? `running every ${String(drs.interval_sec)} s` : "off (set OPENSPHERE_DRS_LOOP=1 to balance clusters automatically)"}
        {drsLast?.length ? ` · last tick: ${drsLast.map((c) => `${String(c.cluster_name)} ${String(c.mode)}${c.spread !== null ? ` spread ${String(c.spread)}%` : ""}`).join(", ")}` : ""}
      </div>
    </section>
  );
}

function StepTable({ steps, vmName, refName, live }: { steps: Step[]; vmName: (id: string) => string; refName: (id: string | null | undefined) => string; live?: boolean }) {
  if (!steps.length) return <p className="os-gen-muted">No VMs to move.</p>;
  return (
    <div style={{ overflowX: "auto" }}>
      <table className="table">
        <thead>
          <tr><th>#</th><th>VM</th><th>From</th><th>To</th><th>Method</th><th>Status</th><th>{live ? "Detail" : "Carries / reason"}</th></tr>
        </thead>
        <tbody>
          {steps.map((s) => (
            <tr key={`${s.seq}-${s.vm_id}`}>
              <td className="mono">{s.seq}</td>
              <td className="mono">{s.vm_name ?? vmName(s.vm_id)}</td>
              <td className="mono">{refName(s.from_ref)}</td>
              <td className="mono">{s.to_name ?? refName(s.to_ref)}</td>
              <td className="mono">{s.method.replace("_", " ")}</td>
              <td>{badge(s.status)}</td>
              <td className="mono" style={{ fontSize: 12, overflowWrap: "anywhere", maxWidth: 360 }}>
                {s.reason ?? s.error ?? (s.includes?.length ? s.includes.join(", ") : "")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
