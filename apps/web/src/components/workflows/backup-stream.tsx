import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Archive } from "lucide-react";
import type { WorkflowPanelProps } from "./types";

interface ChainPoint {
  id: string;
  vm_id: string;
  disk_key: string;
  kind: "full" | "incremental";
  base_id: string;
  parent_id: string | null;
  change_source: string;
  change_id: string | null;
  bytes: number;
  archive_path: string | null;
  status: "running" | "complete" | "failed";
  created_at: string;
  completed_at: string | null;
}

interface ChainView {
  vm_id: string;
  disk_key: string;
  base_id: string;
  points: ChainPoint[];
  total_bytes: number;
}

interface DryRun {
  valid: boolean;
  errors: string[];
  warnings: string[];
  plan: Record<string, unknown>;
}

function bytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
}

const statusBadge: Record<ChainPoint["status"], string> = { complete: "ok", running: "warn", failed: "err" };

/** Incremental backup chains per VM disk (full + incrementals, bytes, change ids). Owned by the backup-stream feature. */
export function BackupStreamWorkflow({ token, vms, hosts, notify }: WorkflowPanelProps) {
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}`, "Content-Type": "application/json" }), [token]);
  const hostDriver = useMemo(() => new Map(hosts.map((h) => [String(h.id), String(h.driver ?? "")])), [hosts]);
  const candidates = useMemo(
    () => vms.filter((v) => ["hostd", "kvm-ssh", "esxi-bridge", "simulator"].includes(hostDriver.get(String(v.host_id)) ?? "") && !v.is_template),
    [vms, hostDriver],
  );
  const [vmId, setVmId] = useState<string>("");
  const [mode, setMode] = useState<"auto" | "full" | "incremental">("auto");
  const [chains, setChains] = useState<ChainView[]>([]);
  const [plan, setPlan] = useState<DryRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!vmId && candidates[0]) setVmId(String(candidates[0].id));
  }, [candidates, vmId]);

  const load = useCallback(async () => {
    if (!vmId) return;
    try {
      const r = await fetch(`/api/v1/backup-chains?vm_id=${encodeURIComponent(vmId)}`, { headers });
      const j = (await r.json()) as { chains?: ChainView[]; detail?: string };
      if (!r.ok) throw new Error(j.detail || `HTTP ${r.status}`);
      setChains(j.chains ?? []);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [vmId, headers]);

  useEffect(() => {
    void load();
  }, [load]);

  const anyRunning = chains.some((c) => c.points.some((p) => p.status === "running"));
  useEffect(() => {
    if (!anyRunning) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [anyRunning, load]);

  const post = async (url: string, body: Record<string, unknown>) => {
    const r = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
    const j = (await r.json()) as Record<string, unknown>;
    if (!r.ok) throw new Error(String(j.detail || j.error || `HTTP ${r.status}`));
    return j;
  };

  const runPlan = async () => {
    setBusy(true);
    try {
      setPlan((await post("/api/v1/backup-chains", { vm_id: vmId, mode, dry_run: true })) as unknown as DryRun);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const takePoint = async () => {
    setBusy(true);
    try {
      const j = await post("/api/v1/backup-chains", { vm_id: vmId, mode });
      const point = j.point as ChainPoint;
      notify(`Backup point ${point.id} (${point.kind}) started`);
      setPlan(null);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const restore = async (p: ChainPoint) => {
    setBusy(true);
    try {
      const dry = (await post(`/api/v1/backup-chains/points/${encodeURIComponent(p.id)}/restore`, { dry_run: true })) as unknown as DryRun;
      if (!dry.valid) throw new Error(dry.errors.join("; "));
      const steps = ((dry.plan.chain as unknown[]) ?? []).length;
      const warn = dry.warnings.length ? `\n\n${dry.warnings.join("\n")}` : "";
      if (!window.confirm(`Restore ${p.disk_key} to point ${p.id} by applying ${steps} backup point(s)?${warn}`)) return;
      await post(`/api/v1/backup-chains/points/${encodeURIComponent(p.id)}/restore`, {});
      notify(`Restore to ${p.id} started`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const vmName = (id: string) => String(vms.find((v) => String(v.id) === id)?.name ?? id);

  return (
    <section className="card" aria-labelledby="wf-backup-stream-h">
      <div className="between">
        <div className="row">
          <Archive size={16} aria-hidden="true" />
          <strong id="wf-backup-stream-h">Incremental backups</strong>
        </div>
        <span className="os-gen-muted" style={{ fontSize: 12 }}>
          QEMU dirty bitmaps (hostd, KVM) and vSphere CBT, streamed to disk
        </span>
      </div>

      {candidates.length === 0 ? (
        <p className="os-gen-muted">No VMs on hostd, KVM, ESXi or simulator hosts.</p>
      ) : (
        <>
          <div className="row" style={{ flexWrap: "wrap", gap: 8, marginTop: 12 }}>
            <label className="field" style={{ minWidth: 0, flex: "1 1 200px" }}>
              <span className="section-label" style={{ padding: 0 }}>VM</span>
              <select className="select" value={vmId} onChange={(e) => { setVmId(e.target.value); setPlan(null); }}>
                {candidates.map((v) => (
                  <option key={String(v.id)} value={String(v.id)}>
                    {String(v.name)} ({hostDriver.get(String(v.host_id))})
                  </option>
                ))}
              </select>
            </label>
            <label className="field" style={{ flex: "0 1 160px" }}>
              <span className="section-label" style={{ padding: 0 }}>Mode</span>
              <select className="select" value={mode} onChange={(e) => { setMode(e.target.value as typeof mode); setPlan(null); }}>
                <option value="auto">Auto</option>
                <option value="full">Full</option>
                <option value="incremental">Incremental</option>
              </select>
            </label>
            <div className="row" style={{ alignSelf: "flex-end", gap: 8 }}>
              <button className="btn" type="button" disabled={busy || !vmId} onClick={() => void runPlan()}>
                Plan
              </button>
              <button className="btn primary" type="button" disabled={busy || !vmId || anyRunning} onClick={() => void takePoint()}>
                Take backup point
              </button>
            </div>
          </div>

          {plan && (
            <div className="card" style={{ marginTop: 12, fontSize: 13 }} role="status">
              {plan.valid ? (
                <span>
                  Will take a <strong>{String(plan.plan.kind)}</strong> point ({String(plan.plan.change_source)}): {String(plan.plan.reason)}
                </span>
              ) : (
                <span className="badge err">{plan.errors.join("; ")}</span>
              )}
              {plan.warnings.map((w) => (
                <div key={w} className="os-gen-muted">{w}</div>
              ))}
            </div>
          )}

          {error && (
            <p role="alert" className="badge err" style={{ marginTop: 12, whiteSpace: "normal" }}>
              {error}
            </p>
          )}

          {chains.length === 0 ? (
            <p className="os-gen-muted" style={{ marginTop: 12 }}>No backup chains for {vmName(vmId)} yet.</p>
          ) : (
            chains.map((c) => (
              <div key={c.base_id} style={{ marginTop: 16, overflowX: "auto" }}>
                <div className="between" style={{ fontSize: 12.5 }}>
                  <span>
                    Chain <span className="mono">{c.base_id}</span> · {c.disk_key}
                  </span>
                  <span className="mono">
                    {c.points.length} point(s) · {bytes(c.total_bytes)}
                  </span>
                </div>
                <table className="table" style={{ marginTop: 6 }}>
                  <thead>
                    <tr>
                      <th>Point</th>
                      <th>Kind</th>
                      <th>Status</th>
                      <th style={{ textAlign: "right" }}>Bytes</th>
                      <th>Change id</th>
                      <th>Created</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {c.points.map((p) => (
                      <tr key={p.id}>
                        <td className="mono">{p.id}</td>
                        <td>
                          <span className={`badge ${p.kind === "full" ? "neutral" : "ok"}`}>{p.kind}</span>
                        </td>
                        <td>
                          <span className={`badge ${statusBadge[p.status]}`}>{p.status}</span>
                        </td>
                        <td className="mono" style={{ textAlign: "right" }}>{bytes(p.bytes)}</td>
                        <td className="mono" style={{ maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={p.change_id ?? ""}>
                          {p.change_id ?? "-"}
                        </td>
                        <td>{new Date(p.created_at).toLocaleString()}</td>
                        <td>
                          {p.status === "complete" && (
                            <button className="btn danger" type="button" disabled={busy} onClick={() => void restore(p)}>
                              Restore
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))
          )}
        </>
      )}
    </section>
  );
}
