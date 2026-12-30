import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Terminal } from "lucide-react";
import type { WorkflowPanelProps } from "./types";

/** One guest command result, as /api/v1/guest-exec/{id} returns it. */
export interface GuestExecResult {
  id: string;
  vm_id: string;
  agent_kind: "qemu-ga" | "vmware-tools" | "simulator";
  argv: string[];
  status: "running" | "exited" | "timeout" | "failed";
  exit_code: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  actor: string;
  task_id: string | null;
  started_at: string;
  finished_at: string | null;
}

interface DryRun {
  valid: boolean;
  errors: string[];
  warnings: string[];
  plan: Record<string, unknown>;
}

const SUPPORTED = ["hostd", "esxi-bridge", "simulator"];
const AGENTS: ReadonlyArray<GuestExecResult["agent_kind"]> = ["qemu-ga", "vmware-tools", "simulator"];
const STATUSES: ReadonlyArray<GuestExecResult["status"]> = ["running", "exited", "timeout", "failed"];

/** Read a guest exec result from a JSON response, field by field. */
function asExecResult(v: unknown): GuestExecResult {
  const r = v && typeof v === "object" ? (v as Record<string, unknown>) : {};
  const str = (k: string) => (typeof r[k] === "string" ? String(r[k]) : "");
  return {
    id: str("id"),
    vm_id: str("vm_id"),
    agent_kind: AGENTS.find((a) => a === r.agent_kind) ?? "simulator",
    argv: Array.isArray(r.argv) ? r.argv.map((x) => String(x)) : [],
    status: STATUSES.find((x) => x === r.status) ?? "failed",
    exit_code: typeof r.exit_code === "number" ? r.exit_code : null,
    stdout: str("stdout"),
    stderr: str("stderr"),
    truncated: r.truncated === true,
    actor: str("actor"),
    task_id: typeof r.task_id === "string" ? r.task_id : null,
    started_at: str("started_at"),
    finished_at: typeof r.finished_at === "string" ? r.finished_at : null,
  };
}

function asDryRun(v: Record<string, unknown>): DryRun {
  const list = (x: unknown) => (Array.isArray(x) ? x.map((e) => String(e)) : []);
  return { valid: v.valid === true, errors: list(v.errors), warnings: list(v.warnings), plan: v.plan && typeof v.plan === "object" ? (v.plan as Record<string, unknown>) : {} };
}
const statusBadge: Record<GuestExecResult["status"], string> = { exited: "ok", running: "warn", timeout: "err", failed: "err" };
const preStyle: React.CSSProperties = { margin: 0, padding: 10, borderRadius: 6, background: "var(--bg-canvas)", overflow: "auto", maxHeight: 240, fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-word" };

/** Runs one command and follows it until it finishes. Guest credentials live only in the caller's form state. */
function useGuestExec(token: string) {
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}`, "Content-Type": "application/json" }), [token]);
  const [result, setResult] = useState<GuestExecResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const call = useCallback(
    async (url: string, init?: RequestInit) => {
      const r = await fetch(url, { headers, ...init });
      const j = (await r.json()) as Record<string, unknown>;
      if (!r.ok) throw new Error(String(j.detail || j.error || `HTTP ${r.status}`));
      return j;
    },
    [headers],
  );

  const follow = useCallback(
    async (id: string) => {
      for (let i = 0; alive.current && i < 2400; i++) {
        const row = asExecResult(await call(`/api/v1/guest-exec/${encodeURIComponent(id)}`));
        if (!alive.current) return;
        setResult(row);
        if (row.status !== "running") return;
        await new Promise((res) => setTimeout(res, 1500));
      }
    },
    [call],
  );

  const run = useCallback(
    async (vmId: string, body: Record<string, unknown>) => {
      setBusy(true);
      setError(null);
      try {
        const j = await call(`/api/v1/vms/${encodeURIComponent(vmId)}/guest/exec`, { method: "POST", body: JSON.stringify(body) });
        const exec = asExecResult(j.exec);
        setResult(exec);
        if (exec.status === "running") await follow(exec.id);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (alive.current) setBusy(false);
      }
    },
    [call, follow],
  );

  const plan = useCallback(
    async (vmId: string, body: Record<string, unknown>): Promise<DryRun | null> => {
      setError(null);
      try {
        return asDryRun(await call(`/api/v1/vms/${encodeURIComponent(vmId)}/guest/exec`, { method: "POST", body: JSON.stringify({ ...body, dry_run: true }) }));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
        return null;
      }
    },
    [call],
  );

  return { result, setResult, busy, error, setError, run, plan, call };
}

function ExecOutput({ r }: { r: GuestExecResult }) {
  return (
    <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 8 }} aria-live="polite">
      <div className="row" style={{ gap: 8, flexWrap: "wrap", fontSize: 12.5 }}>
        <span className={`badge ${statusBadge[r.status]}`}>{r.status}</span>
        <span>
          exit code <strong className="mono">{r.exit_code ?? "-"}</strong>
        </span>
        <span className="os-gen-muted mono">{r.agent_kind}</span>
        {r.truncated && <span className="badge warn">output truncated</span>}
        <span className="os-gen-muted mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: "100%" }} title={JSON.stringify(r.argv)}>
          {JSON.stringify(r.argv)}
        </span>
      </div>
      <div>
        <span className="section-label" style={{ padding: 0 }}>stdout</span>
        <pre className="mono" style={preStyle}>{r.stdout || (r.status === "running" ? "…" : "(empty)")}</pre>
      </div>
      <div>
        <span className="section-label" style={{ padding: 0 }}>stderr</span>
        <pre className="mono" style={preStyle}>{r.stderr || "(empty)"}</pre>
      </div>
    </div>
  );
}

function CredentialFields({ user, pass, setUser, setPass, idPrefix }: { user: string; pass: string; setUser: (v: string) => void; setPass: (v: string) => void; idPrefix: string }) {
  return (
    <>
      <label className="field" style={{ flex: "1 1 140px", minWidth: 0 }}>
        <span className="section-label" style={{ padding: 0 }}>Guest user</span>
        <input id={`${idPrefix}-user`} className="input" autoComplete="off" value={user} onChange={(e) => setUser(e.target.value)} />
      </label>
      <label className="field" style={{ flex: "1 1 140px", minWidth: 0 }}>
        <span className="section-label" style={{ padding: 0 }}>Guest password</span>
        <input id={`${idPrefix}-pass`} className="input" type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
      </label>
    </>
  );
}

/** Run a command inside a VM through its guest agent and show exit code, stdout and stderr. Owned by the guest-exec feature. */
export function GuestExecWorkflow({ token, isAdmin, vms, hosts }: WorkflowPanelProps) {
  const hostDriver = useMemo(() => new Map(hosts.map((h) => [String(h.id), String(h.driver ?? "")])), [hosts]);
  const candidates = useMemo(
    () => vms.filter((v) => SUPPORTED.includes(hostDriver.get(String(v.host_id)) ?? "") && !v.is_template).sort((a, b) => Number(b.power_state === "poweredOn") - Number(a.power_state === "poweredOn")),
    [vms, hostDriver],
  );
  const [vmId, setVmId] = useState("");
  const [argvText, setArgvText] = useState("");
  const [stdin, setStdin] = useState("");
  const [timeoutSec, setTimeoutSec] = useState(60);
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [planView, setPlanView] = useState<DryRun | null>(null);
  const [history, setHistory] = useState<GuestExecResult[]>([]);
  const g = useGuestExec(token);

  useEffect(() => {
    if (!vmId && candidates[0]) setVmId(String(candidates[0].id));
  }, [candidates, vmId]);

  const vm = candidates.find((v) => String(v.id) === vmId);
  const driver = vm ? hostDriver.get(String(vm.host_id)) ?? "" : "";
  const needsCreds = driver === "esxi-bridge";
  // one argument per line: no shell parsing, so spaces and quotes inside an argument are kept as typed
  const argv = argvText.split(/\r?\n/).filter((l, i, all) => l !== "" || (i > 0 && i < all.length - 1));

  const loadHistory = useCallback(async () => {
    if (!vmId) return;
    try {
      const j = await g.call(`/api/v1/vms/${encodeURIComponent(vmId)}/guest/exec?limit=10`);
      setHistory(Array.isArray(j.items) ? j.items.map(asExecResult) : []);
    } catch {
      setHistory([]);
    }
  }, [vmId, g.call]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory, g.result?.id, g.result?.status]); // id too: back-to-back runs can share a status

  const body = () => ({
    argv,
    ...(stdin ? { stdin } : {}),
    timeout_sec: timeoutSec,
    ...(needsCreds ? { guest_username: user, guest_password: pass } : {}),
  });

  const onPlan = async () => setPlanView(await g.plan(vmId, body()));
  const onRun = async () => {
    setPlanView(null);
    await g.run(vmId, body());
    setPass(""); // the password is for one call only
  };

  return (
    <section className="card" aria-labelledby="wf-guest-exec-h">
      <div className="between">
        <div className="row">
          <Terminal size={16} aria-hidden="true" />
          <strong id="wf-guest-exec-h">Run in guest</strong>
        </div>
        <span className="os-gen-muted" style={{ fontSize: 12 }}>
          Through the guest agent: QEMU guest agent (hostd) or VMware Tools (vCenter). No SSH.
        </span>
      </div>

      {candidates.length === 0 ? (
        <p className="os-gen-muted">No VMs on hostd, vCenter/ESXi or simulator hosts.</p>
      ) : (
        <>
          <div className="row" style={{ flexWrap: "wrap", gap: 8, marginTop: 12, alignItems: "flex-start" }}>
            <label className="field" style={{ flex: "1 1 220px", minWidth: 0 }}>
              <span className="section-label" style={{ padding: 0 }}>VM</span>
              <select className="select" value={vmId} onChange={(e) => { setVmId(e.target.value); setPlanView(null); g.setResult(null); }}>
                {candidates.map((v) => (
                  <option key={String(v.id)} value={String(v.id)}>
                    {String(v.name)} ({hostDriver.get(String(v.host_id))}, {String(v.power_state)})
                  </option>
                ))}
              </select>
            </label>
            <label className="field" style={{ flex: "0 1 120px" }}>
              <span className="section-label" style={{ padding: 0 }}>Timeout (s)</span>
              <input className="input mono" type="number" min={1} max={3600} value={timeoutSec} onChange={(e) => setTimeoutSec(Math.max(1, Math.min(3600, Number(e.target.value) || 60)))} />
            </label>
            {needsCreds && <CredentialFields user={user} pass={pass} setUser={setUser} setPass={setPass} idPrefix="wf-ge" />}
          </div>
          <div className="row" style={{ flexWrap: "wrap", gap: 8, marginTop: 8, alignItems: "flex-start" }}>
            <label className="field" style={{ flex: "2 1 280px", minWidth: 0 }}>
              <span className="section-label" style={{ padding: 0 }}>Command, one argument per line</span>
              <textarea className="input mono" rows={4} spellCheck={false} placeholder={"/usr/bin/ip\n-j\naddr"} value={argvText} onChange={(e) => { setArgvText(e.target.value); setPlanView(null); }} />
            </label>
            <label className="field" style={{ flex: "1 1 200px", minWidth: 0 }}>
              <span className="section-label" style={{ padding: 0 }}>stdin (optional)</span>
              <textarea className="input mono" rows={4} spellCheck={false} value={stdin} onChange={(e) => setStdin(e.target.value)} />
            </label>
          </div>
          {needsCreds && <p className="os-gen-muted" style={{ fontSize: 12, margin: "6px 0 0" }}>Guest credentials are sent for this run only and are not saved.</p>}
          <div className="row" style={{ gap: 8, marginTop: 10 }}>
            <button className="btn" type="button" disabled={g.busy || !vmId || argv.length === 0} onClick={() => void onPlan()}>
              Plan
            </button>
            <button className="btn primary" type="button" disabled={!isAdmin || g.busy || !vmId || argv.length === 0 || (needsCreds && (!user || !pass))} title={isAdmin ? undefined : "Administrators only"} onClick={() => void onRun()}>
              {g.busy ? "Running…" : "Run"}
            </button>
          </div>

          {planView && (
            <div className="card" style={{ marginTop: 12, fontSize: 13 }} role="status">
              {planView.valid ? (
                <span>
                  Will run <span className="mono">{JSON.stringify(planView.plan.argv)}</span> via <strong>{String(planView.plan.agent)}</strong>
                </span>
              ) : (
                <span className="badge err" style={{ whiteSpace: "normal" }}>{planView.errors.join("; ")}</span>
              )}
              {planView.warnings.map((w) => (
                <div key={w} className="os-gen-muted">{w}</div>
              ))}
            </div>
          )}
          {g.error && (
            <p role="alert" className="badge err" style={{ marginTop: 12, whiteSpace: "normal" }}>
              {g.error}
            </p>
          )}
          {g.result && <ExecOutput r={g.result} />}

          {history.length > 0 && (
            <div style={{ marginTop: 16, overflowX: "auto" }}>
              <span className="section-label" style={{ padding: 0 }}>Recent commands</span>
              <table className="table" style={{ marginTop: 6 }}>
                <thead>
                  <tr>
                    <th>Command</th>
                    <th>Status</th>
                    <th style={{ textAlign: "right" }}>Exit</th>
                    <th>Started</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h) => (
                    <tr key={h.id} style={{ cursor: "pointer" }} onClick={() => g.setResult(h)}>
                      <td className="mono" style={{ maxWidth: 320, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={JSON.stringify(h.argv)}>
                        {h.argv.join(" ")}
                      </td>
                      <td>
                        <span className={`badge ${statusBadge[h.status]}`}>{h.status}</span>
                      </td>
                      <td className="mono" style={{ textAlign: "right" }}>{h.exit_code ?? "-"}</td>
                      <td>{new Date(h.started_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

/**
 * Compact "run in guest" bar shown under the VM console. Arguments are split on whitespace (no quoting); use the
 * Workflows panel for arguments that contain spaces or for stdin.
 */
export function GuestExecQuickRun({ token, vm, driver, isAdmin }: { token: string; vm: { id: string; name: string; power_state: string }; driver: string; isAdmin: boolean }) {
  const [line, setLine] = useState("");
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const g = useGuestExec(token);
  if (!SUPPORTED.includes(driver)) return null;
  const needsCreds = driver === "esxi-bridge";
  const argv = line.trim() ? line.trim().split(/\s+/) : [];
  const disabled = !isAdmin || g.busy || vm.power_state !== "poweredOn" || argv.length === 0 || (needsCreds && (!user || !pass));
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (disabled) return;
    await g.run(vm.id, { argv, ...(needsCreds ? { guest_username: user, guest_password: pass } : {}) });
    setPass("");
  };
  return (
    <section className="card" style={{ marginTop: 12 }} aria-labelledby="console-guest-exec-h">
      <form className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "flex-end" }} onSubmit={(e) => void submit(e)}>
        <div className="row" style={{ gap: 6 }}>
          <Terminal size={14} aria-hidden="true" />
          <strong id="console-guest-exec-h" style={{ fontSize: 13 }}>Run in guest</strong>
        </div>
        <label className="field" style={{ flex: "3 1 260px", minWidth: 0 }}>
          <span className="section-label" style={{ padding: 0 }}>Command (split on spaces)</span>
          <input className="input mono" spellCheck={false} placeholder="hostname" value={line} onChange={(e) => setLine(e.target.value)} aria-describedby="console-guest-exec-help" />
        </label>
        {needsCreds && <CredentialFields user={user} pass={pass} setUser={setUser} setPass={setPass} idPrefix="console-ge" />}
        <button className="btn primary" type="submit" disabled={disabled} title={!isAdmin ? "Administrators only" : vm.power_state !== "poweredOn" ? "Power the VM on first" : undefined}>
          {g.busy ? "Running…" : "Run"}
        </button>
      </form>
      <p id="console-guest-exec-help" className="os-gen-muted" style={{ fontSize: 12, margin: "6px 0 0" }}>
        Runs in {vm.name} through its guest agent. For arguments with spaces or stdin, use Workflows › Run in guest.
      </p>
      {g.error && (
        <p role="alert" className="badge err" style={{ marginTop: 8, whiteSpace: "normal" }}>
          {g.error}
        </p>
      )}
      {g.result && <ExecOutput r={g.result} />}
    </section>
  );
}
