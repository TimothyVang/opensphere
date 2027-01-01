import React, { useCallback, useEffect, useState } from "react";
import { Download, FileText, HeartPulse, RefreshCw } from "lucide-react";

type Json = Record<string, unknown>;
type Sensor = { name: string; health_state: string | null; value: number; base_units: string; rate_units: string | null; sensor_type: string };
type Notice = (message: string) => void;

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSensor(value: unknown): value is Sensor {
  return isRecord(value) && typeof value.name === "string" && (typeof value.health_state === "string" || value.health_state === null) && typeof value.value === "number" && typeof value.base_units === "string" && (typeof value.rate_units === "string" || value.rate_units === null) && typeof value.sensor_type === "string";
}

export interface HostHealthLogsPanelProps {
  hostId: string;
  esxiHostRef?: string;
  token: string;
  role: string;
  notify: Notice;
}

const fmtSensor = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
export function HostHealthLogsPanel({ hostId, esxiHostRef, token, role, notify }: HostHealthLogsPanelProps) {
  const [health, setHealth] = useState<Json | null>(null);
  const [logs, setLogs] = useState<Json[]>([]);
  const [key, setKey] = useState("");
  const [start, setStart] = useState(0);
  const [lines, setLines] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const admin = role === "Administrator";
  const hostPath = `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi`;
  const request = useCallback(async (path: string, init?: RequestInit): Promise<Json> => {
    const response = await fetch(path, { ...init, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(init?.headers as Record<string, string> | undefined) } });
    const result: unknown = await response.json();
    if (!isRecord(result)) throw new Error("Invalid server response");
    if (!response.ok) {
      const detail = typeof result.detail === "string" ? result.detail : response.statusText;
      throw new Error(detail);
    }
    return result;
  }, [token]);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const ref = esxiHostRef ? `?esxi_host_ref=${encodeURIComponent(esxiHostRef)}` : "";
      const healthResult = await request(`${hostPath}/health${ref}`);
      setHealth(healthResult);
      if (admin) {
        const logsResult = await request(`${hostPath}/logs${ref}`);
        const descriptors = Array.isArray(logsResult.logs) ? logsResult.logs.filter(isRecord) : [];
        setLogs(descriptors);
        if (!key && descriptors.length) setKey(String(descriptors[0]?.key ?? ""));
      } else {
        setLogs([]);
      }
    } catch (error) { notify(`Error: ${error instanceof Error ? error.message : String(error)}`); }
    finally { setBusy(false); }
  }, [hostPath, esxiHostRef, request, notify, key, admin]);

  useEffect(() => { void load(); }, [load]);

  const loadPage = async (nextStart = start) => {
    if (!key) return;
    setBusy(true);
    try {
      const params = new URLSearchParams({ key, start: String(nextStart), lines: "200" });
      if (esxiHostRef) params.set("esxi_host_ref", esxiHostRef);
      const result = await request(`${hostPath}/logs?${params}`);
      setStart(Number(result.line_start ?? nextStart));
      setLines(Array.isArray(result.lines) ? result.lines.filter((line): line is string => typeof line === "string") : []);
    } catch (error) { notify(`Error: ${error instanceof Error ? error.message : String(error)}`); }
    finally { setBusy(false); }
  };

  const generateBundle = async () => {
    setBusy(true);
    try {
      const result = await request(`${hostPath}/support-bundle`, { method: "POST", body: JSON.stringify({ include_default: true, ...(esxiHostRef ? { esxi_host_ref: esxiHostRef } : {}) }) });
      const urls = Array.isArray(result.urls) ? result.urls.map(String) : [];
      notify(urls.length ? `Support bundle ready: ${urls.join(", ")}` : `Support bundle task started${result.cgi_fallback ? `; fallback: ${String(result.cgi_fallback)}` : ""}`);
    } catch (error) { notify(`Error: ${error instanceof Error ? error.message : String(error)}`); }
    finally { setBusy(false); }
  };

  const sensors = Array.isArray(health?.sensors) ? health.sensors.filter(isSensor) : [];
  return (
    <section className="card" style={{ display: "grid", gap: 14 }}>
      <header className="between">
        <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
          <HeartPulse size={16} aria-hidden="true" /> Hardware health &amp; diagnostic logs
        </h2>
        <button type="button" className="btn" disabled={busy} onClick={() => void load()}>
          <RefreshCw size={13} aria-hidden="true" /> {busy ? "Refreshing…" : "Refresh"}
        </button>
      </header>
      <div style={{ fontSize: 13 }}>
        Overall status: <strong style={{ textTransform: "capitalize" }}>{String(health?.overall_status ?? "Loading…")}</strong>
      </div>
      <div style={{ overflowX: "auto" }}>
        <table className="table">
          <thead>
            <tr>
              <th>Sensor</th>
              <th>Health</th>
              <th style={{ textAlign: "right" }}>Reading</th>
              <th>Units</th>
              <th>Type</th>
            </tr>
          </thead>
          <tbody>
            {sensors.map((sensor, index) => (
              <tr key={`${sensor.name}-${index}`}>
                <td>{sensor.name}</td>
                <td>
                  <span className={`badge ${sensor.health_state === "green" ? "ok" : sensor.health_state === "yellow" ? "warn" : sensor.health_state === "red" ? "err" : "neutral"}`}>
                    {sensor.health_state ?? "Unknown"}
                  </span>
                </td>
                <td className="mono" style={{ textAlign: "right" }}>{fmtSensor.format(sensor.value)}</td>
                <td>{sensor.base_units}{sensor.rate_units ? `/${sensor.rate_units}` : ""}</td>
                <td style={{ color: "var(--fg-muted)" }}>{sensor.sensor_type}</td>
              </tr>
            ))}
            {sensors.length === 0 && (
              <tr>
                <td colSpan={5} style={{ color: "var(--fg-muted)" }}>No numeric sensors reported.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {admin && (
        <>
          <div className="row" style={{ gap: 8 }}>
            <FileText size={15} aria-hidden="true" />
            <label htmlFor="diagnostic-log-key">Diagnostic log</label>
            <select id="diagnostic-log-key" className="select" value={key} onChange={(event) => { setKey(event.target.value); setLines([]); }}>
              {logs.map((log) => (
                <option key={String(log.key)} value={String(log.key)}>{String(log.file_name ?? log.key)}</option>
              ))}
            </select>
            <button type="button" className="btn" disabled={busy || !key} onClick={() => void loadPage(0)}>Load</button>
            <button type="button" className="btn" disabled={busy || start <= 0} onClick={() => void loadPage(Math.max(0, start - 200))}>Previous</button>
            <button type="button" className="btn" disabled={busy || lines.length < 200} onClick={() => void loadPage(start + lines.length)}>Next</button>
            <span className="mono" style={{ fontSize: 12, color: "var(--fg-muted)" }}>Line {start}+</span>
          </div>
          <pre className="mono os-md-pre" style={{ background: "var(--bg-canvas)", borderRadius: 6, minHeight: 96, maxHeight: 340 }}>
            {lines.join("\n") || "Select a diagnostic log and press Load."}
          </pre>
          <div>
            <button type="button" className="btn" disabled={busy} onClick={() => void generateBundle()}>
              Generate support bundle
            </button>
          </div>
        </>
      )}
    </section>
  );
}

export interface VmLogExportModalProps {
  vm: Record<string, unknown>;
  open: boolean;
  onClose: () => void;
  token: string;
}

export function VmLogExportModal({ vm, open, onClose, token }: VmLogExportModalProps) {
  const [result, setResult] = useState<Json | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const vmId = String(vm.id ?? "");
  useEffect(() => {
    if (!open || !vmId) return;
    let active = true;
    setBusy(true);
    setError("");
    fetch(`/api/v1/vms/${encodeURIComponent(vmId)}/logs/vmware?tail_bytes=65536`, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (response) => { const body: unknown = await response.json(); if (!isRecord(body)) throw new Error("Invalid server response"); if (!response.ok) throw new Error(String(body.detail ?? response.statusText)); return body; })
      .then((body) => { if (active) setResult(body); })
      .catch((reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : String(reason)); })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [open, vmId, token]);

  if (!open) return null;
  const download = () => {
    const blob = new Blob([String(result?.content ?? "")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${String(vm.name ?? vmId)}-vmware.log`;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div role="dialog" aria-modal="true" aria-label="VMware log export" style={{ position: "fixed", inset: 0, zIndex: 1000, background: "oklch(8% 0.005 250 / 0.72)", display: "grid", placeItems: "center", padding: 20 }}>
      <section className="card" style={{ width: "min(900px, 100%)", maxHeight: "90vh", display: "grid", gap: 12 }}>
        <header className="between">
          <h2 style={{ margin: 0, fontSize: 16 }}>VMware log: {String(vm.name ?? vmId)}</h2>
          <button type="button" className="btn" onClick={onClose}>Close</button>
        </header>
        <div className="mono" style={{ fontSize: 12, color: "var(--fg-muted)" }}>
          {busy ? "Loading log tail…" : error || `${String(result?.log_path ?? "")} (${String(result?.size_bytes ?? 0)} bytes)`}
        </div>
        <pre className="mono os-md-pre" style={{ background: "var(--bg-canvas)", borderRadius: 6, maxHeight: "58vh" }}>
          {String(result?.content ?? "")}
        </pre>
        <div>
          <button type="button" className="btn primary" disabled={!result} onClick={download}>
            <Download size={14} aria-hidden="true" /> Download .log
          </button>
        </div>
      </section>
    </div>
  );
}
