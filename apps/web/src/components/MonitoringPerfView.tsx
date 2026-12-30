import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  Cpu,
  HardDrive,
  ListChecks,
  Network,
  RefreshCw,
  Search,
  Server,
} from "lucide-react";

export interface MonitoringPerfViewProps {
  token: string;
  hosts: Array<Record<string, unknown>>;
  vms: Array<Record<string, unknown>>;
  selectedVmId?: string;
  notify: (msg: string) => void;
}

interface AlarmItem {
  key: string;
  host_id: string;
  host_name: string;
  alarm_ref: string;
  alarm_name: string;
  alarm_description: string;
  entity_type: string;
  entity_ref: string;
  entity_name: string;
  status: "yellow" | "red" | "green" | "gray";
  triggered_time: string;
  acknowledged: boolean;
  acknowledged_by: string | null;
}

interface PerfMetricSeries {
  metric_id: string;
  group: string;
  name: string;
  unit: string;
  rollup: string;
  timestamps: string[];
  values: number[];
}

interface EntityPerfResult {
  entity_type: "vm" | "host";
  entity_id: string;
  entity_external_id: string;
  interval_sec: number;
  source: "vcenter_perf_manager" | "vstats" | "live_ring_buffer";
  series: PerfMetricSeries[];
}

interface EventItem {
  key: string;
  event_type: string;
  severity: "info" | "warning" | "error" | "user";
  created_time: string;
  user_name: string;
  vm_name: string | null;
  host_name: string | null;
  message: string;
  source?: "vcenter" | "opensphere";
  host_id?: string | null;
}

interface VcenterTaskItem {
  key: string;
  host_id: string;
  host_name: string;
  description_id: string;
  entity_name: string;
  entity_ref: string;
  state: "running" | "queued" | "success" | "error";
  progress: number | null;
  start_time: string | null;
  complete_time: string | null;
  initiator: string | null;
  error_message: string | null;
}

type RangeMinutes = 15 | 60 | 360;
type FeedTab = "events" | "tasks" | "split";

const RANGE_OPTIONS: ReadonlyArray<{ label: string; minutes: RangeMinutes }> = [
  { label: "15m", minutes: 15 },
  { label: "1h", minutes: 60 },
  { label: "6h", minutes: 360 },
];

const SOURCE_LABELS: Record<EntityPerfResult["source"], { label: string; badge: string }> = {
  vcenter_perf_manager: { label: "PerformanceManager", badge: "ok" },
  vstats: { label: "vStats", badge: "ok" },
  live_ring_buffer: { label: "Live samples", badge: "neutral" },
};

function formatTimeShort(iso: string | null | undefined): string {
  if (!iso) return "-";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "-";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString([], {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function computeSeriesKpis(values: number[]): { min: number; avg: number; latest: number } {
  if (values.length === 0) {
    return { min: 0, avg: 0, latest: 0 };
  }
  let min = values[0] ?? 0;
  let sum = 0;
  for (const v of values) {
    if (v < min) min = v;
    sum += v;
  }
  const latest = values[values.length - 1] ?? 0;
  return {
    min: Number(min.toFixed(1)),
    avg: Number((sum / values.length).toFixed(1)),
    latest: Number(latest.toFixed(1)),
  };
}

interface MetricChartCardProps {
  title: string;
  unitLabel: string;
  strokeVar: string;
  icon: React.ReactNode;
  series: PerfMetricSeries | undefined;
  fixedMax?: number;
}

const fmtMetric = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

function MetricChartCard({ title, unitLabel, strokeVar, icon, series, fixedMax }: MetricChartCardProps) {
  const values = series?.values ?? [];
  const timestamps = series?.timestamps ?? [];
  const kpis = useMemo(() => computeSeriesKpis(values), [values]);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const width = 360;
  const height = 108;
  const padX = 8;
  const padTop = 10;
  const padBottom = 20;
  const plotW = width - padX * 2;
  const plotH = height - padTop - padBottom;

  const maxVal = useMemo(() => {
    if (fixedMax !== undefined) {
      const peak = values.reduce((acc, v) => (v > acc ? v : acc), 0);
      return Math.max(fixedMax, peak);
    }
    const peak = values.reduce((acc, v) => (v > acc ? v : acc), 0);
    return peak > 0 ? peak * 1.15 : 100;
  }, [values, fixedMax]);

  const geometry = useMemo(() => {
    if (values.length === 0) return null;
    const pts: Array<{ x: number; y: number; val: number; ts: string }> = [];
    if (values.length === 1) {
      const y = padTop + plotH - Math.min(1, Math.max(0, (values[0] ?? 0) / maxVal)) * plotH;
      pts.push(
        { x: padX, y, val: values[0] ?? 0, ts: timestamps[0] ?? "" },
        { x: padX + plotW, y, val: values[0] ?? 0, ts: timestamps[0] ?? "" },
      );
    } else {
      for (let i = 0; i < values.length; i += 1) {
        const x = padX + (i / (values.length - 1)) * plotW;
        const ratio = Math.min(1, Math.max(0, (values[i] ?? 0) / maxVal));
        const y = padTop + plotH - ratio * plotH;
        pts.push({ x: Number(x.toFixed(2)), y: Number(y.toFixed(2)), val: values[i] ?? 0, ts: timestamps[i] ?? "" });
      }
    }
    const linePath = pts.map((p, idx) => `${idx === 0 ? "M" : "L"}${p.x},${p.y}`).join(" ");
    const first = pts[0]!;
    const last = pts[pts.length - 1]!;
    const baselineY = padTop + plotH;
    const areaPath = `${linePath} L${last.x},${baselineY} L${first.x},${baselineY} Z`;
    return { pts, linePath, areaPath, last };
  }, [values, timestamps, maxVal, plotW, plotH]);

  const startLabel = timestamps.length > 0 ? formatTimeShort(timestamps[0]) : "";
  const endLabel = timestamps.length > 0 ? formatTimeShort(timestamps[timestamps.length - 1]) : "";
  const activePoint =
    geometry && hoverIdx !== null && geometry.pts[hoverIdx]
      ? geometry.pts[hoverIdx]!
      : geometry?.last ?? null;

  return (
    <div
      style={{
        background: "var(--bg-canvas)",
        borderRadius: "var(--radius-md)",
        boxShadow: "inset 0 0 0 1px var(--border-subtle)",
        display: "flex",
        flexDirection: "column",
        gap: 10,
        padding: 14,
      }}
    >
      <div className="between" style={{ gap: 8 }}>
        <div className="row" style={{ gap: 6 }}>
          {icon}
          <strong style={{ fontSize: 13 }}>{title}</strong>
        </div>
        <span className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: strokeVar }}>
          {activePoint ? fmtMetric.format(activePoint.val) : fmtMetric.format(kpis.latest)} {unitLabel}
          {hoverIdx !== null && activePoint?.ts ? (
            <span style={{ color: "var(--fg-muted)", fontWeight: 400, marginLeft: 6 }}>
              @ {formatTimeShort(activePoint.ts)}
            </span>
          ) : null}
        </span>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(3, 1fr)",
          gap: 8,
          padding: "6px 0",
          boxShadow: "inset 0 1px 0 var(--border-subtle), inset 0 -1px 0 var(--border-subtle)",
        }}
      >
        <div>
          <div style={{ fontSize: 11, color: "var(--fg-muted)" }}>Min</div>
          <div className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
            {fmtMetric.format(kpis.min)} {unitLabel}
          </div>
        </div>
        <div>
          <div style={{ fontSize: 11, color: "var(--fg-muted)" }}>Average</div>
          <div className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
            {fmtMetric.format(kpis.avg)} {unitLabel}
          </div>
        </div>
        <div>
          <div style={{ fontSize: 11, color: "var(--fg-muted)" }}>Latest</div>
          <div className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: strokeVar }}>
            {fmtMetric.format(kpis.latest)} {unitLabel}
          </div>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        role="img"
        aria-label={`${title} time series chart`}
        style={{ display: "block", overflow: "visible", touchAction: "none", cursor: "crosshair" }}
        onPointerMove={(e) => {
          if (!geometry || geometry.pts.length === 0) return;
          const r = e.currentTarget.getBoundingClientRect();
          const ratio = Math.max(0, Math.min(1, (e.clientX - r.left) / Math.max(1, r.width)));
          setHoverIdx(Math.round(ratio * (geometry.pts.length - 1)));
        }}
        onPointerLeave={() => setHoverIdx(null)}
      >
        {[0, 0.5, 1].map((frac) => {
          const y = padTop + frac * plotH;
          return (
            <line
              key={frac}
              x1={padX}
              y1={y}
              x2={padX + plotW}
              y2={y}
              stroke="var(--border-subtle)"
              strokeWidth={1}
            />
          );
        })}

        {geometry ? (
          <>
            <path d={geometry.areaPath} fill={strokeVar} fillOpacity={0.10} />
            <path
              d={geometry.linePath}
              fill="none"
              stroke={strokeVar}
              strokeWidth={1.75}
              strokeLinejoin="round"
              strokeLinecap="round"
            />
            {hoverIdx !== null && activePoint && (
              <line
                x1={activePoint.x}
                y1={padTop}
                x2={activePoint.x}
                y2={padTop + plotH}
                stroke="var(--border-strong)"
                strokeDasharray="2 2"
                strokeWidth={1}
              />
            )}
            {activePoint && (
              <circle
                cx={activePoint.x}
                cy={activePoint.y}
                r={hoverIdx !== null ? 4 : 3}
                fill={strokeVar}
                stroke="var(--bg-surface)"
                strokeWidth={1.5}
              />
            )}
          </>
        ) : (
          <text
            x={width / 2}
            y={padTop + plotH / 2 + 4}
            textAnchor="middle"
            fill="var(--fg-muted)"
            fontSize={11.5}
          >
            No samples collected in window
          </text>
        )}

        {startLabel && (
          <text x={padX} y={height - 4} fill="var(--fg-muted)" fontSize={10} style={{ fontVariantNumeric: "tabular-nums" }}>
            {startLabel}
          </text>
        )}
        {endLabel && (
          <text x={padX + plotW} y={height - 4} textAnchor="end" fill="var(--fg-muted)" fontSize={10} style={{ fontVariantNumeric: "tabular-nums" }}>
            {endLabel}
          </text>
        )}
      </svg>
    </div>
  );
}

export function MonitoringPerfView({
  token,
  hosts,
  vms,
  selectedVmId,
  notify,
}: MonitoringPerfViewProps) {
  const defaultSelection = useMemo(() => {
    if (selectedVmId && vms.some((v) => String(v.id) === selectedVmId)) {
      return `vm:${selectedVmId}`;
    }
    if (vms[0]?.id) {
      return `vm:${String(vms[0].id)}`;
    }
    if (hosts[0]?.id) {
      return `host:${String(hosts[0].id)}`;
    }
    return "";
  }, [selectedVmId, vms, hosts]);

  const [entityTarget, setEntityTarget] = useState<string>(defaultSelection);
  const [rangeMinutes, setRangeMinutes] = useState<RangeMinutes>(60);
  const [hostFilter, setHostFilter] = useState<string>("");
  const [feedTab, setFeedTab] = useState<FeedTab>("split");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const [alarms, setAlarms] = useState<AlarmItem[]>([]);
  const [alarmWarnings, setAlarmWarnings] = useState<string[]>([]);
  const [perf, setPerf] = useState<EntityPerfResult | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [eventWarnings, setEventWarnings] = useState<string[]>([]);
  const [vcenterTasks, setVcenterTasks] = useState<VcenterTaskItem[]>([]);
  const [taskWarnings, setTaskWarnings] = useState<string[]>([]);
  const [busy, setBusy] = useState<boolean>(false);
  const [ackingKey, setAckingKey] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  useEffect(() => {
    if (selectedVmId && vms.some((v) => String(v.id) === selectedVmId)) {
      setEntityTarget(`vm:${selectedVmId}`);
    } else if (!entityTarget && defaultSelection) {
      setEntityTarget(defaultSelection);
    }
  }, [selectedVmId, vms, entityTarget, defaultSelection]);

  const vcenterHosts = useMemo(
    () => hosts.filter((h) => String(h.driver) === "esxi-bridge"),
    [hosts],
  );

  const apiGet = useCallback(
    async <T,>(path: string): Promise<T> => {
      const res = await fetch(path, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
        },
      });
      const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(String(body.detail || body.title || `HTTP ${res.status}`));
      }
      return body as T;
    },
    [token],
  );

  const apiPost = useCallback(
    async <T,>(path: string, payload?: Record<string, unknown>): Promise<T> => {
      const res = await fetch(path, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: payload ? JSON.stringify(payload) : "{}",
      });
      const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(String(body.detail || body.title || `HTTP ${res.status}`));
      }
      return body as T;
    },
    [token],
  );

  const loadAll = useCallback(async () => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const hostParam = hostFilter ? `?host_id=${encodeURIComponent(hostFilter)}` : "";
      const eventsParams = new URLSearchParams();
      eventsParams.set("limit", "80");
      if (hostFilter) eventsParams.set("host_id", hostFilter);
      if (entityTarget.startsWith("vm:") && !hostFilter) {
        eventsParams.set("vm_id", entityTarget.slice(3));
      }

      const tasksParams = new URLSearchParams();
      tasksParams.set("limit", "60");
      if (hostFilter) tasksParams.set("host_id", hostFilter);

      const perfPromise: Promise<EntityPerfResult | null> = entityTarget.includes(":")
        ? apiGet<EntityPerfResult>(
            `/api/v1/monitoring/performance?entity_type=${encodeURIComponent(
              entityTarget.split(":")[0] ?? "vm",
            )}&entity_id=${encodeURIComponent(
              entityTarget.slice(entityTarget.indexOf(":") + 1),
            )}&range_minutes=${rangeMinutes}`,
          )
        : Promise.resolve(null);

      const [alarmsRes, perfRes, eventsRes, tasksRes] = await Promise.all([
        apiGet<{ items: AlarmItem[]; warnings?: string[] }>(`/api/v1/monitoring/alarms${hostParam}`),
        perfPromise,
        apiGet<{ items: EventItem[]; warnings?: string[] }>(`/api/v1/monitoring/events?${eventsParams.toString()}`),
        apiGet<{ items: VcenterTaskItem[]; warnings?: string[] }>(
          `/api/v1/monitoring/vcenter-tasks?${tasksParams.toString()}`,
        ),
      ]);

      const extractWarnings = (raw: unknown): string[] =>
        Array.isArray(raw) ? raw.filter((w): w is string => typeof w === "string" && w.trim().length > 0) : [];

      setAlarms(Array.isArray(alarmsRes.items) ? alarmsRes.items : []);
      setAlarmWarnings(extractWarnings(alarmsRes.warnings));
      setPerf(perfRes);
      setEvents(Array.isArray(eventsRes.items) ? eventsRes.items : []);
      setEventWarnings(extractWarnings(eventsRes.warnings));
      setVcenterTasks(Array.isArray(tasksRes.items) ? tasksRes.items : []);
      setTaskWarnings(extractWarnings(tasksRes.warnings));
    } catch (err: unknown) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [apiGet, entityTarget, hostFilter, rangeMinutes]);

  useEffect(() => {
    void loadAll();
    const timer = setInterval(() => {
      if (document.visibilityState !== "hidden") void loadAll();
    }, 15_000);
    const onVis = () => {
      if (document.visibilityState === "visible") void loadAll();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [loadAll]);

  async function handleAcknowledge(alarm: AlarmItem): Promise<void> {
    setAckingKey(alarm.key);
    try {
      await apiPost("/api/v1/monitoring/alarms/acknowledge", {
        host_id: alarm.host_id,
        entity_type: alarm.entity_type,
        entity_ref: alarm.entity_ref,
        alarm_ref: alarm.alarm_ref,
      });
      notify(`Acknowledged alarm "${alarm.alarm_name}" on ${alarm.entity_name}`);
      await loadAll();
    } catch (err: unknown) {
      notify(`Failed to acknowledge alarm: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAckingKey(null);
    }
  }

  async function handleSyncHostStats(): Promise<void> {
    const selectedHostId = entityTarget.startsWith("host:")
      ? entityTarget.slice(5)
      : hostFilter || String(vcenterHosts[0]?.id ?? "");
    if (!selectedHostId) return;
    setBusy(true);
    try {
      await apiPost(`/api/v1/monitoring/hosts/${encodeURIComponent(selectedHostId)}/sync-stats`);
      notify("Synced live ESXi HostSystem hardware and utilization stats");
      await loadAll();
    } catch (err: unknown) {
      notify(`Host stats sync failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  const seriesByMetric = useMemo(() => {
    const map = new Map<string, PerfMetricSeries>();
    for (const s of perf?.series ?? []) {
      map.set(s.metric_id, s);
    }
    return map;
  }, [perf]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (severityFilter !== "all" && ev.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        ev.message.toLowerCase().includes(q) ||
        ev.event_type.toLowerCase().includes(q) ||
        ev.user_name.toLowerCase().includes(q) ||
        (ev.vm_name ?? "").toLowerCase().includes(q) ||
        (ev.host_name ?? "").toLowerCase().includes(q)
      );
    });
  }, [events, severityFilter, searchQuery]);

  const filteredTasks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return vcenterTasks.filter((t) => {
      if (severityFilter === "error" && t.state !== "error") return false;
      if (severityFilter === "warning" && t.state !== "running" && t.state !== "queued") return false;
      if (!q) return true;
      return (
        t.description_id.toLowerCase().includes(q) ||
        t.entity_name.toLowerCase().includes(q) ||
        (t.initiator ?? "").toLowerCase().includes(q) ||
        (t.error_message ?? "").toLowerCase().includes(q)
      );
    });
  }, [vcenterTasks, severityFilter, searchQuery]);

  const redAlarmCount = alarms.filter((a) => a.status === "red").length;
  const yellowAlarmCount = alarms.filter((a) => a.status === "yellow").length;
  const sourceMeta = perf ? SOURCE_LABELS[perf.source] : null;

  const feedWarnings = useMemo(() => {
    const seen = new Set<string>();
    const combined: string[] = [];
    if (feedTab === "split" || feedTab === "events") {
      for (const w of eventWarnings) {
        if (!seen.has(w)) {
          seen.add(w);
          combined.push(w);
        }
      }
    }
    if (feedTab === "split" || feedTab === "tasks") {
      for (const w of taskWarnings) {
        if (!seen.has(w)) {
          seen.add(w);
          combined.push(w);
        }
      }
    }
    return combined;
  }, [feedTab, eventWarnings, taskWarnings]);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {errorBanner && (
        <div
          role="alert"
          className="card"
          style={{
            borderColor: "var(--status-err)",
            color: "var(--status-err)",
            padding: "10px 14px",
            fontSize: 13,
          }}
        >
          {errorBanner}
        </div>
      )}

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <AlertTriangle size={16} style={{ color: redAlarmCount > 0 ? "var(--status-err)" : "var(--status-warn)" }} />
            <strong>Triggered Alarms</strong>
            <span className={`badge ${redAlarmCount > 0 ? "err" : "neutral"}`}>{redAlarmCount} Critical</span>
            <span className={`badge ${yellowAlarmCount > 0 ? "warn" : "neutral"}`}>{yellowAlarmCount} Warning</span>
          </div>

          <div className="row">
            <select
              className="select"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              aria-label="Filter alarms and tasks by vCenter host"
            >
              <option value="">All Hosts ({vcenterHosts.length} vCenter)</option>
              {vcenterHosts.map((h) => (
                <option key={String(h.id)} value={String(h.id)}>
                  {String(h.name)}
                </option>
              ))}
            </select>
            {vcenterHosts.length > 0 && (
              <button className="btn" onClick={() => void handleSyncHostStats()} disabled={busy}>
                <Server size={13} /> Sync ESXi Stats
              </button>
            )}
            <button className="btn" onClick={() => void loadAll()} disabled={busy}>
              <RefreshCw size={13} /> Refresh
            </button>
          </div>
        </div>

        {alarmWarnings.length > 0 && (
          <div
            role="status"
            className="row"
            style={{
              flexWrap: "wrap",
              gap: 8,
              padding: "8px 10px",
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--status-warn)",
            }}
          >
            <span className="badge warn">Warning</span>
            <span style={{ fontSize: 12.5, color: "var(--fg-secondary)" }}>{alarmWarnings.join(" · ")}</span>
          </div>
        )}

        {alarms.length === 0 ? (
          alarmWarnings.length > 0 ? (
            <div className="row" style={{ color: "var(--fg-muted)", fontSize: 13, padding: "6px 2px" }}>
              <AlertTriangle size={15} style={{ color: "var(--status-warn)" }} />
              <span>Alarm state could not be verified on all vCenter hosts.</span>
            </div>
          ) : (
            <div className="row" style={{ color: "var(--fg-muted)", fontSize: 13, padding: "6px 2px" }}>
              <CheckCircle2 size={15} style={{ color: "var(--status-ok)" }} />
              <span>No triggered vCenter alarms across monitored inventory.</span>
            </div>
          )
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Entity</th>
                <th>Alarm Definition</th>
                <th>Triggered</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {alarms.map((alarm) => {
                const badgeClass =
                  alarm.status === "red"
                    ? "err"
                    : alarm.status === "yellow"
                      ? "warn"
                      : alarm.status === "green"
                        ? "ok"
                        : "neutral";
                return (
                  <tr key={`${alarm.host_id}:${alarm.key}`}>
                    <td>
                      <span className={`badge ${badgeClass}`}>
                        {alarm.status === "red" ? "Critical" : alarm.status === "yellow" ? "Warning" : alarm.status}
                      </span>
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{alarm.entity_name}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
                        {alarm.entity_type} · {alarm.entity_ref}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{alarm.alarm_name}</div>
                      {alarm.alarm_description && (
                        <div style={{ fontSize: 12, color: "var(--fg-secondary)" }}>{alarm.alarm_description}</div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {formatTimestamp(alarm.triggered_time)}
                    </td>
                    <td>
                      {alarm.acknowledged ? (
                        <span className="badge neutral">
                          Ack{alarm.acknowledged_by ? ` · ${alarm.acknowledged_by}` : ""}
                        </span>
                      ) : (
                        <span className="badge warn">Active</span>
                      )}
                    </td>
                    <td>
                      <button
                        className="btn"
                        disabled={alarm.acknowledged || ackingKey === alarm.key}
                        onClick={() => void handleAcknowledge(alarm)}
                      >
                        <Bell size={13} /> {alarm.acknowledged ? "Acknowledged" : "Acknowledge"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div className="between">
          <div className="row">
            <Activity size={16} style={{ color: "var(--accent-solid)" }} />
            <strong>Performance Charts</strong>
            <select
              className="select"
              value={entityTarget}
              onChange={(e) => setEntityTarget(e.target.value)}
              aria-label="Select VM or host for performance charts"
            >
              <optgroup label="Virtual Machines">
                {vms.map((v) => (
                  <option key={`vm:${String(v.id)}`} value={`vm:${String(v.id)}`}>
                    VM · {String(v.name)} ({String(v.power_state)})
                  </option>
                ))}
              </optgroup>
              <optgroup label="Hypervisor Hosts">
                {hosts.map((h) => (
                  <option key={`host:${String(h.id)}`} value={`host:${String(h.id)}`}>
                    Host · {String(h.name)} ({String(h.driver)})
                  </option>
                ))}
              </optgroup>
            </select>
            {sourceMeta && <span className={`badge ${sourceMeta.badge}`}>{sourceMeta.label}</span>}
            {perf && (
              <span className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
                {perf.interval_sec}s interval
              </span>
            )}
          </div>

          <div className="row" style={{ gap: 4 }}>
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.minutes}
                className={`btn ${rangeMinutes === opt.minutes ? "primary" : ""}`}
                onClick={() => setRangeMinutes(opt.minutes)}
              >
                <Clock size={12} /> {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
            gap: 12,
          }}
        >
          <MetricChartCard
            title="CPU Usage"
            unitLabel="%"
            strokeVar="var(--accent-solid)"
            icon={<Cpu size={14} style={{ color: "var(--accent-solid)" }} />}
            series={seriesByMetric.get("cpu.usage.average")}
            fixedMax={100}
          />
          <MetricChartCard
            title="Memory Usage"
            unitLabel="%"
            strokeVar="var(--status-ok)"
            icon={<Server size={14} style={{ color: "var(--status-ok)" }} />}
            series={seriesByMetric.get("mem.usage.average")}
            fixedMax={100}
          />
          <MetricChartCard
            title="Disk Throughput"
            unitLabel="KB/s"
            strokeVar="var(--status-warn)"
            icon={<HardDrive size={14} style={{ color: "var(--status-warn)" }} />}
            series={seriesByMetric.get("disk.usage.average")}
          />
          <MetricChartCard
            title="Network Throughput"
            unitLabel="KB/s"
            strokeVar="var(--accent-solid)"
            icon={<Network size={14} style={{ color: "var(--accent-solid)" }} />}
            series={seriesByMetric.get("net.usage.average")}
          />
        </div>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <ListChecks size={16} />
            <strong>Events &amp; vCenter Tasks</strong>
            <div className="row" style={{ gap: 4 }}>
              <button
                className={`btn ${feedTab === "split" ? "primary" : ""}`}
                onClick={() => setFeedTab("split")}
              >
                Split View
              </button>
              <button
                className={`btn ${feedTab === "events" ? "primary" : ""}`}
                onClick={() => setFeedTab("events")}
              >
                Events ({filteredEvents.length})
              </button>
              <button
                className={`btn ${feedTab === "tasks" ? "primary" : ""}`}
                onClick={() => setFeedTab("tasks")}
              >
                vCenter Tasks ({filteredTasks.length})
              </button>
            </div>
          </div>

          <div className="row">
            <select
              className="select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity"
            >
              <option value="all">All Severities</option>
              <option value="error">Error</option>
              <option value="warning">Warning / Active</option>
              <option value="info">Info</option>
              <option value="user">User / Auth</option>
            </select>
            <div className="row" style={{ position: "relative" }}>
              <Search
                size={13}
                style={{
                  position: "absolute",
                  left: 9,
                  color: "var(--fg-muted)",
                  pointerEvents: "none",
                }}
              />
              <input
                className="input"
                type="search"
                placeholder="Search events or tasks..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                style={{ paddingLeft: 28, minWidth: 210 }}
              />
            </div>
          </div>
        </div>


        {feedWarnings.length > 0 && (
          <div
            role="status"
            className="row"
            style={{
              flexWrap: "wrap",
              gap: 8,
              padding: "8px 10px",
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--status-warn)",
            }}
          >
            <span className="badge warn">Warning</span>
            <span style={{ fontSize: 12.5, color: "var(--fg-secondary)" }}>{feedWarnings.join(" · ")}</span>
          </div>
        )}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: feedTab === "split" ? "repeat(auto-fit, minmax(380px, 1fr))" : "1fr",
            gap: 14,
            alignItems: "start",
          }}
        >
          {(feedTab === "split" || feedTab === "events") && (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div className="section-label">Events ({filteredEvents.length})</div>
              {filteredEvents.length === 0 ? (
                <div style={{ color: "var(--fg-muted)", fontSize: 13, padding: "8px 4px" }}>
                  No matching events found.
                </div>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Time</th>
                      <th>Target</th>
                      <th>Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredEvents.slice(0, 40).map((ev) => {
                      const sevBadge =
                        ev.severity === "error"
                          ? "err"
                          : ev.severity === "warning"
                            ? "warn"
                            : ev.severity === "user"
                              ? "ok"
                              : "neutral";
                      return (
                        <tr key={`${ev.source ?? "vc"}:${ev.key}`}>
                          <td>
                            <span className={`badge ${sevBadge}`}>{ev.severity}</span>
                          </td>
                          <td className="mono" style={{ fontSize: 11.5, whiteSpace: "nowrap" }}>
                            {formatTimestamp(ev.created_time)}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {ev.vm_name || ev.host_name || ev.user_name || "-"}
                          </td>
                          <td>
                            <div style={{ fontSize: 12.5 }}>{ev.message}</div>
                            <div className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>
                              {ev.event_type}
                              {ev.user_name ? ` · ${ev.user_name}` : ""}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {(feedTab === "split" || feedTab === "tasks") && (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div className="section-label">vCenter TaskManager ({filteredTasks.length})</div>
              {filteredTasks.length === 0 ? (
                <div style={{ color: "var(--fg-muted)", fontSize: 13, padding: "8px 4px" }}>
                  No recent vCenter tasks found.
                </div>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>State</th>
                      <th>Task</th>
                      <th>Entity</th>
                      <th>Initiator</th>
                      <th>Started</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredTasks.slice(0, 40).map((task) => {
                      const stateBadge =
                        task.state === "error"
                          ? "err"
                          : task.state === "running" || task.state === "queued"
                            ? "warn"
                            : "ok";
                      return (
                        <tr key={`${task.host_id}:${task.key}`}>
                          <td>
                            <span className={`badge ${stateBadge}`}>
                              {task.state}
                              {task.progress !== null && task.state === "running" ? ` ${task.progress}%` : ""}
                            </span>
                          </td>
                          <td>
                            <div className="mono" style={{ fontSize: 12 }}>
                              {task.description_id}
                            </div>
                            {task.error_message && (
                              <div style={{ fontSize: 11.5, color: "var(--status-err)" }}>
                                {task.error_message}
                              </div>
                            )}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {task.entity_name || task.entity_ref || "-"}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {task.initiator || "-"}
                          </td>
                          <td className="mono" style={{ fontSize: 11.5, whiteSpace: "nowrap" }}>
                            {formatTimestamp(task.start_time)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
