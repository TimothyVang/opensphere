import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  Cpu,
  HardDrive,
  Info,
  ListChecks,
  Network,
  Plus,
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
  onEnroll?: () => void;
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

interface Sample {
  ms: number;
  val: number;
}

/** Samples inside the requested window, oldest first. */
function samplesInWindow(series: PerfMetricSeries | undefined, startMs: number, endMs: number): Sample[] {
  const out: Sample[] = [];
  series?.values.forEach((val, i) => {
    const ms = Date.parse(series.timestamps[i] ?? "");
    if (Number.isFinite(val) && ms >= startMs && ms <= endMs) out.push({ ms, val });
  });
  return out.sort((a, b) => a.ms - b.ms);
}

/** Splits samples where collection stopped, so the chart never draws a line across missing time. */
function splitAtGaps(samples: Sample[], intervalSec: number): Sample[][] {
  const steps = samples.slice(1).map((s, i) => s.ms - samples[i]!.ms).sort((a, b) => a - b);
  // Some collectors run slower than the interval they report, so their usual step counts, but only up to three intervals.
  const intervalMs = intervalSec * 1000;
  const maxStep = 3 * Math.min(3 * intervalMs, Math.max(intervalMs, steps[steps.length >> 1] ?? 0));
  const runs: Sample[][] = [];
  samples.forEach((s, i) => {
    if (i === 0 || s.ms - samples[i - 1]!.ms > maxStep) runs.push([s]);
    else runs[runs.length - 1]!.push(s);
  });
  return runs;
}

/** Smallest 1, 2, 2.5 or 5 times a power of ten that is at least `peak`. */
function axisMax(peak: number): number {
  if (peak <= 0) return 1;
  const unit = 10 ** Math.floor(Math.log10(peak));
  return ([1, 2, 2.5, 5].find((m) => m * unit >= peak) ?? 10) * unit;
}

function formatMinutes(minutes: number): string {
  return minutes >= 60 ? `${fmtMetric.format(minutes / 60)} h` : `${Math.round(minutes)} min`;
}

interface MetricChartCardProps {
  title: string;
  unitLabel: string;
  strokeVar: string;
  icon: React.ReactNode;
  series: PerfMetricSeries | undefined;
  fixedMax?: number;
  rangeMinutes: RangeMinutes;
  intervalSec: number;
  /** Right edge of the time axis. */
  endMs: number;
  loaded: boolean;
}

const fmtMetric = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const fmtAxis = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 2 });
const fmtClock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });

const CHART = { height: 120, left: 40, right: 8, top: 10, bottom: 22 } as const;

function MetricChartCard({ title, unitLabel, strokeVar, icon, series, fixedMax, rangeMinutes, intervalSec, endMs, loaded }: MetricChartCardProps) {
  const [width, setWidth] = useState(360);
  const [hoverMs, setHoverMs] = useState<number | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);

  // Drawn at its real width, so labels keep their size and the pointer maps straight to time.
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const observer = new ResizeObserver(([entry]) => entry && setWidth(Math.max(160, Math.round(entry.contentRect.width))));
    observer.observe(svg);
    return () => observer.disconnect();
  }, []);

  const startMs = endMs - rangeMinutes * 60_000;
  const plotW = width - CHART.left - CHART.right;
  const plotH = CHART.height - CHART.top - CHART.bottom;
  const baseline = CHART.top + plotH;

  const chart = useMemo(() => {
    const samples = samplesInWindow(series, startMs, endMs);
    const latest = samples[samples.length - 1];
    if (!latest) return null;
    let min = Infinity;
    let peak = -Infinity;
    let sum = 0;
    for (const { val } of samples) {
      min = Math.min(min, val);
      peak = Math.max(peak, val);
      sum += val;
    }
    const runs = splitAtGaps(samples, intervalSec);
    const recordedMin = runs.reduce((acc, run) => acc + run[run.length - 1]!.ms - run[0]!.ms, 0) / 60_000;
    return { samples, runs, latest, min, peak, avg: sum / samples.length, recordedMin };
  }, [series, startMs, endMs, intervalSec]);

  const top = fixedMax === undefined ? axisMax(chart?.peak ?? 0) : Math.max(fixedMax, chart?.peak ?? 0);
  const x = (ms: number) => Number((CHART.left + ((ms - startMs) / (endMs - startMs)) * plotW).toFixed(2));
  const y = (val: number) => Number((baseline - Math.min(1, Math.max(0, val / top)) * plotH).toFixed(2));

  const hovered =
    chart && hoverMs !== null
      ? chart.samples.reduce((best, s) => (Math.abs(s.ms - hoverMs) < Math.abs(best.ms - hoverMs) ? s : best))
      : null;
  const active = hovered ?? chart?.latest ?? null;
  const range = formatMinutes(rangeMinutes);
  const note = !chart
    ? null
    : chart.samples.length === 1
      ? "Collecting history. One sample so far."
      : chart.recordedMin < rangeMinutes * 0.9
        ? `${chart.recordedMin < 1 ? "Under 1 min" : formatMinutes(chart.recordedMin)} of ${range} recorded`
        : null;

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
        minWidth: 0,
      }}
    >
      <div className="between" style={{ gap: 8 }}>
        <div className="row" style={{ gap: 6 }}>
          {icon}
          <strong style={{ fontSize: 13 }}>{title}</strong>
          <span style={{ fontSize: 12, color: "var(--fg-muted)" }}>{unitLabel}</span>
        </div>
        {hovered && (
          <span className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: strokeVar }}>
            {fmtMetric.format(hovered.val)} {unitLabel}
            <span style={{ color: "var(--fg-muted)", fontWeight: 400, marginLeft: 6 }}>
              @ {formatTimeShort(new Date(hovered.ms).toISOString())}
            </span>
          </span>
        )}
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
          gap: 8,
          padding: "6px 0",
          boxShadow: "inset 0 1px 0 var(--border-subtle), inset 0 -1px 0 var(--border-subtle)",
        }}
      >
        {([["Min", chart?.min], ["Average", chart?.avg], ["Peak", chart?.peak], ["Latest", chart?.latest.val]] as const).map(([label, val]) => (
          <div key={label}>
            <div style={{ fontSize: 11, color: "var(--fg-muted)" }}>{label}</div>
            <div className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: label === "Latest" ? strokeVar : undefined }}>
              {val === undefined ? "—" : fmtMetric.format(val)}
            </div>
          </div>
        ))}
      </div>

      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${CHART.height}`}
        width="100%"
        height={CHART.height}
        role={chart ? "slider" : "img"}
        tabIndex={chart ? 0 : undefined}
        aria-valuemin={chart ? 1 : undefined}
        aria-valuemax={chart?.samples.length}
        aria-valuenow={chart && active ? chart.samples.indexOf(active) + 1 : undefined}
        aria-valuetext={active ? `${fmtMetric.format(active.val)} ${unitLabel} at ${formatTimeShort(new Date(active.ms).toISOString())}` : undefined}
        aria-label={
          chart
            ? `${title}, last ${range}: latest ${fmtMetric.format(chart.latest.val)}, peak ${fmtMetric.format(chart.peak)} ${unitLabel}${note ? `. ${note}` : ""}`
            : `${title}, last ${range}: no samples`
        }
        style={{ display: "block", overflow: "visible", touchAction: "pan-y", cursor: "crosshair" }}
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setHoverMs(startMs + ((e.clientX - r.left - CHART.left) / plotW) * (endMs - startMs));
        }}
        onPointerLeave={() => setHoverMs(null)}
        onBlur={() => setHoverMs(null)}
        onKeyDown={(e) => {
          if (!chart || !active) return;
          const last = chart.samples.length - 1;
          const at = chart.samples.indexOf(active);
          const next =
            e.key === "ArrowLeft" || e.key === "ArrowDown" ? at - 1
            : e.key === "ArrowRight" || e.key === "ArrowUp" ? at + 1
            : e.key === "Home" ? 0
            : e.key === "End" ? last
            : null;
          if (next === null) return;
          e.preventDefault();
          setHoverMs(chart.samples[Math.min(last, Math.max(0, next))]!.ms);
        }}
      >
        {[1, 0.5, 0].map((frac) => (
          <g key={frac}>
            <line x1={CHART.left} y1={y(top * frac)} x2={CHART.left + plotW} y2={y(top * frac)} stroke="var(--border-subtle)" strokeWidth={1} />
            <text x={CHART.left - 6} y={y(top * frac) + 4} textAnchor="end" fill="var(--fg-muted)" fontSize={11} style={{ fontVariantNumeric: "tabular-nums" }}>
              {fmtAxis.format(top * frac)}
            </text>
          </g>
        ))}

        {chart?.runs.map((run) => {
          const first = run[0]!;
          const last = run[run.length - 1]!;
          if (run.length === 1) return <circle key={first.ms} cx={x(first.ms)} cy={y(first.val)} r={2} fill={strokeVar} />;
          const line = run.map((s, i) => `${i === 0 ? "M" : "L"}${x(s.ms)},${y(s.val)}`).join(" ");
          return (
            <g key={first.ms}>
              <path d={`${line} L${x(last.ms)},${baseline} L${x(first.ms)},${baseline} Z`} fill={strokeVar} fillOpacity={0.1} />
              <path d={line} fill="none" stroke={strokeVar} strokeWidth={1.75} strokeLinejoin="round" strokeLinecap="round" />
            </g>
          );
        })}
        {hovered && (
          <line x1={x(hovered.ms)} y1={CHART.top} x2={x(hovered.ms)} y2={baseline} stroke="var(--border-strong)" strokeDasharray="2 2" strokeWidth={1} />
        )}
        {active && (
          <circle cx={x(active.ms)} cy={y(active.val)} r={hovered ? 4 : 3} fill={strokeVar} stroke="var(--bg-surface)" strokeWidth={1.5} />
        )}
        {!chart && (
          <text x={CHART.left + plotW / 2} y={CHART.top + plotH / 2 - 6} textAnchor="middle" fill="var(--fg-muted)" fontSize={12}>
            {loaded && !series ? "Not measured on this host" : `No samples in the last ${range}`}
          </text>
        )}

        <text x={CHART.left} y={CHART.height - 4} fill="var(--fg-muted)" fontSize={11} style={{ fontVariantNumeric: "tabular-nums" }}>
          {fmtClock.format(startMs)}
        </text>
        <text x={CHART.left + plotW} y={CHART.height - 4} textAnchor="end" fill="var(--fg-muted)" fontSize={11} style={{ fontVariantNumeric: "tabular-nums" }}>
          {fmtClock.format(endMs)}
        </text>
      </svg>
      <div style={{ fontSize: 12, minHeight: 18, color: "var(--fg-muted)" }}>{note}</div>
    </div>
  );
}

export function MonitoringPerfView({
  token,
  hosts,
  vms,
  selectedVmId,
  notify,
  onEnroll,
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
      notify(`Failed to sync host stats: ${err instanceof Error ? err.message : String(err)}`);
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

  // The axis ends now, so a collector that stopped shows as a gap. A host clock running ahead moves the edge instead of hiding samples.
  const chartAxis = useMemo(() => {
    const newest = (perf?.series ?? []).flatMap((s) => s.timestamps.slice(-1).map((ts) => Date.parse(ts))).filter(Number.isFinite);
    return { rangeMinutes, intervalSec: perf?.interval_sec ?? 20, endMs: Math.max(Date.now(), ...newest), loaded: perf !== null };
  }, [perf, rangeMinutes]);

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
  const sourceMeta = perf?.series.length ? SOURCE_LABELS[perf.source] : null;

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
            {vcenterHosts.length === 0 ? (
              <span className="badge warn">Alarm monitoring not configured</span>
            ) : (
              <>
                <span className={`badge ${redAlarmCount > 0 ? "err" : "neutral"}`}>{redAlarmCount} Critical</span>
                <span className={`badge ${yellowAlarmCount > 0 ? "warn" : "neutral"}`}>{yellowAlarmCount} Warning</span>
              </>
            )}
          </div>

          <div className="row">
            <select
              className="select"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              aria-label="Filter alarms and tasks by host"
            >
              <option value="">All ESXi and vCenter hosts ({vcenterHosts.length})</option>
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

        {vcenterHosts.length === 0 ? (
          <div className="row" style={{ color: "var(--fg-muted)", fontSize: 13, padding: "6px 2px" }}>
            <Info size={15} aria-hidden="true" />
            <span>No vCenter hosts are monitored, so there are no alarms to show.</span>
            {onEnroll && (
              <button type="button" className="btn" onClick={onEnroll}>
                <Plus size={13} /> Enroll host
              </button>
            )}
          </div>
        ) : alarms.length === 0 ? (
          alarmWarnings.length > 0 ? (
            <div className="row" style={{ color: "var(--fg-muted)", fontSize: 13, padding: "6px 2px" }}>
              <AlertTriangle size={15} style={{ color: "var(--status-warn)" }} />
              <span>Alarm state could not be verified on all vCenter hosts.</span>
            </div>
          ) : (
            <div className="row" style={{ color: "var(--fg-muted)", fontSize: 13, padding: "6px 2px" }}>
              <CheckCircle2 size={15} style={{ color: "var(--status-ok)" }} />
              <span>No triggered alarms on the ESXi and vCenter hosts.</span>
            </div>
          )
        ) : (
          <table className="table stack">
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
                    <td data-label="Entity">
                      <div style={{ fontWeight: 500 }}>{alarm.entity_name}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
                        {alarm.entity_type} · {alarm.entity_ref}
                      </div>
                    </td>
                    <td data-label="Alarm Definition">
                      <div style={{ fontWeight: 500 }}>{alarm.alarm_name}</div>
                      {alarm.alarm_description && (
                        <div style={{ fontSize: 12, color: "var(--fg-secondary)" }}>{alarm.alarm_description}</div>
                      )}
                    </td>
                    <td data-label="Triggered" className="mono" style={{ fontSize: 12 }}>
                      {formatTimestamp(alarm.triggered_time)}
                    </td>
                    <td data-label="Status">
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
              className="select os-entity-picker"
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
            gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, max(320px, 34%)), 1fr))",
            gap: 12,
          }}
        >
          <MetricChartCard
            title="CPU Usage"
            unitLabel="%"
            strokeVar="var(--accent-solid)"
            icon={<Cpu size={14} style={{ color: "var(--accent-solid)" }} />}
            series={seriesByMetric.get("cpu.usage.average")}
            {...chartAxis}
            fixedMax={100}
          />
          <MetricChartCard
            title="Memory Usage"
            unitLabel="%"
            strokeVar="var(--status-ok)"
            icon={<Server size={14} style={{ color: "var(--status-ok)" }} />}
            series={seriesByMetric.get("mem.usage.average")}
            {...chartAxis}
            fixedMax={100}
          />
          <MetricChartCard
            title="Disk Throughput"
            unitLabel="KB/s"
            strokeVar="var(--status-warn)"
            icon={<HardDrive size={14} style={{ color: "var(--status-warn)" }} />}
            series={seriesByMetric.get("disk.usage.average")}
            {...chartAxis}
          />
          <MetricChartCard
            title="Network Throughput"
            unitLabel="KB/s"
            strokeVar="var(--accent-solid)"
            icon={<Network size={14} style={{ color: "var(--accent-solid)" }} />}
            series={seriesByMetric.get("net.usage.average")}
            {...chartAxis}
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
              <input aria-label="Search events or tasks"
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
            gridTemplateColumns: feedTab === "split" ? "repeat(auto-fit, minmax(min(100%, 380px), 1fr))" : "minmax(0, 1fr)",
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
