import type { DatabaseSync } from "node:sqlite";
import type { DriverKind, HostHardware } from "../drivers/index.js";
import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import {
  acknowledgeTriggeredAlarm,
  listHostHardwareStats,
  listTriggeredAlarms,
  listVcenterEvents,
  listVcenterRecentTasks,
  queryEntityPerformance,
} from "../drivers/vcenter/monitoring.js";
import type {
  DriverExecutionResult,
  EntityPerfResult,
  PerfMetricSeries,
  RemoteHostHardwareStats,
  RemoteTriggeredAlarm,
  RemoteVcenterEvent,
  RemoteVcenterTask,
} from "../drivers/vcenter/types.js";
import type { ParityHttpHelpers, ParityRestHandler, ParityServerContext } from "./parity-context.js";
import type { FleetEngine } from "./engine.js";

export interface TelemetrySample {
  timestamp: string;
  cpu_usage_pct: number;
  cpu_usagemhz: number;
  memory_usage_pct: number;
  memory_active_mb: number;
  disk_kbps: number;
  net_kbps: number;
}

export interface MonitoringEventItem extends RemoteVcenterEvent {
  source: "vcenter" | "opensphere";
  host_id: string | null;
}

export interface MonitoringTaskItem extends RemoteVcenterTask {
  host_id: string;
  host_name: string;
}

export interface MonitoringAlarmItem extends RemoteTriggeredAlarm {
  host_id: string;
  host_name: string;
}

export interface HostHardwareSyncResult {
  host_id: string;
  updated: boolean;
  host: Record<string, unknown> | null;
  esxi_hosts: RemoteHostHardwareStats[];
}

const MAX_RING_SAMPLES = 120;
const VM_CHANGED_THROTTLE_MS = 5_000;
const ringBuffersByDb = new WeakMap<DatabaseSync, Map<string, TelemetrySample[]>>();
const vmSampleThrottleByDb = new WeakMap<DatabaseSync, Map<string, number>>();
const subscribedEngines = new WeakSet<FleetEngine>();

function getDbRingMap(db: DatabaseSync): Map<string, TelemetrySample[]> {
  let map = ringBuffersByDb.get(db);
  if (!map) {
    map = new Map<string, TelemetrySample[]>();
    ringBuffersByDb.set(db, map);
  }
  return map;
}

function getDbVmThrottleMap(db: DatabaseSync): Map<string, number> {
  let map = vmSampleThrottleByDb.get(db);
  if (!map) {
    map = new Map<string, number>();
    vmSampleThrottleByDb.set(db, map);
  }
  return map;
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const num = typeof raw === "number" ? raw : typeof raw === "string" && raw.trim() ? Number(raw) : NaN;
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

function sanitizeErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (/^ERR_(PROTECTED_VM|MANAGED_VM|PLAN_REQUIRED):/.test(raw)) return raw;
  if (/SQLite|error:[0-9a-f]{8}:|(?<![A-Za-z_])ERR_[A-Z]/i.test(raw)) return "Invalid request parameters.";
  return raw;
}

export function recordTelemetrySample(
  target: ParityServerContext | DatabaseSync,
  entityType: "vm" | "host",
  entityId: string,
  input: {
    timestamp?: string;
    cpu_usage_pct: number;
    cpu_usagemhz?: number;
    memory_usage_pct: number;
    memory_active_mb?: number;
    disk_kbps?: number;
    net_kbps?: number;
  },
): void {
  const db = "db" in target ? target.db : target;
  const ringMap = getDbRingMap(db);
  const key = `${entityType}:${entityId}`;
  const bucket = ringMap.get(key) ?? [];

  const sample: TelemetrySample = {
    timestamp: input.timestamp ?? new Date().toISOString(),
    cpu_usage_pct: Math.max(0, Math.min(100, Number(input.cpu_usage_pct.toFixed(2)))),
    cpu_usagemhz: Math.max(0, Number((input.cpu_usagemhz ?? 0).toFixed(2))),
    memory_usage_pct: Math.max(0, Math.min(100, Number(input.memory_usage_pct.toFixed(2)))),
    memory_active_mb: Math.max(0, Number((input.memory_active_mb ?? 0).toFixed(2))),
    disk_kbps: Math.max(0, Number((input.disk_kbps ?? 0).toFixed(2))),
    net_kbps: Math.max(0, Number((input.net_kbps ?? 0).toFixed(2))),
  };

  bucket.push(sample);
  while (bucket.length > MAX_RING_SAMPLES) {
    bucket.shift();
  }
  ringMap.set(key, bucket);
}

function captureSnapshotFromDb(ctx: ParityServerContext): void {
  const nowIso = new Date().toISOString();
  const hostRows = ctx.db
    .prepare("SELECT id, driver, cpu_cores, cpu_mhz, cpu_usage_pct, memory_mb, memory_used_mb FROM hosts")
    .all() as Array<{
    id: string;
    driver: string;
    cpu_cores: number;
    cpu_mhz: number;
    cpu_usage_pct: number;
    memory_mb: number;
    memory_used_mb: number;
  }>;

  for (const h of hostRows) {
    const totalMhz = Math.max(0, Number(h.cpu_cores) * Number(h.cpu_mhz || 2400));
    const cpuPct = Math.max(0, Math.min(100, Number(h.cpu_usage_pct || 0)));
    const memPct =
      Number(h.memory_mb) > 0
        ? Math.max(0, Math.min(100, Number(((Number(h.memory_used_mb) / Number(h.memory_mb)) * 100).toFixed(2))))
        : 0;
    const simulated = h.driver === "simulator";
    recordTelemetrySample(ctx.db, "host", h.id, {
      timestamp: nowIso,
      cpu_usage_pct: cpuPct,
      cpu_usagemhz: Number(((totalMhz * cpuPct) / 100).toFixed(1)),
      memory_usage_pct: memPct,
      memory_active_mb: Math.max(0, Number(h.memory_used_mb || 0)),
      disk_kbps: simulated ? Number((cpuPct * 18.5).toFixed(1)) : 0,
      net_kbps: simulated ? Number((cpuPct * 24.0).toFixed(1)) : 0,
    });
  }

  const vmRows = ctx.db
    .prepare(
      "SELECT v.id, v.vcpus, v.memory_mb, v.power_state, v.cpu_usage_pct, v.memory_usage_pct, h.driver, h.cpu_mhz FROM vms v JOIN hosts h ON h.id = v.host_id",
    )
    .all() as unknown as VmSnapshotRow[];

  for (const v of vmRows) {
    recordVmSnapshotRow(ctx.db, v, nowIso);
  }
}

interface VmSnapshotRow {
  id: string;
  vcpus: number;
  memory_mb: number;
  power_state: string;
  cpu_usage_pct: number;
  memory_usage_pct: number;
  driver: string;
  cpu_mhz: number;
}

function recordVmSnapshotRow(db: DatabaseSync, v: VmSnapshotRow, timestamp: string): void {
  const cpuPct = v.power_state === "poweredOn" ? Math.max(0, Math.min(100, Number(v.cpu_usage_pct || 0))) : 0;
  const memPct = v.power_state === "poweredOn" ? Math.max(0, Math.min(100, Number(v.memory_usage_pct || 0))) : 0;
  const maxMhz = Math.max(0, Number(v.vcpus) * Number(v.cpu_mhz || 2400));
  const simulated = v.driver === "simulator" && v.power_state === "poweredOn";
  recordTelemetrySample(db, "vm", v.id, {
    timestamp,
    cpu_usage_pct: cpuPct,
    cpu_usagemhz: Number(((maxMhz * cpuPct) / 100).toFixed(1)),
    memory_usage_pct: memPct,
    memory_active_mb: Number(((Number(v.memory_mb) * memPct) / 100).toFixed(1)),
    disk_kbps: simulated ? Number((cpuPct * 12.4).toFixed(1)) : 0,
    net_kbps: simulated ? Number((cpuPct * 16.8).toFixed(1)) : 0,
  });
}

function captureSingleVmThrottled(ctx: ParityServerContext, vmId: string): void {
  const nowMs = Date.now();
  const throttleMap = getDbVmThrottleMap(ctx.db);
  const prevMs = throttleMap.get(vmId);
  if (prevMs !== undefined && nowMs - prevMs < VM_CHANGED_THROTTLE_MS) {
    return;
  }
  const row = ctx.db
    .prepare(
      "SELECT v.id, v.vcpus, v.memory_mb, v.power_state, v.cpu_usage_pct, v.memory_usage_pct, h.driver, h.cpu_mhz FROM vms v JOIN hosts h ON h.id = v.host_id WHERE v.id = ?",
    )
    .get(vmId) as VmSnapshotRow | undefined;
  if (!row) {
    return;
  }
  throttleMap.set(vmId, nowMs);
  recordVmSnapshotRow(ctx.db, row, new Date(nowMs).toISOString());
}

function ensureFleetTelemetryHook(ctx: ParityServerContext): void {
  if (subscribedEngines.has(ctx.fleet)) return;
  subscribedEngines.add(ctx.fleet);
  ctx.fleet.onEvent((ev) => {
    if (ev.type === "telemetry.tick") {
      captureSnapshotFromDb(ctx);
      return;
    }
    if (ev.type === "vm.changed" && ev.vm !== null && typeof ev.vm === "object") {
      const changedVm = ev.vm as Record<string, unknown>;
      const vmId = typeof changedVm.id === "string" ? changedVm.id.trim() : "";
      if (vmId) {
        captureSingleVmThrottled(ctx, vmId);
      }
    }
  });
}

const HARDWARE_COLUMNS = [
  "cpu_model", "cpu_cores", "cpu_mhz", "cpu_usage_pct", "memory_mb", "memory_used_mb", "vendor", "model", "hypervisor_version",
] as const satisfies ReadonlyArray<keyof HostHardware>;

/** Saves what the driver could read and keeps the rest of the row. */
function saveHostHardware(db: DatabaseSync, hostId: string, hardware: HostHardware): boolean {
  const known = HARDWARE_COLUMNS.flatMap((column) => {
    const value = hardware[column];
    return value === undefined ? [] : [{ column, value }];
  });
  if (!known.length) return false;
  db.prepare(`UPDATE hosts SET ${known.map((k) => `${k.column} = ?`).join(", ")} WHERE id = ?`).run(...known.map((k) => k.value), hostId);
  return true;
}

export async function syncHostHardwareStats(
  ctx: ParityServerContext,
  hostId: string,
): Promise<HostHardwareSyncResult> {
  ensureFleetTelemetryHook(ctx);
  const host = ctx.getHost(hostId);
  const readRow = () => ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
  let currentRow = readRow();
  if (!currentRow) {
    throw new Error(`Host ${hostId} not found`);
  }

  if (host.driver !== "esxi-bridge") {
    const hardware = await ctx.drivers.get(host.driver).readHardware?.(host);
    const updated = hardware ? saveHostHardware(ctx.db, hostId, hardware) : false;
    if (updated) currentRow = readRow() ?? currentRow;
    const memMb = Number(currentRow.memory_mb || 0);
    const memUsedMb = Number(currentRow.memory_used_mb || 0);
    recordTelemetrySample(ctx.db, "host", hostId, {
      cpu_usage_pct: Number(currentRow.cpu_usage_pct || 0),
      memory_usage_pct: memMb > 0 ? (memUsedMb / memMb) * 100 : 0,
      memory_active_mb: memUsedMb,
    });
    return {
      host_id: hostId,
      updated,
      host: currentRow,
      esxi_hosts: [],
    };
  }

  const transport = ctx.vcenterFor(host);
  const esxiHosts = await listHostHardwareStats(transport, host);
  if (esxiHosts.length === 0) {
    return {
      host_id: hostId,
      updated: false,
      host: currentRow,
      esxi_hosts: [],
    };
  }

  const totalCores = esxiHosts.reduce((sum, item) => sum + Math.max(0, item.cpu_cores), 0);
  const totalMemMb = esxiHosts.reduce((sum, item) => sum + Math.max(0, item.memory_mb), 0);
  const totalMemUsedMb = esxiHosts.reduce((sum, item) => sum + Math.max(0, item.memory_used_mb), 0);
  const totalCapacityMhz = esxiHosts.reduce(
    (sum, item) => sum + Math.max(0, item.cpu_cores * item.cpu_mhz),
    0,
  );
  const totalUsedMhz = esxiHosts.reduce(
    (sum, item) => sum + (Math.max(0, item.cpu_cores * item.cpu_mhz) * item.cpu_usage_pct) / 100,
    0,
  );

  const weightedCpuPct =
    totalCapacityMhz > 0
      ? Math.min(100, Number(((totalUsedMhz / totalCapacityMhz) * 100).toFixed(1)))
      : Number(
          (esxiHosts.reduce((sum, item) => sum + item.cpu_usage_pct, 0) / esxiHosts.length).toFixed(1),
        );
  const avgCpuMhz =
    totalCores > 0
      ? Math.round(totalCapacityMhz / totalCores)
      : esxiHosts[0]?.cpu_mhz || Number(currentRow.cpu_mhz || 2400);

  const cpuModel =
    esxiHosts.find((item) => item.cpu_model.trim().length > 0)?.cpu_model ||
    String(currentRow.cpu_model ?? "");
  const vendor =
    esxiHosts.find((item) => item.vendor.trim().length > 0)?.vendor ||
    String(currentRow.vendor ?? "");
  const model =
    esxiHosts.find((item) => item.model.trim().length > 0)?.model ||
    String(currentRow.model ?? "");
  const version =
    esxiHosts.find((item) => item.version.trim().length > 0)?.version ||
    String(currentRow.hypervisor_version ?? "");
  const maintenanceMode = esxiHosts.every((item) => item.in_maintenance_mode) ? 1 : 0;
  const status = esxiHosts.some((item) => item.connection_state.toLowerCase() === "connected")
    ? "connected"
    : "disconnected";
  const primaryExternalId = esxiHosts[0]?.external_id ?? null;

  const finalCores = totalCores > 0 ? totalCores : Number(currentRow.cpu_cores || 1);
  const finalMemMb = totalMemMb > 0 ? totalMemMb : Number(currentRow.memory_mb || 1024);

  ctx.db
    .prepare(
      `
      UPDATE hosts
      SET cpu_cores = ?,
          cpu_mhz = ?,
          cpu_model = ?,
          cpu_usage_pct = ?,
          memory_mb = ?,
          memory_used_mb = ?,
          vendor = ?,
          model = ?,
          hypervisor_version = ?,
          maintenance_mode = ?,
          status = ?,
          external_id = COALESCE(NULLIF(external_id, ''), ?)
      WHERE id = ?
    `,
    )
    .run(
      finalCores,
      avgCpuMhz,
      cpuModel,
      weightedCpuPct,
      finalMemMb,
      totalMemUsedMb,
      vendor,
      model,
      version,
      maintenanceMode,
      status,
      primaryExternalId,
      hostId,
    );

  const memUsagePct = finalMemMb > 0 ? Number(((totalMemUsedMb / finalMemMb) * 100).toFixed(2)) : 0;
  recordTelemetrySample(ctx.db, "host", hostId, {
    cpu_usage_pct: weightedCpuPct,
    cpu_usagemhz: Math.round(totalUsedMhz),
    memory_usage_pct: memUsagePct,
    memory_active_mb: totalMemUsedMb,
    disk_kbps: 0,
    net_kbps: 0,
  });

  const updatedHost =
    (ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined) ??
    null;

  return {
    host_id: hostId,
    updated: true,
    host: updatedHost,
    esxi_hosts: esxiHosts,
  };
}

function mapAuditOrTaskEvents(
  ctx: ParityServerContext,
  opts: { hostId?: string; vmId?: string; vmName?: string; hostName?: string; limit: number },
): MonitoringEventItem[] {
  const out: MonitoringEventItem[] = [];

  const taskRows = ctx.db
    .prepare("SELECT * FROM tasks ORDER BY started_at DESC LIMIT ?")
    .all(Math.min(200, opts.limit * 2)) as Array<{
    id: string;
    action: string;
    target_type: string;
    target_id: string;
    target_name: string;
    actor: string;
    status: string;
    detail: string;
    started_at: string;
    completed_at: string | null;
  }>;

  for (const t of taskRows) {
    if (opts.vmId && !(t.target_type === "vm" && t.target_id === opts.vmId)) continue;
    if (opts.hostId && !opts.vmId && !(t.target_type === "host" && t.target_id === opts.hostId)) continue;
    const severity: RemoteVcenterEvent["severity"] =
      t.status === "error" ? "error" : t.status === "running" ? "warning" : "info";
    out.push({
      key: t.id,
      event_type: `opensphere.task.${t.action}`,
      severity,
      created_time: t.completed_at ?? t.started_at,
      user_name: t.actor,
      vm_name: t.target_type === "vm" ? t.target_name : (opts.vmName ?? null),
      host_name: t.target_type === "host" ? t.target_name : (opts.hostName ?? null),
      message: t.detail || `${t.action} on ${t.target_name} (${t.status})`,
      source: "opensphere",
      host_id: opts.hostId ?? (t.target_type === "host" ? t.target_id : null),
    });
  }

  if (!opts.hostId && !opts.vmId) {
    const auditRows = ctx.db
      .prepare("SELECT id, timestamp, actor, action, resource, outcome FROM audit_events ORDER BY seq DESC LIMIT ?")
      .all(opts.limit) as Array<{
      id: string;
      timestamp: string;
      actor: string;
      action: string;
      resource: string;
      outcome: string;
    }>;

    for (const a of auditRows) {
      if (a.action.startsWith("mcp.") && a.outcome === "success") continue;
      const severity: RemoteVcenterEvent["severity"] =
        a.outcome === "error" || a.outcome === "denied"
          ? "error"
          : a.action.startsWith("auth.")
            ? "user"
            : "info";
      out.push({
        key: a.id,
        event_type: `opensphere.audit.${a.action}`,
        severity,
        created_time: a.timestamp,
        user_name: a.actor,
        vm_name: null,
        host_name: null,
        message: `${a.action} on ${a.resource} (${a.outcome})`,
        source: "opensphere",
        host_id: null,
      });
    }
  }

  return out;
}

export async function listMonitoringEvents(
  ctx: ParityServerContext,
  opts?: { host_id?: string; vm_id?: string; severity?: string; limit?: number },
): Promise<{ items: MonitoringEventItem[]; total: number; warnings: string[] }> {
  ensureFleetTelemetryHook(ctx);
  const limit = clampInt(opts?.limit, 50, 1, 500);
  const warnings: string[] = [];
  const collected: MonitoringEventItem[] = [];

  if (opts?.vm_id) {
    const { vm, host, spec } = ctx.getVmAndHost(opts.vm_id);
    if (opts.host_id && host.id !== opts.host_id) {
      ctx.getHost(opts.host_id);
      return { items: [], total: 0, warnings };
    }
    if (host.driver === "esxi-bridge" && spec.external_id) {
      try {
        const remote = await listVcenterEvents(ctx.vcenterFor(host), host, {
          vmExternalId: spec.external_id,
          limit,
        });
        for (const ev of remote) {
          collected.push({
            ...ev,
            vm_name: ev.vm_name ?? String(vm.name),
            host_name: ev.host_name ?? host.name,
            source: "vcenter",
            host_id: host.id,
          });
        }
      } catch (err: unknown) {
        warnings.push(`${host.name}: ${sanitizeErrorMessage(err)}`);
      }
    }
    if (host.driver !== "esxi-bridge" || !opts.host_id) {
      collected.push(
        ...mapAuditOrTaskEvents(ctx, {
          hostId: host.id,
          vmId: String(vm.id),
          vmName: String(vm.name),
          hostName: host.name,
          limit,
        }),
      );
    }
  } else if (opts?.host_id) {
    const host = ctx.getHost(opts.host_id);
    if (host.driver === "esxi-bridge") {
      const remote = await listVcenterEvents(ctx.vcenterFor(host), host, { limit });
      for (const ev of remote) {
        collected.push({
          ...ev,
          host_name: ev.host_name ?? host.name,
          source: "vcenter",
          host_id: host.id,
        });
      }
    } else {
      collected.push(
        ...mapAuditOrTaskEvents(ctx, {
          hostId: host.id,
          hostName: host.name,
          limit,
        }),
      );
    }
  } else {
    const vcenterHostRows = ctx.db
      .prepare("SELECT id FROM hosts WHERE driver = 'esxi-bridge' ORDER BY name ASC")
      .all() as Array<{ id: string }>;

    const batches = await Promise.all(
      vcenterHostRows.map(async (row) => {
        const host = ctx.getHost(row.id);
        try {
          const remote = await listVcenterEvents(ctx.vcenterFor(host), host, { limit });
          return {
            items: remote.map((ev) => ({
              ...ev,
              host_name: ev.host_name ?? host.name,
              source: "vcenter" as const,
              host_id: host.id,
            })),
            warning: null,
          };
        } catch (err: unknown) {
          return { items: [] as MonitoringEventItem[], warning: `${host.name}: ${sanitizeErrorMessage(err)}` };
        }
      }),
    );
    for (const b of batches) {
      collected.push(...b.items);
      if (b.warning) warnings.push(b.warning);
    }
    collected.push(...mapAuditOrTaskEvents(ctx, { limit }));
  }

  const filtered = opts?.severity
    ? collected.filter((ev) => ev.severity === opts.severity)
    : collected;

  filtered.sort((a, b) => b.created_time.localeCompare(a.created_time));
  const sliced = filtered.slice(0, limit);
  return { items: sliced, total: sliced.length, warnings };
}

export async function listMonitoringVcenterTasks(
  ctx: ParityServerContext,
  opts?: { host_id?: string; limit?: number },
): Promise<{ items: MonitoringTaskItem[]; total: number; warnings: string[] }> {
  const limit = clampInt(opts?.limit, 50, 1, 500);
  const warnings: string[] = [];
  const items: MonitoringTaskItem[] = [];

  if (opts?.host_id) {
    const host = ctx.getHost(opts.host_id);
    if (host.driver !== "esxi-bridge") {
      return { items: [], total: 0, warnings };
    }
    const remote = await listVcenterRecentTasks(ctx.vcenterFor(host), host, limit);
    for (const t of remote) {
      items.push({ ...t, host_id: host.id, host_name: host.name });
    }
  } else {
    const hostRows = ctx.db
      .prepare("SELECT id FROM hosts WHERE driver = 'esxi-bridge' ORDER BY name ASC")
      .all() as Array<{ id: string }>;
    const batches = await Promise.all(
      hostRows.map(async (row) => {
        const host = ctx.getHost(row.id);
        try {
          const remote = await listVcenterRecentTasks(ctx.vcenterFor(host), host, limit);
          return { items: remote.map((t) => ({ ...t, host_id: host.id, host_name: host.name })), warning: null };
        } catch (err: unknown) {
          return { items: [] as MonitoringTaskItem[], warning: `${host.name}: ${sanitizeErrorMessage(err)}` };
        }
      }),
    );
    for (const b of batches) {
      items.push(...b.items);
      if (b.warning) warnings.push(b.warning);
    }
  }

  items.sort((a, b) => (b.start_time ?? "").localeCompare(a.start_time ?? ""));
  const sliced = items.slice(0, limit);
  return { items: sliced, total: sliced.length, warnings };
}

export async function listMonitoringAlarms(
  ctx: ParityServerContext,
  opts?: { host_id?: string },
): Promise<{ items: MonitoringAlarmItem[]; total: number; warnings: string[] }> {
  const warnings: string[] = [];
  const items: MonitoringAlarmItem[] = [];

  if (opts?.host_id) {
    const host = ctx.getHost(opts.host_id);
    if (host.driver !== "esxi-bridge") {
      return { items: [], total: 0, warnings };
    }
    const remote = await listTriggeredAlarms(ctx.vcenterFor(host), host);
    for (const a of remote) {
      items.push({ ...a, host_id: host.id, host_name: host.name });
    }
  } else {
    const hostRows = ctx.db
      .prepare("SELECT id FROM hosts WHERE driver = 'esxi-bridge' ORDER BY name ASC")
      .all() as Array<{ id: string }>;
    const batches = await Promise.all(
      hostRows.map(async (row) => {
        const host = ctx.getHost(row.id);
        try {
          const remote = await listTriggeredAlarms(ctx.vcenterFor(host), host);
          return { items: remote.map((a) => ({ ...a, host_id: host.id, host_name: host.name })), warning: null };
        } catch (err: unknown) {
          return { items: [] as MonitoringAlarmItem[], warning: `${host.name}: ${sanitizeErrorMessage(err)}` };
        }
      }),
    );
    for (const b of batches) {
      items.push(...b.items);
      if (b.warning) warnings.push(b.warning);
    }
  }

  return { items, total: items.length, warnings };
}

export async function acknowledgeMonitoringAlarm(
  ctx: ParityServerContext,
  input: {
    host_id: string;
    entity_type: string;
    entity_ref: string;
    alarm_ref: string;
  },
  actor: string,
): Promise<{
  ok: boolean;
  host_id: string;
  entity_type: string;
  entity_ref: string;
  alarm_ref: string;
  acknowledged_by: string;
  driver_execution: DriverExecutionResult;
}> {
  const host = ctx.getHost(input.host_id);
  if (host.driver !== "esxi-bridge") {
    throw new Error(`Host ${host.name} uses driver ${host.driver}; only esxi-bridge hosts support vCenter alarms`);
  }
  const safeEntityType = assertVcenterSafeId(input.entity_type, "entity_type");
  const safeEntityRef = assertVcenterSafeId(input.entity_ref, "entity_ref");
  const safeAlarmRef = assertVcenterSafeId(input.alarm_ref, "alarm_ref");

  const res = await acknowledgeTriggeredAlarm(
    ctx.vcenterFor(host),
    host,
    safeEntityType,
    safeEntityRef,
    safeAlarmRef,
    actor,
  );

  ctx.sso.recordAudit(
    actor,
    "vcenter.alarm.acknowledge",
    `${safeEntityType}:${safeEntityRef}:${safeAlarmRef}`,
    res.ok ? "success" : "error",
    {
      host_id: host.id,
      entity_type: safeEntityType,
      entity_ref: safeEntityRef,
      alarm_ref: safeAlarmRef,
      live_executed: res.live_executed,
      dry_run: res.dry_run,
    },
  );

  if (!res.ok) {
    throw Object.assign(new Error(res.detail), { statusCode: 502 });
  }

  return {
    ok: true,
    host_id: host.id,
    entity_type: safeEntityType,
    entity_ref: safeEntityRef,
    alarm_ref: safeAlarmRef,
    acknowledged_by: actor,
    driver_execution: res,
  };
}

function buildRingBufferResult(
  ctx: ParityServerContext,
  entityType: "vm" | "host",
  entityId: string,
  entityExternalId: string,
  rangeMinutes: number,
  driver: DriverKind,
): EntityPerfResult {
  const ringMap = getDbRingMap(ctx.db);
  const key = `${entityType}:${entityId}`;
  let bucket = ringMap.get(key) ?? [];

  if (bucket.length === 0) {
    captureSnapshotFromDb(ctx);
    bucket = ringMap.get(key) ?? [];
  }

  const cutoffMs = Date.now() - rangeMinutes * 60 * 1000;
  const windowed = bucket.filter((s) => {
    const parsed = Date.parse(s.timestamp);
    return !Number.isFinite(parsed) || parsed >= cutoffMs;
  });
  const activeSamples = windowed.length > 0 ? windowed : bucket;

  const timestamps = activeSamples.map((s) => s.timestamp);
  const series: PerfMetricSeries[] =
    activeSamples.length === 0
      ? []
      : [
          {
            metric_id: "cpu.usage.average",
            group: "cpu",
            name: "usage",
            unit: "percent",
            rollup: "average",
            timestamps,
            values: activeSamples.map((s) => s.cpu_usage_pct),
          },
          {
            metric_id: "cpu.usagemhz.average",
            group: "cpu",
            name: "usagemhz",
            unit: "megaHertz",
            rollup: "average",
            timestamps,
            values: activeSamples.map((s) => s.cpu_usagemhz),
          },
          {
            metric_id: "mem.usage.average",
            group: "mem",
            name: "usage",
            unit: "percent",
            rollup: "average",
            timestamps,
            values: activeSamples.map((s) => s.memory_usage_pct),
          },
          {
            metric_id: "mem.active.average",
            group: "mem",
            name: "active",
            unit: "megaBytes",
            rollup: "average",
            timestamps,
            values: activeSamples.map((s) => s.memory_active_mb),
          },
          {
            metric_id: "disk.usage.average",
            group: "disk",
            name: "usage",
            unit: "kiloBytesPerSecond",
            rollup: "average",
            timestamps,
            values: activeSamples.map((s) => s.disk_kbps),
          },
          {
            metric_id: "net.usage.average",
            group: "net",
            name: "usage",
            unit: "kiloBytesPerSecond",
            rollup: "average",
            timestamps,
            values: activeSamples.map((s) => s.net_kbps),
          },
        ];

  return {
    entity_type: entityType,
    entity_id: entityId,
    entity_external_id: entityExternalId,
    interval_sec: 20,
    source: "live_ring_buffer",
    series: driver === "simulator" ? series : series.filter(({ group, values }) => {
      const measured = group === "cpu" || group === "mem"
        ? entityType === "host" || ctx.drivers.get(driver).vmQuickStats !== undefined
        : false;
      // The sample rows store 0 for what a driver never measures; only an outside feed fills those in.
      return measured || values.some((value) => value !== 0);
    }),
  };
}

export async function queryMonitoringPerformance(
  ctx: ParityServerContext,
  entityType: "vm" | "host",
  entityId: string,
  rangeMinutes = 60,
): Promise<EntityPerfResult> {
  ensureFleetTelemetryHook(ctx);
  const clampedRange = clampInt(rangeMinutes, 60, 5, 1440);

  if (entityType === "vm") {
    const { vm, host, spec } = ctx.getVmAndHost(entityId);
    const extId = spec.external_id ?? String(vm.id);
    if (host.driver === "esxi-bridge" && spec.external_id) {
      const transport = ctx.vcenterFor(host);
      if (transport.canExecuteLiveHttp()) {
        const remote = await queryEntityPerformance(
          transport,
          host,
          "VirtualMachine",
          spec.external_id,
          String(vm.id),
          clampedRange,
        );
        if (remote.series.length > 0) {
          return remote;
        }
      }
    }
    return buildRingBufferResult(ctx, "vm", String(vm.id), extId, clampedRange, host.driver);
  }

  const host = ctx.getHost(entityId);
  const hostRow = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(host.id) as Record<string, unknown> | undefined;
  let hostExtId =
    hostRow && typeof hostRow.external_id === "string" && hostRow.external_id.trim()
      ? hostRow.external_id.trim()
      : "";

  if (host.driver === "esxi-bridge") {
    const transport = ctx.vcenterFor(host);
    if (transport.canExecuteLiveHttp()) {
      if (!hostExtId) {
        try {
          const synced = await syncHostHardwareStats(ctx, host.id);
          hostExtId = synced.esxi_hosts[0]?.external_id ?? "";
        } catch {
          hostExtId = "";
        }
      }
      if (hostExtId) {
        const remote = await queryEntityPerformance(
          transport,
          host,
          "HostSystem",
          hostExtId,
          host.id,
          clampedRange,
        );
        if (remote.series.length > 0) {
          return remote;
        }
      }
    }
  }

  return buildRingBufferResult(ctx, "host", host.id, hostExtId || host.id, clampedRange, host.driver);
}

function sendCaughtProblem(http: ParityHttpHelpers, title: string, err: unknown): void {
  const detail = sanitizeErrorMessage(err);
  const statusFromErr =
    err !== null && typeof err === "object" && "statusCode" in err && typeof err.statusCode === "number"
      ? err.statusCode
      : /not found$/i.test(detail)
        ? 404
        : /^Invalid |^Missing |only esxi-bridge/i.test(detail)
          ? 400
          : 502;
  http.sendProblem(statusFromErr, title, detail);
}

export const monitoringRestHandler: ParityRestHandler = async (
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> => {
  const { pathname, method, url } = http;

  if (pathname === "/api/v1/monitoring/events" && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    try {
      const hostId = url.searchParams.get("host_id")?.trim() || undefined;
      const vmId = url.searchParams.get("vm_id")?.trim() || undefined;
      const severity = url.searchParams.get("severity")?.trim() || undefined;
      const limit = clampInt(url.searchParams.get("limit"), 50, 1, 500);
      const res = await listMonitoringEvents(ctx, {
        host_id: hostId,
        vm_id: vmId,
        severity,
        limit,
      });
      http.sendJson(200, res);
    } catch (err: unknown) {
      sendCaughtProblem(http, "Failed to query monitoring events", err);
    }
    return true;
  }

  if (pathname === "/api/v1/monitoring/vcenter-tasks" && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    try {
      const hostId = url.searchParams.get("host_id")?.trim() || undefined;
      const limit = clampInt(url.searchParams.get("limit"), 50, 1, 500);
      const res = await listMonitoringVcenterTasks(ctx, { host_id: hostId, limit });
      http.sendJson(200, res);
    } catch (err: unknown) {
      sendCaughtProblem(http, "Failed to query vCenter tasks", err);
    }
    return true;
  }

  if (pathname === "/api/v1/monitoring/alarms" && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    try {
      const hostId = url.searchParams.get("host_id")?.trim() || undefined;
      const res = await listMonitoringAlarms(ctx, { host_id: hostId });
      http.sendJson(200, res);
    } catch (err: unknown) {
      sendCaughtProblem(http, "Failed to query triggered alarms", err);
    }
    return true;
  }

  if (pathname === "/api/v1/monitoring/alarms/acknowledge" && method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const body = await http.readJsonBody();
      const hostId = typeof body.host_id === "string" ? body.host_id.trim() : "";
      const entityType = typeof body.entity_type === "string" ? body.entity_type.trim() : "";
      const entityRef = typeof body.entity_ref === "string" ? body.entity_ref.trim() : "";
      const alarmRef = typeof body.alarm_ref === "string" ? body.alarm_ref.trim() : "";
      if (!hostId || !entityType || !entityRef || !alarmRef) {
        http.sendProblem(
          400,
          "Invalid alarm acknowledgement request",
          "Missing required fields: host_id, entity_type, entity_ref, alarm_ref",
          "invalid_request",
        );
        return true;
      }
      const res = await acknowledgeMonitoringAlarm(
        ctx,
        {
          host_id: hostId,
          entity_type: entityType,
          entity_ref: entityRef,
          alarm_ref: alarmRef,
        },
        p.username,
      );
      http.replyIdem(200, res);
    } catch (err: unknown) {
      sendCaughtProblem(http, "Failed to acknowledge vCenter alarm", err);
    }
    return true;
  }

  if (pathname === "/api/v1/monitoring/performance" && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    try {
      const rawType = url.searchParams.get("entity_type")?.trim() ?? "";
      const entityId = url.searchParams.get("entity_id")?.trim() ?? "";
      if ((rawType !== "vm" && rawType !== "host") || !entityId) {
        http.sendProblem(
          400,
          "Invalid performance query",
          "Query parameters entity_type ('vm' or 'host') and entity_id are required",
          "invalid_request",
        );
        return true;
      }
      const rangeMinutes = clampInt(url.searchParams.get("range_minutes"), 60, 5, 1440);
      const perf = await queryMonitoringPerformance(ctx, rawType, entityId, rangeMinutes);
      http.sendJson(200, perf);
    } catch (err: unknown) {
      sendCaughtProblem(http, "Failed to query performance metrics", err);
    }
    return true;
  }

  const syncMatch = /^\/api\/v1\/monitoring\/hosts\/([^/]+)\/sync-stats$/.exec(pathname);
  if (syncMatch && method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const hostId = decodeURIComponent(syncMatch[1] ?? "");
      const res = await syncHostHardwareStats(ctx, hostId);
      http.replyIdem(200, res);
    } catch (err: unknown) {
      sendCaughtProblem(http, "Failed to sync ESXi host hardware stats", err);
    }
    return true;
  }

  return false;
};
