import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import type { McpToolDef } from "./mcp-server.js";
import type { AuthPrincipal } from "../sso/oidc.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  acknowledgeMonitoringAlarm,
  listMonitoringAlarms,
  listMonitoringEvents,
  listMonitoringVcenterTasks,
  queryMonitoringPerformance,
} from "../virtualization/vcenter-monitoring.js";

const MONITORING_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_vcenter_events",
    title: "List vCenter and Fleet Events",
    description:
      "List recent vCenter EventManager events (plus OpenSphere audit and task events when unscoped), optionally filtered by host_id, vm_id, or severity. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "monitoring", "events", "read"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: SAFE_ID_PROP,
        vm_id: SAFE_ID_PROP,
        severity: {
          type: "string",
          enum: ["info", "warning", "error", "user"],
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 500,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_list_vcenter_tasks",
    title: "List vCenter Recent Tasks",
    description:
      "List recent tasks as vCenter itself reports them, for one registered vCenter or all of them. Use it to follow work started in vCenter. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "monitoring", "tasks", "read"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: SAFE_ID_PROP,
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 500,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_list_alarms",
    title: "List Triggered vCenter Alarms",
    description:
      "List triggered vSphere alarms with their status, object and whether someone acknowledged them, for one vCenter or all. Mark one as seen with opensphere_acknowledge_alarm. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "monitoring", "alarms", "read"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: SAFE_ID_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_acknowledge_alarm",
    title: "Acknowledge Triggered vCenter Alarm",
    description:
      "Mark a triggered vCenter alarm as seen. It stays active until its cause is fixed. Find the references with opensphere_list_alarms. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    idempotent: true,
    openWorld: true,
    tags: ["vcenter", "monitoring", "alarms"],
    inputSchema: {
      type: "object",
      required: ["host_id", "entity_type", "entity_ref", "alarm_ref"],
      properties: {
        host_id: SAFE_ID_PROP,
        entity_type: {
          type: "string",
          minLength: 1,
          maxLength: 64,
          pattern: "^[A-Za-z][A-Za-z0-9_]{0,63}$",
        },
        entity_ref: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          pattern: "^[A-Za-z0-9][A-Za-z0-9._:\\[\\]-]{0,127}$",
        },
        alarm_ref: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          pattern: "^[A-Za-z0-9][A-Za-z0-9._:\\[\\]-]{0,127}$",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_query_performance",
    title: "Query Entity Performance Metrics",
    description:
      "Query real-time or historical CPU, memory, disk, and network time-series metrics for a VM or host via vCenter PerformanceManager, vStats, or OpenSphere's live telemetry ring buffer. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "monitoring", "performance", "read"],
    inputSchema: {
      type: "object",
      required: ["entity_type", "entity_id"],
      properties: {
        entity_type: {
          type: "string",
          enum: ["vm", "host"],
        },
        entity_id: SAFE_ID_PROP,
        range_minutes: {
          type: "integer",
          minimum: 5,
          maximum: 1440,
        },
      },
      additionalProperties: false,
    },
  },
];

export const monitoringMcpModule: ParityMcpModule = {
  tools: MONITORING_TOOLS,

  planDryRun(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): DryRunEnvelope | undefined {
    if (toolName !== "opensphere_acknowledge_alarm") {
      return undefined;
    }

    const errors: string[] = [];
    const warnings: string[] = [];
    const hostId = String(args.host_id ?? "").trim();
    const entityType = String(args.entity_type ?? "").trim();
    const entityRef = String(args.entity_ref ?? "").trim();
    const alarmRef = String(args.alarm_ref ?? "").trim();

    const hostRow = ctx.db
      .prepare("SELECT id, name, address, driver, status, maintenance_mode FROM hosts WHERE id = ?")
      .get(hostId) as
      | {
          id: string;
          name: string;
          address: string;
          driver: string;
          status: string;
          maintenance_mode: number;
        }
      | undefined;

    if (!hostRow) {
      errors.push(`Host ${hostId} not found`);
    } else {
      if (hostRow.driver !== "esxi-bridge") {
        errors.push(
          `Host ${hostRow.name} uses driver ${hostRow.driver}; only esxi-bridge hosts support vCenter alarms`,
        );
      }
      if (hostRow.status !== "connected") {
        warnings.push(`Host ${hostRow.name} is ${hostRow.status}`);
      }
    }

    for (const [val, label] of [
      [entityType, "entity_type"],
      [entityRef, "entity_ref"],
      [alarmRef, "alarm_ref"],
    ] as const) {
      try {
        assertVcenterSafeId(val, label);
      } catch (err: unknown) {
        errors.push(err instanceof Error ? err.message : String(err));
      }
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      plan: {
        operation: "vcenter.alarm.acknowledge",
        host: hostRow
          ? {
              id: hostRow.id,
              name: hostRow.name,
              address: hostRow.address,
              driver: hostRow.driver,
            }
          : null,
        entity_type: entityType,
        entity_ref: entityRef,
        alarm_ref: alarmRef,
        acknowledged_by: principal.username,
      },
    };
  },

  execute(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): Promise<unknown> | undefined {
    switch (toolName) {
      case "opensphere_list_vcenter_events":
        return listMonitoringEvents(ctx, {
          host_id: typeof args.host_id === "string" ? args.host_id : undefined,
          vm_id: typeof args.vm_id === "string" ? args.vm_id : undefined,
          severity: typeof args.severity === "string" ? args.severity : undefined,
          limit: typeof args.limit === "number" ? args.limit : undefined,
        });

      case "opensphere_list_vcenter_tasks":
        return listMonitoringVcenterTasks(ctx, {
          host_id: typeof args.host_id === "string" ? args.host_id : undefined,
          limit: typeof args.limit === "number" ? args.limit : undefined,
        });

      case "opensphere_list_alarms":
        return listMonitoringAlarms(ctx, {
          host_id: typeof args.host_id === "string" ? args.host_id : undefined,
        });

      case "opensphere_acknowledge_alarm":
        return acknowledgeMonitoringAlarm(
          ctx,
          {
            host_id: String(args.host_id),
            entity_type: String(args.entity_type),
            entity_ref: String(args.entity_ref),
            alarm_ref: String(args.alarm_ref),
          },
          `agent:${principal.username}`,
        );

      case "opensphere_query_performance":
        return queryMonitoringPerformance(
          ctx,
          args.entity_type === "host" ? "host" : "vm",
          String(args.entity_id),
          typeof args.range_minutes === "number" ? args.range_minutes : 60,
        );

      default:
        return undefined;
    }
  },
};
