import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
} from "../virtualization/parity-context.js";
import { checkAgentWrite } from "../virtualization/fleet-operator.js";
import {
  changeVcenterTask,
  createScheduledTask,
  createVcenterTask,
  deleteScheduledTask,
  getConsolePolicy,
  getVmrcLink,
  guardTaskVm,
  listScheduledTasks,
  prepareVcenterTask,
  runScheduledTask,
  setConsolePolicy,
  validateScheduledTaskInput,
  manageVmLease,
  validateAndPlanVmLease,
} from "../virtualization/vcenter-scheduled-tasks.js";

const SCHEDULE_CONFIG = {
  type: "object",
  properties: {
    at: { type: "string", minLength: 1, maxLength: 64, description: "ISO date and time for a one-time task." },
    interval_minutes: { type: "integer", minimum: 1, maximum: 525600 },
    hour: { type: "integer", minimum: 0, maximum: 23 },
    minute: { type: "integer", minimum: 0, maximum: 59 },
    interval: { type: "integer", minimum: 1, maximum: 2147483647 },
    weekday: { type: "integer", minimum: 0, maximum: 6 },
  },
  additionalProperties: false,
};

const ACTION_CONFIG = {
  type: "object",
  properties: {
    action: { type: "string", enum: ["on", "off", "reset", "suspend", "shutdown", "reboot"] },
    name: { type: "string", maxLength: 128 },
    description: { type: "string", maxLength: 1024 },
    policy: { type: "string", maxLength: 128 },
    memory: { type: "boolean" },
    quiesce: { type: "boolean" },
    retention_count: { type: "integer", minimum: 0, maximum: 10000 },
  },
  additionalProperties: false,
};

const TASK_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_scheduled_tasks",
    title: "List Scheduled Tasks",
    description: "List the scheduled tasks configured in OpenSphere. Use it to find the task_id for opensphere_run_scheduled_task or opensphere_delete_scheduled_task. Read-only.",
    minRole: "ReadOnly", mutating: false, tags: ["tasks", "schedule", "read"],
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "opensphere_create_scheduled_task",
    title: "Create Scheduled Task",
    description: "Schedule a VM, host or backup operation to run later or repeatedly. Check it with opensphere_list_scheduled_tasks and run it at once with opensphere_run_scheduled_task. Supports dry_run=true.",
    minRole: "Operator", mutating: true, tags: ["tasks", "schedule"],
    inputSchema: {
      type: "object",
      required: ["name", "action", "schedule_type", "schedule_config", "action_config"],
      properties: {
        name: { type: "string", minLength: 1, maxLength: 128 },
        action: { type: "string", enum: ["vm.snapshot", "vm.power", "vm.backup", "host.sync", "backups.prune"] },
        target_id: SAFE_ID_PROP,
        vcenter_host_id: SAFE_ID_PROP,
        schedule_type: { type: "string", enum: ["once", "interval", "hourly", "daily", "weekly"] },
        schedule_config: SCHEDULE_CONFIG,
        action_config: ACTION_CONFIG,
        enabled: { type: "boolean" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_run_scheduled_task",
    title: "Run Scheduled Task",
    description: "Run a scheduled task now instead of waiting for its next time. Give task_id for an OpenSphere task, or both vcenter_host_id and vcenter_task_ref for a task in vCenter. The task performs its real action. Supports dry_run=true.",
    minRole: "Operator", mutating: true, destructive: true, openWorld: true, tags: ["tasks", "schedule"],
    inputSchema: { type: "object", properties: { task_id: SAFE_ID_PROP, vcenter_host_id: SAFE_ID_PROP, vcenter_task_ref: SAFE_ID_PROP, dry_run: DRY_RUN_PROP }, additionalProperties: false },
  },
  {
    name: "opensphere_delete_scheduled_task",
    title: "Delete Scheduled Task",
    description: "Delete a scheduled task so it never runs again. Give task_id for an OpenSphere task, or both vcenter_host_id and vcenter_task_ref for a task that lives in vCenter. Supports dry_run=true.",
    minRole: "Operator", mutating: true, destructive: true, tags: ["tasks", "schedule"],
    inputSchema: { type: "object", properties: { task_id: SAFE_ID_PROP, vcenter_host_id: SAFE_ID_PROP, vcenter_task_ref: SAFE_ID_PROP, dry_run: DRY_RUN_PROP }, additionalProperties: false },
  },
  {
    name: "opensphere_acquire_vmrc_link",
    title: "Acquire VMRC Link",
    description: "Get a link that opens a VM's console in VMware Remote Console. Works only for VMs on vCenter or ESXi (esxi-bridge) hosts. The link contains a short-lived credential, so treat it as secret. Supports dry_run=true.",
    minRole: "Operator", mutating: true, openWorld: true, tags: ["console", "vmrc"],
    inputSchema: { type: "object", required: ["vm_id"], properties: { vm_id: SAFE_ID_PROP, dry_run: DRY_RUN_PROP }, additionalProperties: false },
  },
  {
    name: "opensphere_configure_console_policy",
    title: "Configure Console Policy",
    description: "Read or change the rules for VM consoles, such as how many sessions one VM may have. With no fields it only returns the current policy. Supports dry_run=true.",
    minRole: "Administrator", mutating: true, idempotent: true, tags: ["console", "policy"],
    inputSchema: {
      type: "object",
      properties: {
        max_concurrent_per_vm: { type: "integer", minimum: 1, maximum: 100 },
        lock_guest_on_disconnect: { type: "boolean" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_vm_lease",
    title: "Manage Ephemeral VM Sandbox Lease",
    description: "Inspect, set, extend, or clear an automatic TTL expiration lease on a sandbox VM (power_off, revert_snapshot, or delete on expiry). Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    idempotent: true,
    tags: ["vm", "sandbox", "scheduled-tasks"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        action: { type: "string", enum: ["get", "set", "clear"] },
        ttl_minutes: { type: "integer", minimum: 1, maximum: 43200 },
        on_expire: { type: "string", enum: ["power_off", "revert_snapshot", "delete"] },
        snapshot_id: SAFE_ID_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const scheduledTasksMcpModule: ParityMcpModule = {
  tools: TASK_TOOLS,
  planDryRun(toolName, args, ctx): DryRunEnvelope | undefined {
    const errors: string[] = [];
    let plan: Record<string, unknown>;
    switch (toolName) {
      case "opensphere_create_scheduled_task": {
        const schedule = args.schedule_config as Record<string, unknown>;
        const action = args.action_config as Record<string, unknown>;
        try {
          if (args.vcenter_host_id !== undefined) {
            prepareVcenterTask(ctx, { host_id: args.vcenter_host_id, vm_id: args.target_id, name: args.name, action: args.action === "vm.power" ? "power" : args.action === "vm.snapshot" ? "snapshot" : args.action, schedule_type: args.schedule_type, schedule_config: schedule, action_config: action });
            if (args.enabled === false) throw new Error("Disabled vCenter tasks are not supported");
          } else {
            validateScheduledTaskInput({ name: args.name, action: args.action, target_id: args.target_id, schedule_type: args.schedule_type, schedule_config: schedule, action_config: action, enabled: args.enabled });
            guardTaskVm(ctx, args.action, String(args.target_id ?? ""));
          }
        } catch (error: unknown) {
          errors.push(error instanceof Error ? error.message : String(error));
        }
        plan = { operation: "scheduled_task.create", vcenter_host_id: args.vcenter_host_id, name: args.name, action: args.action, target_id: args.target_id, schedule_type: args.schedule_type, schedule_config: schedule, action_config: action, enabled: args.enabled ?? true };
        break;
      }
      case "opensphere_run_scheduled_task":
      case "opensphere_delete_scheduled_task": {
        const hasHost = typeof args.vcenter_host_id === "string", hasRef = typeof args.vcenter_task_ref === "string";
        const operation = toolName === "opensphere_run_scheduled_task" ? "scheduled_task.run" : "scheduled_task.delete";
        if (hasHost || hasRef) {
          if (!hasHost || !hasRef) errors.push("Supply both vcenter_host_id and vcenter_task_ref");
          else try { ctx.getHost(args.vcenter_host_id as string); } catch (error: unknown) { errors.push(error instanceof Error ? error.message : String(error)); }
          plan = { operation, vcenter_host_id: args.vcenter_host_id, vcenter_task_ref: args.vcenter_task_ref };
        } else {
          if (typeof args.task_id !== "string" || !ctx.db.prepare("SELECT 1 FROM scheduled_tasks WHERE id = ?").get(args.task_id)) errors.push("Scheduled task not found");
          plan = { operation, task_id: args.task_id };
        }
        break;
      }
      case "opensphere_acquire_vmrc_link":
        try {
          const { host } = ctx.getVmAndHost(String(args.vm_id));
          if (host.driver !== "esxi-bridge") throw new Error(`VMRC console links are only supported on esxi-bridge hosts (got ${host.driver})`);
        } catch (error: unknown) {
          errors.push(error instanceof Error ? error.message : String(error));
        }
        plan = { operation: "console.vmrc.acquire", vm_id: args.vm_id };
        break;
      case "opensphere_configure_console_policy":
        plan = { operation: "console.policy.configure", max_concurrent_per_vm: args.max_concurrent_per_vm, lock_guest_on_disconnect: args.lock_guest_on_disconnect };
        break;
      case "opensphere_manage_vm_lease":
        try {
          plan = { operation: "vm.lease.manage", ...validateAndPlanVmLease(ctx, args) };
        } catch (error: unknown) {
          errors.push(error instanceof Error ? error.message : String(error));
          plan = { operation: "vm.lease.manage", vm_id: args.vm_id, action: args.action ?? "set" };
        }
        break;
      default:
        return undefined;
    }
    return { valid: errors.length === 0, errors, warnings: [], plan };
  },
  execute(toolName, args, ctx, principal) {
    switch (toolName) {
      case "opensphere_list_scheduled_tasks":
        return listScheduledTasks(ctx);
      case "opensphere_create_scheduled_task":
        if (args.vcenter_host_id !== undefined) {
          if (args.enabled === false) throw new Error("Disabled vCenter tasks are not supported");
          return createVcenterTask(ctx, { host_id: args.vcenter_host_id, vm_id: args.target_id, name: args.name, action: args.action === "vm.power" ? "power" : args.action === "vm.snapshot" ? "snapshot" : args.action, schedule_type: args.schedule_type, schedule_config: args.schedule_config, action_config: args.action_config });
        }
        return createScheduledTask(ctx, {
          name: String(args.name),
          action: args.action as Parameters<typeof createScheduledTask>[1]["action"],
          target_id: typeof args.target_id === "string" ? args.target_id : undefined,
          schedule_type: args.schedule_type as Parameters<typeof createScheduledTask>[1]["schedule_type"],
          schedule_config: args.schedule_config as Parameters<typeof createScheduledTask>[1]["schedule_config"],
          action_config: args.action_config as Parameters<typeof createScheduledTask>[1]["action_config"],
          enabled: typeof args.enabled === "boolean" ? args.enabled : undefined,
        });
      case "opensphere_run_scheduled_task":
      case "opensphere_delete_scheduled_task": {
        const hasHost = typeof args.vcenter_host_id === "string", hasRef = typeof args.vcenter_task_ref === "string";
        if (hasHost || hasRef) {
          if (!hasHost || !hasRef) throw new Error("Supply both vcenter_host_id and vcenter_task_ref");
          return changeVcenterTask(ctx, args.vcenter_host_id as string, args.vcenter_task_ref as string, toolName === "opensphere_run_scheduled_task", (vmIds) => checkAgentWrite(ctx, vmIds));
        }
        if (typeof args.task_id !== "string") throw new Error("task_id is required");
        return toolName === "opensphere_run_scheduled_task" ? runScheduledTask(ctx, args.task_id, `agent:${principal.username}`) : deleteScheduledTask(ctx, args.task_id);
      }
      case "opensphere_acquire_vmrc_link":
        return getVmrcLink(ctx, String(args.vm_id), principal);
      case "opensphere_configure_console_policy":
        if (args.max_concurrent_per_vm === undefined && args.lock_guest_on_disconnect === undefined) return getConsolePolicy(ctx);
        return setConsolePolicy(ctx, {
          max_concurrent_per_vm: typeof args.max_concurrent_per_vm === "number" ? args.max_concurrent_per_vm : undefined,
          lock_guest_on_disconnect: typeof args.lock_guest_on_disconnect === "boolean" ? args.lock_guest_on_disconnect : undefined,
        });
      case "opensphere_manage_vm_lease":
        return manageVmLease(ctx, args, `agent:${principal.username}`);
      default:
        return undefined;
    }
  },
};
