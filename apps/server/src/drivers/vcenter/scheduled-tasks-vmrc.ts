import { VcenterTransport, assertVcenterSafeId, xmlAllBlocks, xmlAttr, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { DriverExecutionResult, HypervisorHost, HypervisorVmSpec, VcenterSoapSession } from "./types.js";

export type VcenterTaskScheduler =
  | { type: "once"; runAt: string }
  | { type: "hourly"; minute: number; interval?: number }
  | { type: "daily"; hour: number; minute: number; interval?: number };

export interface VcenterScheduledTaskSpec {
  name: string;
  description?: string;
  entityRef: string;
  method: string;
  scheduler: VcenterTaskScheduler;
  snapshot?: { name: string; description: string; memory: boolean; quiesce: boolean };
  enabled?: boolean;
}

export interface VcenterScheduledTask {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  entityRef: string;
  method: string;
  scheduler: VcenterTaskScheduler | null;
  nextRunTime: string | null;
  previousRunTime: string | null;
  state: string | null;
}

export interface VcenterVmrcTicket {
  ticket: string;
  uri: string;
  source: "rest" | "soap";
}

function value(xml: string, tag: string): string | null {
  const text = xmlTag(xml, tag);
  return text === null ? null : xmlUnescape(text).trim();
}

async function scheduledTaskManager(soap: VcenterSoapSession): Promise<string> {
  const response = await soap.call('<vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this></vim25:RetrieveServiceContent>');
  const manager = value(response, "scheduledTaskManager");
  if (!manager) throw new Error("vCenter does not expose a ScheduledTaskManager");
  return assertVcenterSafeId(manager, "scheduled task manager");
}

function numberInRange(n: number, min: number, max: number, label: string): number {
  if (!Number.isInteger(n) || n < min || n > max) throw new Error(`Invalid ${label}`);
  return n;
}

function schedulerXml(scheduler: VcenterTaskScheduler): string {
  switch (scheduler.type) {
    case "once": {
      if (!scheduler.runAt || !Number.isFinite(Date.parse(scheduler.runAt))) throw new Error("Invalid scheduled run time");
      return `<vim25:scheduler xsi:type="vim25:OnceTaskScheduler"><vim25:runAt>${xmlEscape(new Date(scheduler.runAt).toISOString())}</vim25:runAt></vim25:scheduler>`;
    }
    case "hourly": {
      const interval = numberInRange(scheduler.interval ?? 1, 1, 2147483647, "hourly interval");
      const minute = numberInRange(scheduler.minute, 0, 59, "minute");
      return `<vim25:scheduler xsi:type="vim25:HourlyTaskScheduler"><vim25:interval>${interval}</vim25:interval><vim25:minute>${minute}</vim25:minute></vim25:scheduler>`;
    }
    case "daily": {
      const interval = numberInRange(scheduler.interval ?? 1, 1, 2147483647, "daily interval");
      const hour = numberInRange(scheduler.hour, 0, 23, "hour");
      const minute = numberInRange(scheduler.minute, 0, 59, "minute");
      return `<vim25:scheduler xsi:type="vim25:DailyTaskScheduler"><vim25:interval>${interval}</vim25:interval><vim25:minute>${minute}</vim25:minute><vim25:hour>${hour}</vim25:hour></vim25:scheduler>`;
    }
    default:
      throw new Error("Unsupported scheduled task scheduler");
  }
}

function parseScheduler(info: string): VcenterTaskScheduler | null {
  const block = xmlAllBlocks(info, "scheduler")[0];
  if (!block) return null;
  const kind = xmlAttr(block, "scheduler", "xsi:type") ?? "";
  const intervalText = value(block, "interval");
  const minuteText = value(block, "minute");
  const hourText = value(block, "hour");
  const interval = intervalText === null ? 1 : Number(intervalText);
  const minute = minuteText === null ? NaN : Number(minuteText);
  const hour = hourText === null ? NaN : Number(hourText);
  if (kind.endsWith("OnceTaskScheduler")) {
    const runAt = value(block, "runAt");
    return runAt ? { type: "once", runAt } : null;
  }
  if (!Number.isInteger(interval) || interval < 1 || !Number.isInteger(minute) || minute < 0 || minute > 59) return null;
  if (kind.endsWith("HourlyTaskScheduler")) return { type: "hourly", interval, minute };
  if (kind.endsWith("DailyTaskScheduler") && Number.isInteger(hour) && hour >= 0 && hour <= 23) return { type: "daily", interval, hour, minute };
  return null;
}

export async function listVcenterScheduledTasks(transport: VcenterTransport, host: HypervisorHost): Promise<VcenterScheduledTask[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  return transport.withSoap(host, async (soap) => {
    const manager = await scheduledTaskManager(soap);
    const managerProps = await soap.retrieveProps("ScheduledTaskManager", [manager], ["scheduledTask"]);
    const refsXml = managerProps[0]?.props.get("scheduledTask") ?? "";
    const refs = xmlAllBlocks(refsXml, "ManagedObjectReference").map((block) => value(block, "ManagedObjectReference")).filter((ref): ref is string => Boolean(ref));
    if (!refs.length) return [];
    const tasks = await soap.retrieveProps("ScheduledTask", refs, ["info"]);
    return tasks.map((task) => {
      const info = task.props.get("info") ?? "";
      const action = xmlTag(info, "action") ?? "";
      return {
        id: task.ref,
        name: value(info, "name") ?? "",
        description: value(info, "description") ?? "",
        enabled: /^(true|1)$/i.test(value(info, "enabled") ?? ""),
        entityRef: value(info, "entity") ?? "",
        method: value(action, "name") ?? "",
        scheduler: parseScheduler(info),
        nextRunTime: value(info, "nextRunTime"),
        previousRunTime: value(info, "prevRunTime"),
        state: value(info, "state"),
      };
    });
  });
}

export async function getVcenterScheduledTaskTargetRef(transport: VcenterTransport, host: HypervisorHost, taskRef: string): Promise<string | null> {
  const ref = assertVcenterSafeId(taskRef, "scheduled task reference");
  if (!transport.canExecuteLiveHttp()) return null;
  return transport.withSoap(host, async soap => {
    const task = (await soap.retrieveProps("ScheduledTask", [ref], ["info"]))[0];
    if (!task) throw new Error(`Scheduled task ${ref} not found`);
    return value(task.props.get("info") ?? "", "entity");
  });
}

export async function createVcenterScheduledTask(transport: VcenterTransport, host: HypervisorHost, spec: VcenterScheduledTaskSpec): Promise<DriverExecutionResult> {
  const entity = transport.vmRef(spec.entityRef);
  const method = assertVcenterSafeId(spec.method, "method name");
  if (!spec.name.trim()) throw new Error("Scheduled task name is required");
  const scheduler = schedulerXml(spec.scheduler);
  let argumentsXml = "";
  if (method === "CreateSnapshot_Task") {
    const snapshot = spec.snapshot;
    if (!snapshot || !snapshot.name.trim()) throw new Error("Snapshot name is required");
    argumentsXml = [
      `<vim25:argument><vim25:value xsi:type="xsd:string">${xmlEscape(snapshot.name)}</vim25:value></vim25:argument>`,
      `<vim25:argument><vim25:value xsi:type="xsd:string">${xmlEscape(snapshot.description)}</vim25:value></vim25:argument>`,
      `<vim25:argument><vim25:value xsi:type="xsd:boolean">${snapshot.memory}</vim25:value></vim25:argument>`,
      `<vim25:argument><vim25:value xsi:type="xsd:boolean">${snapshot.quiesce}</vim25:value></vim25:argument>`,
    ].join("");
  }
  const operation = "createScheduledTask";
  const commands: DriverExecutionResult["commands"] = [{ cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "CreateScheduledTask", entity, spec.name, method] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun(operation, commands, `vCenter scheduled task ${spec.name} prepared`);
  try {
    const id = await transport.withSoap(host, async (soap) => {
      const manager = await scheduledTaskManager(soap);
      const response = await soap.call(`<vim25:CreateScheduledTask><vim25:_this type="ScheduledTaskManager">${xmlEscape(manager)}</vim25:_this><vim25:entity type="VirtualMachine">${xmlEscape(entity)}</vim25:entity><vim25:spec><vim25:name>${xmlEscape(spec.name)}</vim25:name><vim25:description>${xmlEscape(spec.description ?? "")}</vim25:description><vim25:enabled>${spec.enabled !== false}</vim25:enabled>${scheduler}<vim25:action xsi:type="vim25:MethodAction"><vim25:name>${xmlEscape(method)}</vim25:name>${argumentsXml}</vim25:action></vim25:spec></vim25:CreateScheduledTask>`);
      const ref = value(response, "returnval");
      if (!ref) throw new Error("vCenter CreateScheduledTask returned no reference");
      return assertVcenterSafeId(ref, "scheduled task reference");
    });
    return transport.okResult(operation, commands, `vCenter scheduled task ${spec.name} created`, { id });
  } catch (error: unknown) {
    return transport.failResult(operation, commands, error);
  }
}

async function changeScheduledTask(transport: VcenterTransport, host: HypervisorHost, taskRef: string, verb: "RunScheduledTask" | "RemoveScheduledTask"): Promise<DriverExecutionResult> {
  const ref = assertVcenterSafeId(taskRef, "scheduled task reference");
  const operation = verb === "RunScheduledTask" ? "runScheduledTask" : "removeScheduledTask";
  const commands: DriverExecutionResult["commands"] = [{ cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, verb, ref] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun(operation, commands, `vCenter ${verb} ${ref} prepared`);
  try {
    await transport.withSoap(host, (soap) => soap.call(`<vim25:${verb}><vim25:_this type="ScheduledTask">${xmlEscape(ref)}</vim25:_this></vim25:${verb}>`));
    return transport.okResult(operation, commands, `vCenter ${verb} ${ref} completed`, { id: ref });
  } catch (error: unknown) {
    return transport.failResult(operation, commands, error);
  }
}

export function runVcenterScheduledTask(transport: VcenterTransport, host: HypervisorHost, taskRef: string): Promise<DriverExecutionResult> {
  return changeScheduledTask(transport, host, taskRef, "RunScheduledTask");
}
export function removeVcenterScheduledTask(transport: VcenterTransport, host: HypervisorHost, taskRef: string): Promise<DriverExecutionResult> {
  return changeScheduledTask(transport, host, taskRef, "RemoveScheduledTask");
}

export async function acquireVmrcClientLink(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<VcenterVmrcTicket> {
  const ref = transport.vmRef(vm);
  if (!transport.canExecuteLiveHttp()) throw new Error("VMRC tickets require live drivers (OPENSPHERE_ENABLE_LIVE_DRIVERS=1)");
  let ticket: string;
  let server = new URL(transport.baseUrl(host)).host;
  let source: VcenterVmrcTicket["source"] = "rest";
  try {
    const result = await transport.withRest(host, (call) => transport.restJson<unknown>(call, "POST", `/api/vcenter/vm/${encodeURIComponent(ref)}/console/tickets`, { type: "VMRC" }));
    const payload = result !== null && typeof result === "object" && "value" in result ? result.value : result;
    if (payload === null || typeof payload !== "object" || !("ticket" in payload) || typeof payload.ticket !== "string" || !payload.ticket) throw new Error("vCenter returned no VMRC ticket");
    ticket = payload.ticket;
    if ("host" in payload && typeof payload.host === "string" && payload.host) server = payload.host;
  } catch {
    source = "soap";
    ticket = await transport.withSoap(host, async (soap) => {
      const response = await soap.call(`<vim25:AcquireTicket><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:ticketType>mks</vim25:ticketType></vim25:AcquireTicket>`);
      const result = value(response, "ticket");
      if (!result) throw new Error("vCenter AcquireTicket returned no VM console ticket");
      return result;
    });
  }
  return { ticket, source, uri: `vmrc://clone:${encodeURIComponent(ticket)}@${server}/?moid=${encodeURIComponent(ref)}` };
}
