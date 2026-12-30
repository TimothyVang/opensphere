import {
  VcenterTransport,
  assertVcenterSafeId,
  xmlAllBlocks,
  xmlAttr,
  xmlEscape,
  xmlTag,
  xmlUnescape,
} from "./transport.js";
import type {
  DriverExecutionResult,
  EntityPerfResult,
  HypervisorHost,
  ParsedSoapObject,
  PerfMetricSeries,
  RemoteHostHardwareStats,
  RemoteTriggeredAlarm,
  RemoteVcenterEvent,
  RemoteVcenterTask,
} from "./types.js";

interface PerfCounterMeta {
  id: number;
  metricId: string;
  group: string;
  name: string;
  unit: string;
  rollup: string;
}

interface CounterCacheEntry {
  expiresAt: number;
  counters: Map<number, PerfCounterMeta>;
}

const PERF_COUNTER_TTL_MS = 10 * 60 * 1000;
const STANDARD_PERF_METRICS: Record<string, true> = {
  "cpu.usage.average": true,
  "cpu.usagemhz.average": true,
  "mem.usage.average": true,
  "mem.active.average": true,
  "disk.usage.average": true,
  "net.usage.average": true,
};

const perfCounterCache = new WeakMap<VcenterTransport, Map<string, CounterCacheEntry>>();

function isSafeRefCandidate(raw: string): boolean {
  try {
    assertVcenterSafeId(raw, "MoRef");
    return true;
  } catch {
    return false;
  }
}

function extractMoRefs(xml: string, fallbackTag?: string): string[] {
  const seen = new Set<string>();
  const addRef = (candidate: string): void => {
    const trimmed = xmlUnescape(candidate).trim();
    if (trimmed && isSafeRefCandidate(trimmed) && !seen.has(trimmed)) {
      seen.add(trimmed);
    }
  };

  for (const mor of xmlAllBlocks(xml, "ManagedObjectReference")) {
    const inner = xmlTag(mor, "ManagedObjectReference");
    if (inner !== null) addRef(inner);
  }
  if (seen.size === 0 && fallbackTag) {
    for (const block of xmlAllBlocks(xml, fallbackTag)) {
      const inner = xmlTag(block, fallbackTag);
      if (inner !== null) addRef(inner);
    }
  }
  if (seen.size === 0 && !xml.includes("<")) {
    for (const token of xml.split(/[\s,]+/)) {
      if (token) addRef(token);
    }
  }
  return [...seen];
}

function readNestedOrDotProp(obj: ParsedSoapObject, groupPath: string, fieldTag: string): string | null {
  const direct = obj.text(`${groupPath}.${fieldTag}`);
  if (direct !== null) {
    const cleaned = direct.replace(/<[^>]+>/g, "").trim();
    return cleaned;
  }
  const groupXml = obj.props.get(groupPath);
  if (groupXml !== undefined) {
    const inner = xmlTag(groupXml, fieldTag);
    if (inner !== null) {
      return xmlUnescape(inner.replace(/<[^>]+>/g, "")).trim();
    }
  }
  return null;
}

function normalizeTaskState(raw: string | null): RemoteVcenterTask["state"] {
  const lower = (raw ?? "").trim().toLowerCase();
  if (lower === "running") return "running";
  if (lower === "queued") return "queued";
  if (lower === "error") return "error";
  return "success";
}

function parseTaskInitiator(reasonRaw: string | undefined): string | null {
  if (!reasonRaw) return null;
  const user = xmlTag(reasonRaw, "userName");
  if (user !== null && user.trim()) return xmlUnescape(user).trim();
  const alarm = xmlTag(reasonRaw, "alarmName");
  if (alarm !== null && alarm.trim()) return `alarm:${xmlUnescape(alarm).trim()}`;
  const sched = xmlTag(reasonRaw, "name");
  if (sched !== null && sched.trim()) return `schedule:${xmlUnescape(sched).trim()}`;
  if (/TaskReasonSystem/i.test(reasonRaw)) return "system";
  const plain = xmlUnescape(reasonRaw.replace(/<[^>]+>/g, "")).trim();
  return plain || null;
}

function parseTaskError(errorRaw: string | undefined): string | null {
  if (!errorRaw) return null;
  const localized = xmlTag(errorRaw, "localizedMessage") ?? xmlTag(errorRaw, "faultMessage");
  if (localized !== null && localized.trim()) {
    return xmlUnescape(localized).trim();
  }
  const plain = xmlUnescape(errorRaw.replace(/<[^>]+>/g, "")).trim();
  return plain || null;
}

export async function listVcenterRecentTasks(
  transport: VcenterTransport,
  host: HypervisorHost,
  limit = 50,
): Promise<RemoteVcenterTask[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  const maxTasks = Math.max(1, Math.min(500, Math.trunc(limit)));

  return transport.withSoap(host, async (soap) => {
    const tmProps = await soap.retrieveProps("TaskManager", [soap.serviceContent.taskManager], ["recentTask"]);
    const recentXml = tmProps[0]?.props.get("recentTask") ?? "";
    const allRefs = extractMoRefs(recentXml, "Task");
    if (allRefs.length === 0) return [];

    const taskRefs = allRefs.slice(0, maxTasks);
    const taskObjs = await soap.retrieveProps("Task", taskRefs, [
      "info.key",
      "info.descriptionId",
      "info.entityName",
      "info.entity",
      "info.state",
      "info.progress",
      "info.startTime",
      "info.completeTime",
      "info.reason",
      "info.error",
    ]);

    const tasks: RemoteVcenterTask[] = taskObjs.map((obj) => {
      const infoXml = obj.props.get("info");
      const rawProgress = readNestedOrDotProp(obj, "info", "progress");
      const parsedProgress =
        rawProgress !== null && rawProgress !== "" && Number.isFinite(Number(rawProgress))
          ? Math.max(0, Math.min(100, Math.round(Number(rawProgress))))
          : null;
      const reasonXml =
        obj.props.get("info.reason") ??
        (infoXml ? xmlTag(infoXml, "reason") ?? xmlAllBlocks(infoXml, "reason")[0] : undefined);
      const errorXml = obj.props.get("info.error") ?? (infoXml ? xmlTag(infoXml, "error") ?? undefined : undefined);
      const startTime = readNestedOrDotProp(obj, "info", "startTime");
      const completeTime = readNestedOrDotProp(obj, "info", "completeTime");

      return {
        key: readNestedOrDotProp(obj, "info", "key") || obj.ref,
        description_id: readNestedOrDotProp(obj, "info", "descriptionId") || "Task",
        entity_name: readNestedOrDotProp(obj, "info", "entityName") || "",
        entity_ref: readNestedOrDotProp(obj, "info", "entity") || "",
        state: normalizeTaskState(readNestedOrDotProp(obj, "info", "state")),
        progress: parsedProgress,
        start_time: startTime || null,
        complete_time: completeTime || null,
        initiator: parseTaskInitiator(reasonXml),
        error_message: parseTaskError(errorXml),
      };
    });

    tasks.sort((a, b) => {
      if (a.start_time && b.start_time && a.start_time !== b.start_time) {
        return b.start_time.localeCompare(a.start_time);
      }
      return 0;
    });
    return tasks.slice(0, maxTasks);
  });
}

function classifyEventSeverity(eventType: string, blockXml: string): RemoteVcenterEvent["severity"] {
  const explicit = (xmlTag(blockXml, "severity") ?? "").trim().toLowerCase();
  if (explicit === "error" || explicit === "warning" || explicit === "user" || explicit === "info") {
    return explicit;
  }
  const alarmTo = (xmlTag(blockXml, "to") ?? "").trim().toLowerCase();
  if (/AlarmStatusChangedEvent/i.test(eventType)) {
    if (alarmTo === "red") return "error";
    if (alarmTo === "yellow") return "warning";
  }
  if (/error|fail|fault|panic|corrupt|lost|unreachable|bad|denied|rejected|crash|isolated|halted/i.test(eventType)) {
    return "error";
  }
  if (/warn|degrad|threshold|alarm|high|conflict|maintenance|suspended|disconnect|throttl/i.test(eventType)) {
    return "warning";
  }
  if (/^user|login|logout|session|password|permission|role/i.test(eventType)) {
    return "user";
  }
  return "info";
}

function extractBalancedInnerXml(xml: string, tag: string): string | null {
  const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tokenRe = new RegExp(
    `<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?)?\\/>|<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?(?<!\\/))?>|<\\/(?:[A-Za-z0-9_.-]+:)?${escaped}\\s*>`,
    "g",
  );
  let depth = 0;
  let contentStart = -1;
  for (const match of xml.matchAll(tokenRe)) {
    const token = match[0];
    const idx = match.index ?? 0;
    if (token.startsWith("</")) {
      if (depth > 0) {
        depth -= 1;
        if (depth === 0 && contentStart >= 0) {
          return xml.slice(contentStart, idx);
        }
      }
    } else if (token.endsWith("/>")) {
      if (depth === 0) {
        return "";
      }
    } else {
      if (depth === 0) {
        contentStart = idx + token.length;
      }
      depth += 1;
    }
  }
  return null;
}

function extractEventArgName(xml: string, argTag: string): string | null {
  const inner = extractBalancedInnerXml(xml, argTag);
  if (inner === null || !inner) return null;
  const escaped = argTag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stripped = inner.replace(
    new RegExp(
      `<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?)?\\/>|<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?(?<!\\/))?>[\\s\\S]*?<\\/(?:[A-Za-z0-9_.-]+:)?${escaped}\\s*>`,
      "g",
    ),
    "",
  );
  return xmlUnescape(xmlTag(stripped, "name") ?? "").trim() || null;
}

function parseEventBlocks(responseXml: string, limit: number): RemoteVcenterEvent[] {
  const returnBlocks = xmlAllBlocks(responseXml, "returnval");
  const candidateBlocks: Array<{ tag: string; xml: string }> = [];

  for (const ret of returnBlocks) {
    if (xmlTag(ret, "key") !== null || xmlTag(ret, "createdTime") !== null || xmlTag(ret, "fullFormattedMessage") !== null) {
      candidateBlocks.push({ tag: "returnval", xml: ret });
    } else {
      for (const ev of xmlAllBlocks(ret, "Event")) {
        candidateBlocks.push({ tag: "Event", xml: ev });
      }
    }
  }

  const events: RemoteVcenterEvent[] = [];
  for (const { tag, xml } of candidateBlocks) {
    const rawType =
      xmlAttr(xml, tag, "xsi:type") ??
      xmlAttr(xml, tag, "type") ??
      xmlTag(xml, "eventTypeId") ??
      "Event";
    const eventType = xmlUnescape(rawType).replace(/^[A-Za-z0-9_.-]+:/, "").trim() || "Event";
    const key = xmlUnescape(xmlTag(xml, "key") ?? "").trim() || `ev-${events.length + 1}`;
    const createdTime = xmlUnescape(xmlTag(xml, "createdTime") ?? "").trim();
    const userName = xmlUnescape(xmlTag(xml, "userName") ?? "").trim();
    const vmName = extractEventArgName(xml, "vm");
    const hostName = extractEventArgName(xml, "host");
    const message = xmlUnescape(xmlTag(xml, "fullFormattedMessage") ?? "").trim() || eventType;

    events.push({
      key,
      event_type: eventType,
      severity: classifyEventSeverity(eventType, xml),
      created_time: createdTime,
      user_name: userName,
      vm_name: vmName,
      host_name: hostName,
      message,
    });
  }

  events.sort((a, b) => {
    if (a.created_time && b.created_time && a.created_time !== b.created_time) {
      return b.created_time.localeCompare(a.created_time);
    }
    return 0;
  });

  return events.slice(0, limit);
}

export async function listVcenterEvents(
  transport: VcenterTransport,
  host: HypervisorHost,
  opts?: { vmExternalId?: string; limit?: number },
): Promise<RemoteVcenterEvent[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  const limit = Math.max(1, Math.min(500, Math.trunc(opts?.limit ?? 50)));
  const entityXml = opts?.vmExternalId
    ? `<vim25:entity><vim25:entity type="VirtualMachine">${xmlEscape(assertVcenterSafeId(opts.vmExternalId, "VM external id"))}</vim25:entity><vim25:recursion>self</vim25:recursion></vim25:entity>`
    : "";

  return transport.withSoap(host, async (soap) => {
    const eventMgr = xmlEscape(soap.serviceContent.eventManager);
    try {
      const xml = await soap.call(
        `<vim25:QueryEvents><vim25:_this type="EventManager">${eventMgr}</vim25:_this><vim25:filter>${entityXml}<vim25:maxCount>${limit}</vim25:maxCount></vim25:filter></vim25:QueryEvents>`,
      );
      return parseEventBlocks(xml, limit);
    } catch {
      const createXml = await soap.call(
        `<vim25:CreateCollectorForEvents><vim25:_this type="EventManager">${eventMgr}</vim25:_this><vim25:filter>${entityXml}</vim25:filter></vim25:CreateCollectorForEvents>`,
      );
      const collectorRaw = xmlTag(createXml, "returnval");
      const collectorRef = collectorRaw ? assertVcenterSafeId(xmlUnescape(collectorRaw), "EventHistoryCollector ref") : "";
      if (!collectorRef) return [];

      try {
        const pageXml = await soap.call(
          `<vim25:ReadPreviousEvents><vim25:_this type="EventHistoryCollector">${xmlEscape(collectorRef)}</vim25:_this><vim25:maxCount>${limit}</vim25:maxCount></vim25:ReadPreviousEvents>`,
        );
        return parseEventBlocks(pageXml, limit);
      } finally {
        await soap
          .call(
            `<vim25:DestroyCollector><vim25:_this type="EventHistoryCollector">${xmlEscape(collectorRef)}</vim25:_this></vim25:DestroyCollector>`,
          )
          .then(
            () => undefined,
            () => undefined,
          );
      }
    }
  });
}

function normalizeAlarmStatus(raw: string | null): RemoteTriggeredAlarm["status"] {
  const lower = (raw ?? "").trim().toLowerCase();
  if (lower === "red") return "red";
  if (lower === "yellow") return "yellow";
  if (lower === "green") return "green";
  if (lower === "gray") return "gray";
  return "yellow";
}

interface RawAlarmState {
  key: string;
  alarmRef: string;
  entityType: string;
  entityRef: string;
  status: RemoteTriggeredAlarm["status"];
  triggeredTime: string;
  acknowledged: boolean;
  acknowledgedBy: string | null;
}

function collectAlarmStatesFromObjects(
  objs: ParsedSoapObject[],
  entityNames: Map<string, string>,
  out: Map<string, RawAlarmState>,
): void {
  for (const obj of objs) {
    const knownName = obj.text("name")?.trim();
    if (obj.type && obj.ref && knownName) {
      entityNames.set(`${obj.type}:${obj.ref}`, knownName);
    }
    const stateXml = obj.props.get("triggeredAlarmState") ?? "";
    for (const block of xmlAllBlocks(stateXml, "AlarmState")) {
      const key = xmlUnescape(xmlTag(block, "key") ?? "").trim();
      const entityType = xmlAttr(block, "entity", "type") ?? (obj.type || "ManagedEntity");
      const entityRef = xmlUnescape(xmlTag(block, "entity") ?? "").trim() || obj.ref;
      const alarmRef = xmlUnescape(xmlTag(block, "alarm") ?? "").trim();
      if (!entityRef || !alarmRef) continue;
      const dedupKey = key || `${entityType}:${entityRef}:${alarmRef}`;
      if (out.has(dedupKey)) continue;

      const ackRaw = (xmlTag(block, "acknowledged") ?? "").trim().toLowerCase();
      const acknowledged = ackRaw === "true" || ackRaw === "1";
      const ackUser = xmlUnescape(xmlTag(block, "acknowledgedByUser") ?? "").trim();

      out.set(dedupKey, {
        key: dedupKey,
        alarmRef,
        entityType,
        entityRef,
        status: normalizeAlarmStatus(xmlTag(block, "overallStatus")),
        triggeredTime: xmlUnescape(xmlTag(block, "time") ?? "").trim(),
        acknowledged,
        acknowledgedBy: ackUser || null,
      });
    }
  }
}

export async function listTriggeredAlarms(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<RemoteTriggeredAlarm[]> {
  if (!transport.canExecuteLiveHttp()) return [];

  return transport.withSoap(host, async (soap) => {
    const entityNames = new Map<string, string>();
    const alarmStates = new Map<string, RawAlarmState>();

    const rootObjs = await soap.retrieveProps(
      "Folder",
      [soap.serviceContent.rootFolder],
      ["name", "triggeredAlarmState"],
    );
    collectAlarmStatesFromObjects(rootObjs, entityNames, alarmStates);

    if (alarmStates.size === 0) {
      for (const fallbackType of ["Datacenter", "HostSystem"] as const) {
        let refs: string[] = [];
        try {
          const view = await soap.createContainerView(fallbackType);
          try {
            refs = view.refs;
          } finally {
            await view.destroy();
          }
        } catch {
          refs = [];
        }
        if (refs.length > 0) {
          const fallbackObjs = await soap.retrieveProps(fallbackType, refs, ["name", "triggeredAlarmState"]);
          collectAlarmStatesFromObjects(fallbackObjs, entityNames, alarmStates);
        }
      }
    }

    if (alarmStates.size === 0) return [];

    const missingByType = new Map<string, Set<string>>();
    const uniqueAlarms = new Set<string>();

    for (const st of alarmStates.values()) {
      if (isSafeRefCandidate(st.alarmRef)) {
        uniqueAlarms.add(st.alarmRef);
      }
      const entityKey = `${st.entityType}:${st.entityRef}`;
      if (!entityNames.has(entityKey) && isSafeRefCandidate(st.entityType) && isSafeRefCandidate(st.entityRef)) {
        const bucket = missingByType.get(st.entityType) ?? new Set<string>();
        bucket.add(st.entityRef);
        missingByType.set(st.entityType, bucket);
      }
    }

    for (const [entityType, refs] of missingByType) {
      try {
        const resolved = await soap.retrieveProps(entityType, [...refs], ["name"]);
        for (const r of resolved) {
          const name = r.text("name")?.trim();
          if (r.ref && name) {
            entityNames.set(`${entityType}:${r.ref}`, name);
          }
        }
      } catch {
        for (const ref of refs) {
          if (!entityNames.has(`${entityType}:${ref}`)) {
            entityNames.set(`${entityType}:${ref}`, ref);
          }
        }
      }
    }

    const alarmDefs = new Map<string, { name: string; description: string }>();
    if (uniqueAlarms.size > 0) {
      try {
        const alarmObjs = await soap.retrieveProps("Alarm", [...uniqueAlarms], ["info.name", "info.description"]);
        for (const a of alarmObjs) {
          const name = readNestedOrDotProp(a, "info", "name") || a.ref;
          const description = readNestedOrDotProp(a, "info", "description") || "";
          alarmDefs.set(a.ref, { name, description });
        }
      } catch {
        for (const ref of uniqueAlarms) {
          alarmDefs.set(ref, { name: ref, description: "" });
        }
      }
    }

    return [...alarmStates.values()].map((st) => {
      const def = alarmDefs.get(st.alarmRef);
      return {
        key: st.key,
        alarm_ref: st.alarmRef,
        alarm_name: def?.name || st.alarmRef,
        alarm_description: def?.description || "",
        entity_type: st.entityType,
        entity_ref: st.entityRef,
        entity_name: entityNames.get(`${st.entityType}:${st.entityRef}`) ?? st.entityRef,
        status: st.status,
        triggered_time: st.triggeredTime,
        acknowledged: st.acknowledged,
        acknowledged_by: st.acknowledgedBy,
      };
    });
  });
}

export async function acknowledgeTriggeredAlarm(
  transport: VcenterTransport,
  host: HypervisorHost,
  entityType: string,
  entityRef: string,
  alarmRef: string,
  user: string,
): Promise<DriverExecutionResult> {
  const safeEntityType = assertVcenterSafeId(entityType, "entity type");
  const safeEntityRef = assertVcenterSafeId(entityRef, "entity ref");
  const safeAlarmRef = assertVcenterSafeId(alarmRef, "alarm ref");
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP AcknowledgeAlarm",
      args: [`${transport.baseUrl(host)}/sdk`, `${safeEntityType}:${safeEntityRef}`, safeAlarmRef],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "acknowledgeAlarm",
      commands,
      `vCenter AcknowledgeAlarm prepared for ${safeAlarmRef} on ${safeEntityType}:${safeEntityRef}`,
      {
        entity_type: safeEntityType,
        entity_ref: safeEntityRef,
        alarm_ref: safeAlarmRef,
        acknowledged_by: user,
      },
    );
  }

  try {
    await transport.withSoap(host, async (soap) => {
      const scXml = await soap.call(
        '<vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this></vim25:RetrieveServiceContent>',
      );
      const scBody = xmlTag(scXml, "returnval") ?? scXml;
      const rawAlarmMgr = xmlTag(scBody, "alarmManager");
      const alarmMgrCandidate = rawAlarmMgr !== null ? xmlUnescape(rawAlarmMgr).trim() : "";
      const alarmManagerRef =
        alarmMgrCandidate && isSafeRefCandidate(alarmMgrCandidate) ? alarmMgrCandidate : "AlarmManager";

      await soap.call(
        `<vim25:AcknowledgeAlarm><vim25:_this type="AlarmManager">${xmlEscape(alarmManagerRef)}</vim25:_this><vim25:alarm type="Alarm">${xmlEscape(safeAlarmRef)}</vim25:alarm><vim25:entity type="${xmlEscape(safeEntityType)}">${xmlEscape(safeEntityRef)}</vim25:entity></vim25:AcknowledgeAlarm>`,
      );
    });

    return transport.okResult(
      "acknowledgeAlarm",
      commands,
      `Acknowledged alarm ${safeAlarmRef} on ${safeEntityType}:${safeEntityRef}`,
      {
        entity_type: safeEntityType,
        entity_ref: safeEntityRef,
        alarm_ref: safeAlarmRef,
        acknowledged_by: user,
      },
    );
  } catch (err: unknown) {
    return transport.failResult("acknowledgeAlarm", commands, err);
  }
}

export async function listHostHardwareStats(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<RemoteHostHardwareStats[]> {
  if (!transport.canExecuteLiveHttp()) return [];

  let restFallbackRefs: string[] | null = null;
  const loadRestHostRefs = async (): Promise<string[]> => {
    if (restFallbackRefs !== null) return restFallbackRefs;
    try {
      restFallbackRefs = await transport.withRest(host, async (call) => {
        const res = await call("GET", "/api/vcenter/host");
        if (!res.ok) return [];
        const body: unknown = await res.json();
        const list: unknown[] = Array.isArray(body)
          ? body
          : body !== null && typeof body === "object" && "value" in body && Array.isArray(body.value)
            ? body.value
            : [];
        const refs: string[] = [];
        for (const item of list) {
          if (item !== null && typeof item === "object" && "host" in item && typeof item.host === "string") {
            if (isSafeRefCandidate(item.host)) refs.push(item.host);
          }
        }
        return refs;
      });
    } catch {
      restFallbackRefs = [];
    }
    return restFallbackRefs;
  };

  return transport.withSoap(host, async (soap) => {
    let hostRefs: string[] = [];
    try {
      const view = await soap.createContainerView("HostSystem");
      try {
        hostRefs = view.refs.filter(isSafeRefCandidate);
      } finally {
        await view.destroy();
      }
    } catch {
      hostRefs = [];
    }

    if (hostRefs.length === 0) {
      hostRefs = await loadRestHostRefs();
    }
    if (hostRefs.length === 0) return [];

    const hostObjs = await soap.retrieveProps("HostSystem", hostRefs, [
      "name",
      "summary.hardware",
      "summary.quickStats",
      "summary.runtime",
      "summary.config.product",
    ]);

    return hostObjs.map((obj) => {
      const numCpuCores = Math.max(0, Math.trunc(Number(readNestedOrDotProp(obj, "summary.hardware", "numCpuCores") ?? 0)));
      const cpuMhz = Math.max(0, Math.trunc(Number(readNestedOrDotProp(obj, "summary.hardware", "cpuMhz") ?? 0)));
      const cpuModel = readNestedOrDotProp(obj, "summary.hardware", "cpuModel") ?? "";
      const vendor = readNestedOrDotProp(obj, "summary.hardware", "vendor") ?? "";
      const model = readNestedOrDotProp(obj, "summary.hardware", "model") ?? "";
      const memoryBytes = Math.max(0, Number(readNestedOrDotProp(obj, "summary.hardware", "memorySize") ?? 0));
      const memoryMb = memoryBytes > 0 ? Math.round(memoryBytes / 1_048_576) : 0;

      const overallMemoryUsage = Math.max(
        0,
        Math.round(Number(readNestedOrDotProp(obj, "summary.quickStats", "overallMemoryUsage") ?? 0)),
      );
      const overallCpuUsage = Math.max(
        0,
        Number(readNestedOrDotProp(obj, "summary.quickStats", "overallCpuUsage") ?? 0),
      );
      const totalCpuMhz = numCpuCores * cpuMhz;
      const cpuUsagePct =
        totalCpuMhz > 0 ? Math.min(100, Number(((overallCpuUsage / totalCpuMhz) * 100).toFixed(1))) : 0;

      const inMaintRaw = (readNestedOrDotProp(obj, "summary.runtime", "inMaintenanceMode") ?? "").toLowerCase();
      const inMaintenanceMode = inMaintRaw === "true" || inMaintRaw === "1";
      const connectionState = readNestedOrDotProp(obj, "summary.runtime", "connectionState") || "connected";

      const fullName = readNestedOrDotProp(obj, "summary.config.product", "fullName");
      const ver = readNestedOrDotProp(obj, "summary.config.product", "version");
      const build = readNestedOrDotProp(obj, "summary.config.product", "build");
      const version = fullName || (ver ? (build ? `VMware ESXi ${ver} build-${build}` : ver) : "");

      return {
        external_id: obj.ref,
        name: obj.text("name")?.trim() || obj.ref,
        cpu_model: cpuModel,
        cpu_cores: numCpuCores,
        cpu_mhz: cpuMhz,
        cpu_usage_pct: cpuUsagePct,
        memory_mb: memoryMb,
        memory_used_mb: overallMemoryUsage,
        connection_state: connectionState,
        in_maintenance_mode: inMaintenanceMode,
        version,
        vendor,
        model,
      };
    });
  });
}

function parsePerfCountersXml(rawPerfCounterXml: string): Map<number, PerfCounterMeta> {
  const counters = new Map<number, PerfCounterMeta>();
  for (const block of xmlAllBlocks(rawPerfCounterXml, "PerfCounterInfo")) {
    const stripped = block
      .replace(/<(?:[A-Za-z0-9_.-]+:)?nameInfo[\s\S]*?<\/(?:[A-Za-z0-9_.-]+:)?nameInfo\s*>/g, "")
      .replace(/<(?:[A-Za-z0-9_.-]+:)?groupInfo[\s\S]*?<\/(?:[A-Za-z0-9_.-]+:)?groupInfo\s*>/g, "")
      .replace(/<(?:[A-Za-z0-9_.-]+:)?unitInfo[\s\S]*?<\/(?:[A-Za-z0-9_.-]+:)?unitInfo\s*>/g, "");
    const id = Number((xmlTag(stripped, "key") ?? "").trim());
    if (!Number.isInteger(id) || id < 0) continue;

    const group = xmlUnescape(xmlTag(xmlTag(block, "groupInfo") ?? "", "key") ?? "").trim();
    const name = xmlUnescape(xmlTag(xmlTag(block, "nameInfo") ?? "", "key") ?? "").trim();
    const unit = xmlUnescape(xmlTag(xmlTag(block, "unitInfo") ?? "", "key") ?? "").trim();
    const rollup = xmlUnescape(xmlTag(block, "rollupType") ?? "").trim();
    if (!group || !name || !rollup) continue;

    counters.set(id, {
      id,
      metricId: `${group}.${name}.${rollup}`,
      group,
      name,
      unit,
      rollup,
    });
  }
  return counters;
}

function parseSampleTimestamps(perfXml: string, fallbackCount: number, intervalSec: number, endMs: number): string[] {
  const csvRaw = xmlTag(perfXml, "sampleInfoCSV");
  if (csvRaw !== null && csvRaw.trim()) {
    // vim25 sampleInfoCSV alternates "20,2026-11-23T10:00:00Z,20,2026-11-23T10:00:20Z".
    const tokens = xmlUnescape(csvRaw)
      .split(",")
      .map((t) => t.trim())
      .filter((t) => /^\d{4}-\d{2}-\d{2}T/.test(t));
    if (tokens.length > 0) return tokens;
  }

  const infoTimestamps: string[] = [];
  for (const si of xmlAllBlocks(perfXml, "sampleInfo")) {
    const ts = xmlUnescape(xmlTag(si, "timestamp") ?? "").trim();
    if (ts) infoTimestamps.push(ts);
  }
  if (infoTimestamps.length > 0) return infoTimestamps;

  const generated: string[] = [];
  for (let i = fallbackCount - 1; i >= 0; i -= 1) {
    generated.push(new Date(endMs - i * intervalSec * 1000).toISOString());
  }
  return generated;
}

function parseQueryPerfSeries(
  queryXml: string,
  counters: Map<number, PerfCounterMeta>,
  intervalSec: number,
  endMs: number,
): PerfMetricSeries[] {
  const retBlock = xmlTag(queryXml, "returnval");
  if (retBlock === null || !retBlock.trim()) return [];

  const withoutSampleInfo = retBlock
    .replace(/<(?:[A-Za-z0-9_.-]+:)?sampleInfoCSV[\s\S]*?<\/(?:[A-Za-z0-9_.-]+:)?sampleInfoCSV\s*>/g, "")
    .replace(/<(?:[A-Za-z0-9_.-]+:)?sampleInfo[\s\S]*?<\/(?:[A-Za-z0-9_.-]+:)?sampleInfo\s*>/g, "");

  const chunks = withoutSampleInfo.split(/(?=<(?:[A-Za-z0-9_.-]+:)?id(?:\s|>))/);
  const rawSeries: Array<{ counterId: number; values: number[] }> = [];
  let maxSamples = 0;

  for (const chunk of chunks) {
    const idXml = xmlTag(chunk, "id");
    if (idXml === null) continue;
    const counterId = Number((xmlTag(idXml, "counterId") ?? "").trim());
    if (!Number.isInteger(counterId)) continue;
    const instance = xmlUnescape(xmlTag(idXml, "instance") ?? "").trim();
    if (instance !== "" && instance !== "*") continue;

    const afterId = chunk.replace(/<(?:[A-Za-z0-9_.-]+:)?id[\s\S]*?<\/(?:[A-Za-z0-9_.-]+:)?id\s*>/, "");
    const valueBlocks = xmlAllBlocks(afterId, "value");
    const joined = valueBlocks
      .map((vb) => xmlUnescape(xmlTag(vb, "value") ?? "").trim())
      .filter((s) => s.length > 0)
      .join(",");
    if (!joined) continue;

    const nums = joined
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
      .map((s) => Number(s))
      .filter((n) => Number.isFinite(n))
      .map((n) => (n < 0 ? 0 : n));

    if (nums.length > 0) {
      maxSamples = Math.max(maxSamples, nums.length);
      rawSeries.push({ counterId, values: nums });
    }
  }

  if (rawSeries.length === 0) return [];
  const timestamps = parseSampleTimestamps(retBlock, maxSamples, intervalSec, endMs);

  const out: PerfMetricSeries[] = [];
  for (const item of rawSeries) {
    const meta = counters.get(item.counterId);
    if (!meta) continue;
    const scaled = item.values.map((v) =>
      meta.unit === "percent" ? Number((v / 100).toFixed(2)) : Number(v.toFixed(2)),
    );
    const len = Math.min(timestamps.length, scaled.length);
    if (len === 0) continue;
    out.push({
      metric_id: meta.metricId,
      group: meta.group,
      name: meta.name,
      unit: meta.unit,
      rollup: meta.rollup,
      timestamps: timestamps.slice(timestamps.length - len),
      values: scaled.slice(scaled.length - len),
    });
  }
  return out;
}

async function tryQueryVstatsRest(
  transport: VcenterTransport,
  host: HypervisorHost,
  entityType: "VirtualMachine" | "HostSystem",
  safeEntityRef: string,
): Promise<PerfMetricSeries[]> {
  try {
    return await transport.withRest(host, async (call) => {
      const provRes = await call("GET", "/api/stats/providers");
      if (!provRes.ok) return [];
      const rawProv: unknown = await provRes.json();
      const targetKind = entityType === "VirtualMachine" ? "VM" : "HOST";
      const dpRes = await call(
        "GET",
        `/api/stats/data/dp?types=${targetKind}&id=${encodeURIComponent(safeEntityRef)}`,
      );
      const payload: unknown = dpRes.ok ? await dpRes.json() : rawProv;
      if (payload === null || typeof payload !== "object") return [];

      const root = "value" in payload && payload.value !== null && typeof payload.value === "object"
        ? (payload.value as Record<string, unknown>)
        : (payload as Record<string, unknown>);
      const points = Array.isArray(root.data_points)
        ? root.data_points
        : Array.isArray(root.series)
          ? root.series
          : [];
      if (points.length === 0) return [];

      const grouped = new Map<string, { group: string; name: string; unit: string; timestamps: string[]; values: number[] }>();
      for (const pt of points) {
        if (pt === null || typeof pt !== "object") continue;
        const rec = pt as Record<string, unknown>;
        if (Array.isArray(rec.timestamps) && Array.isArray(rec.values) && typeof rec.metric_id === "string") {
          const tsList = rec.timestamps.filter((t): t is string => typeof t === "string");
          const valList = rec.values.filter((v): v is number => typeof v === "number" && Number.isFinite(v));
          const len = Math.min(tsList.length, valList.length);
          if (len > 0) {
            grouped.set(rec.metric_id, {
              group: typeof rec.group === "string" ? rec.group : rec.metric_id.split(".")[0] ?? "cpu",
              name: typeof rec.name === "string" ? rec.name : rec.metric_id.split(".")[1] ?? "usage",
              unit: typeof rec.unit === "string" ? rec.unit : "percent",
              timestamps: tsList.slice(-len),
              values: valList.slice(-len),
            });
          }
          continue;
        }
        const rawMetric = typeof rec.metric === "string" ? rec.metric : typeof rec.stat_id === "string" ? rec.stat_id : "";
        const val = typeof rec.value === "number" && Number.isFinite(rec.value) ? rec.value : null;
        const tsRaw = rec.timestamp;
        const tsIso =
          typeof tsRaw === "string"
            ? tsRaw
            : typeof tsRaw === "number" && Number.isFinite(tsRaw)
              ? new Date(tsRaw > 1e12 ? tsRaw : tsRaw * 1000).toISOString()
              : null;
        if (!rawMetric || val === null || !tsIso) continue;
        const parts = rawMetric.split(".");
        const group = parts[0] ?? "cpu";
        const name = parts[1] ?? "usage";
        const metricId = `${group}.${name}.average`;
        const entry = grouped.get(metricId) ?? {
          group,
          name,
          unit: name === "usage" && (group === "cpu" || group === "mem") ? "percent" : "kiloBytesPerSecond",
          timestamps: [],
          values: [],
        };
        entry.timestamps.push(tsIso);
        entry.values.push(Number(val.toFixed(2)));
        grouped.set(metricId, entry);
      }

      return [...grouped.entries()].map(([metricId, s]) => ({
        metric_id: metricId,
        group: s.group,
        name: s.name,
        unit: s.unit,
        rollup: "average",
        timestamps: s.timestamps,
        values: s.values,
      }));
    });
  } catch {
    return [];
  }
}

export async function queryEntityPerformance(
  transport: VcenterTransport,
  host: HypervisorHost,
  entityType: "VirtualMachine" | "HostSystem",
  entityRef: string,
  entityId: string,
  rangeMinutes = 60,
): Promise<EntityPerfResult> {
  const safeEntityRef = assertVcenterSafeId(entityRef, `${entityType} ref`);
  const clampedRange = Math.max(5, Math.min(1440, Math.trunc(rangeMinutes)));
  const intervalId = clampedRange <= 60 ? 20 : 300;
  const mappedType: EntityPerfResult["entity_type"] = entityType === "VirtualMachine" ? "vm" : "host";

  if (!transport.canExecuteLiveHttp()) {
    return {
      entity_type: mappedType,
      entity_id: entityId,
      entity_external_id: safeEntityRef,
      interval_sec: intervalId,
      source: "vcenter_perf_manager",
      series: [],
    };
  }

  let soapSeries: PerfMetricSeries[] = [];
  try {
    soapSeries = await transport.withSoap(host, async (soap) => {
      const hostKey = soap.baseUrl;
      let byHost = perfCounterCache.get(transport);
      if (!byHost) {
        byHost = new Map<string, CounterCacheEntry>();
        perfCounterCache.set(transport, byHost);
      }

      const now = Date.now();
      let cached = byHost.get(hostKey);
      if (!cached || cached.expiresAt <= now) {
        const pmObjs = await soap.retrieveProps(
          "PerformanceManager",
          [soap.serviceContent.perfManager],
          ["perfCounter"],
        );
        const rawCounters = pmObjs[0]?.props.get("perfCounter") ?? "";
        const counters = parsePerfCountersXml(rawCounters);
        cached = { expiresAt: now + PERF_COUNTER_TTL_MS, counters };
        byHost.set(hostKey, cached);
      }

      const targetCounterIds: number[] = [];
      for (const [cid, meta] of cached.counters) {
        if (Object.hasOwn(STANDARD_PERF_METRICS, meta.metricId)) {
          targetCounterIds.push(cid);
        }
      }
      if (targetCounterIds.length === 0) return [];

      const endMs = Date.now();
      const startMs = endMs - clampedRange * 60 * 1000;
      const startIso = new Date(startMs).toISOString();
      const endIso = new Date(endMs).toISOString();
      const metricIdsXml = targetCounterIds
        .map((cid) => `<vim25:metricId><vim25:counterId>${cid}</vim25:counterId><vim25:instance></vim25:instance></vim25:metricId>`)
        .join("");

      const queryXml = await soap.call(
        `<vim25:QueryPerf><vim25:_this type="PerformanceManager">${xmlEscape(soap.serviceContent.perfManager)}</vim25:_this><vim25:querySpec><vim25:entity type="${xmlEscape(entityType)}">${xmlEscape(safeEntityRef)}</vim25:entity><vim25:startTime>${xmlEscape(startIso)}</vim25:startTime><vim25:endTime>${xmlEscape(endIso)}</vim25:endTime><vim25:maxSample>60</vim25:maxSample>${metricIdsXml}<vim25:intervalId>${intervalId}</vim25:intervalId><vim25:format>csv</vim25:format></vim25:querySpec></vim25:QueryPerf>`,
      );

      return parseQueryPerfSeries(queryXml, cached.counters, intervalId, endMs);
    });
  } catch {
    soapSeries = [];
  }

  if (soapSeries.length > 0) {
    return {
      entity_type: mappedType,
      entity_id: entityId,
      entity_external_id: safeEntityRef,
      interval_sec: intervalId,
      source: "vcenter_perf_manager",
      series: soapSeries,
    };
  }

  const vstatsSeries = await tryQueryVstatsRest(transport, host, entityType, safeEntityRef);
  if (vstatsSeries.length > 0) {
    return {
      entity_type: mappedType,
      entity_id: entityId,
      entity_external_id: safeEntityRef,
      interval_sec: intervalId,
      source: "vstats",
      series: vstatsSeries,
    };
  }

  return {
    entity_type: mappedType,
    entity_id: entityId,
    entity_external_id: safeEntityRef,
    interval_sec: intervalId,
    source: "vcenter_perf_manager",
    series: [],
  };
}
