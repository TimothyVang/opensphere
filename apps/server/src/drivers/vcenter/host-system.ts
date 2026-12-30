import net from "node:net";
import {
  VcenterTransport,
  assertVcenterSafeId,
  xmlAllBlocks,
  xmlEscape,
  xmlTag,
  xmlUnescape,
} from "./transport.js";
import type {
  DriverExecutionResult,
  EsxiFirewallPortRule,
  EsxiFirewallRulesetInfo,
  EsxiHostNodeInfo,
  EsxiHostServiceInfo,
  HypervisorHost,
  ParsedSoapObject,
  VcenterSoapSession,
} from "./types.js";

const DISALLOWED_IP_CHARS = /[\s<>&'";|\\`$()]/;

export function isValidIpOrCidr(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 64 || DISALLOWED_IP_CHARS.test(trimmed)) {
    return false;
  }
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1) {
    return net.isIP(trimmed) !== 0;
  }
  if (trimmed.indexOf("/", slashIdx + 1) !== -1) {
    return false;
  }
  const addr = trimmed.slice(0, slashIdx);
  const prefixRaw = trimmed.slice(slashIdx + 1);
  if (!/^(?:0|[1-9]\d{0,2})$/.test(prefixRaw)) {
    return false;
  }
  const prefix = Number(prefixRaw);
  const ipVer = net.isIP(addr);
  if (ipVer === 4) {
    return prefix >= 0 && prefix <= 32;
  }
  if (ipVer === 6) {
    return prefix >= 0 && prefix <= 128;
  }
  return false;
}

export function assertValidIpOrCidr(value: string): string {
  const trimmed = String(value ?? "").trim();
  if (!isValidIpOrCidr(trimmed)) {
    throw new Error(`Invalid IP address or CIDR "${trimmed}"`);
  }
  return trimmed;
}

interface RestHostSummary {
  host: string;
  name?: string;
  connection_state?: string;
  power_state?: string;
}

async function fetchRestHostsFallback(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<Map<string, RestHostSummary>> {
  const byRef = new Map<string, RestHostSummary>();
  const raw = await transport.withRest(host, (call) =>
    transport.restJson<unknown>(call, "GET", "/api/vcenter/host"),
  );
  const items: unknown[] = Array.isArray(raw)
    ? raw
    : raw !== null && typeof raw === "object" && "value" in raw && Array.isArray(raw.value)
      ? raw.value
      : [];
  for (const item of items) {
    if (item !== null && typeof item === "object" && "host" in item && typeof item.host === "string") {
      const safeRef = assertVcenterSafeId(item.host, "HostSystem ref");
      byRef.set(safeRef, {
        host: safeRef,
        name: "name" in item && typeof item.name === "string" ? item.name : undefined,
        connection_state:
          "connection_state" in item && typeof item.connection_state === "string"
            ? item.connection_state
            : undefined,
        power_state:
          "power_state" in item && typeof item.power_state === "string" ? item.power_state : undefined,
      });
    }
  }
  return byRef;
}

async function discoverHostRefs(
  soap: VcenterSoapSession,
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<{ refs: string[]; restFallback: Map<string, RestHostSummary> }> {
  let soapErr: unknown = undefined;
  try {
    const view = await soap.createContainerView("HostSystem");
    try {
      const refs = view.refs.map((r) => assertVcenterSafeId(r, "HostSystem ref"));
      if (refs.length > 0) {
        return { refs, restFallback: new Map() };
      }
    } finally {
      await view.destroy();
    }
  } catch (err: unknown) {
    soapErr = err;
  }

  try {
    const restFallback = await fetchRestHostsFallback(transport, host);
    return { refs: [...restFallback.keys()], restFallback };
  } catch {
    if (soapErr !== undefined) {
      throw soapErr;
    }
    return { refs: [], restFallback: new Map() };
  }
}

function subText(obj: ParsedSoapObject, parentProp: string, childTag: string): string | null {
  const direct = obj.text(`${parentProp}.${childTag}`);
  if (direct !== null && direct.trim() !== "") {
    return direct.trim();
  }
  const block = obj.props.get(parentProp);
  if (!block) return null;
  const raw = xmlTag(block, childTag);
  return raw !== null ? xmlUnescape(raw).trim() : null;
}

function subNum(obj: ParsedSoapObject, parentProp: string, childTag: string): number | null {
  const txt = subText(obj, parentProp, childTag);
  if (txt === null || txt === "") return null;
  const parsed = Number(txt);
  return Number.isFinite(parsed) ? parsed : null;
}

function subBool(obj: ParsedSoapObject, parentProp: string, childTag: string): boolean | null {
  const txt = subText(obj, parentProp, childTag);
  if (txt === null) return null;
  const lower = txt.toLowerCase();
  if (lower === "true" || lower === "1") return true;
  if (lower === "false" || lower === "0") return false;
  return null;
}

function parseHostNodeInfo(ref: string, obj?: ParsedSoapObject, fallback?: RestHostSummary): EsxiHostNodeInfo {
  if (!obj) {
    return {
      external_id: ref,
      name: fallback?.name ?? ref,
      connection_state: fallback?.connection_state ?? "connected",
      power_state: fallback?.power_state ?? "poweredOn",
      in_maintenance_mode: false,
      vendor: "",
      model: "",
      cpu_model: "",
      cpu_cores: 0,
      cpu_mhz: 0,
      cpu_usage_pct: 0,
      memory_mb: 0,
      memory_used_mb: 0,
      version: "",
    };
  }

  const cpuCores = Math.max(0, Math.trunc(subNum(obj, "summary.hardware", "numCpuCores") ?? 0));
  const cpuMhz = Math.max(0, Math.trunc(subNum(obj, "summary.hardware", "cpuMhz") ?? 0));
  const overallCpuMhz = Math.max(0, subNum(obj, "summary.quickStats", "overallCpuUsage") ?? 0);
  const totalCpuMhz = cpuCores * cpuMhz;
  const cpuUsagePct =
    totalCpuMhz > 0 ? Math.min(100, Math.round((overallCpuMhz / totalCpuMhz) * 1000) / 10) : 0;

  const memorySizeRaw = subNum(obj, "summary.hardware", "memorySize");
  const memoryMb =
    memorySizeRaw !== null && memorySizeRaw > 0
      ? memorySizeRaw >= 1024 * 1024
        ? Math.round(memorySizeRaw / (1024 * 1024))
        : Math.round(memorySizeRaw)
      : 0;
  const memoryUsedMb = Math.max(0, Math.round(subNum(obj, "summary.quickStats", "overallMemoryUsage") ?? 0));

  const fullName = subText(obj, "summary.config.product", "fullName");
  const prodVersion = subText(obj, "summary.config.product", "version");
  const prodBuild = subText(obj, "summary.config.product", "build");
  const version =
    fullName || (prodVersion ? (prodBuild ? `ESXi ${prodVersion} build-${prodBuild}` : prodVersion) : "");

  return {
    external_id: obj.ref || ref,
    name: obj.text("name")?.trim() || fallback?.name || obj.ref || ref,
    connection_state: subText(obj, "summary.runtime", "connectionState") ?? fallback?.connection_state ?? "connected",
    power_state: subText(obj, "summary.runtime", "powerState") ?? fallback?.power_state ?? "poweredOn",
    in_maintenance_mode: subBool(obj, "summary.runtime", "inMaintenanceMode") ?? false,
    vendor: subText(obj, "summary.hardware", "vendor") ?? "",
    model: subText(obj, "summary.hardware", "model") ?? "",
    cpu_model: subText(obj, "summary.hardware", "cpuModel") ?? "",
    cpu_cores: cpuCores,
    cpu_mhz: cpuMhz,
    cpu_usage_pct: cpuUsagePct,
    memory_mb: memoryMb,
    memory_used_mb: memoryUsedMb,
    version,
  };
}

function extractTaskRef(taskXml: string, operationLabel: string): string {
  const raw = xmlTag(taskXml, "returnval");
  const trimmed = raw !== null ? xmlUnescape(raw).trim() : "";
  if (!trimmed) {
    throw new Error(`vCenter ${operationLabel} did not return a Task reference`);
  }
  return assertVcenterSafeId(trimmed, "Task ref");
}

async function resolveConfigManagerSubRef(
  soap: VcenterSoapSession,
  hostRef: string,
  field: "serviceSystem" | "firewallSystem",
  moLabel: string,
): Promise<string> {
  const propPath = `configManager.${field}`;
  const props = await soap.retrieveProps("HostSystem", [hostRef], [propPath]);
  const obj = props[0];
  const direct = obj?.text(propPath)?.trim();
  const nestedBlock = obj?.props.get("configManager");
  const nestedRaw = nestedBlock ? xmlTag(nestedBlock, field) : null;
  const candidate = direct || (nestedRaw !== null ? xmlUnescape(nestedRaw).trim() : "");
  if (!candidate) {
    throw new Error(`ESXi HostSystem ${hostRef} did not expose ${propPath}`);
  }
  return assertVcenterSafeId(candidate, moLabel);
}

export async function listEsxiHostNodes(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<EsxiHostNodeInfo[]> {
  if (!transport.canExecuteLiveHttp()) {
    return [];
  }
  return transport.withSoap(host, async (soap) => {
    const { refs, restFallback } = await discoverHostRefs(soap, transport, host);
    if (refs.length === 0) {
      return [];
    }
    const objs = await soap.retrieveProps("HostSystem", refs, [
      "name",
      "summary.runtime",
      "summary.hardware",
      "summary.quickStats",
      "summary.config.product",
    ]);
    const byRef = new Map<string, ParsedSoapObject>();
    for (const obj of objs) {
      if (obj.ref) {
        byRef.set(obj.ref, obj);
      }
    }
    return refs.map((ref) => parseHostNodeInfo(ref, byRef.get(ref), restFallback.get(ref)));
  });
}

export async function resolveTargetEsxiHostRef(
  soap: VcenterSoapSession,
  transport: VcenterTransport,
  host: HypervisorHost,
  esxiHostRef?: string,
): Promise<string> {
  if (esxiHostRef !== undefined && esxiHostRef.trim() !== "") {
    return assertVcenterSafeId(esxiHostRef, "ESXi host ref");
  }

  const { refs, restFallback } = await discoverHostRefs(soap, transport, host);
  if (refs.length === 0) {
    throw new Error(`No ESXi HostSystem found on ${host.name} (${host.address})`);
  }
  if (refs.length === 1) {
    return assertVcenterSafeId(refs[0]!, "ESXi host ref");
  }

  const objs = await soap.retrieveProps("HostSystem", refs, ["name"]);
  const nameByRef = new Map<string, string>();
  for (const r of refs) {
    const fallbackName = restFallback.get(r)?.name;
    if (fallbackName) {
      nameByRef.set(r, fallbackName);
    }
  }
  for (const obj of objs) {
    const name = obj.text("name")?.trim();
    if (obj.ref && name) {
      nameByRef.set(obj.ref, name);
    }
  }

  const bareHostAddr = host.address
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "")
    .trim()
    .toLowerCase();
  const hostNameLower = host.name.trim().toLowerCase();

  const matches = refs.filter((ref) => {
    if (ref.toLowerCase() === hostNameLower) return true;
    const nodeName = (nameByRef.get(ref) ?? "").toLowerCase();
    return nodeName !== "" && (nodeName === hostNameLower || nodeName === bareHostAddr);
  });

  if (matches.length === 1) {
    return assertVcenterSafeId(matches[0]!, "ESXi host ref");
  }

  const candidates = refs
    .map((ref) => {
      const nodeName = nameByRef.get(ref);
      return nodeName ? `${nodeName} (${ref})` : ref;
    })
    .join(", ");
  throw new Error(
    `Ambiguous ESXi target: multiple HostSystem nodes [${candidates}] exist under ${host.name}; specify esxi_host_ref explicitly`,
  );
}

export async function setEsxiMaintenanceMode(
  transport: VcenterTransport,
  host: HypervisorHost,
  enter: boolean,
  opts?: { esxiHostRef?: string; timeoutSec?: number; evacuatePoweredOffVms?: boolean },
): Promise<DriverExecutionResult> {
  const explicitRef =
    opts?.esxiHostRef !== undefined && opts.esxiHostRef.trim() !== ""
      ? assertVcenterSafeId(opts.esxiHostRef, "ESXi host ref")
      : undefined;
  const timeoutSec = opts?.timeoutSec !== undefined ? Math.max(0, Math.trunc(opts.timeoutSec)) : 300;
  const evacuate = Boolean(opts?.evacuatePoweredOffVms);
  const soapOp = enter ? "EnterMaintenanceMode_Task" : "ExitMaintenanceMode_Task";
  const operation = enter ? "enterMaintenanceMode" : "exitMaintenanceMode";
  const sdkUrl = `${transport.baseUrl(host)}/sdk`;
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [
        sdkUrl,
        soapOp,
        explicitRef ?? host.name,
        `timeout=${timeoutSec}`,
        ...(enter ? [`evacuatePoweredOffVms=${String(evacuate)}`] : []),
      ],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      operation,
      commands,
      `vCenter ${soapOp} prepared for ${explicitRef ?? host.name}`,
      {
        host_external_id: explicitRef ?? null,
        in_maintenance_mode: enter,
        timeout_sec: timeoutSec,
        evacuate_powered_off_vms: evacuate,
      },
    );
  }

  try {
    const result = await transport.withSoap(host, async (soap) => {
      const ref = await resolveTargetEsxiHostRef(soap, transport, host, explicitRef);
      const bodyXml = enter
        ? `<vim25:EnterMaintenanceMode_Task><vim25:_this type="HostSystem">${xmlEscape(ref)}</vim25:_this><vim25:timeout>${timeoutSec}</vim25:timeout><vim25:evacuatePoweredOffVms>${evacuate}</vim25:evacuatePoweredOffVms></vim25:EnterMaintenanceMode_Task>`
        : `<vim25:ExitMaintenanceMode_Task><vim25:_this type="HostSystem">${xmlEscape(ref)}</vim25:_this><vim25:timeout>${timeoutSec}</vim25:timeout></vim25:ExitMaintenanceMode_Task>`;
      const taskXml = await soap.call(bodyXml);
      const taskId = extractTaskRef(taskXml, soapOp);
      await soap.waitTask(taskId, Math.max(30_000, (timeoutSec + 30) * 1000));
      return { ref, taskId };
    });

    return transport.okResult(
      operation,
      commands,
      `ESXi HostSystem ${result.ref} ${enter ? "entered" : "exited"} maintenance mode (${result.taskId})`,
      {
        host_external_id: result.ref,
        in_maintenance_mode: enter,
        task_id: result.taskId,
      },
    );
  } catch (err: unknown) {
    return transport.failResult(operation, commands, err);
  }
}

export async function powerEsxiHost(
  transport: VcenterTransport,
  host: HypervisorHost,
  action: "reboot" | "shutdown",
  opts?: { esxiHostRef?: string; force?: boolean; reason?: string },
): Promise<DriverExecutionResult> {
  if (action !== "reboot" && action !== "shutdown") {
    throw new Error(`Invalid ESXi host power action "${String(action)}"`);
  }
  const explicitRef =
    opts?.esxiHostRef !== undefined && opts.esxiHostRef.trim() !== ""
      ? assertVcenterSafeId(opts.esxiHostRef, "ESXi host ref")
      : undefined;
  const force = Boolean(opts?.force);
  const soapOp = action === "reboot" ? "RebootHost_Task" : "ShutdownHost_Task";
  const operation = action === "reboot" ? "rebootHost" : "shutdownHost";
  const sdkUrl = `${transport.baseUrl(host)}/sdk`;
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [sdkUrl, soapOp, explicitRef ?? host.name, `force=${String(force)}`],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      operation,
      commands,
      `vCenter ${soapOp} prepared for ${explicitRef ?? host.name}`,
      {
        host_external_id: explicitRef ?? null,
        action,
        force,
        ...(opts?.reason ? { reason: opts.reason } : {}),
      },
    );
  }

  try {
    const result = await transport.withSoap(host, async (soap) => {
      const ref = await resolveTargetEsxiHostRef(soap, transport, host, explicitRef);
      const taskXml = await soap.call(
        `<vim25:${soapOp}><vim25:_this type="HostSystem">${xmlEscape(ref)}</vim25:_this><vim25:force>${force}</vim25:force></vim25:${soapOp}>`,
      );
      const taskId = extractTaskRef(taskXml, soapOp);
      await soap.waitTask(taskId, 120_000);
      return { ref, taskId };
    });

    return transport.okResult(
      operation,
      commands,
      `ESXi HostSystem ${result.ref} ${action} initiated (${result.taskId})`,
      {
        host_external_id: result.ref,
        action,
        force,
        task_id: result.taskId,
        ...(opts?.reason ? { reason: opts.reason } : {}),
      },
    );
  } catch (err: unknown) {
    return transport.failResult(operation, commands, err);
  }
}

function normalizeServicePolicy(raw: string): "on" | "off" | "automatic" {
  const lower = raw.trim().toLowerCase();
  if (lower === "on") return "on";
  if (lower === "automatic" || lower === "auto") return "automatic";
  return "off";
}

export async function listEsxiHostServices(
  transport: VcenterTransport,
  host: HypervisorHost,
  esxiHostRef?: string,
): Promise<EsxiHostServiceInfo[]> {
  const explicitRef =
    esxiHostRef !== undefined && esxiHostRef.trim() !== ""
      ? assertVcenterSafeId(esxiHostRef, "ESXi host ref")
      : undefined;
  if (!transport.canExecuteLiveHttp()) {
    return [];
  }

  return transport.withSoap(host, async (soap) => {
    const ref = await resolveTargetEsxiHostRef(soap, transport, host, explicitRef);
    const svcSysRef = await resolveConfigManagerSubRef(soap, ref, "serviceSystem", "HostServiceSystem ref");
    const svcObjs = await soap.retrieveProps("HostServiceSystem", [svcSysRef], ["serviceInfo.service"]);
    const rawXml =
      svcObjs[0]?.props.get("serviceInfo.service") ??
      svcObjs[0]?.props.get("serviceInfo") ??
      "";
    const serviceBlocks = xmlAllBlocks(rawXml, "HostService");
    const blocks = serviceBlocks.length > 0 ? serviceBlocks : xmlAllBlocks(rawXml, "service");

    const services: EsxiHostServiceInfo[] = [];
    for (const block of blocks) {
      const key = xmlUnescape(xmlTag(block, "key") ?? "").trim();
      if (!key) continue;
      const label = xmlUnescape(xmlTag(block, "label") ?? "").trim() || key;
      const running = (xmlTag(block, "running") ?? "").trim().toLowerCase() === "true";
      const policy = normalizeServicePolicy(xmlUnescape(xmlTag(block, "policy") ?? "off"));
      services.push({
        host_external_id: ref,
        key,
        label,
        running,
        policy,
      });
    }
    return services;
  });
}

export async function manageEsxiHostService(
  transport: VcenterTransport,
  host: HypervisorHost,
  serviceKey: string,
  action: "start" | "stop" | "restart" | "policy",
  opts?: { esxiHostRef?: string; policy?: "on" | "off" | "automatic" },
): Promise<DriverExecutionResult> {
  const safeKey = assertVcenterSafeId(serviceKey, "ESXi service key");
  const explicitRef =
    opts?.esxiHostRef !== undefined && opts.esxiHostRef.trim() !== ""
      ? assertVcenterSafeId(opts.esxiHostRef, "ESXi host ref")
      : undefined;
  if (action !== "start" && action !== "stop" && action !== "restart" && action !== "policy") {
    throw new Error(`Invalid ESXi service action "${String(action)}"`);
  }
  if (action === "policy") {
    if (opts?.policy !== "on" && opts?.policy !== "off" && opts?.policy !== "automatic") {
      throw new Error('Service policy action requires policy to be "on", "off", or "automatic"');
    }
  }

  const soapOpMap: Record<"start" | "stop" | "restart" | "policy", string> = {
    start: "StartService",
    stop: "StopService",
    restart: "RestartService",
    policy: "UpdateServicePolicy",
  };
  const soapOp = soapOpMap[action];
  const operation = `esxiService.${action}`;
  const sdkUrl = `${transport.baseUrl(host)}/sdk`;
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [
        sdkUrl,
        soapOp,
        safeKey,
        ...(action === "policy" && opts?.policy ? [opts.policy] : []),
      ],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      operation,
      commands,
      `vCenter ${soapOp} prepared for ${safeKey} on ${explicitRef ?? host.name}`,
      {
        host_external_id: explicitRef ?? null,
        service_key: safeKey,
        action,
        ...(opts?.policy ? { policy: opts.policy } : {}),
      },
    );
  }

  try {
    const ref = await transport.withSoap(host, async (soap) => {
      const hostRef = await resolveTargetEsxiHostRef(soap, transport, host, explicitRef);
      const svcSysRef = await resolveConfigManagerSubRef(soap, hostRef, "serviceSystem", "HostServiceSystem ref");
      const bodyXml =
        action === "policy"
          ? `<vim25:UpdateServicePolicy><vim25:_this type="HostServiceSystem">${xmlEscape(svcSysRef)}</vim25:_this><vim25:id>${xmlEscape(safeKey)}</vim25:id><vim25:policy>${xmlEscape(opts!.policy!)}</vim25:policy></vim25:UpdateServicePolicy>`
          : `<vim25:${soapOp}><vim25:_this type="HostServiceSystem">${xmlEscape(svcSysRef)}</vim25:_this><vim25:id>${xmlEscape(safeKey)}</vim25:id></vim25:${soapOp}>`;
      await soap.call(bodyXml);
      return hostRef;
    });

    return transport.okResult(
      operation,
      commands,
      `ESXi service ${safeKey} ${action === "policy" ? `policy=${opts?.policy}` : action} succeeded on ${ref}`,
      {
        host_external_id: ref,
        service_key: safeKey,
        action,
        ...(opts?.policy ? { policy: opts.policy } : {}),
      },
    );
  } catch (err: unknown) {
    return transport.failResult(operation, commands, err);
  }
}

export async function listEsxiFirewallRulesets(
  transport: VcenterTransport,
  host: HypervisorHost,
  esxiHostRef?: string,
): Promise<EsxiFirewallRulesetInfo[]> {
  const explicitRef =
    esxiHostRef !== undefined && esxiHostRef.trim() !== ""
      ? assertVcenterSafeId(esxiHostRef, "ESXi host ref")
      : undefined;
  if (!transport.canExecuteLiveHttp()) {
    return [];
  }

  return transport.withSoap(host, async (soap) => {
    const ref = await resolveTargetEsxiHostRef(soap, transport, host, explicitRef);
    const fwSysRef = await resolveConfigManagerSubRef(soap, ref, "firewallSystem", "HostFirewallSystem ref");
    const fwObjs = await soap.retrieveProps("HostFirewallSystem", [fwSysRef], ["firewallInfo.ruleset"]);
    const rawXml =
      fwObjs[0]?.props.get("firewallInfo.ruleset") ??
      fwObjs[0]?.props.get("firewallInfo") ??
      "";
    const rulesetBlocks = xmlAllBlocks(rawXml, "HostFirewallRuleset");
    const blocks = rulesetBlocks.length > 0 ? rulesetBlocks : xmlAllBlocks(rawXml, "ruleset");

    const rulesets: EsxiFirewallRulesetInfo[] = [];
    for (const block of blocks) {
      const key = xmlUnescape(xmlTag(block, "key") ?? "").trim();
      if (!key) continue;
      const label = xmlUnescape(xmlTag(block, "label") ?? "").trim() || key;
      const enabled = (xmlTag(block, "enabled") ?? "").trim().toLowerCase() === "true";

      const allowedXml = xmlTag(block, "allowedHosts") ?? "";
      const allowedIps: string[] = [];
      for (const ipBlock of xmlAllBlocks(allowedXml, "ipAddress")) {
        const ip = xmlUnescape(xmlTag(ipBlock, "ipAddress") ?? "").trim();
        if (ip) allowedIps.push(ip);
      }
      for (const netBlock of xmlAllBlocks(allowedXml, "ipNetwork")) {
        const network = xmlUnescape(xmlTag(netBlock, "network") ?? "").trim();
        const prefix = xmlUnescape(xmlTag(netBlock, "prefixLength") ?? "").trim();
        if (network && prefix) {
          allowedIps.push(`${network}/${prefix}`);
        }
      }
      const rawAllIp = xmlTag(allowedXml, "allIp");
      const allowedAll =
        rawAllIp !== null ? rawAllIp.trim().toLowerCase() === "true" : allowedIps.length === 0;

      const ruleBlocks = xmlAllBlocks(block, "rule");
      const parsedRuleBlocks = ruleBlocks.length > 0 ? ruleBlocks : xmlAllBlocks(block, "HostFirewallRule");
      const ports: EsxiFirewallPortRule[] = [];
      for (const rb of parsedRuleBlocks) {
        const portRaw = xmlTag(rb, "port");
        const portNum = portRaw !== null ? Number(portRaw.trim()) : NaN;
        if (!Number.isFinite(portNum)) continue;
        const endPortRaw = xmlTag(rb, "endPort");
        const endPortNum = endPortRaw !== null && endPortRaw.trim() !== "" ? Number(endPortRaw.trim()) : NaN;
        ports.push({
          port: Math.trunc(portNum),
          end_port: Number.isFinite(endPortNum) && endPortNum > 0 ? Math.trunc(endPortNum) : null,
          protocol: xmlUnescape(xmlTag(rb, "protocol") ?? "tcp").trim() || "tcp",
          direction: xmlUnescape(xmlTag(rb, "direction") ?? "inbound").trim() || "inbound",
        });
      }

      rulesets.push({
        host_external_id: ref,
        key,
        label,
        enabled,
        allowed_all: allowedAll,
        allowed_ips: allowedIps,
        ports,
      });
    }
    return rulesets;
  });
}

export async function manageEsxiFirewallRuleset(
  transport: VcenterTransport,
  host: HypervisorHost,
  rulesetKey: string,
  update: { enabled?: boolean; allowed_all?: boolean; allowed_ips?: string[]; esxiHostRef?: string },
): Promise<DriverExecutionResult> {
  const safeKey = assertVcenterSafeId(rulesetKey, "firewall ruleset key");
  const explicitRef =
    update.esxiHostRef !== undefined && update.esxiHostRef.trim() !== ""
      ? assertVcenterSafeId(update.esxiHostRef, "ESXi host ref")
      : undefined;
  const hasToggle = update.enabled !== undefined;
  const hasIpSpec = update.allowed_all !== undefined || update.allowed_ips !== undefined;
  if (!hasToggle && !hasIpSpec) {
    throw new Error("Nothing to update on firewall ruleset: specify enabled, allowed_all, or allowed_ips");
  }

  const normalizedIps =
    update.allowed_ips !== undefined ? update.allowed_ips.map((entry) => assertValidIpOrCidr(entry)) : [];
  const allowedAll = update.allowed_all !== undefined ? update.allowed_all : false;

  const sdkUrl = `${transport.baseUrl(host)}/sdk`;
  const commands: DriverExecutionResult["commands"] = [];
  if (hasToggle) {
    commands.push({
      cmd: "SOAP",
      args: [sdkUrl, update.enabled ? "EnableRuleset" : "DisableRuleset", safeKey],
    });
  }
  if (hasIpSpec) {
    commands.push({
      cmd: "SOAP",
      args: [sdkUrl, "UpdateRuleset", safeKey, `allIp=${String(allowedAll)}`, ...normalizedIps],
    });
  }

  const operation = "esxiFirewall.update";
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      operation,
      commands,
      `vCenter firewall update prepared for ${safeKey} on ${explicitRef ?? host.name}`,
      {
        host_external_id: explicitRef ?? null,
        ruleset_key: safeKey,
        ...(hasToggle ? { enabled: update.enabled } : {}),
        ...(hasIpSpec ? { allowed_all: allowedAll, allowed_ips: normalizedIps } : {}),
      },
    );
  }

  try {
    const ref = await transport.withSoap(host, async (soap) => {
      const hostRef = await resolveTargetEsxiHostRef(soap, transport, host, explicitRef);
      const fwSysRef = await resolveConfigManagerSubRef(soap, hostRef, "firewallSystem", "HostFirewallSystem ref");

      if (hasToggle) {
        const toggleOp = update.enabled ? "EnableRuleset" : "DisableRuleset";
        await soap.call(
          `<vim25:${toggleOp}><vim25:_this type="HostFirewallSystem">${xmlEscape(fwSysRef)}</vim25:_this><vim25:id>${xmlEscape(safeKey)}</vim25:id></vim25:${toggleOp}>`,
        );
      }

      if (hasIpSpec) {
        const ipAddressTags: string[] = [];
        const ipNetworkTags: string[] = [];
        for (const entry of normalizedIps) {
          const slashIdx = entry.indexOf("/");
          if (slashIdx === -1) {
            ipAddressTags.push(`<vim25:ipAddress>${xmlEscape(entry)}</vim25:ipAddress>`);
          } else {
            const networkAddr = entry.slice(0, slashIdx);
            const prefixLen = Number(entry.slice(slashIdx + 1));
            ipNetworkTags.push(
              `<vim25:ipNetwork><vim25:network>${xmlEscape(networkAddr)}</vim25:network><vim25:prefixLength>${prefixLen}</vim25:prefixLength></vim25:ipNetwork>`,
            );
          }
        }
        await soap.call(
          `<vim25:UpdateRuleset><vim25:_this type="HostFirewallSystem">${xmlEscape(fwSysRef)}</vim25:_this><vim25:id>${xmlEscape(safeKey)}</vim25:id><vim25:spec><vim25:allowedHosts>${ipAddressTags.join("")}${ipNetworkTags.join("")}<vim25:allIp>${allowedAll}</vim25:allIp></vim25:allowedHosts></vim25:spec></vim25:UpdateRuleset>`,
        );
      }

      return hostRef;
    });

    return transport.okResult(
      operation,
      commands,
      `ESXi firewall ruleset ${safeKey} updated on ${ref}`,
      {
        host_external_id: ref,
        ruleset_key: safeKey,
        ...(hasToggle ? { enabled: update.enabled } : {}),
        ...(hasIpSpec ? { allowed_all: allowedAll, allowed_ips: normalizedIps } : {}),
      },
    );
  } catch (err: unknown) {
    return transport.failResult(operation, commands, err);
  }
}
