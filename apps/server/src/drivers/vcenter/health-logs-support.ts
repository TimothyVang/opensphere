import type { HypervisorHost, VcenterSoapSession } from "./types.js";
import { VcenterTransport, xmlAllBlocks, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";

export interface NumericSensor {
  name: string;
  health_state: string | null;
  current_reading: number;
  value: number;
  unit_modifier: number;
  base_units: string;
  rate_units: string | null;
  sensor_type: string;
}

export interface HardwareStatus {
  name: string | null;
  health_state: string | null;
  label: string | null;
}

export interface EsxiHealth {
  sensors: NumericSensor[];
  cpu_status: HardwareStatus[];
  memory_status: HardwareStatus[];
  storage_status: HardwareStatus[];
  overall_status: string;
}

function live(transport: VcenterTransport): void {
  if (!transport.canExecuteLiveHttp()) throw new Error("Live vCenter operations are disabled");
}

function field(xml: string, tag: string): string | null {
  const raw = xmlTag(xml, tag);
  if (raw === null) return null;
  const nested = xmlTag(raw, "key") ?? xmlTag(raw, "label");
  return xmlUnescape(nested ?? raw).trim();
}

export function parseNumericSensors(xml: string): NumericSensor[] {
  const typed = xmlAllBlocks(xml, "HostNumericSensorInfo");
  const blocks = typed.length > 0 ? typed : xmlAllBlocks(xml, "numericSensorInfo");
  return blocks.map((block) => {
    const currentReading = Number(field(block, "currentReading"));
    const unitModifier = Number(field(block, "unitModifier"));
    const modifier = Number.isFinite(unitModifier) ? unitModifier : 0;
    return {
      name: field(block, "name") ?? "Unknown sensor",
      health_state: field(block, "healthState"),
      current_reading: Number.isFinite(currentReading) ? currentReading : 0,
      value: (Number.isFinite(currentReading) ? currentReading : 0) * Math.pow(10, modifier),
      unit_modifier: modifier,
      base_units: field(block, "baseUnits") ?? "",
      rate_units: field(block, "rateUnits"),
      sensor_type: field(block, "sensorType") ?? "",
    };
  });
}

function statusRows(xml: string, tag: string): HardwareStatus[] {
  return xmlAllBlocks(xml, tag).map((block) => ({
    name: field(block, "name"),
    health_state: field(block, "status"),
    label: field(block, "label"),
  }));
}


function resolveHostAddress(host: HypervisorHost): string {
  return host.address.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
}

async function resolveHost(soap: VcenterSoapSession, host: HypervisorHost, esxiHostRef?: string): Promise<{ ref: string; name: string }> {
  const view = await soap.createContainerView("HostSystem");
  try {
    const rows = await soap.retrieveProps("HostSystem", esxiHostRef ? [esxiHostRef] : view.refs, ["name"]);
    if (esxiHostRef) {
      const found = rows.find((row) => row.ref === esxiHostRef);
      if (!found) throw new Error(`ESXi HostSystem ${esxiHostRef} was not found`);
      return { ref: found.ref, name: found.text("name") ?? host.name };
    }
    const address = resolveHostAddress(host);
    const matches = rows.filter((row) => row.text("name") === host.name || row.text("name") === address);
    if (matches.length === 1) return { ref: matches[0]!.ref, name: matches[0]!.text("name") ?? host.name };
    if (matches.length > 1 || rows.length > 1) throw new Error("Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly");
    if (rows.length === 1) return { ref: rows[0]!.ref, name: rows[0]!.text("name") ?? host.name };
    throw new Error(`ESXi HostSystem ${host.name} was not found`);
  } finally { await view.destroy(); }
}

/** The `host` argument of DiagnosticManager calls. vCenter needs it; a standalone ESXi rejects it as InvalidRequest. */
function diagnosticHostXml(soap: VcenterSoapSession, ref: string): string {
  return soap.serviceContent.apiType === "HostAgent" ? "" : `<vim25:host type="HostSystem">${xmlEscape(ref)}</vim25:host>`;
}

export async function getEsxiHealth(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<EsxiHealth> {
  live(transport);
  return transport.withSoap(host, async (soap) => {
    const target = await resolveHost(soap, host, esxiHostRef);
    const props = await soap.retrieveProps("HostSystem", [target.ref], ["runtime.healthSystemRuntime"]);
    const runtime = props[0]?.props.get("runtime.healthSystemRuntime") ?? "";
    if (!runtime) return { sensors: [], cpu_status: [], memory_status: [], storage_status: [], overall_status: "unknown" };
    const system = xmlTag(runtime, "systemHealthInfo") ?? "";
    const hardware = xmlTag(runtime, "hardwareStatusInfo") ?? "";
    const sensors = parseNumericSensors(system);
    const cpu_status = statusRows(hardware, "cpuStatusInfo");
    const memory_status = statusRows(hardware, "memoryStatusInfo");
    const storage_status = statusRows(hardware, "storageStatusInfo");
    const states = [...sensors.map((s) => s.health_state), ...cpu_status.map((s) => s.health_state), ...memory_status.map((s) => s.health_state), ...storage_status.map((s) => s.health_state)]
      .map((s) => (s ?? "").toLowerCase());
    const derived = states.some((s) => s.includes("red")) ? "red" : states.some((s) => s.includes("yellow")) ? "yellow" : states.some((s) => s.includes("green")) ? "green" : "unknown";
    return {
      sensors,
      cpu_status,
      memory_status,
      storage_status,
      overall_status: field(system, "overallStatus") ?? derived,
    };
  });
}

export interface LogDescriptor { key: string; file_name: string; info: string; line_count: number | null }
export interface DiagnosticLog { key: string; line_start: number; line_end: number; lines: string[] }

export async function queryDiagnosticLogs(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<LogDescriptor[]> {
  live(transport);
  return transport.withSoap(host, async (soap) => {
    const manager = soap.serviceContent.diagnosticManager;
    if (!manager) throw new Error("DiagnosticManager is unavailable");
    const target = await resolveHost(soap, host, esxiHostRef);
    const response = await soap.call(`<vim25:QueryDescriptions><vim25:_this type="DiagnosticManager">${xmlEscape(manager)}</vim25:_this>${diagnosticHostXml(soap, target.ref)}</vim25:QueryDescriptions>`);
    const typedDescs = xmlAllBlocks(response, "DiagnosticManagerLogDescriptor");
    return (typedDescs.length > 0 ? typedDescs : xmlAllBlocks(response, "returnval")).map((block) => ({
      key: field(block, "key") ?? "",
      file_name: field(block, "fileName") ?? "",
      info: field(block, "summary") ?? field(block, "creator") ?? "",
      line_count: field(block, "lineCount") === null ? null : Number(field(block, "lineCount")),
    })).filter((row) => row.key.length > 0);
  });
}

export async function browseDiagnosticLog(transport: VcenterTransport, host: HypervisorHost, key: string, start = 0, lines = 200, esxiHostRef?: string): Promise<DiagnosticLog> {
  live(transport);
  if (!Number.isInteger(start) || start < 0 || start > 2_147_483_647) throw new Error("start must be between 0 and 2147483647");
  if (!Number.isInteger(lines) || lines < 1 || lines > 500) throw new Error("lines must be between 1 and 500");
  if (!key.trim() || key.length > 512) throw new Error("Invalid diagnostic log key");
  return transport.withSoap(host, async (soap) => {
    const manager = soap.serviceContent.diagnosticManager;
    if (!manager) throw new Error("DiagnosticManager is unavailable");
    const target = await resolveHost(soap, host, esxiHostRef);
    const response = await soap.call(`<vim25:BrowseDiagnosticLog><vim25:_this type="DiagnosticManager">${xmlEscape(manager)}</vim25:_this>${diagnosticHostXml(soap, target.ref)}<vim25:key>${xmlEscape(key)}</vim25:key><vim25:start>${start}</vim25:start><vim25:lines>${lines}</vim25:lines></vim25:BrowseDiagnosticLog>`);
    const result = xmlTag(response, "returnval") ?? response;
    return { key, line_start: Number(field(result, "lineStart") ?? start), line_end: Number(field(result, "lineEnd") ?? start), lines: xmlAllBlocks(result, "lineText").map((line) => xmlUnescape(xmlTag(line, "lineText") ?? "")) };
  });
}

function effectivePort(url: URL): string {
  return url.port || (url.protocol === "https:" ? "443" : "80");
}

export function validateSupportBundleUrl(rawUrl: string, host: HypervisorHost, managedEsxiHosts: string[] = []): string {
  const url = new URL(rawUrl);
  const base = new URL(/^https?:\/\//i.test(host.address) ? host.address : `https://${host.address}`);
  const localHttp = /^http:\/\//i.test(host.address);
  if (localHttp) {
    if (url.origin !== base.origin) throw new Error("Support bundle URL has an untrusted origin");
  } else {
    if (url.protocol !== "https:") throw new Error("Unsupported support bundle URL scheme");
    const hostname = url.hostname.toLowerCase();
    const enrolled = hostname === base.hostname.toLowerCase();
    const managed = managedEsxiHosts.some((value) => value.toLowerCase().replace(/^\[|\]$/g, "") === hostname.replace(/^\[|\]$/g, ""));
    if (!enrolled && !managed) throw new Error("Support bundle URL points to an untrusted host");
    if (effectivePort(url) !== (enrolled ? effectivePort(base) : "443")) throw new Error("Support bundle URL has an untrusted port");
  }
  url.username = "";
  url.password = "";
  return url.toString();
}

export async function generateSupportBundle(transport: VcenterTransport, host: HypervisorHost, includeDefault = true, esxiHostRef?: string): Promise<Record<string, unknown>> {
  live(transport);
  return transport.withSoap(host, async (soap) => {
    const manager = soap.serviceContent.diagnosticManager;
    if (!manager) throw new Error("DiagnosticManager is unavailable");
    const target = await resolveHost(soap, host, esxiHostRef);
    const taskXml = await soap.call(`<vim25:GenerateLogBundles_Task><vim25:_this type="DiagnosticManager">${xmlEscape(manager)}</vim25:_this><vim25:includeDefault>${includeDefault}</vim25:includeDefault>${diagnosticHostXml(soap, target.ref)}</vim25:GenerateLogBundles_Task>`);
    const taskRef = xmlUnescape(xmlTag(taskXml, "returnval") ?? "").trim();
    if (!taskRef) throw new Error("GenerateLogBundles_Task returned no task reference");
    const task = await soap.waitTask(taskRef);
    const result = xmlTag(task.resultXml, "result") ?? task.resultXml;
    const urls = xmlAllBlocks(result, "url").map((block) => validateSupportBundleUrl(xmlUnescape(xmlTag(block, "url") ?? "").trim(), host, [target.name]));
    const enrolled = new URL(soap.baseUrl);
    const fallback = /^http:\/\//i.test(host.address) || target.name.toLowerCase() === enrolled.hostname.toLowerCase() ? `${soap.baseUrl}/cgi-bin/vm-support.cgi` : `https://${target.name}/cgi-bin/vm-support.cgi`;
    return { task_ref: task.taskId, urls, cgi_fallback: validateSupportBundleUrl(fallback, host, [target.name]) };
  });
}

function datastoreAndDirectory(path: string): { datastore: string; directory: string } {
  const match = /^\[([^\]]+)\]\s*(.+)$/.exec(path.trim());
  if (!match) throw new Error("VM datastore path is unavailable");
  const datastore = match[1]!.trim();
  const directory = match[2]!.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!datastore || !directory || directory.split("/").some((part) => !part || part === "." || part === "..")) throw new Error("Invalid VM datastore path");
  return { datastore, directory };
}

export async function exportVmwareLog(transport: VcenterTransport, host: HypervisorHost, vmId: string, vmRef: string, tailBytes = 65536): Promise<{ vm_id: string; log_path: string; content: string; size_bytes: number }> {
  live(transport);
  if (!Number.isInteger(tailBytes) || tailBytes < 1 || tailBytes > 524288) throw new Error("tail_bytes must be between 1 and 524288");
  return transport.withSoap(host, async (soap) => {
    const props = await soap.retrieveProps("VirtualMachine", [vmRef], ["config.files.logDirectory", "config.files.vmPathName", "parent"]);
    const vm = props[0];
    if (!vm) throw new Error(`VirtualMachine ${vmRef} was not found`);
    const vmPath = (vm.text("config.files.vmPathName") ?? "").replace(/\\/g, "/");
    const path = vm.text("config.files.logDirectory") || vmPath.replace(/\/[^/]+$/, "");
    const folder = datastoreAndDirectory(path);
    let parent = vm.text("parent") ?? "";
    let dcPath = "";
    const visited = new Set<string>();
    for (let depth = 0; parent && depth < 32 && !visited.has(parent); depth += 1) {
      visited.add(parent);
      const type = parent.startsWith("datacenter-") ? "Datacenter" : "Folder";
      let row;
      try {
        row = (await soap.retrieveProps(type, [parent], ["name", "parent"]))[0];
      } catch {
        break;
      }
      if (!row) break;
      const name = row.text("name") ?? "";
      if (type === "Datacenter") { dcPath = name; break; }
      parent = row.text("parent") ?? "";
    }
    if (!dcPath) {
      try {
        const view = await soap.createContainerView("Datacenter");
        try {
          const datacenters = await soap.retrieveProps("Datacenter", view.refs, ["name"]);
          const matched = datacenters.find((row) => visited.has(row.ref));
          dcPath = matched?.text("name") || (datacenters.length === 1 ? datacenters[0]?.text("name") : "") || "";
        } finally {
          await view.destroy();
        }
      } catch {
        dcPath = "";
      }
    }
    if (!dcPath) dcPath = "ha-datacenter";
    const encodedPath = `${folder.directory.split("/").map((segment) => encodeURIComponent(segment)).join("/")}/vmware.log`;
    const url = `/folder/${encodedPath}?dcPath=${encodeURIComponent(dcPath)}&dsName=${encodeURIComponent(folder.datastore)}`;
    const response = await soap.fetchWithCookie(url, { method: "GET", headers: { Range: `bytes=-${tailBytes}` }, redirect: "error" });
    if (!response.ok) throw new Error(`Unable to fetch vmware.log (${response.status})`);
    const reader = response.body?.getReader();
    if (!reader) throw new Error("vmware.log response has no body");
    const maxBytes = 524288;
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        if (remaining > 0) chunks.push(value.slice(value.byteLength - remaining));
        total += remaining;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
      if (total === maxBytes) {
        await reader.cancel();
        break;
      }
    }
    const data = Buffer.concat(chunks, total).subarray(Math.max(0, total - tailBytes));
    return { vm_id: vmId, log_path: `[${folder.datastore}] ${folder.directory}/vmware.log`, content: data.toString("utf8"), size_bytes: data.byteLength };
  });
}
