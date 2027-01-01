import { setTimeout as delay } from "node:timers/promises";
import { recordDriverOpMetric } from "../../observability/metrics.js";
import type { DriverExecutionResult, HypervisorHost, HypervisorVmSpec } from "../index.js";
import type {
  FetchLike,
  ParsedSoapObject,
  VcenterRestCall,
  VcenterServiceContent,
  VcenterSoapSession,
} from "./types.js";

declare module "./types.js" {
  interface VcenterServiceContent {
    licenseManager?: string;
    virtualDiskManager?: string;
  }
}
const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:[\]-]{0,191}$/;
const SAFE_ADDR_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:@/+[\]-]{0,255}$/;
const FORBIDDEN_METACHARS_RE = /[;&|`$()<>\\'"\r\n\t\0\s]/;

const XML_ESCAPE_MAP: Record<string, string> = {
  "<": "&lt;",
  ">": "&gt;",
  "&": "&amp;",
  "'": "&apos;",
  '"': "&quot;",
};

const XML_UNESCAPE_MAP: Record<string, string> = {
  "&lt;": "<",
  "&gt;": ">",
  "&amp;": "&",
  "&apos;": "'",
  "&quot;": '"',
};

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function inferContainerMoType(ref: string): string {
  if (ref.startsWith("datacenter-") || ref === "ha-datacenter") return "Datacenter";
  if (ref.startsWith("domain-c")) return "ClusterComputeResource";
  if (ref.startsWith("domain-")) return "ComputeResource";
  if (ref.startsWith("resgroup-")) return "ResourcePool";
  if (ref.startsWith("host-") || ref === "ha-host") return "HostSystem";
  return "Folder";
}

export function isVcenterLiveEnabled(): boolean {
  return process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS === "1";
}

export function assertVcenterSafeId(value: string, label = "identifier"): string {
  const trimmed = String(value ?? "").trim();
  if (!trimmed || trimmed.includes("..") || !SAFE_ID_RE.test(trimmed) || FORBIDDEN_METACHARS_RE.test(trimmed)) {
    throw new Error(`Invalid ${label}: "${trimmed}" contains disallowed characters or leading dash`);
  }
  return trimmed;
}

export function assertVcenterSafeAddr(value: string, label = "host address"): string {
  const trimmed = String(value ?? "").trim();
  if (
    !trimmed ||
    trimmed.startsWith("-") ||
    FORBIDDEN_METACHARS_RE.test(trimmed) ||
    !SAFE_ADDR_RE.test(trimmed) ||
    trimmed.includes("..")
  ) {
    throw new Error(`Invalid ${label}: "${trimmed}" rejected by strict command-safety validation`);
  }
  return trimmed;
}

export function xmlEscape(s: string): string {
  return s.replace(/[<>&'"]/g, (ch) => XML_ESCAPE_MAP[ch] ?? ch);
}

export function xmlUnescape(s: string): string {
  return s.replace(/&(lt|gt|amp|apos|quot|#\d+|#x[0-9a-fA-F]+);/g, (entity, body: string) => {
    if (entity in XML_UNESCAPE_MAP) {
      return XML_UNESCAPE_MAP[entity] ?? entity;
    }
    if (body.startsWith("#x")) {
      const code = Number.parseInt(body.slice(2), 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : entity;
    }
    if (body.startsWith("#")) {
      const code = Number.parseInt(body.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : entity;
    }
    return entity;
  });
}

export function xmlTag(xml: string, tag: string): string | null {
  const escaped = escapeRegExp(tag);
  const re = new RegExp(
    `<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?(?<!\\/))?>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_.-]+:)?${escaped}\\s*>`,
  );
  const match = re.exec(xml);
  return match ? match[1] ?? "" : null;
}

export function xmlAttr(xml: string, tag: string, attr: string): string | null {
  const escapedTag = escapeRegExp(tag);
  const escapedAttr = escapeRegExp(attr);
  const openTagRe = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${escapedTag}\\s+([^>]+)>`);
  const openMatch = openTagRe.exec(xml);
  if (!openMatch || !openMatch[1]) return null;
  const attrs = openMatch[1];

  const exactAttrRe = new RegExp(`(?:^|\\s)${escapedAttr}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`);
  const exactMatch = exactAttrRe.exec(attrs);
  if (exactMatch) {
    return xmlUnescape(exactMatch[1] ?? exactMatch[2] ?? "");
  }

  if (!attr.includes(":")) {
    const prefixedAttrRe = new RegExp(`(?:^|\\s)[A-Za-z0-9_.-]+:${escapedAttr}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`);
    const prefixedMatch = prefixedAttrRe.exec(attrs);
    if (prefixedMatch) {
      return xmlUnescape(prefixedMatch[1] ?? prefixedMatch[2] ?? "");
    }
  }
  return null;
}

export function xmlAllBlocks(xml: string, tag: string): string[] {
  const escaped = escapeRegExp(tag);
  const re = new RegExp(
    `<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?)?\\/>|<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?(?<!\\/))?>[\\s\\S]*?<\\/(?:[A-Za-z0-9_.-]+:)?${escaped}\\s*>`,
    "g",
  );
  const blocks: string[] = [];
  for (const match of xml.matchAll(re)) {
    if (match[0]) {
      blocks.push(match[0]);
    }
  }
  return blocks;
}

function buildParsedSoapObject(block: string): ParsedSoapObject {
  const type = xmlAttr(block, "obj", "type") ?? "";
  const ref = xmlUnescape(xmlTag(block, "obj") ?? "").trim();
  const props = new Map<string, string>();
  const selfClosingNames = new Set<string>();

  for (const propBlock of xmlAllBlocks(block, "propSet")) {
    const name = xmlUnescape(xmlTag(propBlock, "name") ?? "").trim();
    if (!name) continue;
    const rawVal = xmlTag(propBlock, "val");
    if (rawVal !== null) {
      if (rawVal === "") {
        const xsiType = xmlAttr(propBlock, "val", "xsi:type");
        if (xsiType && !/^(?:xsd?|SOAP-ENC):/i.test(xsiType) && !/^ArrayOf/i.test(xsiType)) {
          props.set(name, `<_self xsi:type="${xmlEscape(xsiType)}"/>`);
          selfClosingNames.add(name);
          continue;
        }
      }
      props.set(name, rawVal);
    } else {
      const selfClosingVal = xmlAllBlocks(propBlock, "val")[0];
      const xsiType = selfClosingVal
        ? xmlAttr(selfClosingVal, "val", "xsi:type") ?? xmlAttr(selfClosingVal, "val", "type")
        : null;
      if (xsiType) {
        props.set(name, `<_self xsi:type="${xmlEscape(xsiType)}"/>`);
        selfClosingNames.add(name);
      }
    }
  }

  return {
    type,
    ref,
    props,
    text(name: string): string | null {
      const raw = props.get(name);
      if (raw === undefined) return null;
      if (selfClosingNames.has(name)) return "";
      return xmlUnescape(raw);
    },
    num(name: string): number | null {
      const raw = props.get(name);
      if (raw === undefined || selfClosingNames.has(name)) return null;
      const trimmed = raw.trim();
      if (!trimmed) return null;
      const parsed = Number(trimmed);
      return Number.isFinite(parsed) ? parsed : null;
    },
    bool(name: string): boolean | null {
      const raw = props.get(name);
      if (raw === undefined || selfClosingNames.has(name)) return null;
      const lower = raw.trim().toLowerCase();
      if (lower === "true" || lower === "1") return true;
      if (lower === "false" || lower === "0") return false;
      return null;
    },
  };
}

export function parseRetrievePropertiesXml(xml: string): ParsedSoapObject[] {
  const objectBlocks = xmlAllBlocks(xml, "objects");
  if (objectBlocks.length > 0) {
    return objectBlocks.map(buildParsedSoapObject);
  }

  const returnBlocks = xmlAllBlocks(xml, "returnval");
  const fallbackBlocks = returnBlocks.filter(
    (block) => xmlTag(block, "obj") !== null || xmlTag(block, "propSet") !== null,
  );
  return fallbackBlocks.map(buildParsedSoapObject);
}

/** Sign-in answers from a host that has no vCenter REST API. Real ESXi 8 answers 400. */
export const NO_REST_STATUSES: ReadonlySet<number> = new Set([400, 404, 405, 501]);

/** The host finished a task and reported that it failed, as opposed to losing track of the task. */
export class VcenterTaskError extends Error {}

export class NoRestApiError extends Error {
  constructor(detail: string) {
    super(`${detail}. This host has no vCenter API, so this operation needs the host to be managed by vCenter.`);
    this.name = "NoRestApiError";
  }
}

export class VcenterTransport {
  private readonly fetchFn: FetchLike;
  private readonly hasCustomFetch: boolean;

  constructor(fetchFn?: FetchLike, hasCustomFetch?: boolean) {
    this.fetchFn = fetchFn ?? globalThis.fetch;
    this.hasCustomFetch = hasCustomFetch ?? (typeof fetchFn === "function" && fetchFn !== globalThis.fetch);
  }

  canExecuteLiveHttp(): boolean {
    return this.hasCustomFetch || isVcenterLiveEnabled();
  }

  baseUrl(host: HypervisorHost): string {
    const safeAddr = assertVcenterSafeAddr(host.address, "ESXi host address");
    if (safeAddr.startsWith("https://") || safeAddr.startsWith("http://")) {
      return safeAddr.replace(/\/+$/, "");
    }
    return `https://${safeAddr}`.replace(/\/+$/, "");
  }

  vmRef(vm: HypervisorVmSpec | string): string {
    if (typeof vm === "string") {
      return assertVcenterSafeId(vm, "VM id");
    }
    return assertVcenterSafeId(vm.external_id ?? vm.id, "VM id");
  }

  credentials(host: HypervisorHost): { user: string; pass: string } {
    return {
      user: host.credentials?.username ?? process.env.OPENSPHERE_ESXI_USER ?? "root",
      pass: host.credentials?.password ?? process.env.OPENSPHERE_ESXI_PASSWORD ?? "",
    };
  }

  static async errorText(res: Response): Promise<string> {
    let text = "";
    try {
      text = await res.text();
    } catch {
      return `HTTP ${res.status}`;
    }
    const trimmed = text.trim();
    if (!trimmed) {
      return `HTTP ${res.status}`;
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed !== null && typeof parsed === "object") {
        const root: object =
          "value" in parsed && parsed.value !== null && typeof parsed.value === "object"
            ? parsed.value
            : parsed;
        const errorType =
          "error_type" in root && typeof root.error_type === "string" ? root.error_type : "";
        const messages =
          "messages" in root && Array.isArray(root.messages)
            ? root.messages
                .map((entry: unknown): string =>
                  entry !== null &&
                  typeof entry === "object" &&
                  "default_message" in entry &&
                  typeof entry.default_message === "string"
                    ? entry.default_message
                    : "",
                )
                .filter((msg: string) => msg.length > 0)
                .join("; ")
            : "";
        return `HTTP ${res.status}${errorType ? ` ${errorType}` : ""}${messages ? `: ${messages}` : ""}`;
      }
      return `HTTP ${res.status}`;
    } catch {
      return `HTTP ${res.status}`;
    }
  }

  dryRun(
    operation: string,
    commands: DriverExecutionResult["commands"],
    detail: string,
    data?: Record<string, unknown>,
  ): DriverExecutionResult {
    recordDriverOpMetric("esxi-bridge", operation, "dry_run");
    return {
      ok: true,
      driver: "esxi-bridge",
      operation,
      live_executed: false,
      dry_run: true,
      commands,
      detail: detail.endsWith("(dry-run)") ? detail : `${detail} (dry-run)`,
      ...(data !== undefined ? { data } : {}),
    };
  }

  okResult(
    operation: string,
    commands: DriverExecutionResult["commands"],
    detail: string,
    data?: Record<string, unknown>,
  ): DriverExecutionResult {
    recordDriverOpMetric("esxi-bridge", operation, "success");
    return {
      ok: true,
      driver: "esxi-bridge",
      operation,
      live_executed: true,
      dry_run: false,
      commands,
      detail,
      ...(data !== undefined ? { data } : {}),
    };
  }

  failResult(
    operation: string,
    commands: DriverExecutionResult["commands"],
    err: unknown,
  ): DriverExecutionResult {
    recordDriverOpMetric("esxi-bridge", operation, "error");
    const detail = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      driver: "esxi-bridge",
      operation,
      live_executed: true,
      dry_run: false,
      commands,
      detail,
    };
  }

  private async createRestSessionToken(host: HypervisorHost, base: string): Promise<string | null> {
    const { user, pass } = this.credentials(host);
    const basic = Buffer.from(`${user}:${pass}`).toString("base64");
    const res = await this.fetchFn(`${base}/api/session`, {
      method: "POST",
      headers: { Authorization: `Basic ${basic}`, Accept: "application/json" },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      const detail = `vCenter /api/session authentication failed: ${await VcenterTransport.errorText(res)}`;
      if (NO_REST_STATUSES.has(res.status)) throw new NoRestApiError(detail);
      throw new Error(detail);
    }
    const headerToken = res.headers.get("vmware-api-session-id")?.trim();
    const text = (await res.text()).trim();
    if (!text) {
      return headerToken || null;
    }
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === "string") return parsed;
      if (parsed !== null && typeof parsed === "object" && "value" in parsed && typeof parsed.value === "string") {
        return parsed.value;
      }
      return text.replace(/^"|"$/g, "");
    } catch {
      return text.replace(/^"|"$/g, "");
    }
  }

  async withRest<T>(host: HypervisorHost, fn: (call: VcenterRestCall) => Promise<T>): Promise<T> {
    const base = this.baseUrl(host);
    const sessionId = await this.createRestSessionToken(host, base);
    const call: VcenterRestCall = (method: string, path: string, body?: unknown): Promise<Response> => {
      const normalizedPath = path.startsWith("/") ? path : `/${path}`;
      const headers: Record<string, string> = {
        Accept: "application/json",
        ...(sessionId ? { "vmware-api-session-id": sessionId } : {}),
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      };
      return this.fetchFn(`${base}${normalizedPath}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(30_000),
      });
    };

    try {
      return await fn(call);
    } finally {
      if (sessionId) {
        await call("DELETE", "/api/session").then(
          () => undefined,
          () => undefined,
        );
      }
    }
  }

  /** Reads through the vCenter REST API, or through `standalone` when the host is an ESXi without one. */
  async withRestOr<T>(
    host: HypervisorHost,
    fn: (call: VcenterRestCall) => Promise<T>,
    standalone: () => T | Promise<T>,
  ): Promise<T> {
    try {
      return await this.withRest(host, fn);
    } catch (err) {
      if (err instanceof NoRestApiError) return standalone();
      throw err;
    }
  }

  async restJson<T>(call: VcenterRestCall, method: string, path: string, body?: unknown): Promise<T> {
    const res = await call(method, path, body);
    if (!res.ok) {
      throw new Error(`vCenter ${method} ${path}: ${await VcenterTransport.errorText(res)}`);
    }
    if (res.status === 204) {
      return undefined as T;
    }
    const text = (await res.text()).trim();
    if (!text) {
      return undefined as T;
    }
    return JSON.parse(text) as T;
  }

  resolveNfcUrl(host: HypervisorHost, rawUrl: string): string {
    const base = this.baseUrl(host);
    const authority = new URL(base).host;
    return rawUrl.replace(/:\/\/\*(?=\/|$)/, `://${authority}`);
  }

  async withSoap<T>(host: HypervisorHost, fn: (soap: VcenterSoapSession) => Promise<T>): Promise<T> {
    const base = this.baseUrl(host);
    const sdkUrl = `${base}/sdk`;
    let cookie = "";
    let soapActionVersion = "6.5";

    const call = async (bodyXml: string, timeoutMs = 30_000): Promise<string> => {
      const res = await this.fetchFn(sdkUrl, {
        method: "POST",
        headers: {
          "Content-Type": "text/xml; charset=utf-8",
          SOAPAction: `urn:vim25/${soapActionVersion}`,
          ...(cookie ? { Cookie: cookie } : {}),
        },
        body: `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:vim25="urn:vim25"><soapenv:Body>${bodyXml}</soapenv:Body></soapenv:Envelope>`,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const setCookie = res.headers.get("set-cookie");
      if (setCookie) {
        const tokenPart = setCookie.split(";")[0]?.trim();
        if (tokenPart) {
          cookie = tokenPart;
        }
      }
      const text = await res.text();
      if (!res.ok) {
        const fault = xmlUnescape(xmlTag(text, "faultstring") ?? `HTTP ${res.status}`).trim();
        const detailXml = xmlTag(text, "detail") ?? "";
        const faultType =
          /xsi:type="(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_]+)"/.exec(detailXml)?.[1] ??
          /<(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_]+Fault)\b/.exec(detailXml)?.[1] ??
          /<(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_]+)\b/.exec(detailXml)?.[1] ??
          "";
        const detailSuffix = faultType && !fault.includes(faultType) ? ` (${faultType})` : "";
        throw new Error(`vCenter SOAP: ${fault}${detailSuffix}`);
      }
      return text;
    };

    const scXml = await call(
      '<vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this></vim25:RetrieveServiceContent>',
    );
    const scBody = xmlTag(scXml, "returnval") ?? scXml;
    const aboutXml = xmlTag(scBody, "about") ?? "";

    const readTagOrDefault = (src: string, tag: string, fallback: string): string => {
      const raw = xmlTag(src, tag);
      const val = raw !== null ? xmlUnescape(raw).trim() : "";
      return val || fallback;
    };

    const readOptionalTag = (src: string, tag: string): string | undefined => {
      const raw = xmlTag(src, tag);
      const val = raw !== null ? xmlUnescape(raw).trim() : "";
      return val || undefined;
    };

    const aboutName =
      readOptionalTag(aboutXml, "fullName") ??
      readOptionalTag(aboutXml, "name") ??
      readOptionalTag(scBody, "aboutName");
    const aboutVersion = readOptionalTag(aboutXml, "version") ?? readOptionalTag(scBody, "aboutVersion");
    const hostProfileManager = readOptionalTag(scBody, "hostProfileManager");
    const customFieldsManager = readOptionalTag(scBody, "customFieldsManager");
    const diagnosticManager = readOptionalTag(scBody, "diagnosticManager");
    const authorizationManager = readOptionalTag(scBody, "authorizationManager");
    const licenseManager = readOptionalTag(scBody, "licenseManager");
    const virtualDiskManager = readOptionalTag(scBody, "virtualDiskManager");
    const instanceUuid = readOptionalTag(aboutXml, "instanceUuid") ?? readOptionalTag(scBody, "instanceUuid");
    const apiType = readOptionalTag(aboutXml, "apiType");
    const apiVersion = readOptionalTag(aboutXml, "apiVersion");
    if (apiVersion && /^\d+\.\d+(?:\.\d+){0,2}$/.test(apiVersion)) {
      soapActionVersion = apiVersion;
    }

    const serviceContent: VcenterServiceContent = {
      sessionManager: readTagOrDefault(scBody, "sessionManager", "SessionManager"),
      propertyCollector: readTagOrDefault(scBody, "propertyCollector", "propertyCollector"),
      rootFolder: readTagOrDefault(scBody, "rootFolder", "group-d1"),
      viewManager: readTagOrDefault(scBody, "viewManager", "ViewManager"),
      taskManager: readTagOrDefault(scBody, "taskManager", "TaskManager"),
      eventManager: readTagOrDefault(scBody, "eventManager", "EventManager"),
      perfManager: readTagOrDefault(scBody, "perfManager", "PerfMgr"),
      fileManager: readTagOrDefault(scBody, "fileManager", "FileManager"),
      ovfManager: readTagOrDefault(scBody, "ovfManager", "OvfManager"),
      customizationSpecManager: readTagOrDefault(
        scBody,
        "customizationSpecManager",
        "CustomizationSpecManager",
      ),
      ...(hostProfileManager !== undefined ? { hostProfileManager } : {}),
      ...(customFieldsManager !== undefined ? { customFieldsManager } : {}),
      ...(diagnosticManager !== undefined ? { diagnosticManager } : {}),
      ...(authorizationManager !== undefined ? { authorizationManager } : {}),
      ...(licenseManager !== undefined ? { licenseManager } : {}),
      ...(virtualDiskManager !== undefined ? { virtualDiskManager } : {}),
      ...(instanceUuid !== undefined ? { instanceUuid } : {}),
      ...(aboutName !== undefined ? { aboutName } : {}),
      ...(aboutVersion !== undefined ? { aboutVersion } : {}),
      ...(apiType !== undefined ? { apiType } : {}),
      ...(apiVersion !== undefined ? { apiVersion } : {}),
    };
    const { user, pass } = this.credentials(host);
    await call(
      `<vim25:Login><vim25:_this type="SessionManager">${xmlEscape(serviceContent.sessionManager)}</vim25:_this><vim25:userName>${xmlEscape(user)}</vim25:userName><vim25:password>${xmlEscape(pass)}</vim25:password></vim25:Login>`,
    );

    const retrieveProps = async (
      type: string,
      refs: string[],
      paths: string[],
    ): Promise<ParsedSoapObject[]> => {
      if (refs.length === 0) return [];
      const safeType = assertVcenterSafeId(type, "managed object type");
      const pathXml =
        paths.length === 0
          ? "<vim25:all>true</vim25:all>"
          : paths.map((p) => `<vim25:pathSet>${xmlEscape(p)}</vim25:pathSet>`).join("");
      const objXml = refs
        .map((r) => {
          // Not checked as an identifier: a standalone ESXi host builds these from names ("HaNetwork-VM Network").
          return `<vim25:objectSet><vim25:obj type="${xmlEscape(safeType)}">${xmlEscape(r)}</vim25:obj></vim25:objectSet>`;
        })
        .join("");

      const collected: ParsedSoapObject[] = [];
      let pageXml = await call(
        `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${xmlEscape(serviceContent.propertyCollector)}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>${xmlEscape(safeType)}</vim25:type>${pathXml}</vim25:propSet>${objXml}</vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
      );
      collected.push(...parseRetrievePropertiesXml(pageXml));

      let pages = 0;
      while (pages < 100) {
        const retVal = xmlTag(pageXml, "returnval") ?? "";
        const token = xmlTag(retVal, "token")?.trim() ?? "";
        if (!token) break;
        pages += 1;
        pageXml = await call(
          `<vim25:ContinueRetrievePropertiesEx><vim25:_this type="PropertyCollector">${xmlEscape(serviceContent.propertyCollector)}</vim25:_this><vim25:token>${xmlEscape(token)}</vim25:token></vim25:ContinueRetrievePropertiesEx>`,
        );
        collected.push(...parseRetrievePropertiesXml(pageXml));
      }
      return collected;
    };

    const waitTask = async (
      taskId: string,
      timeoutMs = 600_000,
    ): Promise<{ taskId: string; resultXml: string }> => {
      const safeTaskId = assertVcenterSafeId(taskId, "task id");
      const pollMs = this.hasCustomFetch ? 20 : 1000;
      const deadline = Date.now() + timeoutMs;

      while (Date.now() <= deadline) {
        const xml = await call(
          `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${xmlEscape(serviceContent.propertyCollector)}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>Task</vim25:type><vim25:pathSet>info.state</vim25:pathSet><vim25:pathSet>info.error</vim25:pathSet><vim25:pathSet>info.result</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="Task">${xmlEscape(safeTaskId)}</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
        );
        const parsed = parseRetrievePropertiesXml(xml);
        const obj = parsed[0];
        const state = obj?.text("info.state")?.trim() ?? xmlTag(xml, "state")?.trim() ?? null;

        if (state === "success") {
          const resultXml = obj?.props.get("info.result") ?? "";
          return { taskId: safeTaskId, resultXml };
        }
        if (state === "error") {
          const errorBlock = obj?.props.get("info.error") ?? xml;
          const localized = xmlTag(errorBlock, "localizedMessage") ?? xmlTag(xml, "localizedMessage");
          const message =
            localized !== null && localized.trim().length > 0
              ? xmlUnescape(localized).trim()
              : `vCenter task ${safeTaskId} failed`;
          throw new VcenterTaskError(message);
        }

        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        await delay(Math.min(pollMs, remaining));
      }

      throw new Error(`Timed out waiting for vCenter task ${safeTaskId} after ${timeoutMs}ms`);
    };

    const createContainerView = async (
      type: string,
      containerRef?: string,
    ): Promise<{ viewRef: string; refs: string[]; destroy: () => Promise<void> }> => {
      const safeType = assertVcenterSafeId(type, "view managed object type");
      const targetContainer = assertVcenterSafeId(
        containerRef ?? serviceContent.rootFolder,
        "container ref",
      );
      const containerMoType = inferContainerMoType(targetContainer);
      const createXml = await call(
        `<vim25:CreateContainerView><vim25:_this type="ViewManager">${xmlEscape(serviceContent.viewManager)}</vim25:_this><vim25:container type="${xmlEscape(containerMoType)}">${xmlEscape(targetContainer)}</vim25:container><vim25:type>${xmlEscape(safeType)}</vim25:type><vim25:recursive>true</vim25:recursive></vim25:CreateContainerView>`,
      );
      const rawViewRef = xmlTag(createXml, "returnval");
      const viewRef = rawViewRef !== null ? assertVcenterSafeId(xmlUnescape(rawViewRef), "ContainerView ref") : "";
      if (!viewRef) {
        throw new Error(`vCenter CreateContainerView for ${safeType} returned no view reference`);
      }

      const destroy = async (): Promise<void> => {
        await call(
          `<vim25:DestroyView><vim25:_this type="ContainerView">${xmlEscape(viewRef)}</vim25:_this></vim25:DestroyView>`,
        ).then(
          () => undefined,
          () => undefined,
        );
      };

      try {
        const viewObjs = await retrieveProps("ContainerView", [viewRef], ["view"]);
        const viewXml = viewObjs[0]?.props.get("view") ?? "";
        const refs = xmlAllBlocks(viewXml, "ManagedObjectReference")
          .map((morBlock) => xmlUnescape(xmlTag(morBlock, "ManagedObjectReference") ?? "").trim())
          .filter((ref) => ref.length > 0);
        return { viewRef, refs, destroy };
      } catch (err: unknown) {
        await destroy();
        throw err;
      }
    };

    const fetchWithCookie = (
      pathOrUrl: string,
      init?: RequestInit & { timeoutMs?: number },
    ): Promise<Response> => {
      const isAbsolute = pathOrUrl.startsWith("http://") || pathOrUrl.startsWith("https://");
      const fullUrl = isAbsolute
        ? pathOrUrl
        : `${base}${pathOrUrl.startsWith("/") ? pathOrUrl : `/${pathOrUrl}`}`;

      let includeCookie = !isAbsolute;
      if (isAbsolute && cookie) {
        try {
          includeCookie = new URL(fullUrl).host === new URL(base).host;
        } catch {
          includeCookie = false;
        }
      }

      const mergedHeaders: Record<string, string> = {};
      if (init?.headers) {
        if (init.headers instanceof Headers) {
          init.headers.forEach((value, key) => {
            mergedHeaders[key] = value;
          });
        } else if (Array.isArray(init.headers)) {
          for (const [key, value] of init.headers) {
            mergedHeaders[key] = value;
          }
        } else {
          Object.assign(mergedHeaders, init.headers);
        }
      }

      const hasCookieHeader = Object.keys(mergedHeaders).some((k) => k.toLowerCase() === "cookie");
      if (includeCookie && cookie && !hasCookieHeader) {
        mergedHeaders.Cookie = cookie;
      }

      const { timeoutMs, headers: _ignoredHeaders, signal, redirect, ...restInit } = init ?? {};
      return this.fetchFn(fullUrl, {
        ...restInit,
        redirect: redirect ?? "error",
        headers: mergedHeaders,
        signal: signal ?? AbortSignal.timeout(timeoutMs ?? 60_000),
      });
    };

    const session: VcenterSoapSession = {
      host,
      baseUrl: base,
      get cookie(): string {
        return cookie;
      },
      serviceContent,
      call,
      waitTask,
      retrieveProps,
      createContainerView,
      fetchWithCookie,
      resolveNfcUrl: (rawUrl: string): string => this.resolveNfcUrl(host, rawUrl),
    };

    try {
      return await fn(session);
    } finally {
      await call(
        `<vim25:Logout><vim25:_this type="SessionManager">${xmlEscape(serviceContent.sessionManager)}</vim25:_this></vim25:Logout>`,
      ).then(
        () => undefined,
        () => undefined,
      );
    }
  }
}
