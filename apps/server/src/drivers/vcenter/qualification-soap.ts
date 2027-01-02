import { once } from "node:events";
import { request, type IncomingMessage } from "node:http";
import { isIP } from "node:net";
import { addAbortSignal } from "node:stream";
import { connect } from "node:tls";
import { SaxesParser, type SaxesAttributeNS } from "saxes";
import { connectPinned } from "./pinned-fetch.js";

const SOAP = "http://schemas.xmlsoap.org/soap/envelope/";
const VIM = "urn:vim25";
const XSI = "http://www.w3.org/2001/XMLSchema-instance";
const XSD = "http://www.w3.org/2001/XMLSchema";
const XMLNS = "http://www.w3.org/2000/xmlns/";
const MAX_BYTES = 4 * 1024 * 1024;
const NAME = /^[a-zA-Z_][a-zA-Z0-9_.-]*$/;
const SPACE_ONLY = /^[\t\n\r ]*$/;

export type Mor = { type: string; id: string };
export type Xml = {
  name: string;
  ns: string;
  text: string;
  children: Xml[];
  type?: { name: string; ns: string };
  attrs: Readonly<Record<string, string>>;
};
export type TaskState =
  | { state: "queued" | "running" }
  | { state: "success"; result?: Xml }
  | { state: "error"; fault: string; file?: string };

type MutationReceipt =
  | { operation: "CreateVM_Task" }
  | { operation: "Destroy_Task"; target: Mor };

const mutationTasks = {
  CreateVM_Task: { id: "Folder.createVm", names: ["CreateVM_Task", "CreateVM", "CreateVm", "createVm"] },
  Destroy_Task: { id: "VirtualMachine.destroy", names: ["Destroy_Task", "Destroy", "destroy"] },
};

export class QualificationError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

export function requireEvidence(condition: unknown, code: string): asserts condition {
  if (!condition) throw new QualificationError(code);
}

export function elements(node: Xml, name: string): Xml[] {
  return node.children.filter(child => child.ns === VIM && child.name === name);
}

export function maybe(node: Xml, name: string): Xml | undefined {
  const matches = elements(node, name);
  requireEvidence(matches.length <= 1, "duplicate_field");
  return matches[0];
}

export function one(node: Xml, name: string): Xml {
  const field = maybe(node, name);
  requireEvidence(field, "missing_field");
  return field;
}

export function text(node: Xml): string {
  requireEvidence(!node.attrs.type && !node.attrs.serverGuid, "unexpected_reference");
  requireEvidence(!node.children.length && node.text.trim(), "expected_scalar");
  return node.text;
}

function scalar(node: Xml, type = "string", ns = XSD): string {
  requireEvidence(!node.type || (node.type.name === type && node.type.ns === ns), "invalid_scalar_type");
  return text(node);
}

function validRef(ref: Mor) {
  requireEvidence(NAME.test(ref.type) && /^[a-zA-Z0-9][a-zA-Z0-9_.:\[\]-]{0,191}$/.test(ref.id), "invalid_reference");
}

export function mor(node: Xml, expected?: string): Mor {
  requireEvidence(!node.type || (node.type.ns === VIM && node.type.name === "ManagedObjectReference"), "invalid_reference_type");
  const type = node.attrs.type;
  requireEvidence(type && !node.children.length && (!expected || type === expected), "wrong_reference_type");
  const ref = { type, id: node.text };
  validRef(ref);
  return ref;
}

export function same(a: Mor, b: Mor): boolean {
  return a.type === b.type && a.id === b.id;
}

export function escapeXml(s: string): string {
  requireEvidence(!/[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u.test(s), "invalid_xml_char");
  return s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&apos;").replaceAll("\r", "&#13;");
}

export function refXml(tag: string, ref: Mor): string {
  requireEvidence(NAME.test(tag), "invalid_reference_tag");
  validRef(ref);
  return `<${tag} type="${ref.type}">${ref.id}</${tag}>`;
}

function structure(node: Xml, type?: string) {
  requireEvidence(SPACE_ONLY.test(node.text) && !node.attrs.type && !node.attrs.serverGuid, "invalid_structure");
  requireEvidence(!node.type || (node.type.ns === VIM && node.type.name === type), "invalid_structure_type");
}

function fields(node: Xml, type: string | undefined, allowed: readonly string[], repeated: readonly string[] = []) {
  structure(node, type);
  const seen = new Set<string>();
  for (const child of node.children) {
    requireEvidence(child.ns === VIM && (allowed.includes(child.name) || repeated.includes(child.name)), "unexpected_field");
    requireEvidence(!seen.has(child.name) || repeated.includes(child.name), "duplicate_field");
    seen.add(child.name);
  }
}

function single(nodes: Xml[]): Xml {
  requireEvidence(nodes.length === 1, "expected_single_result");
  return nodes[0];
}

async function decode(body: AsyncIterable<Uint8Array>, instanceUuid: string): Promise<Xml> {
  const parser = new SaxesParser({ xmlns: true, position: false });
  const stack: Xml[] = [];
  let root: Xml | undefined;
  let count = 0;
  let attributeCount = 0;
  function append(value: string) {
    if (stack.length) stack[stack.length - 1].text += value;
    else requireEvidence(SPACE_ONLY.test(value), "unexpected_text");
  }
  parser.on("xmldecl", decl => {
    requireEvidence(decl.version === "1.0" && (!decl.encoding || /^utf-8$/i.test(decl.encoding)), "invalid_declaration");
  });
  parser.on("doctype", () => { throw new QualificationError("doctype_forbidden"); });
  parser.on("processinginstruction", () => { throw new QualificationError("unexpected_instruction"); });
  parser.on("attribute", () => { requireEvidence(++attributeCount <= 64, "xml_attribute_limit"); });
  parser.on("opentag", tag => {
    attributeCount = 0;
    requireEvidence(stack.length < 64 && ++count <= 65_536, "xml_limit");
    const attrs: Record<string, string> = {};
    const node: Xml = { name: tag.local, ns: tag.uri, text: "", children: [], attrs };
    const attributes: Record<string, SaxesAttributeNS> = tag.attributes;
    for (const attr of Object.values(attributes)) {
      if (attr.uri === XMLNS) continue;
      if (attr.uri === XSI && attr.local === "type") {
        const parts = attr.value.split(":");
        requireEvidence(parts.length <= 2 && parts.every(part => NAME.test(part)), "invalid_type_name");
        // XML Schema QNames, including unprefixed values, resolve in this element's own scope.
        const ns = parser.resolve(parts.length === 2 ? parts[0] : "");
        requireEvidence(ns === VIM || ns === XSD, "unknown_type_namespace");
        node.type = { name: parts[parts.length - 1], ns };
      } else {
        requireEvidence(!attr.uri && (attr.local === "type" || attr.local === "serverGuid"), "unexpected_attribute");
        requireEvidence(attr.local === "type" ? NAME.test(attr.value) : attr.value === instanceUuid, "invalid_attribute");
        attrs[attr.local] = attr.value;
      }
    }
    const parent = stack.at(-1);
    if (parent) parent.children.push(node);
    else root = node;
    stack.push(node);
  });
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", () => {
    const node = stack.pop();
    requireEvidence(node && (!node.children.length || SPACE_ONLY.test(node.text)), "mixed_content");
    if (node.attrs.type || node.attrs.serverGuid) mor(node);
  });
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  for await (const chunk of body) {
    size += chunk.byteLength;
    requireEvidence(size <= MAX_BYTES, "response_limit");
    parser.write(utf8.decode(chunk, { stream: true }));
  }
  parser.write(utf8.decode()).close();
  requireEvidence(root, "empty_response");
  return root;
}

function bodyElement(root: Xml): Xml {
  requireEvidence(root.ns === SOAP && root.name === "Envelope", "invalid_envelope");
  structure(root);
  const children = root.children;
  if (children.length === 2) {
    const header = children[0];
    structure(header);
    requireEvidence(header.ns === SOAP && header.name === "Header" && !header.children.length, "unexpected_header");
  } else requireEvidence(children.length === 1, "invalid_envelope");
  const body = children[children.length - 1];
  requireEvidence(body.ns === SOAP && body.name === "Body", "invalid_body");
  structure(body);
  return single(body.children);
}

function vimTree(node: Xml) {
  requireEvidence(node.ns === VIM, "invalid_vim_namespace");
  for (const child of node.children) vimTree(child);
}

function faultDetail(fault: Xml): Xml {
  requireEvidence(fault.ns === SOAP && fault.name === "Fault" && fault.children.length === 3, "soap_fault");
  structure(fault);
  const [code, message, detail] = fault.children;
  requireEvidence(!code.ns && code.name === "faultcode" && scalar(code) === "ServerFaultCode", "soap_fault");
  requireEvidence(!message.ns && message.name === "faultstring" && scalar(message), "soap_fault");
  requireEvidence(!detail.ns && detail.name === "detail", "soap_fault");
  structure(detail);
  const error = single(detail.children);
  vimTree(error);
  return error;
}

function confirmFault(fault: Xml, probe: { ref: Mor } | { path: string }): never {
  const error = faultDetail(fault);
  if ("ref" in probe) {
    requireEvidence(error.name === "ManagedObjectNotFoundFault", "soap_fault");
    fields(error, "ManagedObjectNotFound", ["obj"], ["faultMessage"]);
    requireEvidence(same(mor(one(error, "obj")), probe.ref), "wrong_missing_object");
    throw new QualificationError("managed_object_not_found");
  }
  requireEvidence(error.name === "FileNotFoundFault", "soap_fault");
  fields(error, "FileNotFound", ["file"], ["faultMessage"]);
  const path = scalar(one(error, "file"));
  requireEvidence(path === probe.path || path === `${probe.path}/`, "datastore_search_failed");
  throw new QualificationError("directory_not_found");
}

type Reply = { status: number; headers: Headers; body: IncomingMessage };

async function caSocket(url: URL, signal: AbortSignal) {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const socket = connect({
    host, port: Number(url.port || 443), servername: isIP(host) ? undefined : host, rejectUnauthorized: true,
  });
  const ready = once(socket, "secureConnect");
  addAbortSignal(signal, socket);
  await ready;
  return socket;
}

async function post(url: URL, pin: string | undefined, headers: Record<string, string>,
  body: string, signal: AbortSignal, beforeSend?: () => void): Promise<Reply> {
  const socket = await (pin ? connectPinned(url, pin, signal) : caSocket(url, signal));
  try {
    signal.throwIfAborted();
    beforeSend?.();
  } catch (error) {
    socket.destroy();
    throw error;
  }
  // The request owns this verified socket. No pooling, redirects or retries.
  const { promise, resolve, reject } = Promise.withResolvers<IncomingMessage>();
  const req = request({ method: "POST", path: url.pathname, headers, signal, createConnection: () => socket }, resolve);
  req.once("error", reject);
  req.end(body);
  const incoming = await promise;
  const received = new Headers();
  for (let i = 0; i < incoming.rawHeaders.length; i += 2) {
    received.append(incoming.rawHeaders[i], incoming.rawHeaders[i + 1]);
  }
  return { status: incoming.statusCode ?? 0, headers: received, body: incoming };
}

function sessionCookie(headers: Headers): string | undefined {
  let cookie: string | undefined;
  for (const raw of headers.getSetCookie()) {
    const pair = raw.split(";", 1)[0].trim();
    if (!pair.startsWith("vmware_soap_session=")) continue;
    requireEvidence(!cookie && /^vmware_soap_session=(?:"[\w.-]+"|[\w.-]+)$/.test(pair), "invalid_session_cookie");
    cookie = pair;
  }
  return cookie;
}

class Transport {
  readonly #pin?: string;
  readonly #endpoint: URL;
  readonly #uuid: string;
  #cookie?: string;

  constructor(endpoint: string, fingerprint: string | undefined, uuid: string) {
    requireEvidence(/^https:\/\/[^\s\\/?#@%]+\/sdk$/.test(endpoint) && URL.canParse(endpoint), "invalid_vcenter_endpoint");
    const url = new URL(endpoint);
    requireEvidence(url.href === endpoint && !!url.hostname && url.port !== "0", "invalid_vcenter_endpoint");
    if (fingerprint !== undefined) {
      requireEvidence(/^[\da-f]{64}$/i.test(fingerprint), "invalid_certificate_pin");
      this.#pin = fingerprint.toUpperCase().replace(/(..)(?=.)/g, "$1:");
    }
    this.#endpoint = url;
    this.#uuid = uuid;
  }

  async call(op: string, args: string, probe?: { ref: Mor } | { path: string }, beforeSend?: () => void): Promise<Xml[]> {
    requireEvidence(process.env.NODE_TLS_REJECT_UNAUTHORIZED !== "0", "insecure_tls");
    requireEvidence(NAME.test(op), "invalid_operation");
    const envelope = `<soapenv:Envelope xmlns:soapenv="${SOAP}" xmlns:xsi="${XSI}" xmlns:xsd="${XSD}" xmlns:vim25="${VIM}">`
      + `<soapenv:Body><${op} xmlns="${VIM}">${args}</${op}></soapenv:Body></soapenv:Envelope>`;
    const length = Buffer.byteLength(envelope);
    requireEvidence(length <= MAX_BYTES, "request_limit");
    const headers: Record<string, string> = {
      "content-type": 'text/xml; charset="utf-8"', "content-length": String(length),
      "accept-encoding": "identity", connection: "close", soapaction: "urn:vim25/8.0.3.0", host: this.#endpoint.host,
    };
    if (this.#cookie) headers.cookie = this.#cookie;
    const controller = new AbortController();
    const timeout = op === "Logout" ? 5_000 : 15_000;
    const deadline = performance.now() + timeout;
    const timer = setTimeout(() => controller.abort(), timeout);
    let consumed = false;
    try {
      const reply = await post(this.#endpoint, this.#pin, headers, envelope, controller.signal, () => {
        requireEvidence(performance.now() < deadline, "soap_timeout");
        beforeSend?.();
      });
      const { status } = reply;
      requireEvidence(status === 200 || (status === 500 && probe), "soap_http_error");
      if (op !== "Logout") {
        const cookie = sessionCookie(reply.headers);
        if (op === "Login") {
          requireEvidence(cookie, "missing_session_cookie");
          this.#cookie = cookie;
        } else if (op !== "RetrieveServiceContent") {
          requireEvidence(!cookie || cookie === this.#cookie, "session_cookie_changed");
        }
      }
      const mime = reply.headers.get("content-type") ?? "";
      requireEvidence(/^text\/xml(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(mime), "invalid_soap_content_type");
      requireEvidence((reply.headers.get("content-encoding") ?? "identity") === "identity", "unsupported_encoding");
      const root = await decode(reply.body, this.#uuid);
      consumed = true;
      const response = bodyElement(root);
      requireEvidence(!controller.signal.aborted && performance.now() < deadline, "soap_timeout");
      if (status === 500 && probe) confirmFault(response, probe);
      vimTree(response);
      requireEvidence(response.name === `${op}Response`, "unexpected_soap_response");
      fields(response, undefined, [], ["returnval"]);
      return response.children;
    } catch (error) {
      if (error instanceof QualificationError) throw error;
      throw new QualificationError(controller.signal.aborted ? "soap_timeout" : "soap_request_failed");
    } finally {
      clearTimeout(timer);
      if (!consumed) controller.abort();
    }
  }

  async logout(manager: Mor) {
    if (!this.#cookie) return;
    try {
      const result = await this.call("Logout", refXml("_this", manager));
      requireEvidence(!result.length, "unexpected_logout_result");
    } catch {
      console.warn("qualification_logout_failed");
    } finally {
      this.#cookie = undefined;
    }
  }
}

type Services = {
  instanceUuid: string;
  sessionManager: Mor;
  propertyCollector: Mor;
  authorizationManager: Mor;
  vmCompatibilityChecker: Mor;
  searchIndex: Mor;
};

function services(content: Xml, expectedUuid: string): Services {
  fields(content, "ServiceContent", [
    "rootFolder", "propertyCollector", "viewManager", "about", "setting", "userDirectory", "sessionManager",
    "authorizationManager", "serviceManager", "perfManager", "scheduledTaskManager", "alarmManager", "eventManager",
    "taskManager", "extensionManager", "customizationSpecManager", "guestCustomizationManager", "customFieldsManager",
    "accountManager", "diagnosticManager", "licenseManager", "searchIndex", "fileManager", "datastoreNamespaceManager",
    "virtualDiskManager", "virtualizationManager", "snmpSystem", "vmProvisioningChecker", "vmCompatibilityChecker",
    "ovfManager", "ipPoolManager", "dvSwitchManager", "hostProfileManager", "clusterProfileManager", "complianceManager",
    "localizationManager", "storageResourceManager", "guestOperationsManager", "overheadMemoryManager", "certificateManager",
    "ioFilterManager", "vStorageObjectManager", "hostSpecManager", "cryptoManager", "healthUpdateManager",
    "failoverClusterConfigurator", "failoverClusterManager", "tenantManager", "siteInfoManager", "storageQueryManager",
  ]);
  const about = one(content, "about");
  fields(about, "AboutInfo", [
    "name", "fullName", "vendor", "version", "patchLevel", "build", "localeVersion", "localeBuild", "osType",
    "productLineId", "apiType", "apiVersion", "instanceUuid", "licenseProductName", "licenseProductVersion",
  ]);
  requireEvidence(about.children.every(child => !child.children.length && !child.attrs.type), "invalid_about_info");
  const product = maybe(about, "productLineId");
  requireEvidence(scalar(one(about, "apiType")) === "VirtualCenter" && (!product || scalar(product) === "vpx"), "not_vcenter");
  requireEvidence(/^8\.0\.3(?:\.0)?$/.test(scalar(one(about, "apiVersion"))), "unsupported_api_version");
  const instanceUuid = scalar(one(about, "instanceUuid"));
  requireEvidence(instanceUuid === expectedUuid, "instance_mismatch");
  for (const child of content.children) if (child !== about) mor(child);
  return {
    instanceUuid,
    sessionManager: mor(one(content, "sessionManager"), "SessionManager"),
    propertyCollector: mor(one(content, "propertyCollector"), "PropertyCollector"),
    authorizationManager: mor(one(content, "authorizationManager"), "AuthorizationManager"),
    vmCompatibilityChecker: mor(one(content, "vmCompatibilityChecker"), "VirtualMachineCompatibilityChecker"),
    searchIndex: mor(one(content, "searchIndex"), "SearchIndex"),
  };
}

function taskInfo(info: Xml, ref: Mor, receipt?: MutationReceipt): TaskState {
  fields(info, "TaskInfo", [
    "key", "task", "description", "name", "descriptionId", "entity", "entityName", "state", "cancelled", "cancelable",
    "error", "result", "progress", "reason", "queueTime", "startTime", "completeTime", "eventChainId", "changeTag",
    "parentTaskKey", "rootTaskKey", "activationId",
  ], ["locked", "progressDetails"]);
  requireEvidence(scalar(one(info, "key")) === ref.id && same(mor(one(info, "task"), "Task"), ref), "task_mismatch");
  if (receipt) {
    const { id, names } = mutationTasks[receipt.operation];
    requireEvidence(scalar(one(info, "descriptionId")) === id, "task_operation_mismatch");
    const name = maybe(info, "name");
    requireEvidence(!name || names.includes(scalar(name)), "task_operation_mismatch");
    if (receipt.operation === "Destroy_Task") {
      const entity = maybe(info, "entity");
      requireEvidence(!entity || same(mor(entity), receipt.target), "task_target_mismatch");
    }
  }
  const cancelled = scalar(one(info, "cancelled"), "boolean");
  requireEvidence(cancelled === "false" || cancelled === "0", "task_cancelled");
  const state = scalar(one(info, "state"), "TaskInfoState", VIM);
  const result = maybe(info, "result");
  const error = maybe(info, "error");
  if (state === "queued" || state === "running") {
    requireEvidence(!result && !error && !maybe(info, "completeTime"), "contradictory_task");
    return { state };
  }
  if (state === "success") {
    requireEvidence(!error && (!result || result.type), "invalid_task_result");
    return result ? { state, result } : { state };
  }
  requireEvidence(state === "error" && error && !result, "invalid_task_state");
  fields(error, "LocalizedMethodFault", ["fault", "localizedMessage"]);
  const fault = one(error, "fault");
  requireEvidence(fault.type?.ns === VIM, "invalid_task_fault");
  const name = fault.type.name;
  structure(fault, name);
  if (name === "FileNotFound") {
    fields(fault, name, ["file"], ["faultMessage"]);
    return { state, fault: name, file: scalar(one(fault, "file")) };
  }
  return { state, fault: name };
}

export class QualificationSession {
  readonly instanceUuid: string;
  readonly principal: string;
  readonly authorizationManager: Mor;
  readonly vmCompatibilityChecker: Mor;
  readonly searchIndex: Mor;
  readonly #transport: Transport;
  readonly #manager: Mor;
  readonly #collector: Mor;
  #key?: string;
  #submitted = false;

  constructor(transport: Transport, services: Services, principal: string, key: string) {
    this.#transport = transport;
    this.#manager = services.sessionManager;
    this.#collector = services.propertyCollector;
    this.instanceUuid = services.instanceUuid;
    this.authorizationManager = services.authorizationManager;
    this.vmCompatibilityChecker = services.vmCompatibilityChecker;
    this.searchIndex = services.searchIndex;
    this.principal = principal;
    this.#key = key;
  }

  get sessionKey(): string {
    requireEvidence(this.#key, "session_closed");
    return this.#key;
  }

  async call(op: "FindChild" | "HasPrivilegeOnEntity" | "QueryConfigOptionEx" | "CheckVmConfig_Task", args: string): Promise<Xml[]> {
    requireEvidence(this.#key, "session_closed");
    return this.#transport.call(op, args);
  }

  async searchDatastore(browser: Mor, path: string): Promise<Mor | null> {
    requireEvidence(this.#key && browser.type === "HostDatastoreBrowser", "invalid_datastore_browser");
    try {
      const result = await this.#transport.call("SearchDatastore_Task", refXml("_this", browser) +
        `<datastorePath>${escapeXml(path)}</datastorePath>` +
        "<searchSpec><details><fileType>true</fileType><fileSize>false</fileSize><modification>false</modification></details></searchSpec>",
      { path });
      return mor(single(result), "Task");
    } catch (error) {
      if (error instanceof QualificationError && error.code === "directory_not_found") return null;
      throw error;
    }
  }

  async submit(op: "CreateVM_Task" | "Destroy_Task", args: string, beforeSend: () => void): Promise<Mor> {
    requireEvidence(this.#key && !this.#submitted, "mutation_already_submitted_or_session_closed");
    this.#submitted = true;
    return mor(single(await this.#transport.call(op, args, undefined, beforeSend)), "Task");
  }

  async properties(ref: Mor, required: readonly string[], optional: readonly string[] = []): Promise<ReadonlyMap<string, Xml>> {
    requireEvidence(this.#key, "session_closed");
    validRef(ref);
    const paths = new Set([...required, ...optional]);
    requireEvidence(paths.size > 0 && paths.size === required.length + optional.length, "invalid_property_request");
    let pathSet = "";
    for (const path of paths) {
      requireEvidence(NAME.test(path), "invalid_property_path");
      pathSet += `<pathSet>${path}</pathSet>`;
    }
    const args = refXml("_this", this.#collector)
      + `<specSet><propSet><type>${ref.type}</type><all>false</all>${pathSet}</propSet>`
      + `<objectSet>${refXml("obj", ref)}<skip>false</skip></objectSet></specSet><options/>`;
    const result = single(await this.#transport.call("RetrievePropertiesEx", args, { ref }));
    fields(result, "RetrieveResult", ["objects"]);
    const object = one(result, "objects");
    // MissingProperty describes an access/system fault, never an unset optional value.
    fields(object, "ObjectContent", ["obj"], ["propSet"]);
    requireEvidence(same(mor(one(object, "obj")), ref), "property_object_mismatch");
    const values = new Map<string, Xml>();
    for (const property of elements(object, "propSet")) {
      fields(property, "DynamicProperty", ["name", "val"]);
      const path = scalar(one(property, "name"));
      requireEvidence(paths.has(path) && !values.has(path), "unexpected_property");
      const value = one(property, "val");
      requireEvidence(value.type, "untyped_property");
      values.set(path, value);
    }
    requireEvidence(required.every(path => values.has(path)), "missing_property");
    return values;
  }

  async absent(ref: Mor): Promise<boolean> {
    try {
      const name = (await this.properties(ref, ["name"])).get("name");
      requireEvidence(name && scalar(name), "invalid_entity_name");
      return false;
    } catch (error) {
      if (error instanceof QualificationError && error.code === "managed_object_not_found") return true;
      throw error;
    }
  }

  async task(ref: Mor, receipt?: MutationReceipt): Promise<TaskState> {
    requireEvidence(ref.type === "Task", "invalid_task_reference");
    const info = (await this.properties(ref, ["info"])).get("info");
    requireEvidence(info, "missing_task_info");
    return taskInfo(info, ref, receipt);
  }

  async close(): Promise<void> {
    if (!this.#key) return;
    this.#key = undefined;
    await this.#transport.logout(this.#manager);
  }
}

export async function connectQualification(options: {
  endpoint: string; fingerprint?: string; instanceUuid: string; principal: string; username: string; password: string;
}): Promise<QualificationSession> {
  const { endpoint, fingerprint, instanceUuid, principal, username, password } = options;
  requireEvidence(/^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(instanceUuid) && /[1-9a-f]/i.test(instanceUuid), "invalid_instance_uuid");
  requireEvidence(principal?.trim() && username?.trim() && password?.length, "missing_credentials");
  const transport = new Transport(endpoint, fingerprint, instanceUuid);
  const discovery = await transport.call("RetrieveServiceContent", refXml("_this", { type: "ServiceInstance", id: "ServiceInstance" }));
  const found = services(single(discovery), instanceUuid);
  try {
    const login = single(await transport.call("Login", refXml("_this", found.sessionManager)
      + `<userName>${escapeXml(username)}</userName><password>${escapeXml(password)}</password>`));
    fields(login, "UserSession", [
      "key", "userName", "fullName", "loginTime", "lastActiveTime", "locale", "messageLocale", "extensionSession",
      "ipAddress", "userAgent", "callCount",
    ]);
    requireEvidence(login.children.every(child => !child.children.length && !child.attrs.type), "invalid_login_response");
    const effective = scalar(one(login, "userName"));
    requireEvidence(effective === principal, "principal_mismatch");
    const key = scalar(one(login, "key"));
    requireEvidence(key === key.trim(), "invalid_session_key");
    return new QualificationSession(transport, found, effective, key);
  } catch (error) {
    await transport.logout(found.sessionManager);
    throw error;
  }
}
