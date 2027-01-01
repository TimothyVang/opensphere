/**
 * A2A (Agent2Agent) protocol server for OpenSphere (MIT).
 *
 * Bindings and wire dialects served from one async task engine:
 *   - JSON-RPC  `POST /a2a`        A2A 1.0 (PascalCase methods, ProtoJSON enums, member-discriminated
 *                                  parts) or 0.3 (slash methods, `kind` discriminators).
 *   - HTTP+JSON `/a2a/rest/...`    A2A 1.0 paths from a2a.proto, or the 0.3 `/v1/...` paths, which use
 *                                  the 0.3 protobuf JSON (`content`, `update`, `{task}|{msg}`).
 *   - gRPC                         A2A 1.0 via the official SDK's service (see a2a-grpc.ts), when enabled.
 * The dialect follows the A2A-Version service parameter; absent means 0.3 (spec §3.6.2), except
 * that a 1.0-only method name or path is unambiguous and is honoured as 1.0.
 *
 * Skills are the MCP tools: every call goes through OpenSphereMcpHandler.callTool, so RBAC,
 * argument validation, dry_run plans, and audit logging are identical for MCP and A2A. There is no
 * LLM here: requests are structured (a data part, or text `<skill_id> {json}`).
 *
 * Task lifecycle:
 *   - Destructive skills return TASK_STATE_INPUT_REQUIRED with the validated dry-run plan; the caller
 *     confirms on the same task, or sends "confirm": true up front.
 *   - Work on a live hypervisor keeps the task TASK_STATE_WORKING until the driver answers. Blocking
 *     requests wait (spec: returnImmediately=false); otherwise the final state arrives through
 *     GetTask, SubscribeToTask, streaming, or push notifications.
 *   - Push notifications POST StreamResponse events (1.0) or Task objects (0.3) to registered
 *     webhooks with SSRF protection (a2a-push.ts).
 *
 * Agent cards are signed (JWS, spec §8.4) with a dedicated RS256 key that is separate from the OIDC
 * token-signing key, over the SDK's own canonical form, and published at /.well-known/a2a-card-jwks.json.
 */
import crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { canonicalizeAgentCard } from "@a2a-js/sdk";
import { hasRole, type AuthPrincipal, type Role } from "../sso/oidc.js";
import { createRsaSigningKeyPair, exportSigningKeyPairToPem, importRsaSigningKeyPairFromPem, type SigningKeyPair } from "../sso/crypto.js";
import { MCP_TOOLS, resolveToolName, safeErrorMessage, type McpToolDef, type OpenSphereMcpHandler, type ToolOutcome } from "../mcp/mcp-server.js";
import { PushDispatcher, validatePushUrl, type PushTarget } from "./a2a-push.js";

export const A2A_SUPPORTED_VERSIONS = ["1.0", "0.3"] as const;
/** "0.3-proto" is the 0.3 HTTP+JSON binding, which serialized the 0.3 protobuf messages. */
export type Dialect = "1.0" | "0.3" | "0.3-proto";
type Binding = "jsonrpc" | "rest";
interface Wire {
  binding: Binding;
  d: Dialect;
  id: RpcId;
}
const protoEnums = (d: Dialect) => d !== "0.3";

type State = "submitted" | "working" | "input-required" | "auth-required" | "completed" | "canceled" | "failed" | "rejected";
const TERMINAL: ReadonlySet<State> = new Set<State>(["completed", "canceled", "failed", "rejected"]);
const INTERRUPTED: ReadonlySet<State> = new Set<State>(["input-required", "auth-required"]);
const ALL_STATES: State[] = ["submitted", "working", "input-required", "auth-required", "completed", "canceled", "failed", "rejected"];
const v1State = (s: State) => `TASK_STATE_${s.replace("-", "_").toUpperCase()}`;
/** The 0.3 protobuf enum spelled it TASK_STATE_CANCELLED; 1.0 renamed it TASK_STATE_CANCELED. */
const protoState = (s: State, d: Dialect) => (d === "0.3-proto" && s === "canceled" ? "TASK_STATE_CANCELLED" : v1State(s));
const stateFromWire = (raw: unknown): State | null => {
  const s = String(raw ?? "");
  if (s === "TASK_STATE_CANCELLED") return "canceled";
  return ALL_STATES.find((st) => st === s || v1State(st) === s) ?? null;
};
const settled = (s: State) => TERMINAL.has(s) || INTERRUPTED.has(s);

interface Part {
  text?: string;
  data?: unknown;
  mediaType?: string;
}
interface Msg {
  messageId: string;
  role: "user" | "agent";
  parts: Part[];
  taskId?: string;
  contextId?: string;
  metadata?: Record<string, unknown>;
}
interface Artifact {
  artifactId: string;
  name?: string;
  description?: string;
  parts: Part[];
}
interface PendingCall {
  skill: string;
  arguments: Record<string, unknown>;
}
interface TaskRec {
  id: string;
  contextId: string;
  status: { state: State; message?: Msg; timestamp: string };
  artifacts: Artifact[];
  history: Msg[];
  metadata: Record<string, unknown>;
  pending?: PendingCall;
  /** Engine task ids of live hypervisor work this task is waiting on. */
  driverTasks?: string[];
}
interface PushConfigRec {
  id: string;
  taskId: string;
  url: string;
  token?: string;
  authentication?: { scheme: string; credentials?: string };
  /** Payload dialect: the version of the request that registered it. */
  dialect: Dialect;
}

type RpcId = string | number | null;
type Emit = (result: Record<string, unknown>) => void;
type SendOutcome = { kind: "task"; task: TaskRec; done: Promise<void> } | { kind: "message"; message: Msg };

export class A2aError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly reason: string,
  ) {
    super(message);
  }
}
const errTaskNotFound = (id: string) => new A2aError(-32001, `Task ${id} not found`, "TASK_NOT_FOUND");
const errNotCancelable = (id: string, why = "") => new A2aError(-32002, `Task ${id} is not cancelable${why}`, "TASK_NOT_CANCELABLE");
const errUnsupported = (m: string) => new A2aError(-32004, m, "UNSUPPORTED_OPERATION");
const errContentType = (m: string) => new A2aError(-32005, m, "CONTENT_TYPE_NOT_SUPPORTED");
const errVersion = (v: string) => new A2aError(-32009, `A2A version ${v} is not supported; use one of ${A2A_SUPPORTED_VERSIONS.join(", ")}`, "VERSION_NOT_SUPPORTED");
const errParams = (m: string) => new A2aError(-32602, m, "INVALID_PARAMS");
const errNoRoute = (m: string) => new A2aError(-32601, m, "METHOD_NOT_FOUND");

/** Spec §5.4: A2A error -> HTTP status and google.rpc status name for the HTTP+JSON binding. */
function httpStatusFor(code: number): { http: number; status: string } {
  switch (code) {
    case -32001:
    case -32601:
      return { http: 404, status: "NOT_FOUND" };
    case -32700:
    case -32600:
    case -32602:
    case -32005:
      return { http: 400, status: "INVALID_ARGUMENT" };
    case -32603:
    case -32006:
      return { http: 500, status: "INTERNAL" };
    default:
      return { http: 400, status: "FAILED_PRECONDITION" };
  }
}

/** 0.3 method names map onto the 1.0 operation names. */
const METHOD_ALIASES: Record<string, string> = {
  "message/send": "SendMessage",
  "message/stream": "SendStreamingMessage",
  "tasks/get": "GetTask",
  "tasks/cancel": "CancelTask",
  "tasks/resubscribe": "SubscribeToTask",
  "tasks/pushNotificationConfig/set": "CreateTaskPushNotificationConfig",
  "tasks/pushNotificationConfig/get": "GetTaskPushNotificationConfig",
  "tasks/pushNotificationConfig/list": "ListTaskPushNotificationConfigs",
  "tasks/pushNotificationConfig/delete": "DeleteTaskPushNotificationConfig",
  "agent/getAuthenticatedExtendedCard": "GetExtendedAgentCard",
};

const nowIso = () => new Date().toISOString();
const newId = () => crypto.randomUUID();
const b64url = (s: string | Buffer) => Buffer.from(s).toString("base64url");

// ---- Agent Card ----

function exampleArgs(def: McpToolDef): Record<string, unknown> {
  const props = (def.inputSchema.properties || {}) as Record<string, Record<string, unknown>>;
  const required = (def.inputSchema.required as string[] | undefined) ?? [];
  const out: Record<string, unknown> = {};
  for (const key of required) {
    const p = props[key] || {};
    if (Array.isArray(p.enum)) out[key] = p.enum[0];
    else if (p.type === "integer" || p.type === "number") out[key] = typeof p.minimum === "number" ? Math.max(1, p.minimum) : 1;
    else if (p.type === "boolean") out[key] = true;
    else out[key] = `<${key}>`;
  }
  if (props.dry_run) out.dry_run = true;
  return out;
}

function argSignature(def: McpToolDef): string {
  const props = (def.inputSchema.properties || {}) as Record<string, Record<string, unknown>>;
  const required = new Set((def.inputSchema.required as string[] | undefined) ?? []);
  const parts = Object.entries(props).map(([k, p]) => `${k}${required.has(k) ? "*" : ""}${Array.isArray(p.enum) ? `(${(p.enum as unknown[]).join("|")})` : ""}`);
  return parts.length ? ` Args: ${parts.join(", ")}.` : "";
}

function skillFor(def: McpToolDef): Record<string, unknown> {
  const safety = !def.mutating ? " Read-only." : def.destructive ? " Destructive: returns a plan for confirmation unless confirm=true." : "";
  return {
    id: def.name,
    name: def.title,
    description: `${def.description}${argSignature(def)}${safety} Requires role ${def.minRole}.`,
    tags: def.tags,
    examples: [`${def.name} ${JSON.stringify(exampleArgs(def))}`],
    inputModes: ["application/json", "text/plain"],
    outputModes: ["application/json", "text/plain"],
  };
}

export const CARD_JWKS_PATH = "/.well-known/a2a-card-jwks.json";

/**
 * One card readable by 1.0 and 0.3 clients: 1.0 fields (supportedInterfaces, securityRequirements,
 * oneof-keyed security schemes) plus the 0.3 top-level fields (url, protocolVersion,
 * preferredTransport, additionalInterfaces, security). Both versions require clients to ignore
 * unknown fields, so each side skips the other's. Unsigned; see OpenSphereA2aHandler.publicCard.
 */
export function buildA2aAgentCard(issuer: string, principal?: AuthPrincipal, grpcTarget?: string): Record<string, unknown> {
  const rpcUrl = `${issuer}/a2a`;
  const restUrl = `${issuer}/a2a/rest`;
  const tokenUrl = `${issuer}/oauth2/token`;
  const scopes = { "opensphere:api": "OpenSphere control plane API", "opensphere:mcp": "Agent automation via MCP/A2A" };
  // The public card advertises read-only skills; privileged ones appear only on the
  // authenticated extended card, filtered to what the caller's role may invoke.
  const tools = principal ? MCP_TOOLS.filter((t) => hasRole(principal, t.minRole)) : MCP_TOOLS.filter((t) => !t.mutating && t.minRole === "ReadOnly");
  return {
    name: "OpenSphere Control Plane",
    description:
      'Multi-hypervisor virtualization control plane: VM lifecycle, DRS/HA, distributed firewall, backups, OVA export, ESXi-to-KVM planning. Deterministic (no LLM): send a data part {"skill":"<id>","arguments":{...}} or text "<id> {json}". Mutating skills accept dry_run=true. Results are application/json artifacts.',
    version: "3.1.0",
    provider: { organization: "OpenSphere", url: issuer },
    documentationUrl: `${issuer}/api/v1/openapi.json`,
    supportedInterfaces: [
      { url: rpcUrl, protocolBinding: "JSONRPC", protocolVersion: "1.0" },
      { url: restUrl, protocolBinding: "HTTP+JSON", protocolVersion: "1.0" },
      ...(grpcTarget ? [{ url: grpcTarget, protocolBinding: "GRPC", protocolVersion: "1.0" }] : []),
      { url: rpcUrl, protocolBinding: "JSONRPC", protocolVersion: "0.3" },
      { url: restUrl, protocolBinding: "HTTP+JSON", protocolVersion: "0.3" },
    ],
    // A2A 0.3 compatibility fields
    protocolVersion: "0.3.0",
    url: rpcUrl,
    preferredTransport: "JSONRPC",
    additionalInterfaces: [
      { url: rpcUrl, transport: "JSONRPC" },
      { url: restUrl, transport: "HTTP+JSON" },
    ],
    supportsAuthenticatedExtendedCard: true,
    capabilities: { streaming: true, pushNotifications: true, extendedAgentCard: true, stateTransitionHistory: true },
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills: tools.map(skillFor),
    securitySchemes: {
      bearer: {
        httpAuthSecurityScheme: { scheme: "Bearer", bearerFormat: "JWT", description: "OIDC access token or personal API token" },
        type: "http",
        scheme: "bearer",
        bearerFormat: "JWT",
        description: "OIDC access token or personal API token",
      },
      oauth2: {
        oauth2SecurityScheme: { flows: { clientCredentials: { tokenUrl, scopes } }, oauth2MetadataUrl: `${issuer}/.well-known/oauth-authorization-server` },
        type: "oauth2",
        flows: { clientCredentials: { tokenUrl, scopes } },
      },
    },
    securityRequirements: [{ schemes: { bearer: { list: [] } } }, { schemes: { oauth2: { list: ["opensphere:api"] } } }],
    security: [{ bearer: [] }, { oauth2: ["opensphere:api"] }],
  };
}

// ---- Wire (de)serialization ----

function parsePart(raw: unknown, d: Dialect): Part {
  if (typeof raw !== "object" || raw === null) throw errParams("Each part must be an object");
  const p = raw as Record<string, unknown>;
  const mediaType = typeof p.mediaType === "string" ? p.mediaType : typeof p.mimeType === "string" ? p.mimeType : undefined;
  if (typeof p.text === "string" && (p.kind === undefined || p.kind === "text")) return { text: p.text, mediaType };
  if ("data" in p && (p.kind === undefined || p.kind === "data")) {
    // 0.3 protobuf JSON wraps the payload in a DataPart message: {"data": {"data": {...}}}.
    const inner = p.data as Record<string, unknown> | null;
    const data = d === "0.3-proto" && inner && typeof inner === "object" && "data" in inner ? inner.data : p.data;
    return { data, mediaType };
  }
  if (p.kind === "file" || "file" in p || "url" in p || "raw" in p) throw errContentType("File parts are not supported; send application/json data or text/plain");
  throw errParams("Unrecognized part: expected text or data");
}

function parseMessage(raw: unknown, d: Dialect): Msg {
  if (typeof raw !== "object" || raw === null) throw errParams("params.message is required");
  const m = raw as Record<string, unknown>;
  if (m.role !== "user" && m.role !== "ROLE_USER") throw errParams('message.role must be "ROLE_USER" (1.0) or "user" (0.3)');
  const parts = Array.isArray(m.parts) ? m.parts : Array.isArray(m.content) ? m.content : null;
  if (!parts || parts.length === 0) throw errParams("message.parts must contain at least one part");
  return {
    messageId: typeof m.messageId === "string" && m.messageId ? m.messageId : newId(),
    role: "user",
    parts: parts.map((p) => parsePart(p, d)),
    taskId: typeof m.taskId === "string" && m.taskId ? m.taskId : undefined,
    contextId: typeof m.contextId === "string" && m.contextId ? m.contextId : undefined,
    metadata: typeof m.metadata === "object" && m.metadata !== null ? (m.metadata as Record<string, unknown>) : undefined,
  };
}

function wirePart(p: Part, d: Dialect): Record<string, unknown> {
  if (d === "1.0") return p.text !== undefined ? { text: p.text, mediaType: p.mediaType ?? "text/plain" } : { data: p.data, mediaType: p.mediaType ?? "application/json" };
  if (d === "0.3-proto") return p.text !== undefined ? { text: p.text } : { data: { data: p.data } };
  return p.text !== undefined ? { kind: "text", text: p.text } : { kind: "data", data: p.data };
}

function wireMessage(m: Msg, d: Dialect): Record<string, unknown> {
  const out: Record<string, unknown> = {
    messageId: m.messageId,
    role: protoEnums(d) ? (m.role === "user" ? "ROLE_USER" : "ROLE_AGENT") : m.role,
    [d === "0.3-proto" ? "content" : "parts"]: m.parts.map((p) => wirePart(p, d)),
  };
  if (m.taskId) out.taskId = m.taskId;
  if (m.contextId) out.contextId = m.contextId;
  if (m.metadata) out.metadata = m.metadata;
  if (d === "0.3") out.kind = "message";
  return out;
}

function wireStatus(s: TaskRec["status"], d: Dialect): Record<string, unknown> {
  const out: Record<string, unknown> = { state: protoEnums(d) ? protoState(s.state, d) : s.state, timestamp: s.timestamp };
  if (s.message) out[d === "0.3-proto" ? "update" : "message"] = wireMessage(s.message, d);
  return out;
}

function wireArtifact(a: Artifact, d: Dialect): Record<string, unknown> {
  const out: Record<string, unknown> = { artifactId: a.artifactId, parts: a.parts.map((p) => wirePart(p, d)) };
  if (a.name) out.name = a.name;
  if (a.description) out.description = a.description;
  return out;
}

function wireTask(t: TaskRec, d: Dialect, opts: { historyLength?: number; includeArtifacts?: boolean } = {}): Record<string, unknown> {
  const out: Record<string, unknown> = { id: t.id, contextId: t.contextId, status: wireStatus(t.status, d) };
  if (opts.includeArtifacts !== false && t.artifacts.length) out.artifacts = t.artifacts.map((a) => wireArtifact(a, d));
  const hl = opts.historyLength;
  if (hl === undefined || hl > 0) {
    const hist = hl === undefined ? t.history : t.history.slice(-hl);
    if (hist.length) out.history = hist.map((m) => wireMessage(m, d));
  }
  if (Object.keys(t.metadata).length) out.metadata = t.metadata;
  if (d === "0.3") out.kind = "task";
  return out;
}

/** SendMessageResponse: 1.0 {task}|{message}; 0.3 JSON-RPC a bare Task|Message; 0.3 proto {task}|{msg}. */
function wireSendResult(out: SendOutcome, d: Dialect, historyLength?: number): Record<string, unknown> {
  if (out.kind === "message") {
    const m = wireMessage(out.message, d);
    return d === "1.0" ? { message: m } : d === "0.3-proto" ? { msg: m } : m;
  }
  const t = wireTask(out.task, d, { historyLength });
  return d === "0.3" ? t : { task: t };
}

function wirePushConfig(c: PushConfigRec, d: Dialect, redact: boolean): Record<string, unknown> {
  const secret = (v?: string) => (v && redact ? "********" : v);
  const auth = c.authentication ? { ...c.authentication, credentials: secret(c.authentication.credentials) } : undefined;
  if (d === "1.0") return { id: c.id, taskId: c.taskId, url: c.url, ...(c.token ? { token: secret(c.token) } : {}), ...(auth ? { authentication: auth } : {}) };
  // 0.3 nests the config and lists auth schemes.
  const legacyAuth = auth ? { schemes: [auth.scheme], ...(auth.credentials ? { credentials: auth.credentials } : {}) } : undefined;
  return { taskId: c.taskId, pushNotificationConfig: { id: c.id, url: c.url, ...(c.token ? { token: secret(c.token) } : {}), ...(legacyAuth ? { authentication: legacyAuth } : {}) } };
}

function decodeTaskId(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw errParams("Malformed task id in path");
  }
}

function optionalInt(v: unknown, field: string, min = 0, max = Number.MAX_SAFE_INTEGER): number | undefined {
  if (v === undefined || v === null || v === "") return undefined;
  const n = typeof v === "string" && /^-?\d+$/.test(v) ? Number(v) : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n < min || n > max) throw errParams(`${field} must be an integer between ${min} and ${max}`);
  return n;
}

// ---- Request interpretation ----

type Intent =
  | { kind: "invoke"; skill: string; arguments: Record<string, unknown>; confirm: boolean }
  | { kind: "confirm"; confirm: boolean }
  | { kind: "help" };

function intentFromObject(o: Record<string, unknown>): Intent | null {
  const skill = typeof o.skill === "string" ? o.skill : typeof o.tool === "string" ? o.tool : undefined;
  if (skill) {
    const args = o.arguments === undefined ? {} : o.arguments;
    if (typeof args !== "object" || args === null || Array.isArray(args)) throw errParams("arguments must be a JSON object");
    return { kind: "invoke", skill, arguments: args as Record<string, unknown>, confirm: o.confirm === true };
  }
  if (typeof o.confirm === "boolean") return { kind: "confirm", confirm: o.confirm };
  return null;
}

function interpret(msg: Msg): Intent {
  for (const part of msg.parts) {
    if (part.data !== undefined && typeof part.data === "object" && part.data !== null && !Array.isArray(part.data)) {
      const intent = intentFromObject(part.data as Record<string, unknown>);
      if (intent) return intent;
    }
  }
  for (const part of msg.parts) {
    const text = part.text?.trim();
    if (!text) continue;
    if (/^(confirm|yes|approve|proceed)$/i.test(text)) return { kind: "confirm", confirm: true };
    if (/^(cancel|no|abort|deny)$/i.test(text)) return { kind: "confirm", confirm: false };
    if (text.startsWith("{")) {
      try {
        const intent = intentFromObject(JSON.parse(text) as Record<string, unknown>);
        if (intent) return intent;
      } catch {
        /* fall through to help */
      }
    }
    const m = /^([A-Za-z0-9_]+)\s*([\s\S]*)$/.exec(text);
    if (m && MCP_TOOLS.some((t) => t.name === resolveToolName(m[1]))) {
      let args: unknown = {};
      if (m[2].trim()) {
        try {
          args = JSON.parse(m[2]);
        } catch {
          throw errParams(`Arguments after ${m[1]} must be a JSON object`);
        }
      }
      return intentFromObject({ skill: m[1], arguments: args, confirm: (args as Record<string, unknown>)?.confirm === true }) ?? { kind: "help" };
    }
  }
  return { kind: "help" };
}

function summarize(name: string, data: Record<string, unknown>): string {
  if (data.dry_run === true) {
    const errors = (data.errors as unknown[] | undefined) ?? [];
    const warnings = (data.warnings as unknown[] | undefined) ?? [];
    return `${name} plan: ${data.valid ? "valid" : "invalid"}, ${errors.length} error(s), ${warnings.length} warning(s).`;
  }
  if (Array.isArray(data.items)) return `${name}: ${data.items.length} item(s) of ${String(data.total ?? data.items.length)}${data.next_cursor ? ", more available via cursor" : ""}.`;
  const keys = Object.keys(data);
  return `${name} succeeded; fields: ${keys.slice(0, 8).join(", ")}${keys.length > 8 ? ", ..." : ""}.`;
}

function stripControlArgs(args: Record<string, unknown>): Record<string, unknown> {
  const { confirm: _confirm, ...rest } = args;
  return rest;
}

/**
 * Tool arguments that carry a credential for one call (opensphere_guest_exec's guest_password, a fence device
 * password, ...). Their values are kept out of everything this handler persists or sends on: the stored task
 * (history and pending call), push-notification payloads and GetTask/ListTasks replies.
 */
const SECRET_ARG_KEYS = new Set(["guest_password", "password", "client_secret", "token_secret"]);
const REDACTED = "***";

function secretArgValues(v: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 8 || v === null || typeof v !== "object") return out;
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    if (SECRET_ARG_KEYS.has(k) && typeof x === "string" && x.length > 0) out.push(x);
    else secretArgValues(x, out, depth + 1);
  }
  return out;
}

function redactSecretArgs<T>(v: T, depth = 0): T {
  if (depth > 8 || v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((x) => redactSecretArgs(x, depth + 1)) as T;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) out[k] = SECRET_ARG_KEYS.has(k) && typeof x === "string" && x.length > 0 ? REDACTED : redactSecretArgs(x, depth + 1);
  return out as T;
}

function hasRedactedSecret(v: unknown, depth = 0): boolean {
  if (depth > 8 || v === null || typeof v !== "object") return false;
  return Object.entries(v as Record<string, unknown>).some(([k, x]) => (SECRET_ARG_KEYS.has(k) && x === REDACTED) || hasRedactedSecret(x, depth + 1));
}

/** The message with every secret value replaced, in data parts and in text parts (raw or JSON-escaped). */
function redactMessage(msg: Msg, secrets: string[]): Msg {
  if (!secrets.length) return msg;
  const forms = [...new Set(secrets.flatMap((x) => [x, JSON.stringify(x).slice(1, -1)]))].filter(Boolean).sort((a, b) => b.length - a.length);
  const scrub = (text: string) => forms.reduce((acc, f) => acc.split(f).join(REDACTED), text);
  const deep = (v: unknown, depth = 0): unknown => {
    if (typeof v === "string") return scrub(v);
    if (depth > 8 || v === null || typeof v !== "object") return v;
    if (Array.isArray(v)) return v.map((x) => deep(x, depth + 1));
    return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, deep(x, depth + 1)]));
  };
  return { ...msg, parts: msg.parts.map((part) => ({ ...part, ...(part.text !== undefined ? { text: scrub(part.text) } : {}), ...(part.data !== undefined ? { data: deep(part.data) } : {}) })) };
}

// ---- Handler ----

export class OpenSphereA2aHandler {
  private subscribers = new Map<string, Set<(t: TaskRec, prev: TaskRec | null) => void>>();
  private cardKey: SigningKeyPair;
  private signedCards = new Map<string, Record<string, unknown>>();
  private grpcTarget?: string;
  private background = new Set<Promise<void>>();
  private activeStreams = new Set<() => void>();
  /** Full arguments (with credentials) of destructive calls awaiting confirmation; only the redacted copy is stored. */
  private pendingSecretArgs = new Map<string, Record<string, unknown>>();
  readonly push = new PushDispatcher();

  constructor(
    private db: DatabaseSync,
    private mcp: OpenSphereMcpHandler,
  ) {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS a2a_tasks (
        id TEXT PRIMARY KEY,
        context_id TEXT NOT NULL,
        owner_sub TEXT NOT NULL,
        owner_role TEXT,
        state TEXT NOT NULL,
        status_timestamp TEXT NOT NULL,
        task_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_a2a_tasks_owner ON a2a_tasks(owner_sub, status_timestamp DESC);
      CREATE TABLE IF NOT EXISTS a2a_card_keys (
        kid TEXT PRIMARY KEY,
        public_pem TEXT NOT NULL,
        private_pem TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS a2a_push_configs (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        owner_sub TEXT NOT NULL,
        config_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_a2a_push_task ON a2a_push_configs(task_id);
    `);
    if (!this.db.prepare("PRAGMA table_info(a2a_tasks)").all().some((c) => c.name === "owner_role")) {
      this.db.exec("ALTER TABLE a2a_tasks ADD COLUMN owner_role TEXT");
    }
    this.cardKey = this.loadOrCreateCardKey();
    this.reconcileInterruptedTasks();
  }

  /**
   * Background completions live in memory. After a restart, a task that was waiting on a hypervisor
   * can never finish, so fail it honestly (and notify its webhooks) instead of leaving it WORKING.
   */
  private reconcileInterruptedTasks(): void {
    const rows = this.db.prepare("SELECT owner_sub, task_json FROM a2a_tasks WHERE state = 'working'").all() as Array<{ owner_sub: string; task_json: string }>;
    for (const row of rows) {
      const task = JSON.parse(row.task_json) as TaskRec;
      if (!task.driverTasks?.length) continue;
      const prev = structuredClone(task);
      task.driverTasks = undefined;
      task.status = {
        state: "failed",
        timestamp: nowIso(),
        message: this.agentMessage(task, "OpenSphere restarted while the hypervisor operation was running; its outcome is unknown. Check the host before retrying."),
      };
      this.save(task, { sub: row.owner_sub }, prev);
    }
  }

  /** Ends every open stream (server shutdown). */
  closeStreams(): void {
    for (const cancel of [...this.activeStreams]) cancel();
  }

  /** Waits for background task completions and webhook deliveries (tests, graceful shutdown). */
  async drain(): Promise<void> {
    while (this.background.size) await Promise.allSettled([...this.background]);
    await this.push.drain();
  }

  // ---- Signed agent cards ----

  private loadOrCreateCardKey(): SigningKeyPair {
    const row = this.db.prepare("SELECT kid, public_pem, private_pem, public_jwk FROM a2a_card_keys ORDER BY created_at DESC LIMIT 1").get() as
      | { kid: string; public_pem: string; private_pem: string; public_jwk: string }
      | undefined;
    if (row) return importRsaSigningKeyPairFromPem(row.kid, row.public_pem, row.private_pem, JSON.parse(row.public_jwk) as Record<string, unknown>);
    const kp = createRsaSigningKeyPair();
    const s = exportSigningKeyPairToPem(kp);
    this.db
      .prepare("INSERT INTO a2a_card_keys (kid, public_pem, private_pem, public_jwk, created_at) VALUES (?, ?, ?, ?, ?)")
      .run(s.kid, s.publicPem, s.privatePem, JSON.stringify(s.publicJwk), nowIso());
    return kp;
  }

  /** JWKS for verifying agent-card signatures (never used for OIDC tokens). */
  cardJwks(): Record<string, unknown> {
    return { keys: [{ ...this.cardKey.publicJwk, use: "sig", alg: "RS256" }] };
  }

  /** Flattened JWS over the canonical 1.0 card (RFC 8785 JCS via the SDK's canonicalizer). */
  private sign(card: Record<string, unknown>, issuer: string): Record<string, unknown> {
    const protectedHeader = b64url(JSON.stringify({ alg: "RS256", typ: "JOSE", kid: this.cardKey.kid, jku: `${issuer}${CARD_JWKS_PATH}` }));
    const payload = b64url(canonicalizeAgentCard(card as never));
    const signature = crypto.sign("sha256", Buffer.from(`${protectedHeader}.${payload}`), this.cardKey.privateKey).toString("base64url");
    return { ...card, signatures: [{ protected: protectedHeader, signature }] };
  }

  private memoSigned(key: string, build: () => Record<string, unknown>, issuer: string): Record<string, unknown> {
    let card = this.signedCards.get(key);
    if (!card) {
      card = this.sign(build(), issuer);
      this.signedCards.set(key, card);
    }
    return card;
  }

  /** Advertise the gRPC interface (host:port target) once its listener is bound. */
  setGrpcTarget(target: string | undefined): void {
    this.grpcTarget = target;
    this.signedCards.clear();
  }

  publicCard(issuer: string): Record<string, unknown> {
    return this.memoSigned(`${issuer}|public`, () => buildA2aAgentCard(issuer, undefined, this.grpcTarget), issuer);
  }

  extendedCard(issuer: string, principal: AuthPrincipal): Record<string, unknown> {
    return this.memoSigned(`${issuer}|role:${principal.role}`, () => buildA2aAgentCard(issuer, principal, this.grpcTarget), issuer);
  }

  // ---- Version negotiation ----

  /** The A2A-Version service parameter (header or query), or null when absent/empty. */
  requestedVersion(req: IncomingMessage, url: URL): string | null {
    const header = req.headers["a2a-version"];
    const raw = (typeof header === "string" ? header : url.searchParams.get("A2A-Version") ?? "").trim();
    return raw || null;
  }

  versionOf(requested: string | null, onlyIn1_0: boolean): "1.0" | "0.3" {
    if (requested === null) return onlyIn1_0 ? "1.0" : "0.3";
    const majorMinor = requested.split(".").slice(0, 2).join(".");
    if (majorMinor === "1.0" || majorMinor === "0.3") return majorMinor;
    throw errVersion(requested);
  }

  // ---- JSON-RPC binding ----

  async handleHttp(req: IncomingMessage, res: ServerResponse, url: URL, principal: AuthPrincipal, rawBody: string, issuer: string): Promise<void> {
    let rpc: unknown;
    try {
      rpc = JSON.parse(rawBody);
    } catch {
      return this.sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    }
    if (typeof rpc !== "object" || rpc === null || Array.isArray(rpc)) {
      return this.sendJson(res, 200, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: A2A does not use JSON-RPC batches" } });
    }
    const r = rpc as Record<string, unknown>;
    const id: RpcId = typeof r.id === "string" || typeof r.id === "number" ? r.id : null;
    const rawMethod = typeof r.method === "string" ? r.method : "";
    const wire: Wire = { binding: "jsonrpc", d: "1.0", id };
    try {
      // A PascalCase method only exists in 1.0.
      wire.d = this.versionOf(this.requestedVersion(req, url), /^[A-Z]/.test(rawMethod));
      if (r.jsonrpc !== "2.0" || !rawMethod) throw new A2aError(-32600, 'Invalid Request: jsonrpc "2.0" and method are required', "INVALID_REQUEST");
      const params = (typeof r.params === "object" && r.params !== null ? r.params : {}) as Record<string, unknown>;
      return await this.run(res, wire, METHOD_ALIASES[rawMethod] ?? rawMethod, params, principal, issuer);
    } catch (err) {
      return this.sendError(res, wire, err);
    }
  }

  // ---- HTTP+JSON binding (spec §11; 0.3 paths under /v1) ----

  async handleRest(req: IncomingMessage, res: ServerResponse, url: URL, principal: AuthPrincipal, rawBody: string, issuer: string, subpath: string): Promise<void> {
    const legacyPath = subpath.startsWith("/v1/");
    const path = legacyPath ? subpath.slice(3) : subpath;
    const wire: Wire = { binding: "rest", d: "1.0", id: null };
    try {
      wire.d = this.versionOf(this.requestedVersion(req, url), !legacyPath) === "1.0" ? "1.0" : "0.3-proto";
      let body: Record<string, unknown> = {};
      if (rawBody) {
        try {
          const parsed = JSON.parse(rawBody) as unknown;
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object");
          body = parsed as Record<string, unknown>;
        } catch {
          throw new A2aError(-32700, "Request body must be a JSON object", "INVALID_REQUEST");
        }
      }
      const q = url.searchParams;
      const method = req.method || "GET";
      const taskMatch = /^\/tasks\/([^/:]+)(:cancel|:subscribe|\/pushNotificationConfigs(?:\/([^/]+))?)?$/.exec(path);
      const taskId = taskMatch ? decodeTaskId(taskMatch[1]) : "";
      const configId = taskMatch?.[3] ? decodeTaskId(taskMatch[3]) : undefined;
      let op: string;
      let params: Record<string, unknown>;
      if (method === "POST" && path === "/message:send") [op, params] = ["SendMessage", body];
      else if (method === "POST" && path === "/message:stream") [op, params] = ["SendStreamingMessage", body];
      else if (method === "GET" && path === "/tasks") {
        op = "ListTasks";
        params = {
          contextId: q.get("contextId") ?? undefined,
          status: q.get("status") ?? undefined,
          pageSize: optionalInt(q.get("pageSize"), "pageSize", 1, 100),
          pageToken: q.get("pageToken") ?? undefined,
          historyLength: optionalInt(q.get("historyLength"), "historyLength"),
          statusTimestampAfter: q.get("statusTimestampAfter") ?? undefined,
          includeArtifacts: q.get("includeArtifacts") === "true",
        };
      } else if (taskMatch && !taskMatch[2] && method === "GET") [op, params] = ["GetTask", { id: taskId, historyLength: optionalInt(q.get("historyLength"), "historyLength") }];
      else if (taskMatch && taskMatch[2] === ":cancel" && method === "POST") [op, params] = ["CancelTask", { ...body, id: taskId }];
      // a2a.proto binds subscribe to GET; spec §11.3.2 prose says POST. Accept both.
      else if (taskMatch && taskMatch[2] === ":subscribe" && (method === "GET" || method === "POST")) [op, params] = ["SubscribeToTask", { id: taskId }];
      else if (taskMatch && taskMatch[2]?.startsWith("/pushNotificationConfigs")) {
        if (method === "POST" && !configId) [op, params] = ["CreateTaskPushNotificationConfig", { ...body, taskId }];
        else if (method === "GET" && !configId) [op, params] = ["ListTaskPushNotificationConfigs", { taskId, pageSize: optionalInt(q.get("pageSize"), "pageSize", 1, 100), pageToken: q.get("pageToken") ?? undefined }];
        else if (method === "GET" && configId) [op, params] = ["GetTaskPushNotificationConfig", { taskId, id: configId }];
        else if (method === "DELETE" && configId) [op, params] = ["DeleteTaskPushNotificationConfig", { taskId, id: configId }];
        else throw errNoRoute(`No A2A route for ${method} ${subpath}`);
      } else if (method === "GET" && (path === "/extendedAgentCard" || path === "/card")) [op, params] = ["GetExtendedAgentCard", {}];
      else throw errNoRoute(`No A2A route for ${method} ${subpath}`);
      return await this.run(res, wire, op, params, principal, issuer);
    } catch (err) {
      return this.sendError(res, wire, err);
    }
  }

  // ---- Operations (binding-independent) ----

  private async run(res: ServerResponse, wire: Wire, op: string, params: Record<string, unknown>, principal: AuthPrincipal, issuer: string): Promise<void> {
    res.setHeader("A2A-Version", wire.d === "1.0" ? "1.0" : "0.3");
    if (op === "SendStreamingMessage" || op === "SubscribeToTask") {
      // Errors before the first event still produce a normal error response.
      const start = await this.prepareStream(op, params, principal, wire.d);
      const emit = this.openStream(res, wire);
      res.on("close", () => start.cancel());
      await start.run(emit);
      res.end();
      return;
    }
    const result = await this.operate(op, params, principal, wire.d, issuer);
    if (wire.binding === "jsonrpc") return this.sendJson(res, 200, { jsonrpc: "2.0", id: wire.id, result });
    if (op === "DeleteTaskPushNotificationConfig") {
      res.writeHead(204);
      res.end();
      return;
    }
    return this.sendJson(res, 200, result, wire.d === "1.0" ? "application/a2a+json" : "application/json");
  }

  /** Non-streaming operations; returns the wire result for the dialect. Shared by all bindings. */
  async operate(method: string, params: Record<string, unknown>, principal: AuthPrincipal, d: Dialect, issuer: string): Promise<unknown> {
    switch (method) {
      case "SendMessage": {
        // Validate every parameter before send() runs a tool: a late error would hide a side effect.
        const historyLength = optionalInt((params.configuration as Record<string, unknown> | undefined)?.historyLength, "configuration.historyLength");
        const out = await this.send(params, principal, d);
        if (out.kind === "task" && !this.returnImmediately(params, d)) await out.done;
        return wireSendResult(out, d, historyLength);
      }
      case "GetTask": {
        const historyLength = optionalInt(params.historyLength, "historyLength");
        return wireTask(this.load(String(params.id ?? ""), principal), d, { historyLength });
      }
      case "ListTasks":
        if (d !== "1.0") throw errUnsupported("ListTasks is not part of A2A 0.3; send A2A-Version: 1.0");
        return this.list(params, principal, d);
      case "CancelTask": {
        const task = this.load(String(params.id ?? ""), principal);
        if (TERMINAL.has(task.status.state)) throw errNotCancelable(task.id);
        if (task.driverTasks?.length) throw errNotCancelable(task.id, ": a hypervisor operation is in progress and cannot be interrupted");
        const prev = structuredClone(task);
        task.pending = undefined;
        this.pendingSecretArgs.delete(task.id);
        task.status = { state: "canceled", timestamp: nowIso(), message: this.agentMessage(task, "Canceled by client.") };
        this.save(task, principal, prev);
        return wireTask(task, d);
      }
      case "CreateTaskPushNotificationConfig":
        return wirePushConfig(this.createPushConfig(params, principal, d), d, false);
      case "GetTaskPushNotificationConfig": {
        const { taskId, configId } = this.pushRef(params, d);
        return wirePushConfig(this.getPushConfig(taskId, configId, principal), d, true);
      }
      case "ListTaskPushNotificationConfigs": {
        const taskId = String(d === "1.0" ? params.taskId ?? "" : params.id ?? params.taskId ?? "");
        this.load(taskId, principal);
        const configs = this.pushConfigsFor(taskId).map((c) => wirePushConfig(c, d, true));
        return d === "1.0" ? { configs, nextPageToken: "" } : configs;
      }
      case "DeleteTaskPushNotificationConfig": {
        const { taskId, configId } = this.pushRef(params, d);
        this.getPushConfig(taskId, configId, principal);
        this.db.prepare("DELETE FROM a2a_push_configs WHERE id = ? AND task_id = ?").run(configId, taskId);
        return d === "1.0" ? {} : null;
      }
      case "GetExtendedAgentCard":
        return this.extendedCard(issuer, principal);
      default:
        throw errNoRoute(`Method not found: ${method}`);
    }
  }

  private returnImmediately(params: Record<string, unknown>, d: Dialect): boolean {
    const c = (params.configuration ?? {}) as Record<string, unknown>;
    // 1.0 renamed 0.3's `blocking` (default true) to `returnImmediately` (default false).
    return d === "1.0" ? c.returnImmediately === true : c.blocking === false;
  }

  // ---- Core message handling ----

  private async send(params: Record<string, unknown>, principal: AuthPrincipal, d: Dialect): Promise<SendOutcome> {
    // 0.3 protobuf SendMessageRequest named the field `request`.
    const msg = parseMessage(params.message ?? params.request, d);
    const config = (params.configuration ?? {}) as Record<string, unknown>;
    const accepted = Array.isArray(config.acceptedOutputModes) ? (config.acceptedOutputModes as unknown[]).map(String) : [];
    const acceptsJson = accepted.some((m) => m === "application/json" || m === "*/*");
    const textOnly = accepted.length > 0 && !acceptsJson && accepted.some((m) => m.startsWith("text/"));
    if (accepted.length > 0 && !textOnly && !acceptsJson) throw errContentType(`None of the accepted output modes are supported: ${accepted.join(", ")}`);
    const inlinePush = (d === "1.0" ? config.taskPushNotificationConfig : config.pushNotificationConfig) as Record<string, unknown> | undefined;
    if (inlinePush) validatePushUrl(String(inlinePush.url ?? ""));
    const intent = interpret(msg);

    if (msg.taskId) {
      const task = this.load(msg.taskId, principal);
      if (TERMINAL.has(task.status.state)) throw errUnsupported(`Task ${task.id} is in terminal state ${task.status.state}`);
      if (inlinePush) this.createPushConfig({ ...inlinePush, taskId: task.id }, principal, d, true);
      const prev = structuredClone(task);
      task.history.push(redactMessage({ ...msg, taskId: task.id, contextId: task.contextId }, intent.kind === "invoke" ? secretArgValues(intent.arguments) : []));
      let done: Promise<void> = Promise.resolve();
      if (task.pending && intent.kind === "confirm") {
        const full = this.pendingSecretArgs.get(task.id);
        this.pendingSecretArgs.delete(task.id);
        if (intent.confirm) {
          const pending = task.pending;
          task.pending = undefined;
          if (!full && hasRedactedSecret(pending.arguments)) {
            // the credentials were only ever held in memory (e.g. the server restarted): never send "***" as one
            task.status = { state: "failed", timestamp: nowIso(), message: this.agentMessage(task, "The call's credentials are not kept once the server restarts; send the request again.") };
          } else {
            // A higher-role credential may confirm, but never add output produced at a higher role.
            const owner = this.taskAuth(task.id, principal);
            const execution = { ...principal, role: owner.owner_role ?? "Administrator" };
            done = this.applyOutcome(task, pending.skill, this.mcp.callTool(pending.skill, full ?? pending.arguments, execution), textOnly, execution);
          }
        } else {
          task.pending = undefined;
          task.status = { state: "canceled", timestamp: nowIso(), message: this.agentMessage(task, "Declined; nothing was changed.") };
        }
      } else {
        task.status = { ...task.status, timestamp: nowIso(), message: this.agentMessage(task, 'Awaiting confirmation: reply {"confirm":true} to execute or {"confirm":false} to cancel.') };
      }
      this.save(task, principal, prev);
      return { kind: "task", task, done };
    }

    if (intent.kind !== "invoke") return { kind: "message", message: this.helpMessage(principal, msg.contextId ?? newId()) };

    const name = resolveToolName(intent.skill);
    const def = MCP_TOOLS.find((t) => t.name === name);
    if (!def) throw errParams(`Unknown skill ${intent.skill}; send "help" for the skill list`);

    const task: TaskRec = {
      id: newId(),
      contextId: msg.contextId ?? newId(),
      status: { state: "submitted", timestamp: nowIso() },
      artifacts: [],
      history: [],
      metadata: { "opensphere/skill": name },
    };
    const args = stripControlArgs(intent.arguments);
    const secrets = secretArgValues(args);
    task.history.push(redactMessage({ ...msg, taskId: task.id, contextId: task.contextId }, secrets));
    // Register before anything runs so the webhook sees every transition.
    this.save(task, principal, null);
    if (inlinePush) this.createPushConfig({ ...inlinePush, taskId: task.id }, principal, d, true);
    const prev = structuredClone(task);
    let done: Promise<void> = Promise.resolve();

    if (def.destructive && args.dry_run !== true && !intent.confirm) {
      const planOutcome = await this.mcp.settle(this.mcp.callTool(name, { ...args, dry_run: true }, principal));
      if (planOutcome.kind === "ok" && planOutcome.structured.valid === true) {
        task.artifacts.push(this.resultArtifact(`${name}:plan`, "Validated execution plan; nothing has changed yet.", planOutcome.structured, textOnly));
        task.pending = { skill: name, arguments: redactSecretArgs(args) };
        if (secrets.length) this.pendingSecretArgs.set(task.id, args);
        // bounded: unconfirmed calls drop their in-memory credentials oldest first (confirming one then fails cleanly)
        while (this.pendingSecretArgs.size > 1000) this.pendingSecretArgs.delete(this.pendingSecretArgs.keys().next().value as string);
        task.status = {
          state: "input-required",
          timestamp: nowIso(),
          message: this.agentMessage(task, `${name} is destructive. Review the plan artifact, then reply on this task with {"confirm":true} to execute or {"confirm":false} to cancel.`),
        };
      } else if (planOutcome.kind === "ok") {
        const errors = (planOutcome.structured.errors as string[] | undefined) ?? [];
        task.artifacts.push(this.resultArtifact(`${name}:plan`, undefined, planOutcome.structured, textOnly));
        task.status = { state: "failed", timestamp: nowIso(), message: this.agentMessage(task, `Plan is invalid: ${errors.join("; ")}`) };
      } else {
        done = this.applyOutcome(task, name, planOutcome, textOnly, principal);
      }
    } else {
      done = this.applyOutcome(task, name, this.mcp.callTool(name, args, principal), textOnly, principal);
    }
    this.save(task, principal, prev);
    return { kind: "task", task, done };
  }

  /**
   * Applies a tool outcome. If live hypervisor work is still running, the task stays WORKING and the
   * returned promise completes it (saving, which notifies subscribers and webhooks).
   */
  private applyOutcome(task: TaskRec, name: string, outcome: ToolOutcome, textOnly: boolean, principal: AuthPrincipal): Promise<void> {
    switch (outcome.kind) {
      case "ok":
        if (outcome.pending) {
          // host-services work (HTTP to opensphere-hostd) still in flight: stay WORKING until it settles
          task.status = { state: "working", timestamp: nowIso(), message: this.agentMessage(task, "Waiting for the opensphere-hostd hosts.") };
          return this.track(this.finishPending(task, name, outcome, textOnly, principal));
        }
        if (outcome.driverTasks?.length) {
          task.driverTasks = outcome.driverTasks;
          task.status = { state: "working", timestamp: nowIso(), message: this.agentMessage(task, `Waiting for the hypervisor (${outcome.driverTasks.join(", ")}).`) };
          return this.track(this.finishDriverWork(task, name, outcome, textOnly, principal));
        }
        task.artifacts.push(this.resultArtifact(name, undefined, outcome.structured, textOnly));
        task.status = { state: "completed", timestamp: nowIso() };
        break;
      case "forbidden":
        task.status = { state: "rejected", timestamp: nowIso(), message: this.agentMessage(task, outcome.message) };
        break;
      default:
        task.status = { state: "failed", timestamp: nowIso(), message: this.agentMessage(task, outcome.message) };
    }
    return Promise.resolve();
  }

  private async finishDriverWork(task: TaskRec, name: string, outcome: Extract<ToolOutcome, { kind: "ok" }>, textOnly: boolean, principal: AuthPrincipal): Promise<void> {
    const results = await this.mcp.settleDriverTasks(outcome.driverTasks ?? []);
    // Merge onto the latest stored state so messages sent while WORKING are kept, then mutate the shared
    // object so in-flight streams holding it see the final state.
    const latest = this.loadAny(task.id);
    if (latest) Object.assign(task, { history: latest.history, metadata: latest.metadata });
    const prev = structuredClone(task);
    task.driverTasks = undefined;
    const failed = results.filter((r) => r.status !== "success");
    if (failed.length) {
      task.status = {
        state: "failed",
        timestamp: nowIso(),
        message: this.agentMessage(task, `Hypervisor operation failed: ${failed.map((f) => `${String(f.action)}: ${String(f.detail)}`).join("; ")}`),
      };
    } else {
      task.artifacts.push(this.resultArtifact(name, undefined, { ...outcome.structured, driver_tasks: results }, textOnly));
      task.status = { state: "completed", timestamp: nowIso() };
    }
    this.save(task, principal, prev);
  }

  private async finishPending(task: TaskRec, name: string, outcome: Extract<ToolOutcome, { kind: "ok" }>, textOnly: boolean, principal: AuthPrincipal): Promise<void> {
    const settled = await this.mcp.settle(outcome);
    if (settled.kind === "ok" && settled.driverTasks?.length) return this.finishDriverWork(task, name, settled, textOnly, principal);
    const latest = this.loadAny(task.id);
    if (latest) Object.assign(task, { history: latest.history, metadata: latest.metadata });
    const prev = structuredClone(task);
    if (settled.kind === "ok") {
      task.artifacts.push(this.resultArtifact(name, undefined, settled.structured, textOnly));
      task.status = { state: "completed", timestamp: nowIso() };
    } else {
      task.status = { state: "failed", timestamp: nowIso(), message: this.agentMessage(task, settled.message) };
    }
    this.save(task, principal, prev);
  }

  private track(p: Promise<void>): Promise<void> {
    const guarded = p.catch((err) => console.error("[a2a] background task failed", safeErrorMessage(err)));
    this.background.add(guarded);
    void guarded.finally(() => this.background.delete(guarded));
    return guarded;
  }

  /**
   * Structured data plus a one-line summary for orchestrators that route on text.
   * Text-only callers (acceptedOutputModes without application/json) get compact JSON text instead.
   */
  private resultArtifact(name: string, description: string | undefined, data: Record<string, unknown>, textOnly: boolean): Artifact {
    const parts: Part[] = textOnly
      ? [{ text: JSON.stringify(data), mediaType: "text/plain" }]
      : [
          { data, mediaType: "application/json" },
          { text: summarize(name, data), mediaType: "text/plain" },
        ];
    return { artifactId: newId(), name, description, parts };
  }

  private agentMessage(task: TaskRec, text: string): Msg {
    return { messageId: newId(), role: "agent", parts: [{ text }], taskId: task.id, contextId: task.contextId };
  }

  private helpMessage(principal: AuthPrincipal, contextId: string): Msg {
    const skills = MCP_TOOLS.filter((t) => hasRole(principal, t.minRole)).map((t) => ({ id: t.name, mutating: t.mutating, destructive: Boolean(t.destructive) }));
    return {
      messageId: newId(),
      role: "agent",
      contextId,
      parts: [
        { text: 'OpenSphere runs structured requests only. Send a data part {"skill":"<id>","arguments":{...}} or text "<id> {json}". Mutating skills accept dry_run=true; destructive ones ask for confirmation unless confirm=true.' },
        { data: { skills }, mediaType: "application/json" },
      ],
    };
  }

  // ---- Push notification configs ----

  private pushRef(params: Record<string, unknown>, d: Dialect): { taskId: string; configId: string } {
    // 1.0: {taskId, id}; 0.3: {id: <taskId>, pushNotificationConfigId}
    const taskId = String(d === "1.0" ? params.taskId ?? "" : params.id ?? params.taskId ?? "");
    const configId = String(d === "1.0" ? params.id ?? "" : params.pushNotificationConfigId ?? "");
    if (!taskId || !configId) throw errParams("taskId and config id are required");
    return { taskId, configId };
  }

  private createPushConfig(params: Record<string, unknown>, principal: AuthPrincipal, d: Dialect, inline = false): PushConfigRec {
    const taskId = String(params.taskId ?? "");
    const task = this.load(taskId, principal);
    if (TERMINAL.has(task.status.state)) throw errUnsupported(`Task ${taskId} is in terminal state ${task.status.state}; it will not send notifications`);
    // 1.0 is flat; 0.3 nests under pushNotificationConfig with authentication.schemes[].
    const raw = (d === "1.0" || inline ? params : (params.pushNotificationConfig as Record<string, unknown> | undefined) ?? params) as Record<string, unknown>;
    const url = String(raw.url ?? "");
    try {
      validatePushUrl(url);
    } catch (err) {
      throw errParams((err as Error).message);
    }
    const a = raw.authentication as Record<string, unknown> | undefined;
    const scheme = a ? String(a.scheme ?? (Array.isArray(a.schemes) ? a.schemes[0] : "") ?? "") : "";
    // A client-chosen id may only update this principal's config on this same task.
    const requestedId = typeof raw.id === "string" && raw.id ? raw.id : undefined;
    if (requestedId) {
      const existing = this.db.prepare("SELECT task_id, owner_sub FROM a2a_push_configs WHERE id = ?").get(requestedId) as { task_id: string; owner_sub: string } | undefined;
      if (existing && (existing.owner_sub !== principal.sub || existing.task_id !== taskId)) throw errParams("Push notification config id is already in use");
    }
    const rec: PushConfigRec = {
      id: requestedId ?? newId(),
      taskId,
      url,
      token: typeof raw.token === "string" && raw.token ? raw.token : undefined,
      authentication: scheme ? { scheme, credentials: typeof a?.credentials === "string" ? a.credentials : undefined } : undefined,
      dialect: d,
    };
    this.db
      .prepare(
        `INSERT INTO a2a_push_configs (id, task_id, owner_sub, config_json, created_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json
         WHERE a2a_push_configs.owner_sub = excluded.owner_sub AND a2a_push_configs.task_id = excluded.task_id`,
      )
      .run(rec.id, taskId, principal.sub, JSON.stringify(rec), nowIso());
    return rec;
  }

  private getPushConfig(taskId: string, configId: string, principal: AuthPrincipal): PushConfigRec {
    this.load(taskId, principal);
    const row = this.db.prepare("SELECT config_json FROM a2a_push_configs WHERE id = ? AND task_id = ? AND owner_sub = ?").get(configId, taskId, principal.sub) as
      | { config_json: string }
      | undefined;
    if (!row) throw errTaskNotFound(`${taskId} push config ${configId}`);
    return JSON.parse(row.config_json) as PushConfigRec;
  }

  private pushConfigsFor(taskId: string): PushConfigRec[] {
    return (this.db.prepare("SELECT config_json FROM a2a_push_configs WHERE task_id = ? ORDER BY created_at").all(taskId) as Array<{ config_json: string }>).map(
      (r) => JSON.parse(r.config_json) as PushConfigRec,
    );
  }

  private notify(task: TaskRec, prev: TaskRec | null): void {
    const configs = this.pushConfigsFor(task.id);
    if (!configs.length) return;
    for (const c of configs) {
      const target: PushTarget = { url: c.url, token: c.token, authentication: c.authentication };
      if (c.dialect === "1.0") {
        const known = new Set((prev?.artifacts ?? []).map((a) => a.artifactId));
        for (const a of task.artifacts) if (!known.has(a.artifactId)) void this.push.deliver(c.id, target, this.artifactEvent(task, a, "1.0"), "application/a2a+json");
        void this.push.deliver(c.id, target, this.statusEvent(task, "1.0"), "application/a2a+json");
      } else {
        // 0.3 delivered the whole Task object.
        void this.push.deliver(c.id, target, wireTask(task, "0.3"), "application/json");
      }
    }
    // Spec: a config persists until task completion (or explicit deletion).
    if (TERMINAL.has(task.status.state)) this.db.prepare("DELETE FROM a2a_push_configs WHERE task_id = ?").run(task.id);
  }

  // ---- Persistence ----

  private taskAuth(id: string, principal: AuthPrincipal) {
    if (!id) throw errParams("id is required");
    const row = this.db.prepare("SELECT task_json, owner_sub, owner_role FROM a2a_tasks WHERE id = ?").get(id) as
      { task_json: string; owner_sub: string; owner_role: Role | null } | undefined;
    // Unreadable tasks are reported as missing rather than forbidden, to avoid leaking IDs.
    if (!row || row.owner_sub !== principal.sub || !hasRole(principal, row.owner_role ?? "Administrator")) throw errTaskNotFound(id);
    return row;
  }

  private load(id: string, principal: AuthPrincipal): TaskRec {
    return JSON.parse(this.taskAuth(id, principal).task_json) as TaskRec;
  }

  private loadAny(id: string): TaskRec | null {
    const row = this.db.prepare("SELECT task_json FROM a2a_tasks WHERE id = ?").get(id) as { task_json: string } | undefined;
    return row ? (JSON.parse(row.task_json) as TaskRec) : null;
  }

  private save(task: TaskRec, principal: Pick<AuthPrincipal, "sub"> & Partial<Pick<AuthPrincipal, "role">>, prev: TaskRec | null): void {
    this.db
      .prepare(
        `INSERT INTO a2a_tasks (id, context_id, owner_sub, owner_role, state, status_timestamp, task_json) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET state = excluded.state, status_timestamp = excluded.status_timestamp, task_json = excluded.task_json`,
      )
      .run(task.id, task.contextId, principal.sub, principal.role ?? null, task.status.state, task.status.timestamp, JSON.stringify(task));
    if (prev && prev.status.state === task.status.state && prev.artifacts.length === task.artifacts.length && prev.status.timestamp === task.status.timestamp) return;
    for (const fn of this.subscribers.get(task.id) ?? []) fn(task, prev);
    if (prev) this.notify(task, prev);
  }

  private list(params: Record<string, unknown>, principal: AuthPrincipal, d: Dialect): Record<string, unknown> {
    const pageSize = optionalInt(params.pageSize, "pageSize", 1, 100) ?? 50;
    const historyLength = optionalInt(params.historyLength, "historyLength");
    let offset = 0;
    if (typeof params.pageToken === "string" && params.pageToken) {
      const decoded = Number(Buffer.from(params.pageToken, "base64url").toString("utf-8"));
      if (!Number.isInteger(decoded) || decoded < 0) throw errParams("Invalid pageToken");
      offset = decoded;
    }
    const roles = (["ReadOnly", "ConsoleOnly", "Operator", "Administrator"] as const).filter((role) => hasRole(principal, role));
    const where = ["owner_sub = ?", `COALESCE(owner_role, 'Administrator') IN (${roles.map(() => "?").join(", ")})`];
    const args: Array<string | number> = [principal.sub, ...roles];
    if (typeof params.contextId === "string" && params.contextId) {
      where.push("context_id = ?");
      args.push(params.contextId);
    }
    if (params.status !== undefined && params.status !== "TASK_STATE_UNSPECIFIED") {
      const st = stateFromWire(params.status);
      if (!st) throw errParams(`Unknown status ${String(params.status)}`);
      where.push("state = ?");
      args.push(st);
    }
    if (typeof params.statusTimestampAfter === "string" && params.statusTimestampAfter) {
      const after = new Date(params.statusTimestampAfter);
      if (Number.isNaN(after.getTime())) throw errParams("statusTimestampAfter must be an ISO 8601 timestamp");
      where.push("status_timestamp >= ?");
      args.push(after.toISOString());
    }
    const clause = where.join(" AND ");
    const total = (this.db.prepare(`SELECT COUNT(*) AS n FROM a2a_tasks WHERE ${clause}`).get(...args) as { n: number }).n;
    const rows = this.db
      .prepare(`SELECT task_json FROM a2a_tasks WHERE ${clause} ORDER BY status_timestamp DESC, id ASC LIMIT ? OFFSET ?`)
      .all(...args, pageSize, offset) as Array<{ task_json: string }>;
    const next = offset + rows.length < total ? b64url(String(offset + rows.length)) : "";
    return {
      tasks: rows.map((r) => wireTask(JSON.parse(r.task_json) as TaskRec, d, { historyLength, includeArtifacts: params.includeArtifacts === true })),
      nextPageToken: next,
      pageSize,
      totalSize: total,
    };
  }

  // ---- Streaming core (shared by JSON-RPC, REST, and gRPC) ----

  /**
   * Validates and starts a stream. Anything that can fail before the first event fails here, so the
   * binding can still send a normal error. `run(emit)` then emits events until the stream should close.
   */
  async prepareStream(op: string, params: Record<string, unknown>, principal: AuthPrincipal, d: Dialect): Promise<{ run: (emit: Emit) => Promise<void>; cancel: () => void }> {
    let resolveCancelled = () => {};
    const cancelled = new Promise<void>((resolve) => {
      resolveCancelled = resolve;
    });
    const cancel = () => {
      this.activeStreams.delete(cancel);
      resolveCancelled();
    };
    if (op === "SubscribeToTask") {
      const task = this.load(String(params.id ?? ""), principal);
      if (TERMINAL.has(task.status.state)) throw errUnsupported(`Task ${task.id} is already in terminal state ${task.status.state}`);
      this.activeStreams.add(cancel);
      return { cancel, run: (emit) => this.follow(task, d, emit, cancelled, true) };
    }
    const out = await this.send(params, principal, d);
    this.activeStreams.add(cancel);
    return {
      cancel,
      run: async (emit) => {
        if (out.kind === "message") {
          emit(wireSendResult(out, d));
          return;
        }
        // Task snapshot first (spec §3.1.2), then artifacts and status changes until it settles.
        const t = out.task;
        emit(this.taskEvent({ ...t, artifacts: [], status: { state: "working", timestamp: t.status.timestamp } }, d));
        for (const a of t.artifacts) emit(this.artifactEvent(t, a, d));
        emit(this.statusEvent(t, d));
        if (!settled(t.status.state)) await this.follow(t, d, emit, cancelled, false);
      },
    };
  }

  private follow(task: TaskRec, d: Dialect, emit: Emit, cancelled: Promise<void>, sendSnapshot: boolean): Promise<void> {
    if (sendSnapshot) emit(this.taskEvent(task, d));
    return new Promise<void>((resolve) => {
      const set = this.subscribers.get(task.id) ?? new Set();
      this.subscribers.set(task.id, set);
      const cleanup = () => {
        set.delete(listener);
        if (!set.size) this.subscribers.delete(task.id);
        resolve();
      };
      const listener = (t: TaskRec, prev: TaskRec | null) => {
        const known = new Set((prev?.artifacts ?? []).map((a) => a.artifactId));
        for (const a of t.artifacts) if (!known.has(a.artifactId)) emit(this.artifactEvent(t, a, d));
        emit(this.statusEvent(t, d));
        // Subscriptions run to a terminal state; a send-stream also ends when the task needs input.
        if (TERMINAL.has(t.status.state) || (!sendSnapshot && INTERRUPTED.has(t.status.state))) cleanup();
      };
      set.add(listener);
      void cancelled.then(cleanup);
    });
  }

  private openStream(res: ServerResponse, wire: Wire): Emit {
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store", Connection: "keep-alive" });
    return (result) => {
      if (!res.writableEnded) res.write(`data: ${JSON.stringify(wire.binding === "jsonrpc" ? { jsonrpc: "2.0", id: wire.id, result } : result)}\n\n`);
    };
  }

  private statusEvent(t: TaskRec, d: Dialect): Record<string, unknown> {
    const ev = { taskId: t.id, contextId: t.contextId, status: wireStatus(t.status, d) };
    const final = settled(t.status.state);
    if (d === "1.0") return { statusUpdate: ev };
    if (d === "0.3-proto") return { statusUpdate: { ...ev, final } };
    return { ...ev, kind: "status-update", final };
  }

  private artifactEvent(t: TaskRec, a: Artifact, d: Dialect): Record<string, unknown> {
    const ev = { taskId: t.id, contextId: t.contextId, artifact: wireArtifact(a, d), lastChunk: true };
    return d === "0.3" ? { ...ev, kind: "artifact-update" } : { artifactUpdate: ev };
  }

  private taskEvent(t: TaskRec, d: Dialect): Record<string, unknown> {
    return d === "0.3" ? wireTask(t, d) : { task: wireTask(t, d) };
  }

  // ---- Errors & transport ----

  private sendError(res: ServerResponse, wire: Wire, err: unknown): void {
    if (res.headersSent) {
      res.end();
      return;
    }
    const e = err instanceof A2aError ? err : new A2aError(-32603, safeErrorMessage(err), "INTERNAL");
    const errorInfo = { "@type": "type.googleapis.com/google.rpc.ErrorInfo", reason: e.reason, domain: "a2a-protocol.org" };
    if (wire.binding === "jsonrpc") {
      const error: Record<string, unknown> = { code: e.code, message: e.message };
      if (wire.d === "1.0") error.data = [errorInfo];
      return this.sendJson(res, e.code === -32700 ? 400 : 200, { jsonrpc: "2.0", id: wire.id, error });
    }
    const { http, status } = httpStatusFor(e.code);
    if (wire.d === "1.0") return this.sendJson(res, http, { error: { code: http, status, message: e.message, details: [errorInfo] } }, "application/a2a+json");
    // 0.3 HTTP+JSON errors carried the JSON-RPC-style code.
    return this.sendJson(res, http, { code: e.code, message: e.message });
  }

  private sendJson(res: ServerResponse, status: number, body: unknown, contentType = "application/json"): void {
    res.writeHead(status, { "Content-Type": contentType, "Cache-Control": "no-store" });
    res.end(JSON.stringify(body));
  }
}
