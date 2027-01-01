/**
 * OpenSphere AI assistant: connect AI model providers, then let an LLM drive OpenSphere through its MCP tools with
 * the signed-in user's role.
 *
 * The provider catalog and connect flows follow the shape of omp's provider login (@oh-my-pi/pi-ai, MIT,
 * https://github.com/can1357/oh-my-pi): a catalog of providers, each with an auth kind (API key, OAuth PKCE, device
 * code), credentials stored per provider. Unlike omp, OpenSphere only uses each vendor's official third-party paths:
 * consumer-subscription OAuth (Claude Pro/Max, ChatGPT, Copilot) is reserved by those vendors for their own clients,
 * so Claude/OpenAI/Gemini connect with API keys, OpenRouter with its OAuth PKCE flow for apps, and GitHub Models with
 * a GitHub App device flow (or a token). One opt-in exception for the owner's own testing: ChatGPT sign-in
 * (OPENSPHERE_ENABLE_CHATGPT_LOGIN=1) uses OpenAI's Codex device-code flow exactly as omp does, identifying itself as
 * "opensphere". Claude subscription OAuth is never used (Anthropic limits it to Claude Code and Claude.ai).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { MCP_TOOLS, resolveToolName, type OpenSphereMcpHandler } from "../mcp/mcp-server.js";
import { hasRole, type AuthPrincipal } from "../sso/oidc.js";

type Api = "anthropic" | "openai" | "codex";
/** Model ↔ tool rounds per reply. Browser work (open, observe, fill, click, observe) needs more than VM work. */
const MAX_TOOL_ROUNDS = 24;
export interface ProviderDef {
  id: string;
  name: string;
  api: Api;
  auth: Array<"api_key" | "oauth_pkce" | "device_code">;
  /** Base URL; env OPENSPHERE_AI_URL_<ID> overrides it (self-hosted gateways, tests). */
  baseUrl: string;
  defaultModel: string;
  keyHelp: string;
}

export const AI_PROVIDERS: ProviderDef[] = [
  { id: "anthropic", name: "Claude (Anthropic)", api: "anthropic", auth: ["api_key"], baseUrl: "https://api.anthropic.com", defaultModel: "claude-sonnet-5-5", keyHelp: "console.anthropic.com → API keys" },
  { id: "openai", name: "OpenAI", api: "openai", auth: ["api_key"], baseUrl: "https://api.openai.com/v1", defaultModel: "", keyHelp: "platform.openai.com → API keys" },
  { id: "google", name: "Gemini (Google AI Studio)", api: "openai", auth: ["api_key"], baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai", defaultModel: "", keyHelp: "aistudio.google.com → Get API key" },
  { id: "openrouter", name: "OpenRouter", api: "openai", auth: ["oauth_pkce", "api_key"], baseUrl: "https://openrouter.ai/api/v1", defaultModel: "", keyHelp: "Sign in with OpenRouter, or openrouter.ai → Keys" },
  {
    id: "chatgpt",
    name: "ChatGPT (sign in with your plan)",
    api: "codex",
    auth: ["device_code"],
    baseUrl: "https://chatgpt.com/backend-api",
    defaultModel: "gpt-6.2-sol",
    keyHelp: "Opt-in (OPENSPHERE_ENABLE_CHATGPT_LOGIN=1): uses your personal ChatGPT plan through OpenAI's Codex sign-in, as omp does.",
  },
  { id: "github", name: "GitHub Models", api: "openai", auth: ["device_code", "api_key"], baseUrl: "https://models.github.ai/inference", defaultModel: "openai/gpt-4.1", keyHelp: "Sign in with GitHub, or a fine-grained token with Models: read" },
];

const providerBase = (p: ProviderDef) => (process.env[`OPENSPHERE_AI_URL_${p.id.toUpperCase()}`] ?? p.baseUrl).replace(/\/+$/, "");
const githubWeb = () => (process.env.OPENSPHERE_GITHUB_URL ?? "https://github.com").replace(/\/+$/, "");
const openrouterWeb = () => (process.env.OPENSPHERE_OPENROUTER_URL ?? "https://openrouter.ai").replace(/\/+$/, "");

/** AES-256-GCM for stored credentials. Key: OPENSPHERE_SECRETS_KEY (base64, 32 bytes) or a 0600 file next to the DB. */
class SecretBox {
  private key: Buffer;
  constructor(dbPath: string) {
    const fromEnv = process.env.OPENSPHERE_SECRETS_KEY ? Buffer.from(process.env.OPENSPHERE_SECRETS_KEY, "base64") : null;
    if (fromEnv?.length === 32) this.key = fromEnv;
    else if (dbPath === ":memory:") this.key = crypto.randomBytes(32);
    else {
      const file = path.join(path.dirname(path.resolve(dbPath)), "secrets.key");
      if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32).toString("base64"), { mode: 0o600 });
      this.key = Buffer.from(fs.readFileSync(file, "utf8").trim(), "base64");
    }
  }
  seal(plain: string): string {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", this.key, iv);
    const enc = Buffer.concat([c.update(plain, "utf8"), c.final()]);
    return `v1:${iv.toString("base64")}:${c.getAuthTag().toString("base64")}:${enc.toString("base64")}`;
  }
  open(sealed: string): string {
    const [v, iv, tag, enc] = sealed.split(":");
    if (v !== "v1") throw new Error("Unknown credential format");
    const d = crypto.createDecipheriv("aes-256-gcm", this.key, Buffer.from(iv, "base64"));
    d.setAuthTag(Buffer.from(tag, "base64"));
    return Buffer.concat([d.update(Buffer.from(enc, "base64")), d.final()]).toString("utf8");
  }
}

/** A tool the model may call: an OpenSphere MCP tool, or a UI tool the web page executes (AG-UI frontend tool). */
export interface ToolSpec {
  name: string;
  description: string;
  schema: unknown;
  ui?: boolean;
}

/** Live progress of a run, used by the AG-UI stream. */
export interface RunHooks {
  onToolStart?(id: string, name: string, args: Record<string, unknown>, ui: boolean): void;
  onToolResult?(id: string, name: string, ok: boolean, content: string): void;
  onTextDelta?(delta: string): void;
  signal?: AbortSignal;
}

const TOOL_OUTPUT_MAX_CHARS = 14_000;

/** Structured truncation (`toModelOutput` pattern): keeps valid JSON + pagination metadata instead of mid-string slicing. */
function projectToolOutput(structured: unknown): string {
  const full = JSON.stringify(structured);
  if (full.length <= TOOL_OUTPUT_MAX_CHARS) return full;
  if (structured && typeof structured === "object" && !Array.isArray(structured)) {
    const rec = structured as Record<string, unknown>;
    for (const listKey of ["items", "vms", "events", "tasks", "files", "lines"]) {
      const arr = rec[listKey];
      if (Array.isArray(arr) && arr.length > 1) {
        let hi = arr.length - 1;
        let lo = 1;
        let best = JSON.stringify({ ...rec, [listKey]: arr.slice(0, 1), truncated_count: arr.length - 1 });
        while (lo <= hi) {
          const mid = (lo + hi) >> 1;
          const candidate = JSON.stringify({ ...rec, [listKey]: arr.slice(0, mid), truncated_count: arr.length - mid });
          if (candidate.length <= TOOL_OUTPUT_MAX_CHARS) {
            best = candidate;
            lo = mid + 1;
          } else {
            hi = mid - 1;
          }
        }
        if (best.length <= TOOL_OUTPUT_MAX_CHARS) return best;
      }
    }
  }
  return JSON.stringify({ truncated: true, preview: full.slice(0, TOOL_OUTPUT_MAX_CHARS - 120) });
}

async function* iterSseDataLines(body: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let nl = buf.indexOf("\n");
      while (nl !== -1) {
        const line = buf.slice(0, nl).replace(/\r$/, "");
        buf = buf.slice(nl + 1);
        if (line.startsWith("data:")) {
          const data = line.slice(5).trim();
          if (data && data !== "[DONE]") yield data;
        }
        nl = buf.indexOf("\n");
      }
    }
    const tail = (buf + decoder.decode()).trim();
    if (tail.startsWith("data:")) {
      const data = tail.slice(5).trim();
      if (data && data !== "[DONE]") yield data;
    }
  } finally {
    reader.releaseLock();
  }
}

function combineSignal(timeoutMs: number, external?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return external ? AbortSignal.any([timeout, external]) : timeout;
}

const CORE_TOOL_NAMES: Record<string, true> = {
  opensphere_inventory: true,
  opensphere_fleet_health: true,
  opensphere_fleet_status: true,
  opensphere_propose_fleet_mission: true,
  opensphere_list_vms: true,
  opensphere_get_vm_hardware: true,
  opensphere_get_vm_metadata: true,
  opensphere_list_vm_snapshots: true,
  opensphere_list_datastores: true,
  opensphere_list_networks: true,
  opensphere_list_esxi_hosts: true,
  opensphere_list_alarms: true,
  opensphere_list_vcenter_events: true,
  opensphere_list_vcenter_tasks: true,
  opensphere_query_performance: true,
  opensphere_drs_analyze: true,
  opensphere_list_services: true,
  opensphere_verify_audit: true,
  opensphere_sort_rules: true,
  opensphere_organize_vms: true,
  opensphere_power_vm: true,
  opensphere_create_vm: true,
  opensphere_reconfigure_vm: true,
  opensphere_clone_vm: true,
  opensphere_delete_vm: true,
  opensphere_create_vm_snapshot: true,
  opensphere_revert_vm_snapshot: true,
  opensphere_manage_vm_lease: true,
};

type ToolDomain = "networking" | "rbac_elm" | "storage_backup" | "terraform" | "browser" | "hostd_ha" | "vsphere_ops" | "all";

const DOMAIN_PATTERNS: Array<{ domain: Exclude<ToolDomain, "all">; promptRe: RegExp; toolRe: RegExp }> = [
  {
    domain: "networking",
    promptRe: /\b(dvs|distributed switch|portgroup|vlan|vswitch|vmk|firewall|dfw|nftables)\b/i,
    toolRe: /(_dvs|esxi_networking|esxi_firewall|vm_nic|dfw|nftables)/,
  },
  {
    domain: "rbac_elm",
    promptRe: /\b(rbac|role|permission|privilege|linked mode|elm|federat)\b/i,
    toolRe: /(vcenter_rbac|linked_mode)/,
  },
  {
    domain: "storage_backup",
    promptRe: /\b(ova|ovf|backup|restore|prune|library|template|iso|datastore|browse|upload|download|disk|controller|consolidate)\b/i,
    toolRe: /(ova|ovf|backup|library|template|datastore|vm_media|vm_disk|vm_controller|consolidate)/,
  },
  {
    domain: "terraform",
    promptRe: /\b(terraform|\btf\b|iac)\b/i,
    toolRe: /^opensphere_terraform_/,
  },
  {
    domain: "browser",
    promptRe: /\b(browser|chrome|website|web page|https?:\/\/)\b/i,
    toolRe: /^opensphere_browser_/,
  },
  {
    domain: "hostd_ha",
    promptRe: /\b(ceph|zfs|failover|fence|hostd|overlay|ovs|replication|ha_status|configure_ha)\b/i,
    toolRe: /(ceph|zfs|fence|host_services|overlay|replication|_ha$|ha_failover|ha_status)/,
  },
  {
    domain: "vsphere_ops",
    promptRe: /\b(lockdown|ntp|syslog|certificate|vlcm|lifecycle|diagnostic|support bundle|vmrc|console|fault tolerance|\bft\b|relocate|vmotion|migrate|pool|affinity|tag|folder|scheduled|alarm|maintenance|pci|driver|register_host|register_vmx|unregister)\b/i,
    toolRe: /(esxi_|diagnostic|host_health|vmrc|console|xvc|fault_tolerance|relocate|migrate|pools_and_rules|drs_rebalance|vm_metadata|vm_options|vm_security|vm_device|scheduled_task|acknowledge_alarm|host_maintenance|host_power|pci|list_drivers|register_host|register_vmx|unregister_vm)/,
  },
];

const UNLOCK_TOOL_SPEC: ToolSpec = {
  name: "unlock_opensphere_tools",
  description:
    "Load specialized OpenSphere MCP tool schemas on demand for domains not in the default core set: networking (DVS/vSwitch/VLAN/firewall), rbac_elm (vCenter RBAC & Linked Mode), storage_backup (OVA/OVF/backups/ISO/datastore browser/templates/disks), terraform, browser, hostd_ha (HA/fencing/ZFS/Ceph/overlays/replication), vsphere_ops (ESXi config/vLCM/logs/vMotion/FT/pools/tags/scheduled tasks), or all.",
  schema: {
    type: "object",
    required: ["domains"],
    properties: {
      domains: {
        type: "array",
        minItems: 1,
        maxItems: 8,
        items: { type: "string", enum: ["networking", "rbac_elm", "storage_backup", "terraform", "browser", "hostd_ha", "vsphere_ops", "all"] },
      },
    },
    additionalProperties: false,
  },
};

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export class AiAssistant {
  private box: SecretBox;
  private pending = new Map<string, { kind: "openrouter" | "github" | "chatgpt"; verifier?: string; deviceCode?: string; clientId?: string; actor: string; expires: number; interval?: number }>();

  constructor(private db: DatabaseSync, dbPath: string, private mcp: OpenSphereMcpHandler) {
    this.box = new SecretBox(dbPath);
    db.exec(`
      CREATE TABLE IF NOT EXISTS ai_connections (
        provider TEXT PRIMARY KEY,
        credential TEXT NOT NULL,
        auth_kind TEXT NOT NULL,
        model TEXT,
        expires_at TEXT,
        connected_by TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  private def(id: string): ProviderDef {
    const p = AI_PROVIDERS.find((x) => x.id === id);
    if (!p) throw new Error(`Unknown AI provider ${id}`);
    return p;
  }

  /** Catalog with connection status (never the credential). */
  list() {
    const rows = new Map((this.db.prepare("SELECT provider, auth_kind, model, expires_at, connected_by, updated_at FROM ai_connections").all() as Array<Record<string, unknown>>).map((r) => [String(r.provider), r]));
    return AI_PROVIDERS.filter((p) => p.id !== "chatgpt" || process.env.OPENSPHERE_ENABLE_CHATGPT_LOGIN === "1").map((p) => {
      const r = rows.get(p.id);
      return {
        id: p.id,
        name: p.name,
        auth: p.auth,
        key_help: p.keyHelp,
        connected: Boolean(r),
        auth_kind: r?.auth_kind ?? null,
        model: r?.model ?? (p.defaultModel || null),
        expires_at: r?.expires_at ?? null,
        connected_by: r?.connected_by ?? null,
        device_flow_ready: p.id !== "github" || Boolean(process.env.OPENSPHERE_GITHUB_MODELS_CLIENT_ID),
      };
    });
  }

  private store(provider: string, credential: string, authKind: string, actor: string, model?: string | null, expiresAt?: string | null) {
    this.db
      .prepare(
        `INSERT INTO ai_connections (provider, credential, auth_kind, model, expires_at, connected_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(provider) DO UPDATE SET credential = excluded.credential, auth_kind = excluded.auth_kind,
           model = COALESCE(excluded.model, ai_connections.model), expires_at = excluded.expires_at, connected_by = excluded.connected_by, updated_at = excluded.updated_at`,
      )
      .run(provider, this.box.seal(credential), authKind, model ?? null, expiresAt ?? null, actor, new Date().toISOString());
  }

  private credential(provider: string): { key: string; model: string | null } {
    const r = this.db.prepare("SELECT credential, model, expires_at FROM ai_connections WHERE provider = ?").get(provider) as { credential: string; model: string | null; expires_at: string | null } | undefined;
    if (!r) throw new Error(`${this.def(provider).name} is not connected`);
    if (r.expires_at && new Date(r.expires_at).getTime() < Date.now()) throw new Error(`${this.def(provider).name} sign-in expired; connect it again`);
    return { key: this.box.open(r.credential), model: r.model };
  }

  /** Models the credential can use (validates the credential too). */
  async listModels(provider: string, key?: string): Promise<string[]> {
    const p = this.def(provider);
    if (p.api === "codex") return ["gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"];
    const k = key ?? this.credential(provider).key;
    if (p.api === "anthropic") {
      const r = await fetch(`${providerBase(p)}/v1/models?limit=100`, { headers: { "x-api-key": k, "anthropic-version": "2023-06-01" }, signal: AbortSignal.timeout(15_000) });
      if (!r.ok) throw new Error(`${p.name} rejected the key (HTTP ${r.status})`);
      return (((await r.json()) as { data?: Array<{ id: string }> }).data ?? []).map((m) => m.id);
    }
    const url = p.id === "github" ? `${providerBase(p).replace(/\/inference$/, "")}/catalog/models` : `${providerBase(p)}/models`;
    const r = await fetch(url, { headers: { Authorization: `Bearer ${k}`, Accept: "application/json" }, signal: AbortSignal.timeout(15_000) });
    if (!r.ok) throw new Error(`${p.name} rejected the credential (HTTP ${r.status})`);
    const body = (await r.json()) as { data?: Array<{ id: string }> } | Array<{ id: string }>;
    return (Array.isArray(body) ? body : body.data ?? []).map((m) => m.id).filter(Boolean);
  }

  async connectWithKey(provider: string, apiKey: string, model: string | undefined, actor: string) {
    const p = this.def(provider);
    if (!p.auth.includes("api_key")) throw new Error(`${p.name} does not take an API key here`);
    const key = String(apiKey ?? "").trim();
    if (key.length < 8 || key.length > 512 || /\s/.test(key)) throw new Error("That does not look like an API key");
    const models = await this.listModels(provider, key);
    this.store(provider, key, "api_key", actor, model || p.defaultModel || models[0] || null);
    return { provider, connected: true, models: models.slice(0, 200) };
  }

  setModel(provider: string, model: string) {
    const m = String(model ?? "").trim();
    if (!m || m.length > 128) throw new Error("Invalid model");
    const r = this.db.prepare("UPDATE ai_connections SET model = ? WHERE provider = ?").run(m, provider);
    if (!Number(r.changes ?? 0)) throw new Error(`${this.def(provider).name} is not connected`);
    return { provider, model: m };
  }

  disconnect(provider: string) {
    this.db.prepare("DELETE FROM ai_connections WHERE provider = ?").run(this.def(provider).id);
    return { provider, connected: false };
  }

  // ---- OpenRouter: OAuth PKCE for apps (https://openrouter.ai/docs/use-cases/oauth-pkce) ----
  startOpenRouter(callbackBase: string, actor: string) {
    const state = crypto.randomBytes(18).toString("base64url");
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    this.pending.set(state, { kind: "openrouter", verifier, actor, expires: Date.now() + 10 * 60_000 });
    const cb = `${callbackBase}/api/v1/ai/providers/openrouter/callback?s=${state}`;
    const u = new URL(`${openrouterWeb()}/auth`);
    u.searchParams.set("callback_url", cb);
    u.searchParams.set("code_challenge", challenge);
    u.searchParams.set("code_challenge_method", "S256");
    return { authorize_url: u.toString() };
  }

  async finishOpenRouter(state: string, code: string) {
    const flow = this.pending.get(state);
    this.pending.delete(state);
    if (!flow || flow.kind !== "openrouter" || flow.expires < Date.now()) throw new Error("OpenRouter sign-in expired; start again");
    const r = await fetch(`${openrouterWeb()}/api/v1/auth/keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, code_verifier: flow.verifier, code_challenge_method: "S256" }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!r.ok) throw new Error(`OpenRouter key exchange failed (HTTP ${r.status})`);
    const key = String(((await r.json()) as { key?: string }).key ?? "");
    if (!key) throw new Error("OpenRouter returned no key");
    this.store("openrouter", key, "oauth_pkce", flow.actor, null);
    return { provider: "openrouter", connected: true };
  }

  // ---- GitHub Models: GitHub App device flow (RFC 8628) ----
  async startGithubDevice(actor: string) {
    const clientId = process.env.OPENSPHERE_GITHUB_MODELS_CLIENT_ID;
    if (!clientId) throw new Error("Set OPENSPHERE_GITHUB_MODELS_CLIENT_ID to a GitHub App (with Models: read and device flow enabled), or connect with a token");
    const r = await fetch(`${githubWeb()}/login/device/code`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: clientId }).toString(),
      signal: AbortSignal.timeout(15_000),
    });
    const d = (await r.json()) as { device_code?: string; user_code?: string; verification_uri?: string; interval?: number; expires_in?: number; error_description?: string };
    if (!r.ok || !d.device_code) throw new Error(`GitHub device code failed: ${d.error_description ?? r.status}`);
    const flow = crypto.randomBytes(12).toString("base64url");
    this.pending.set(flow, { kind: "github", deviceCode: d.device_code, clientId, actor, expires: Date.now() + (d.expires_in ?? 900) * 1000, interval: d.interval ?? 5 });
    return { flow, user_code: d.user_code, verification_uri: d.verification_uri, interval: d.interval ?? 5, expires_in: d.expires_in ?? 900 };
  }

  async pollGithubDevice(flowId: string) {
    const flow = this.pending.get(flowId);
    if (!flow || flow.kind !== "github") throw new Error("Unknown or finished GitHub sign-in");
    if (flow.expires < Date.now()) {
      this.pending.delete(flowId);
      throw new Error("GitHub sign-in timed out; start again");
    }
    const r = await fetch(`${githubWeb()}/login/oauth/access_token`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: String(flow.clientId), device_code: String(flow.deviceCode), grant_type: "urn:ietf:params:oauth:grant-type:device_code" }).toString(),
      signal: AbortSignal.timeout(15_000),
    });
    const t = (await r.json()) as { access_token?: string; expires_in?: number; error?: string; interval?: number };
    if (t.access_token) {
      this.pending.delete(flowId);
      this.store("github", t.access_token, "device_code", flow.actor, null, t.expires_in ? new Date(Date.now() + t.expires_in * 1000).toISOString() : null);
      return { status: "connected" as const };
    }
    if (t.error === "authorization_pending") return { status: "pending" as const, interval: flow.interval };
    if (t.error === "slow_down") {
      flow.interval = (flow.interval ?? 5) + 5;
      return { status: "pending" as const, interval: flow.interval };
    }
    this.pending.delete(flowId);
    throw new Error(`GitHub sign-in failed: ${t.error ?? r.status}`);
  }

  // ---- ChatGPT sign-in (opt-in): OpenAI's Codex device-code flow, as in omp's openai-codex.ts (MIT) ----

  private static readonly CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
  private static openaiAuth() {
    return (process.env.OPENSPHERE_OPENAI_AUTH_URL ?? "https://auth.openai.com").replace(/\/+$/, "");
  }

  async startChatgptDevice(actor: string) {
    if (process.env.OPENSPHERE_ENABLE_CHATGPT_LOGIN !== "1") throw new Error("ChatGPT sign-in is off (set OPENSPHERE_ENABLE_CHATGPT_LOGIN=1)");
    const r = await fetch(`${AiAssistant.openaiAuth()}/api/accounts/deviceauth/usercode`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: AiAssistant.CODEX_CLIENT_ID }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!r.ok) throw new Error(`ChatGPT device sign-in could not start (HTTP ${r.status})`);
    const d = (await r.json()) as { device_auth_id?: string; user_code?: string; interval?: string | number };
    if (!d.device_auth_id || !d.user_code) throw new Error("ChatGPT device sign-in returned no code");
    const interval = Math.max(3, Number(d.interval ?? 5) || 5);
    const flow = crypto.randomBytes(12).toString("base64url");
    this.pending.set(flow, { kind: "chatgpt", deviceCode: d.device_auth_id, clientId: d.user_code, actor, expires: Date.now() + 15 * 60_000, interval });
    return { flow, user_code: d.user_code, verification_uri: `${AiAssistant.openaiAuth()}/codex/device`, interval, expires_in: 900 };
  }

  async pollChatgptDevice(flowId: string) {
    const flow = this.pending.get(flowId);
    if (!flow || flow.kind !== "chatgpt") throw new Error("Unknown or finished ChatGPT sign-in");
    if (flow.expires < Date.now()) {
      this.pending.delete(flowId);
      throw new Error("ChatGPT sign-in timed out; start again");
    }
    const r = await fetch(`${AiAssistant.openaiAuth()}/api/accounts/deviceauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_auth_id: flow.deviceCode, user_code: flow.clientId }),
      signal: AbortSignal.timeout(15_000),
    });
    if (r.status === 403 || r.status === 404) return { status: "pending" as const, interval: flow.interval };
    if (!r.ok) {
      this.pending.delete(flowId);
      throw new Error(`ChatGPT sign-in failed (HTTP ${r.status})`);
    }
    const d = (await r.json()) as { authorization_code?: string; code_verifier?: string };
    if (!d.authorization_code || !d.code_verifier) throw new Error("ChatGPT sign-in returned no authorization code");
    const tokens = await this.chatgptTokenRequest({
      grant_type: "authorization_code",
      client_id: AiAssistant.CODEX_CLIENT_ID,
      code: d.authorization_code,
      code_verifier: d.code_verifier,
      redirect_uri: `${AiAssistant.openaiAuth()}/deviceauth/callback`,
    });
    this.pending.delete(flowId);
    this.store("chatgpt", JSON.stringify(tokens), "device_code", flow.actor, null, null);
    return { status: "connected" as const, account: tokens.email ?? null, plan: tokens.plan ?? null };
  }

  private async chatgptTokenRequest(form: Record<string, string>) {
    const r = await fetch(`${AiAssistant.openaiAuth()}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(form).toString(),
      signal: AbortSignal.timeout(15_000),
    });
    if (!r.ok) throw new Error(`ChatGPT token request failed (HTTP ${r.status})`);
    const t = (await r.json()) as { access_token?: string; refresh_token?: string; id_token?: string; expires_in?: number };
    if (!t.access_token || !t.refresh_token) throw new Error("ChatGPT token response is missing tokens");
    const claims = (jwt?: string) => {
      try {
        return JSON.parse(Buffer.from(String(jwt).split(".")[1], "base64url").toString("utf8")) as Record<string, unknown>;
      } catch {
        return {};
      }
    };
    const a = claims(t.access_token)["https://api.openai.com/auth"] as Record<string, unknown> | undefined;
    const i = claims(t.id_token)["https://api.openai.com/auth"] as Record<string, unknown> | undefined;
    const profile = claims(t.access_token)["https://api.openai.com/profile"] as Record<string, unknown> | undefined;
    return {
      access: t.access_token,
      refresh: t.refresh_token,
      expires: Date.now() + (t.expires_in ?? 3600) * 1000,
      account_id: String(a?.chatgpt_account_id ?? i?.chatgpt_account_id ?? ""),
      email: typeof profile?.email === "string" ? profile.email : (claims(t.id_token).email as string | undefined) ?? null,
      plan: String(a?.chatgpt_plan_type ?? i?.chatgpt_plan_type ?? "") || null,
    };
  }

  /** ChatGPT access token, refreshed when it is about to expire. */
  private async chatgptCredential() {
    const c = JSON.parse(this.credential("chatgpt").key) as { access: string; refresh: string; expires: number; account_id: string };
    if (c.expires - Date.now() > 60_000) return c;
    const fresh = await this.chatgptTokenRequest({ grant_type: "refresh_token", client_id: AiAssistant.CODEX_CLIENT_ID, refresh_token: c.refresh, scope: "openid profile email" });
    const merged = { ...c, ...fresh, account_id: fresh.account_id || c.account_id };
    const row = this.db.prepare("SELECT connected_by FROM ai_connections WHERE provider = 'chatgpt'").get() as { connected_by: string } | undefined;
    this.store("chatgpt", JSON.stringify(merged), "device_code", row?.connected_by ?? "system", null, null);
    return merged;
  }

  /** Responses-format tool loop against ChatGPT's Codex backend (stream: true, store: false). */
  private async codexLoop(
    p: ProviderDef,
    model: string,
    system: string,
    history: Array<{ role: string; content: string }>,
    getTools: () => ToolSpec[],
    runBatch: (calls: Array<{ name: string; args: Record<string, unknown> }>) => Promise<string[]>,
    hooks: RunHooks,
  ) {
    const input: Array<Record<string, unknown>> = history.map((m) =>
      m.role === "assistant" ? { role: "assistant", content: [{ type: "output_text", text: m.content }] } : { role: "user", content: [{ type: "input_text", text: m.content }] },
    );
    const once = async (i: number): Promise<Array<Record<string, unknown>>> => {
      const toolDefs = getTools().map((t) => ({ type: "function", name: t.name, description: t.description, parameters: t.schema, strict: false }));
      const cred = await this.chatgptCredential();
      let r: Response;
      try {
        r = await fetch(`${providerBase(p)}/codex/responses`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${cred.access}`,
            ...(cred.account_id ? { "chatgpt-account-id": cred.account_id } : {}),
            originator: "opensphere",
            "Content-Type": "application/json",
            Accept: "text/event-stream",
          },
          body: JSON.stringify({
            model,
            instructions: system,
            input,
            tools: toolDefs,
            tool_choice: i < MAX_TOOL_ROUNDS - 1 ? "auto" : "none",
            parallel_tool_calls: true,
            store: false,
            stream: true,
          }),
          signal: combineSignal(180_000, hooks.signal),
        });
      } catch (err) {
        if (hooks.signal?.aborted) throw err;
        throw Object.assign(new Error(`${p.name}: ${err instanceof Error ? err.message : String(err)}`), { retryable: true });
      }
      if (!r.ok) throw Object.assign(new Error(`${p.name} error HTTP ${r.status}: ${(await r.text()).slice(0, 300)}`), { retryable: r.status === 429 || r.status >= 500 });
      const output: Array<Record<string, unknown>> = [];
      let completed: Array<Record<string, unknown>> | null = null;
      let emittedDelta = false;
      const handleData = (data: string) => {
        let ev: Record<string, any>;
        try {
          ev = JSON.parse(data);
        } catch {
          return;
        }
        if (ev.type === "response.output_text.delta" && typeof ev.delta === "string" && ev.delta) {
          emittedDelta = true;
          hooks.onTextDelta?.(ev.delta);
        }
        if (ev.type === "response.output_item.done" && ev.item) output.push(ev.item);
        if (ev.type === "response.completed" && Array.isArray(ev.response?.output)) completed = ev.response.output;
        if (ev.type === "response.failed" || ev.type === "error") {
          const e = ev.response?.error ?? ev.error ?? ev;
          const why = [e?.code, e?.message].filter(Boolean).join(": ") || "request failed (no reason given)";
          throw Object.assign(new Error(`${p.name}: ${why}`), { retryable: !emittedDelta && !String(e?.code ?? "").startsWith("invalid_") });
        }
      };
      if (r.body) {
        for await (const data of iterSseDataLines(r.body)) handleData(data);
      } else {
        for (const line of (await r.text()).split(/\r?\n/)) {
          if (!line.startsWith("data:")) continue;
          const data = line.slice(5).trim();
          if (data && data !== "[DONE]") handleData(data);
        }
      }
      return completed ?? output;
    };
    for (let i = 0; i < MAX_TOOL_ROUNDS; i++) {
      let items: Array<Record<string, unknown>> = [];
      for (let attempt = 1; ; attempt++) {
        try {
          items = await once(i);
          break;
        } catch (err) {
          if (hooks.signal?.aborted || !(err as { retryable?: boolean }).retryable || attempt >= 3) throw err;
          await new Promise((res) => setTimeout(res, attempt * 3000));
        }
      }
      const calls = items.filter((it) => it.type === "function_call");
      if (!calls.length) {
        return items
          .filter((it) => it.type === "message")
          .flatMap((it) => (it.content as Array<{ type: string; text?: string }>) ?? [])
          .filter((c) => c.type === "output_text")
          .map((c) => c.text)
          .join("\n")
          .trim();
      }
      const parsedCalls = calls.map((c) => {
        let args: Record<string, unknown> = {};
        try {
          args = JSON.parse(String(c.arguments || "{}")) as Record<string, unknown>;
        } catch {
          args = {};
        }
        return { call_id: c.call_id, name: String(c.name), rawArgs: c.arguments ?? "{}", args };
      });
      for (const c of parsedCalls) {
        input.push({ type: "function_call", call_id: c.call_id, name: c.name, arguments: c.rawArgs });
      }
      const outputs = await runBatch(parsedCalls.map((c) => ({ name: c.name, args: c.args })));
      for (let idx = 0; idx < parsedCalls.length; idx++) {
        input.push({ type: "function_call_output", call_id: parsedCalls[idx]!.call_id, output: outputs[idx]! });
      }
    }
    return `Stopped after ${MAX_TOOL_ROUNDS} tool rounds without a final answer.`;
  }

  // ---- The assistant ----

  /**
   * One assistant turn: the model may call OpenSphere tools (only those the user's role allows). Unless
   * allowChanges is set, every changing tool runs as a dry run, so the model can only propose plans.
   */
  async chat(principal: AuthPrincipal, req: { provider: string; model?: string; messages: ChatMessage[]; allow_changes?: boolean }) {
    return this.run(principal, req);
  }

  /**
   * One assistant run. `uiTools` are AG-UI frontend tools: the model may call them to draw components or change the
   * console view; they are not executed here, only reported through `hooks` (the page runs them). `context` is what the
   * user is looking at (AG-UI context entries).
   */
  async run(
    principal: AuthPrincipal,
    req: { provider: string; model?: string; messages: ChatMessage[]; allow_changes?: boolean; uiTools?: Array<{ name: string; description: string; parameters?: unknown }>; context?: Array<{ description: string; value: string }> },
    hooks: RunHooks = {},
  ) {
    const p = this.def(req.provider);
    const cred = p.api === "codex" ? { key: "", model: (this.db.prepare("SELECT model FROM ai_connections WHERE provider = ?").get(p.id) as { model: string | null } | undefined)?.model ?? null } : this.credential(p.id);
    if (p.api === "codex") this.credential(p.id); // throws when not connected
    const model = String(req.model || cred.model || p.defaultModel || "");
    if (!model) throw new Error(`Pick a model for ${p.name} first`);
    const messages = (Array.isArray(req.messages) ? req.messages : []).slice(-30).map((m) => ({ role: m.role === "assistant" ? "assistant" : "user", content: String(m.content ?? "").slice(0, 20_000) }));
    if (!messages.length || messages[messages.length - 1].role !== "user") throw new Error("Send at least one user message");
    const allMcpTools = MCP_TOOLS.filter((t) => hasRole(principal, t.minRole));
    const allowChanges = req.allow_changes === true;
    const mutating = new Set(allMcpTools.filter((t) => t.mutating).map((t) => t.name));
    const uiTools = (Array.isArray(req.uiTools) ? req.uiTools : [])
      .filter((t) => typeof t?.name === "string" && /^[a-z][a-z0-9_]{1,63}$/.test(t.name) && !t.name.startsWith("opensphere_") &&
        resolveToolName(t.name) === t.name && t.name !== UNLOCK_TOOL_SPEC.name)
      .slice(0, 24)
      .map((t) => ({ name: t.name, description: String(t.description ?? "").slice(0, 1000), schema: t.parameters ?? { type: "object", properties: {} }, ui: true }));
    const uiNames = new Set(uiTools.map((t) => t.name));

    const combinedPrompt = messages.map((m) => m.content).join("\n");
    const unlockedDomains = new Set<ToolDomain>();
    for (const dp of DOMAIN_PATTERNS) {
      if (dp.promptRe.test(combinedPrompt)) unlockedDomains.add(dp.domain);
    }
    const buildActiveTools = (): ToolSpec[] => {
      const includeAll = unlockedDomains.has("all");
      const selectedMcp = allMcpTools.filter((t) => {
        if (includeAll || CORE_TOOL_NAMES[t.name]) return true;
        for (const dp of DOMAIN_PATTERNS) {
          if (unlockedDomains.has(dp.domain) && dp.toolRe.test(t.name)) return true;
        }
        return false;
      });
      const hasLockedRemaining = selectedMcp.length < allMcpTools.length;
      return [
        ...selectedMcp.map((t) => ({ name: t.name, description: t.description, schema: t.inputSchema })),
        ...(hasLockedRemaining ? [UNLOCK_TOOL_SPEC] : []),
        ...uiTools,
      ];
    };

    const contextText = (Array.isArray(req.context) ? req.context : [])
      .slice(0, 12)
      .map((c) => `- ${String(c.description).slice(0, 200)}: ${String(c.value).slice(0, 2000)}`)
      .join("\n");
    const staticSystem =
      `You are the OpenSphere assistant for ${principal.username} (role ${principal.role}). Use the tools to answer about and act on VMs, hosts and the fleet. ` +
      (allowChanges
        ? "Changes are allowed: confirm the target before destructive actions; opensphere_delete_vm needs dry_run first, then its plan_id."
        : "Changes are NOT allowed in this chat: every changing tool runs as a dry run; describe the plan and tell the user to enable changes to apply it.") +
      (allMcpTools.some((t) => t.name === "opensphere_terraform_plan")
        ? " For Terraform, ISO datastore search, or specialist vCenter/hostd subsystems not in the initial tool list, call unlock_opensphere_tools first. Before applying a Terraform destroy plan, check storage_safe/storage_changes and ISO folders."
        : "") +
      (allMcpTools.some((t) => t.name === "opensphere_browser_open")
        ? " For browser automation (opensphere_browser_*), unlock the browser domain if needed, close tabs you opened when done, and ask before submitting payments, deleting data, or sending messages."
        : "") +
      " Check fleet health with opensphere_fleet_health. For a multi-VM change or guest job, use opensphere_propose_fleet_mission instead of direct writes. Never send secrets. A proposal is not execution: an administrator must approve in Mission Control. Report evidence via opensphere_fleet_status; distinguish simulation from real results." +
      " Be concise and plain-spoken; the user is not a specialist." +
      (uiTools.length
        ? " You can show things in the chat with the UI tools (tables, cards, charts, steps, action buttons) and change the console view (select a VM, open a tab, filter, theme). Prefer a visual (table, cards, chart) whenever it makes an answer easier to understand, then add one or two sentences. opensphere_list_vms with count_by returns total, powered_on, powered_off, suspended, vcpus, and memory_gb per group/owner/power_state/host in a SINGLE call — never call opensphere_list_vms repeatedly per group. Use as few tool calls as possible and never call delete or other changing tools unless the user asked for that change."
        : "");
    const system = contextText ? `${staticSystem}\nWhat the user is looking at:\n${contextText}` : staticSystem;

    const steps: Array<{ tool: string; args: unknown; ok: boolean; summary: string }> = [];
    const runTool = async (name: string, args: Record<string, unknown>) => {
      const id = `call_${crypto.randomUUID().slice(0, 12)}`;
      if (name === UNLOCK_TOOL_SPEC.name) {
        const reqDomains = Array.isArray(args.domains) ? args.domains.map(String) : ["all"];
        for (const d of reqDomains) unlockedDomains.add(d as ToolDomain);
        const activeNames = buildActiveTools().map((t) => t.name).filter((n) => n.startsWith("opensphere_"));
        return JSON.stringify({ unlocked: reqDomains, available_mcp_tools: activeNames.length, tools: activeNames });
      }
      if (uiNames.has(name)) {
        hooks.onToolStart?.(id, name, args, true);
        steps.push({ tool: name, args, ok: true, summary: "shown in the chat" });
        return "Shown to the user in the console.";
      }
      const a = mutating.has(name) && !allowChanges ? { ...args, dry_run: true } : args;
      hooks.onToolStart?.(id, name, a, false);
      const out = await this.mcp.callToolAndWait(name, a, principal);
      const text = out.kind === "ok" ? projectToolOutput(out.structured) : `ERROR: ${out.message}`;
      hooks.onToolResult?.(id, name, out.kind === "ok", text);
      steps.push({ tool: name, args: a, ok: out.kind === "ok", summary: text.slice(0, 300) });
      return text;
    };
    const runBatch = async (calls: Array<{ name: string; args: Record<string, unknown> }>): Promise<string[]> => {
      const active = new Set(buildActiveTools().map((t) => t.name));
      const canonical = calls.map((c) => ({ ...c, name: resolveToolName(c.name) }));
      const dispatch = async ({ name, args }: (typeof canonical)[number]) =>
        active.has(name) ? runTool(name, args) : "ERROR: Tool is not available in this round.";
      if (!allowChanges || !canonical.some((c) => active.has(c.name) && mutating.has(c.name))) {
        return Promise.all(canonical.map(dispatch));
      }
      const results: string[] = [];
      for (const c of canonical) results.push(await dispatch(c));
      return results;
    };
    const reply =
      p.api === "anthropic"
        ? await this.anthropicLoop(p, cred.key, model, staticSystem, contextText, messages, buildActiveTools, runBatch, hooks)
        : p.api === "codex"
          ? await this.codexLoop(p, model, system, messages, buildActiveTools, runBatch, hooks)
          : await this.openaiLoop(p, cred.key, model, system, messages, buildActiveTools, runBatch, hooks);
    return { provider: p.id, model, reply, steps, changes_allowed: allowChanges };
  }

  private async anthropicLoop(
    p: ProviderDef,
    key: string,
    model: string,
    staticSystem: string,
    contextText: string,
    history: Array<{ role: string; content: string }>,
    getTools: () => ToolSpec[],
    runBatch: (calls: Array<{ name: string; args: Record<string, unknown> }>) => Promise<string[]>,
    hooks: RunHooks,
  ) {
    const msgs: Array<{ role: string; content: unknown }> = history.map((m) => ({ role: m.role, content: m.content }));
    const wantStream = Boolean(hooks.onTextDelta);
    const systemBlocks = [
      { type: "text", text: staticSystem, cache_control: { type: "ephemeral" } },
      ...(contextText ? [{ type: "text", text: `What the user is looking at:\n${contextText}` }] : []),
    ];
    for (let i = 0; i < MAX_TOOL_ROUNDS; i++) {
      const toolDefs = getTools().map((t) => ({ name: t.name, description: t.description, input_schema: t.schema }));
      const r = await fetch(`${providerBase(p)}/v1/messages`, {
        method: "POST",
        headers: { "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json" },
        body: JSON.stringify({
          model,
          max_tokens: 2048,
          system: systemBlocks,
          messages: msgs,
          ...(wantStream ? { stream: true } : {}),
          ...(i < MAX_TOOL_ROUNDS - 1 ? { tools: toolDefs } : {}),
        }),
        signal: combineSignal(120_000, hooks.signal),
      });
      if (!r.ok) throw new Error(`${p.name} error HTTP ${r.status}: ${(await r.text()).slice(0, 300)}`);
      const ct = r.headers.get("content-type") ?? "";
      let contentBlocks: Array<{ type: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }> = [];
      if (wantStream && ct.includes("text/event-stream") && r.body) {
        const activeBlocks = new Map<number, { type: string; text?: string; id?: string; name?: string; jsonBuf?: string }>();
        for await (const data of iterSseDataLines(r.body)) {
          let ev: Record<string, any>;
          try {
            ev = JSON.parse(data);
          } catch {
            continue;
          }
          if (ev.type === "content_block_start" && typeof ev.index === "number" && ev.content_block) {
            activeBlocks.set(ev.index, { ...ev.content_block, text: ev.content_block.text ?? "", jsonBuf: "" });
          } else if (ev.type === "content_block_delta" && typeof ev.index === "number" && ev.delta) {
            const cur = activeBlocks.get(ev.index);
            if (!cur) continue;
            if (ev.delta.type === "text_delta" && typeof ev.delta.text === "string") {
              cur.text = (cur.text ?? "") + ev.delta.text;
              hooks.onTextDelta?.(ev.delta.text);
            } else if (ev.delta.type === "input_json_delta" && typeof ev.delta.partial_json === "string") {
              cur.jsonBuf = (cur.jsonBuf ?? "") + ev.delta.partial_json;
            }
          }
        }
        contentBlocks = [...activeBlocks.entries()]
          .sort((a, b) => a[0] - b[0])
          .map(([, b]) => {
            if (b.type === "tool_use") {
              let input: Record<string, unknown> = {};
              try {
                input = b.jsonBuf ? (JSON.parse(b.jsonBuf) as Record<string, unknown>) : {};
              } catch {
                input = {};
              }
              return { type: "tool_use", id: b.id, name: b.name, input };
            }
            return { type: b.type, text: b.text ?? "" };
          });
      } else {
        const body = (await r.json()) as { content: Array<{ type: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }> };
        contentBlocks = body.content;
      }
      msgs.push({ role: "assistant", content: contentBlocks });
      const uses = contentBlocks.filter((c) => c.type === "tool_use");
      if (!uses.length) return contentBlocks.filter((c) => c.type === "text").map((c) => c.text).join("\n").trim();
      const outputs = await runBatch(uses.map((u) => ({ name: String(u.name), args: u.input ?? {} })));
      msgs.push({
        role: "user",
        content: uses.map((u, idx) => ({ type: "tool_result", tool_use_id: u.id, content: outputs[idx]! })),
      });
    }
    return `Stopped after ${MAX_TOOL_ROUNDS} tool rounds without a final answer.`;
  }

  private async openaiLoop(
    p: ProviderDef,
    key: string,
    model: string,
    system: string,
    history: Array<{ role: string; content: string }>,
    getTools: () => ToolSpec[],
    runBatch: (calls: Array<{ name: string; args: Record<string, unknown> }>) => Promise<string[]>,
    hooks: RunHooks,
  ) {
    const msgs: Array<Record<string, unknown>> = [{ role: "system", content: system }, ...history];
    const wantStream = Boolean(hooks.onTextDelta);
    for (let i = 0; i < MAX_TOOL_ROUNDS; i++) {
      const toolDefs = getTools().map((t) => ({ type: "function", function: { name: t.name, description: t.description, parameters: t.schema } }));
      const r = await fetch(`${providerBase(p)}/chat/completions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${key}`, "content-type": "application/json", ...(p.id === "openrouter" ? { "X-Title": "OpenSphere" } : {}) },
        body: JSON.stringify({
          model,
          messages: msgs,
          ...(wantStream ? { stream: true } : {}),
          ...(i < MAX_TOOL_ROUNDS - 1 ? { tools: toolDefs } : {}),
        }),
        signal: combineSignal(120_000, hooks.signal),
      });
      if (!r.ok) throw new Error(`${p.name} error HTTP ${r.status}: ${(await r.text()).slice(0, 300)}`);
      const ct = r.headers.get("content-type") ?? "";
      let textContent = "";
      let toolCalls: Array<{ id: string; type?: string; function: { name: string; arguments: string } }> = [];
      if (wantStream && ct.includes("text/event-stream") && r.body) {
        const callByIndex = new Map<number, { id: string; type: string; function: { name: string; arguments: string } }>();
        for await (const data of iterSseDataLines(r.body)) {
          let chunk: Record<string, any>;
          try {
            chunk = JSON.parse(data);
          } catch {
            continue;
          }
          const delta = chunk.choices?.[0]?.delta;
          if (!delta) continue;
          if (typeof delta.content === "string" && delta.content) {
            textContent += delta.content;
            hooks.onTextDelta?.(delta.content);
          }
          if (Array.isArray(delta.tool_calls)) {
            for (const tc of delta.tool_calls) {
              const idx = typeof tc.index === "number" ? tc.index : 0;
              const cur = callByIndex.get(idx) ?? { id: tc.id ?? `call_${idx}`, type: "function", function: { name: "", arguments: "" } };
              if (tc.id) cur.id = tc.id;
              if (tc.function?.name) cur.function.name += tc.function.name;
              if (tc.function?.arguments) cur.function.arguments += tc.function.arguments;
              callByIndex.set(idx, cur);
            }
          }
        }
        toolCalls = [...callByIndex.entries()].sort((a, b) => a[0] - b[0]).map(([, c]) => c);
      } else {
        const body = (await r.json()) as { choices: Array<{ message: { content?: string | null; tool_calls?: Array<{ id: string; function: { name: string; arguments: string } }> } }> };
        const m = body.choices?.[0]?.message;
        if (!m) throw new Error(`${p.name} returned no message`);
        textContent = String(m.content ?? "");
        toolCalls = (m.tool_calls ?? []).map((c) => ({ id: c.id, type: "function", function: c.function }));
      }
      msgs.push({ role: "assistant", content: textContent || null, ...(toolCalls.length ? { tool_calls: toolCalls } : {}) });
      if (!toolCalls.length) return textContent.trim();
      const parsedCalls = toolCalls.map((c) => {
        let args: Record<string, unknown> = {};
        try {
          args = JSON.parse(c.function.arguments || "{}") as Record<string, unknown>;
        } catch {
          args = {};
        }
        return { id: c.id, name: c.function.name, args };
      });
      const outputs = await runBatch(parsedCalls.map((c) => ({ name: c.name, args: c.args })));
      for (let idx = 0; idx < parsedCalls.length; idx++) {
        msgs.push({ role: "tool", tool_call_id: parsedCalls[idx]!.id, content: outputs[idx]! });
      }
    }
    return `Stopped after ${MAX_TOOL_ROUNDS} tool rounds without a final answer.`;
  }
}
