import crypto from "node:crypto";
import type { AuthPrincipal } from "../sso/oidc.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import type { VmNicDetail } from "../drivers/vcenter/types.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  sanitizeParityError,
  type DryRunEnvelope,
  type JsonSchema,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";
import { inspectVmHardwareService, updateVmNicService } from "./vcenter-vm-hardware.js";

export const ISOLATION_PRIORITY = 10;
const MANAGEMENT_ALLOW_PRIORITY = 9;

const INFRASTRUCTURE_VM_NAMES: ReadonlySet<string> = new Set([
  "vcenter",
  "logs-primary",
  "logs-search",
  "logs-network",
  "logs-endpoints",
  "lab-builder",
  "lab-bastion",
  "demo-gateway",
  "demo-portal",
  "lab-dc01",
  "demo-server",
]);
const DOMAIN_CONTROLLER_NAME_RE = /(^|[-_.])dc\d{0,3}($|[-_.])/i;
const PROTECTED_NOTE_RE = /\bprotected\b/i;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IPV4_CIDR_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(?:3[0-2]|[12]?\d))?$/;

export interface ManagementController {
  cidr: string;
  port: number;
}

export interface IsolateVmInput {
  reason?: string;
  emergency_override?: boolean;
  management_controller?: ManagementController;
  dry_run?: boolean;
}

export interface NicPreState {
  nic_id: string;
  connected: boolean;
  start_connected: boolean;
}

export interface QuarantineRuleSpec {
  name: string;
  priority: number;
  direction: "INGRESS" | "EGRESS";
  action: "ALLOW" | "DENY";
  protocol: "TCP" | "ANY";
  src_cidr: string;
  dst_cidr: string;
  port_range: string;
}

export type NicMode = "disconnect" | "dfw_only";

export interface ProtectedCheck {
  allowed: boolean;
  protected: boolean;
  vetoes: string[];
  override_used: boolean;
}

export interface IsolationPlan {
  vm_id: string;
  vm_name: string;
  protected_check: ProtectedCheck;
  nic_mode: NicMode;
  nics_to_disconnect: NicPreState[];
  dfw_quarantine_rules: QuarantineRuleSpec[];
  reversible_state: { pre_nic_states: NicPreState[]; restored_on_release: boolean };
  warnings: string[];
  errors: string[];
  plan_sha256: string;
}

export interface IsolationRecord {
  id: number;
  vm_id: string;
  status: "isolated" | "released" | "failed";
  reason: string;
  actor: string;
  nic_mode: NicMode;
  pre_nic_states: NicPreState[];
  dfw_rule_ids: string[];
  isolated_at: string;
  released_at: string | null;
  plan_sha256: string;
}

interface RecordRow {
  id: number;
  vm_id: string;
  status: IsolationRecord["status"];
  reason: string;
  actor: string;
  nic_mode: NicMode;
  pre_nic_states_json: string;
  dfw_rule_ids_json: string;
  isolated_at: string;
  released_at: string | null;
  plan_sha256: string;
}
function toRecordRow(raw: unknown): RecordRow {
  if (typeof raw !== "object" || raw === null) {
    throw new Error("Invalid VM isolation record");
  }
  const obj: Record<string, unknown> = Object.fromEntries(Object.entries(raw));
  const {
    id,
    vm_id,
    status,
    reason,
    actor,
    nic_mode,
    pre_nic_states_json,
    dfw_rule_ids_json,
    isolated_at,
    released_at,
    plan_sha256,
  } = obj;
  if (
    typeof id !== "number" ||
    typeof vm_id !== "string" ||
    (status !== "isolated" && status !== "released" && status !== "failed") ||
    typeof reason !== "string" ||
    typeof actor !== "string" ||
    (nic_mode !== "disconnect" && nic_mode !== "dfw_only") ||
    typeof pre_nic_states_json !== "string" ||
    typeof dfw_rule_ids_json !== "string" ||
    typeof isolated_at !== "string" ||
    (released_at !== null && typeof released_at !== "string") ||
    typeof plan_sha256 !== "string"
  ) {
    throw new Error("Invalid VM isolation record");
  }
  return {
    id,
    vm_id,
    status,
    reason,
    actor,
    nic_mode,
    pre_nic_states_json,
    dfw_rule_ids_json,
    isolated_at,
    released_at,
    plan_sha256,
  };
}


function isolationError(code: string, message: string): Error {
  return Object.assign(new Error(`${code}: ${message}`), { code });
}

function parseRecord(row: RecordRow): IsolationRecord {
  return {
    id: Number(row.id),
    vm_id: row.vm_id,
    status: row.status,
    reason: row.reason,
    actor: row.actor,
    nic_mode: row.nic_mode,
    pre_nic_states: JSON.parse(row.pre_nic_states_json) as NicPreState[],
    dfw_rule_ids: JSON.parse(row.dfw_rule_ids_json) as string[],
    isolated_at: row.isolated_at,
    released_at: row.released_at,
    plan_sha256: row.plan_sha256,
  };
}

function latestRecord(ctx: ParityServerContext, vmId: string): IsolationRecord | null {
  const row = ctx.db
    .prepare("SELECT * FROM vm_isolation_records WHERE vm_id = ? ORDER BY id DESC LIMIT 1")
    .get(vmId);
  return row ? parseRecord(toRecordRow(row)) : null;
}

function protectedEnvNames(): Set<string> {
  return new Set(
    (process.env.OPENSPHERE_PROTECTED_VMS ?? "")
      .split(",")
      .map((n) => n.trim().toLowerCase())
      .filter(Boolean),
  );
}

export function evaluateIsolationVeto(
  vm: Record<string, unknown>,
  input: Pick<IsolateVmInput, "emergency_override" | "reason">,
): ProtectedCheck {
  const name = String(vm.name ?? "");
  const lower = name.toLowerCase();
  const vetoes: string[] = [];
  if (protectedEnvNames().has(lower)) vetoes.push(`${name} is listed in OPENSPHERE_PROTECTED_VMS`);
  if (PROTECTED_NOTE_RE.test(String(vm.notes ?? ""))) vetoes.push(`${name} is flagged Protected in its notes`);
  if (INFRASTRUCTURE_VM_NAMES.has(lower) || lower.startsWith("vcsa") || lower.startsWith("vcenter")) {
    vetoes.push(`${name} is control-plane, collector or domain-controller infrastructure`);
  } else if (DOMAIN_CONTROLLER_NAME_RE.test(lower)) {
    vetoes.push(`${name} looks like a domain controller`);
  }
  const protectedVm = vetoes.length > 0;
  const overrideOk = input.emergency_override === true && String(input.reason ?? "").trim().length > 0;
  return {
    allowed: !protectedVm || overrideOk,
    protected: protectedVm,
    vetoes,
    override_used: protectedVm && overrideOk,
  };
}

function ensureVmIp(vm: Record<string, unknown>): string | null {
  const ip = typeof vm.ip_address === "string" ? vm.ip_address.trim() : "";
  return IPV4_RE.test(ip) ? ip : null;
}

function validateManagement(input: ManagementController | undefined): string[] {
  if (!input) return [];
  const errors: string[] = [];
  if (!IPV4_CIDR_RE.test(String(input.cidr ?? ""))) errors.push("management_controller.cidr must be an IPv4 address or CIDR");
  if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
    errors.push("management_controller.port must be an integer from 1 to 65535");
  }
  return errors;
}

function buildRuleSpecs(
  vmName: string,
  mac: string,
  ip: string,
  management: ManagementController | undefined,
): QuarantineRuleSpec[] {
  const tag = `quarantine:${vmName}:${mac}`;
  const specs: QuarantineRuleSpec[] = [];
  if (management) {
    const mgmtCidr = management.cidr.includes("/") ? management.cidr : `${management.cidr}/32`;
    specs.push(
      {
        name: `${tag}:mgmt-in`,
        priority: MANAGEMENT_ALLOW_PRIORITY,
        direction: "INGRESS",
        action: "ALLOW",
        protocol: "TCP",
        src_cidr: mgmtCidr,
        dst_cidr: `${ip}/32`,
        port_range: String(management.port),
      },
      {
        name: `${tag}:mgmt-out`,
        priority: MANAGEMENT_ALLOW_PRIORITY,
        direction: "EGRESS",
        action: "ALLOW",
        protocol: "TCP",
        src_cidr: `${ip}/32`,
        dst_cidr: mgmtCidr,
        port_range: "*",
      },
    );
  }
  specs.push(
    {
      name: `${tag}:deny-in`,
      priority: ISOLATION_PRIORITY,
      direction: "INGRESS",
      action: "DENY",
      protocol: "ANY",
      src_cidr: "0.0.0.0/0",
      dst_cidr: `${ip}/32`,
      port_range: "*",
    },
    {
      name: `${tag}:deny-out`,
      priority: ISOLATION_PRIORITY,
      direction: "EGRESS",
      action: "DENY",
      protocol: "ANY",
      src_cidr: `${ip}/32`,
      dst_cidr: "0.0.0.0/0",
      port_range: "*",
    },
  );
  return specs;
}

function nicDisconnectSupported(driver: string): boolean {
  return driver === "simulator" || driver === "esxi-bridge";
}

export async function planIsolation(
  ctx: ParityServerContext,
  vmId: string,
  input: IsolateVmInput,
): Promise<IsolationPlan> {
  const { vm, host } = ctx.getVmAndHost(vmId);
  const vmName = String(vm.name);
  const errors: string[] = [];
  const warnings: string[] = [];
  const check = evaluateIsolationVeto(vm, input);
  if (!check.allowed) {
    errors.push(
      `ERR_PROTECTED_VM: ${check.vetoes.join("; ")}; isolation refused (emergency_override=true with a non-empty reason is required)`,
    );
  } else if (check.override_used) {
    warnings.push(`Safety Graph veto overridden for ${vmName}: ${check.vetoes.join("; ")}`);
  }
  if (!String(input.reason ?? "").trim()) errors.push("reason is required");
  errors.push(...validateManagement(input.management_controller));

  const nicMode: NicMode =
    nicDisconnectSupported(host.driver) && !input.management_controller ? "disconnect" : "dfw_only";
  if (input.management_controller && nicDisconnectSupported(host.driver)) {
    warnings.push("management_controller set: NICs stay connected so the preserved management port remains reachable; isolation is enforced by DFW only.");
  } else if (!nicDisconnectSupported(host.driver)) {
    warnings.push(`NIC disconnect is not supported on ${host.driver} hosts; isolation is enforced by DFW only.`);
  }

  let preStates: NicPreState[] = [];
  let mac = String(vm.mac_address ?? "");
  if (nicDisconnectSupported(host.driver)) {
    const hw = await inspectVmHardwareService(ctx, vmId);
    preStates = hw.nics.map((n: VmNicDetail) => ({
      nic_id: n.nic_id,
      connected: n.connected,
      start_connected: n.start_connected,
    }));
    if (hw.nics[0]?.mac_address) mac = hw.nics[0].mac_address;
  }

  const ip = ensureVmIp(vm);
  let rules: QuarantineRuleSpec[] = [];
  if (ip) {
    rules = buildRuleSpecs(vmName, mac, ip, input.management_controller);
  } else if (nicMode === "dfw_only") {
    errors.push(`${vmName} has no IPv4 address; DFW-only isolation cannot be scoped`);
  } else {
    warnings.push(`${vmName} has no known IPv4 address; isolation relies on NIC disconnect only.`);
  }

  const nicsToDisconnect = nicMode === "disconnect" ? preStates : [];
  const body = {
    vm_id: vmId,
    nic_mode: nicMode,
    nics: nicsToDisconnect,
    rules,
  };
  return {
    vm_id: vmId,
    vm_name: vmName,
    protected_check: check,
    nic_mode: nicMode,
    nics_to_disconnect: nicsToDisconnect,
    dfw_quarantine_rules: rules,
    reversible_state: { pre_nic_states: preStates, restored_on_release: true },
    warnings,
    errors,
    plan_sha256: crypto.createHash("sha256").update(JSON.stringify(body)).digest("hex"),
  };
}

async function pushDfw(ctx: ParityServerContext, hostId: string, actor: string): Promise<Record<string, unknown> | null> {
  const hs = ctx.hostServices;
  if (!hs) return null;
  const row = ctx.db.prepare("SELECT cluster_id FROM hosts WHERE id = ?").get(hostId) as { cluster_id?: string } | undefined;
  const clusterId = row?.cluster_id;
  if (!clusterId || hs.hostdHosts(clusterId).length === 0) return null;
  const res = await hs.applyDfw(clusterId, { family: "bridge" }, actor);
  return { cluster_id: clusterId, ok: (res as { ok?: boolean }).ok ?? true };
}

async function setNics(
  ctx: ParityServerContext,
  vmId: string,
  states: NicPreState[],
  actor: string,
  clientIp: string | undefined,
): Promise<void> {
  const results = await Promise.allSettled(states.map((s) => updateVmNicService(
    ctx,
    vmId,
    s.nic_id,
    { connected: s.connected, start_connected: s.start_connected },
    actor,
    clientIp,
    { bypassProtectedGuard: true },
  )));
  const failure = results.find((result) => result.status === "rejected");
  if (failure?.status === "rejected") throw failure.reason;
}

export async function isolateVm(
  ctx: ParityServerContext,
  vmId: string,
  input: IsolateVmInput,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const plan = await planIsolation(ctx, vmId, input);
  if (input.dry_run === true) {
    return { dry_run: true, valid: plan.errors.length === 0, ...plan };
  }
  if (!plan.protected_check.allowed) {
    ctx.sso.recordAudit(actor, "vm.isolate", vmId, "denied", { vm: plan.vm_name, vetoes: plan.protected_check.vetoes }, clientIp);
    throw isolationError("ERR_PROTECTED_VM", `${plan.protected_check.vetoes.join("; ")}; isolation refused`);
  }
  if (plan.errors.length > 0) throw new Error(plan.errors.join("; "));

  const existing = latestRecord(ctx, vmId);
  if (existing?.status === "isolated") {
    return { ok: true, vm_id: vmId, already_isolated: true, isolation: existing };
  }

  const { host } = ctx.getVmAndHost(vmId);
  const ruleIds: string[] = [];
  const disconnected: NicPreState[] = [];
  const reason = String(input.reason).trim();
  try {
    for (const spec of plan.dfw_quarantine_rules) {
      const rule = ctx.sdn.createFirewallRule(
        {
          priority: spec.priority,
          name: spec.name,
          direction: spec.direction,
          action: spec.action,
          protocol: spec.protocol,
          src_cidr: spec.src_cidr,
          dst_cidr: spec.dst_cidr,
          port_range: spec.port_range,
        },
        actor,
      ) as { id: string };
      ruleIds.push(rule.id);
    }
    const dfwPush = await pushDfw(ctx, host.id, actor);
    const disconnectResults = await Promise.allSettled(plan.nics_to_disconnect.map((nic) =>
      setNics(ctx, vmId, [{ nic_id: nic.nic_id, connected: false, start_connected: false }], actor, clientIp),
    ));
    disconnectResults.forEach((result, index) => {
      if (result.status === "fulfilled") disconnected.push(plan.nics_to_disconnect[index]);
    });
    const disconnectFailure = disconnectResults.find((result) => result.status === "rejected");
    if (disconnectFailure?.status === "rejected") throw disconnectFailure.reason;
    const now = new Date().toISOString();
    ctx.db
      .prepare(
        `INSERT INTO vm_isolation_records
         (vm_id, status, reason, actor, nic_mode, pre_nic_states_json, dfw_rule_ids_json, isolated_at, plan_sha256)
         VALUES (?, 'isolated', ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        vmId,
        reason,
        actor,
        plan.nic_mode,
        JSON.stringify(plan.reversible_state.pre_nic_states),
        JSON.stringify(ruleIds),
        now,
        plan.plan_sha256,
      );
    ctx.sso.recordAudit(
      actor,
      "vm.isolate",
      vmId,
      "success",
      {
        vm: plan.vm_name,
        reason,
        nic_mode: plan.nic_mode,
        nics_disconnected: disconnected.map((n) => n.nic_id),
        dfw_rule_ids: ruleIds,
        plan_sha256: plan.plan_sha256,
        override_used: plan.protected_check.override_used,
      },
      clientIp,
    );
    return {
      ok: true,
      vm_id: vmId,
      already_isolated: false,
      nic_mode: plan.nic_mode,
      nics_disconnected: disconnected.map((n) => n.nic_id),
      dfw_rule_ids: ruleIds,
      dfw_push: dfwPush,
      plan_sha256: plan.plan_sha256,
      isolation: latestRecord(ctx, vmId),
    };
  } catch (err) {
    await setNics(ctx, vmId, disconnected, actor, clientIp).catch(() => undefined);
    for (const id of ruleIds) ctx.sdn.deleteFirewallRule(id, actor);
    await pushDfw(ctx, host.id, actor).catch(() => undefined);
    ctx.sso.recordAudit(actor, "vm.isolate", vmId, "error", { vm: plan.vm_name, error: sanitizeParityError(err) }, clientIp);
    throw err;
  }
}

export async function releaseVm(
  ctx: ParityServerContext,
  vmId: string,
  input: { dry_run?: boolean; reason?: string },
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host } = ctx.getVmAndHost(vmId);
  const record = latestRecord(ctx, vmId);
  if (!record || record.status !== "isolated") {
    return {
      ok: true,
      vm_id: vmId,
      dry_run: input.dry_run === true,
      already_released: true,
      isolation: record,
    };
  }
  let currentNicIds: Set<string> | null = null;
  if (nicDisconnectSupported(host.driver)) {
    const hw = await inspectVmHardwareService(ctx, vmId);
    currentNicIds = new Set(hw.nics.map((n: VmNicDetail) => n.nic_id));
  }
  const restore = record.pre_nic_states.filter((s) => currentNicIds?.has(s.nic_id) ?? false);
  const restorable = record.nic_mode === "disconnect" ? restore : [];
  const plan = {
    vm_id: vmId,
    vm_name: String(vm.name),
    nics_to_restore: restorable,
    dfw_rule_ids_to_delete: record.dfw_rule_ids,
  };
  if (input.dry_run === true) {
    return { dry_run: true, valid: true, already_released: false, ...plan };
  }

  await setNics(ctx, vmId, restorable, actor, clientIp);
  for (const id of record.dfw_rule_ids) ctx.sdn.deleteFirewallRule(id, actor);
  const dfwPush = await pushDfw(ctx, host.id, actor);
  const releasedAt = new Date().toISOString();
  ctx.db
    .prepare("UPDATE vm_isolation_records SET status = 'released', released_at = ? WHERE id = ?")
    .run(releasedAt, record.id);
  ctx.sso.recordAudit(
    actor,
    "vm.release",
    vmId,
    "success",
    {
      vm: plan.vm_name,
      reason: input.reason ?? null,
      nics_restored: restorable.map((n) => n.nic_id),
      dfw_rule_ids_deleted: record.dfw_rule_ids,
    },
    clientIp,
  );
  return {
    ok: true,
    vm_id: vmId,
    already_released: false,
    nics_restored: restorable.map((n) => n.nic_id),
    dfw_rule_ids_deleted: record.dfw_rule_ids,
    dfw_push: dfwPush,
    isolation: latestRecord(ctx, vmId),
  };
}

export function vmIsolationStatus(ctx: ParityServerContext, vmId: string): Record<string, unknown> {
  const { vm } = ctx.getVmAndHost(vmId);
  const rows = ctx.db
    .prepare("SELECT * FROM vm_isolation_records WHERE vm_id = ? ORDER BY id DESC LIMIT 20")
    .all(vmId);
  const history = rows.map((row) => parseRecord(toRecordRow(row)));
  const current = history[0] ?? null;
  return {
    vm_id: vmId,
    vm_name: String(vm.name),
    isolated: current?.status === "isolated",
    current,
    history,
  };
}

const MANAGEMENT_SCHEMA: JsonSchema = {
  type: "object",
  required: ["cidr", "port"],
  properties: {
    cidr: { type: "string", minLength: 7, maxLength: 18, pattern: "^[0-9./]+$" },
    port: { type: "integer", minimum: 1, maximum: 65535 },
  },
  additionalProperties: false,
};

const REASON_PROP: JsonSchema = { type: "string", minLength: 1, maxLength: 512 };

const ISOLATION_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_isolate_vm",
    title: "Isolate VM (network quarantine)",
    description:
      "Quarantine a VM: snapshot every NIC's connected/start_connected state, install priority-10 inbound+outbound DENY DFW rules scoped to its IP, push DFW to hostd clusters, and disconnect its NICs. Refuses protected, control-plane, collector and domain-controller VMs unless emergency_override=true with a non-empty reason. Reversible with opensphere_release_vm; dry_run returns the exact plan.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vm", "isolation", "edr", "network"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "reason"],
      properties: {
        vm_id: SAFE_ID_PROP,
        reason: REASON_PROP,
        emergency_override: { type: "boolean" },
        management_controller: MANAGEMENT_SCHEMA,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_release_vm",
    title: "Release isolated VM",
    description:
      "Undo opensphere_isolate_vm: restore the exact saved NIC connected/start_connected state, delete the quarantine DFW rules, and mark the isolation record released. Idempotent.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vm", "isolation", "edr", "network"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        reason: REASON_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_vm_isolation_status",
    title: "VM isolation status",
    description: "Show whether a VM is isolated from the network, who isolated it and why, and the network state saved for its release. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["vm", "isolation", "edr", "read"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: { vm_id: SAFE_ID_PROP },
      additionalProperties: false,
    },
  },
];

function parseManagement(raw: unknown): ManagementController | undefined {
  if (raw === undefined || raw === null) return undefined;
  const obj = raw as Record<string, unknown>;
  if (typeof obj !== "object" || typeof obj.cidr !== "string" || typeof obj.port !== "number") {
    throw new Error("management_controller must be {cidr: string, port: integer}");
  }
  return { cidr: obj.cidr, port: obj.port };
}

function parseIsolateInput(args: Record<string, unknown>): IsolateVmInput {
  const management = parseManagement(args.management_controller);
  return {
    ...(typeof args.reason === "string" ? { reason: args.reason } : {}),
    ...(typeof args.emergency_override === "boolean" ? { emergency_override: args.emergency_override } : {}),
    ...(management ? { management_controller: management } : {}),
  };
}

export const vmIsolationMcpModule: ParityMcpModule = {
  tools: ISOLATION_TOOLS,

  planDryRun(toolName, args, ctx) {
    const vmId = String(args.vm_id ?? "");
    const failed = (err: unknown): DryRunEnvelope => ({ valid: false, errors: [sanitizeParityError(err)], warnings: [], plan: { vm_id: vmId } });
    if (toolName === "opensphere_isolate_vm") {
      return planIsolation(ctx, vmId, parseIsolateInput(args)).then(
        (plan): DryRunEnvelope => ({ valid: plan.errors.length === 0, errors: plan.errors, warnings: plan.warnings, plan: { ...plan } }),
        failed,
      );
    }
    if (toolName === "opensphere_release_vm") {
      return releaseVm(ctx, vmId, { dry_run: true }, "dry-run").then(
        (plan): DryRunEnvelope => ({ valid: true, errors: [], warnings: plan.already_released ? ["VM is not isolated; release is a no-op"] : [], plan }),
        failed,
      );
    }
    return undefined;
  },

  execute(toolName, args, ctx, principal: AuthPrincipal) {
    const actor = `agent:${principal.username}`;
    const vmId = String(args.vm_id);
    switch (toolName) {
      case "opensphere_isolate_vm":
        return isolateVm(ctx, vmId, parseIsolateInput(args), actor);
      case "opensphere_release_vm":
        return releaseVm(
          ctx,
          vmId,
          { ...(typeof args.reason === "string" ? { reason: args.reason } : {}) },
          actor,
        );
      case "opensphere_vm_isolation_status":
        return vmIsolationStatus(ctx, vmId);
      default:
        return undefined;
    }
  },
};

function sendIsolationError(
  sendProblem: (status: number, title: string, detail: string, code?: string) => void,
  err: unknown,
): void {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.startsWith("ERR_PROTECTED_VM:")) return sendProblem(403, "Protected VM", raw, "ERR_PROTECTED_VM");
  if (/^VM .* not found$|^Host .* not found$/i.test(raw)) return sendProblem(404, "Not found", raw, "ERR_NOT_FOUND");
  sendProblem(400, "Invalid request", sanitizeParityError(err));
}

export const vmIsolationRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/vms\/([^/]+)\/(isolate|release|isolation)$/.exec(http.pathname);
  if (!match) return false;
  const verb = match[2]!;
  const wantsPost = verb === "isolate" || verb === "release";
  if ((wantsPost && http.method !== "POST") || (!wantsPost && http.method !== "GET")) return false;
  const principal = http.requireAuth(wantsPost ? "Operator" : "ReadOnly");
  if (!principal) return true;
  try {
    const vmId = decodeURIComponent(match[1]!);
    if (verb === "isolation") {
      http.sendJson(200, vmIsolationStatus(ctx, vmId));
      return true;
    }
    const body = await http.readJsonBody();
    const dryRun = body.dry_run === true;
    if (verb === "isolate") {
      const res = await isolateVm(
        ctx,
        vmId,
        { ...parseIsolateInput(body), dry_run: dryRun },
        principal.username,
        http.clientIp,
      );
      http.replyIdem(200, res);
    } else {
      const res = await releaseVm(
        ctx,
        vmId,
        { dry_run: dryRun, ...(typeof body.reason === "string" ? { reason: body.reason } : {}) },
        principal.username,
        http.clientIp,
      );
      http.replyIdem(200, res);
    }
  } catch (err) {
    sendIsolationError(http.sendProblem, err);
  }
  return true;
};
