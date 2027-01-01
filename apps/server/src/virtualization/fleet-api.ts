import type { AuthPrincipal } from "../sso/oidc.js";
import { vmAccess } from "../sso/rbac.js";
import type { FleetRequest } from "./fleet-contract.js";
import { fleetOperator, prepareFleet } from "./fleet-operator.js";
import { inspectWorker } from "./fleet-steps.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, sanitizeParityError, type ParityMcpModule, type ParityRestHandler, type ParityServerContext } from "./parity-context.js";

const PROPOSE = "opensphere_propose_fleet_mission";
const argv = { type: "array", minItems: 1, maxItems: 64, items: { type: "string", maxLength: 2048, pattern: "^[^\\u0000]*$" } };
const requestSchema = {
  type: "object", additionalProperties: false, required: ["action", "vm_ids"],
  properties: {
    action: { type: "string", enum: ["inspect", "start", "shutdown", "snapshot", "restore", "guest"] },
    vm_ids: { type: "array", items: SAFE_ID_PROP, minItems: 1, maxItems: 64, uniqueItems: true },
    concurrency: { type: "integer", minimum: 1, maximum: 4, description: "Default 2. Use 1 for rolling changes." },
    snapshot_name: { type: "string", minLength: 1, maxLength: 80, pattern: "^[^\\u0000-\\u001f]+$", description: "Required for snapshot and restore. Exact name on each VM." },
    command: { ...argv, description: "Guest only. One executable and arguments, no secrets. Shared by every target unless using assignments instead." },
    assignments: { type: "array", minItems: 1, maxItems: 64, items: { type: "object", additionalProperties: false, required: ["vm_id", "command"], properties: { vm_id: SAFE_ID_PROP, command: argv } } },
    verify_command: { ...argv, description: "Guest only. Run after successful work; exit 0 verifies." },
    checkpoint: { type: "boolean", description: "Guest only. Snapshot each target before running its command." },
  },
};

function visibleStatus(ctx: ParityServerContext, principal: AuthPrincipal) {
  const admin = principal.role === "Administrator";
  const status = fleetOperator(ctx).status(admin);
  if (admin) return status;
  const check = vmAccess(ctx, principal);
  const readable = new Map<string, boolean>();
  function canRead(id: string) {
    if (!readable.has(id)) readable.set(id, check(id));
    return readable.get(id)!;
  }
  status.held_vm_ids = status.held_vm_ids.filter(canRead);
  status.missions = status.missions.filter(m => m.request.vm_ids.every(canRead));
  return status;
}

class ScopeDenied extends Error {}

function parseRequest(ctx: ParityServerContext, input: Record<string, unknown>, principal: AuthPrincipal): FleetRequest {
  const { dry_run: _, ...fields } = input;
  const request = fields as unknown as FleetRequest;
  const { action, vm_ids, snapshot_name, command, assignments, verify_command, checkpoint } = request;
  const ids = new Set(vm_ids);
  if (!ids.size || ids.size > 64 || ids.size !== vm_ids.length) throw new Error("Choose 1–64 distinct VMs.");
  if ((action === "snapshot" || action === "restore") !== (snapshot_name !== undefined)) throw new Error("Specify snapshot_name only for snapshot or restore.");
  if (snapshot_name && snapshot_name !== snapshot_name.trim()) throw new Error("Remove surrounding spaces from snapshot_name.");
  if (action === "guest") {
    if (principal.role !== "Administrator") throw new Error("Guest missions require Administrator.");
    if (Boolean(command) === Boolean(assignments)) throw new Error("Supply either command or per-VM assignments.");
    if (assignments && (assignments.length !== ids.size || assignments.some(a => !ids.delete(a.vm_id)))) throw new Error("Assign a command to every target exactly once.");
    for (const args of [command, verify_command, ...(assignments ?? []).map(a => a.command)]) {
      if (args && (!args[0]?.trim() || args.length > 64)) throw new Error("Expected an executable and at most 63 arguments.");
    }
    if (Buffer.byteLength(JSON.stringify(request)) > 32768) throw new Error("Guest mission exceeds 32 KiB.");
  } else if (command || assignments || verify_command || checkpoint !== undefined) throw new Error("Guest options require action guest.");
  const canAccess = vmAccess(ctx, principal);
  const permission = action === "snapshot" || action === "restore" ? "vm.snapshot" : "vm.power";
  if (vm_ids.some(id => !canAccess(id) || (action !== "inspect" && action !== "guest" && !canAccess(id, permission)))) {
    throw new ScopeDenied("A target is unavailable or outside your permissions.");
  }
  request.concurrency ??= 2;
  return request;
}

function health(ctx: ParityServerContext, args: Record<string, unknown>, principal: AuthPrincipal) {
  const limit = Number(args.limit ?? 25);
  const canRead = vmAccess(ctx, principal);
  const rows = ctx.db.prepare("SELECT id, name FROM vms WHERE id > ? ORDER BY id").iterate(String(args.cursor ?? ""));
  const items = [];
  for (const row of rows) {
    const vm_id = String(row.id);
    if (!canRead(vm_id)) continue;
    if (items.length === limit) return { items, next_cursor: items[limit - 1].vm_id };
    try {
      items.push({ vm_id, name: row.name, report: inspectWorker(ctx, vm_id) });
    } catch (err) {
      items.push({ vm_id, name: row.name, error: sanitizeParityError(err) });
    }
  }
  return { items, next_cursor: null };
}

export const fleetMcpModule: ParityMcpModule = {
  tools: [
    {
      name: "opensphere_fleet_health", title: "Check VM fleet health", minRole: "ReadOnly", tags: ["fleet"], mutating: false,
      description: "Page through the health and recommendations of all VMs, based on inventory data; it does not look inside guests. Follow next_cursor until it is null. Read-only.",
      inputSchema: { type: "object", additionalProperties: false, properties: { cursor: { type: "string", maxLength: 256 }, limit: { type: "integer", minimum: 1, maximum: 64 } } },
    },
    {
      name: "opensphere_fleet_status", title: "Read Mission Control", minRole: "Operator", tags: ["fleet"], mutating: false,
      description: "List recent fleet missions, their holds and whether the fleet is paused. Give mission_id for the progress and evidence of each VM in one mission. Read-only.",
      inputSchema: { type: "object", additionalProperties: false, properties: { mission_id: SAFE_ID_PROP } },
    },
    {
      name: PROPOSE, title: "Propose a VM fleet mission", minRole: "Operator", tags: ["fleet"], mutating: true,
      description: "Queue a proposal only. An administrator must review and approve in Mission Control. Guest commands require Administrator; use assignments for distinct jobs per VM. Never include secrets. Guest failure stops queued work.",
      inputSchema: { ...requestSchema, properties: { ...requestSchema.properties, dry_run: DRY_RUN_PROP } },
    },
  ],
  planDryRun(name, args, ctx, principal) {
    if (name !== PROPOSE) return;
    try {
      const request = parseRequest(ctx, args, principal);
      const { workers } = prepareFleet(ctx, request);
      return { valid: true, errors: [], warnings: ["Requires review in Mission Control."], plan: { request, workers } };
    } catch (err) {
      return { valid: false, errors: [sanitizeParityError(err)], warnings: [], plan: {} };
    }
  },
  execute(name, args, ctx, principal) {
    if (name === "opensphere_fleet_health") return health(ctx, args, principal);
    if (name === PROPOSE) return fleetOperator(ctx).propose(parseRequest(ctx, args, principal), `agent:${principal.username}`);
    if (name !== "opensphere_fleet_status") return;
    const { missions, ...controls } = visibleStatus(ctx, principal);
    if (args.mission_id) {
      const m = missions.find(m => m.id === args.mission_id);
      if (!m) throw new Error("Unknown mission");
      return { ...controls, id: m.id, action: m.request.action, state: m.state, items: m.workers };
    }
    return { ...controls, items: missions.map(m => ({ id: m.id, state: m.state, action: m.request.action, actor: m.actor, workers: m.workers.map(w => ({ vm_id: w.vm_id, state: w.state })) })) };
  },
};

const root = "/api/v1/fleet-operator";
/** Actions that let work run. Stopping work (pause, hold, cancel) never asks for a password. */
const CONFIRMED_ACTIONS: ReadonlySet<unknown> = new Set(["approve", "resume", "release", "resolve"]);
export const fleetRestHandler: ParityRestHandler = async (ctx, http) => {
  const control = http.pathname === `${root}/control` && http.method === "POST";
  const propose = http.pathname === `${root}/propose` && http.method === "POST";
  if (!control && !propose && !(http.pathname === root && http.method === "GET")) return false;
  const p = http.requireAuth(control ? "Administrator" : "Operator");
  if (!p) return true;
  if (control && (p.auth_method !== "jwt" || p.audience !== "opensphere-web" || p.sub.startsWith("client:"))) {
    http.sendProblem(403, "Review required", "Use an administrator web session to control missions.");
    return true;
  }
  try {
    const body = control || propose ? await http.readJsonBody() : {};
    if (propose) {
      const { validateArgs } = await import("../mcp/mcp-server.js");
      const problems = validateArgs(requestSchema, body);
      if (problems.length) throw new Error(problems[0]);
      if (body.action === "guest" && p.role !== "Administrator") {
        http.sendProblem(403, "Forbidden", "Guest missions require Administrator.");
        return true;
      }
      http.sendJson(201, fleetOperator(ctx).propose(parseRequest(ctx, body, p), p.username));
    } else {
      if (control) {
        // Reading the request can yield while the session is revoked or the user is demoted.
        const reviewer = http.requireAuth("Administrator");
        if (!reviewer) return true;
        const { confirm_password, confirm_totp_code, ...request } = body;
        if (CONFIRMED_ACTIONS.has(request.action)) {
          const refused = ctx.sso.confirmIdentity(reviewer.sub, { confirm_password, confirm_totp_code }, http.clientIp);
          if (refused) {
            http.sendProblem(refused.code === "too_many_attempts" ? 429 : 403, "Confirm your identity", refused.detail, refused.code);
            return true;
          }
        }
        fleetOperator(ctx).control(request, reviewer.username);
      }
      http.sendJson(200, visibleStatus(ctx, p));
    }
  } catch (err) {
    http.sendProblem(err instanceof ScopeDenied ? 403 : 400, "Mission request rejected", sanitizeParityError(err));
  }
  return true;
};
