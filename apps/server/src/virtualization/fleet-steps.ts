import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { assertSafeIdentifier, isLiveDriversEnabled, libvirtDomainUuid, SnapshotIdentityError, type DriverExecutionResult, type RemoteVmSummary } from "../drivers/index.js";
import { parseGuestRef } from "../drivers/proxmox/client.js";
import { getVmSnapshotTree } from "../drivers/vcenter/snapshots.js";
import type { FleetRequest } from "./fleet-contract.js";
import { getGuestExec, planGuestExec, startGuestExec } from "./guest-exec.js";
import type { ParityServerContext } from "./parity-context.js";
import { createVmSnapshotTreeItem, revertVmSnapshotTreeItem } from "./vcenter-snapshots.js";

type Target = ReturnType<ParityServerContext["getVmAndHost"]>;
type Step = "Inspect inventory health" | "Start VM" | "Shut down guest gracefully" | "Create snapshot" | "Restore snapshot" | "Create checkpoint" | "Run guest command" | "Verify guest command";
interface Snapshot {
  id: string;
  external_id: string | null;
  power_state: string;
  vcpus: number;
  memory_mb: number;
  created_at: string;
  is_current: number;
}
interface WorkerPlan {
  target: Target;
  steps: Step[];
  fingerprint: string;
  restore?: Snapshot;
  command?: string[];
}

/** The step was refused before anything was sent to a driver, so it is safe to queue it again. */
export class NotSubmitted extends Error {}
/** The driver was called, but whether the change happened (or will still happen) is not known. */
export class OutcomeUnknown extends Error {}

/** Both calls throw NotSubmitted when the step may no longer run. `submit` is the last thing before a driver call. */
interface StepGate {
  check(): void;
  submit(): void;
}

const LOST_ANSWER = /time[d\s-]*out|timeout|still running|abort|interrupted|fetch failed|hang up|ECONNRESET|EPIPE|broken pipe|terminated|other side closed|connection (?:was )?(?:closed|reset|lost)/i;

/** A refusal from the driver is a failure; a lost or late answer is not, because the remote operation may still finish. */
function dispatchError(err: unknown, what: string): Error {
  return LOST_ANSWER.test(err instanceof Error ? err.message : String(err))
    ? new OutcomeUnknown(`No final answer from the driver for ${what}; it may still take effect.`)
    : new Error(`Driver did not confirm ${what}; check VM state before retrying.`);
}

/** The driver already reported success, so failing to read the result back leaves the outcome unknown, not failed. */
async function readBack<T>(read: Promise<T>, what: string): Promise<T> {
  try {
    return await read;
  } catch {
    throw new OutcomeUnknown(`The driver reported ${what}, but the live state could not be read back.`);
  }
}

function inventoryTarget(ctx: ParityServerContext, vmId: string): Target {
  try {
    return ctx.getVmAndHost(vmId);
  } catch {
    throw new Error("VM or its host is unavailable in inventory.");
  }
}

export function reservationKey(ctx: ParityServerContext, vmId: string): string {
  let target: Target;
  try {
    target = inventoryTarget(ctx, vmId);
  } catch {
    return vmId;
  }
  if (target.host.driver !== "proxmox") return vmId;
  const guest = parseGuestRef(target.spec.external_id);
  return guest ? JSON.stringify(["proxmox", guest.type, guest.vmid, target.spec.name]) : vmId;
}

function snapshotRows(ctx: ParityServerContext, vmId: string, name: string): Snapshot[] {
  return ctx.db.prepare(`SELECT id, external_id, power_state, vcpus, memory_mb, created_at, is_current
    FROM snapshots WHERE vm_id = ? AND name = ? COLLATE BINARY LIMIT 2`).all(vmId, name) as unknown as Snapshot[];
}

function snapshotName(target: Target, name: string | undefined): string {
  if (!name || name !== name.trim() || name.length > 128 || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(name)) {
    throw new Error("Snapshot name must be 1–128 printable characters without surrounding whitespace.");
  }
  switch (target.host.driver) {
    case "proxmox":
      // `current` is a synthetic snapshot in the PVE snapshot API.
      if (name.toLowerCase() === "current" || !/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(name)) {
        throw new Error("Use a valid Proxmox snapshot name (up to 40 letters, digits, hyphens or underscores, starting with a letter; not 'current').");
      }
      break;
    case "hostd":
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) throw new Error("Snapshot name is unsupported by hostd.");
      break;
    case "kvm-ssh":
      try {
        assertSafeIdentifier(name, "snapshot name");
      } catch {
        throw new Error("Snapshot name is unsupported by libvirt.");
      }
      break;
    case "hyperv":
      // Existing Hyper-V snapshot calls are name-addressed and expose no remote duplicate check.
      throw new Error("Exact, unambiguous snapshot operations are unsupported by the Hyper-V driver.");
  }
  return name;
}

function guestArgs(vmId: string, argv: string[]): Record<string, unknown> {
  return { vm_id: vmId, argv, max_output_bytes: 1024 };
}

function assertGuestPlan(ctx: ParityServerContext, vmId: string, argv: string[], label: string): void {
  const planned = planGuestExec(ctx, guestArgs(vmId, argv));
  if (planned.plan.agent === "vmware-tools") throw new Error("Fleet guest execution does not accept VMware Tools guest credentials.");
  if (!planned.valid) throw new Error(`${label} is not valid or credentialless guest execution is unsupported by the driver.`);
}

function buildPlan(ctx: ParityServerContext, request: FleetRequest, vmId: string): WorkerPlan {
  if (!request.vm_ids.includes(vmId)) throw new Error("VM is not a target of this fleet request.");
  const target = inventoryTarget(ctx, vmId);
  const { vm, host, spec } = target;
  const steps: Step[] = [];
  let restore: Snapshot | undefined;
  let command: string[] | undefined;
  let binding: { id: string; api_url: string } | undefined;
  if (request.action !== "inspect") {
    if (ctx.fleet.vmGuardReason(vmId, "power")) throw new Error("Protected VM: fleet mutation refused.");
    if (ctx.fleet.externalOwnerOf({ name: spec.name, external_id: spec.external_id, managed_by: typeof vm.managed_by === "string" ? vm.managed_by : null })) {
      throw new Error("Externally managed VM: fleet mutation refused.");
    }
    if (Number(vm.is_template) === 1) throw new Error("Fleet mutations on VM templates are unsupported.");
    if (host.driver !== "simulator" && !isLiveDriversEnabled()) throw new Error("Live driver execution is disabled.");
    if (host.driver === "proxmox") {
      binding = ctx.db.prepare("SELECT id, api_url FROM proxmox_endpoints WHERE host_id = ?").get(host.id) as typeof binding;
      if (!binding || !parseGuestRef(spec.external_id)) throw new Error("An enrolled Proxmox endpoint and synchronized VM identity are required.");
    } else if (host.driver === "kvm-ssh") {
      if (!libvirtDomainUuid(spec.external_id)) throw new Error("Synchronize the libvirt VM inventory to obtain its domain UUID.");
    } else if (host.driver === "hyperv") {
      try {
        if (assertSafeIdentifier(spec.name, "VM name") !== spec.name) throw new Error();
      } catch {
        throw new Error("VM name is unsupported by its driver.");
      }
    }
    if (spec.power_state !== "poweredOn" && spec.power_state !== "poweredOff" && spec.power_state !== "suspended") {
      throw new Error("VM is not in a stable inventory power state.");
    }
  }

  switch (request.action) {
    case "inspect":
      steps.push("Inspect inventory health");
      break;
    case "start":
      if (spec.power_state === "suspended") throw new Error("A suspended VM must be resumed, not started.");
      steps.push("Start VM");
      break;
    case "shutdown":
      if (spec.power_state === "suspended") throw new Error("A suspended VM must be resumed before graceful shutdown.");
      if (host.driver !== "simulator" && !ctx.drivers.get(host.driver).guestPower) {
        throw new Error("Graceful guest shutdown is unsupported by the driver.");
      }
      steps.push("Shut down guest gracefully");
      break;
    case "snapshot": {
      const name = snapshotName(target, request.snapshot_name);
      if (snapshotRows(ctx, vmId, name).length) throw new Error("A snapshot with the exact name already exists.");
      steps.push("Create snapshot");
      break;
    }
    case "restore": {
      const name = snapshotName(target, request.snapshot_name);
      const rows = snapshotRows(ctx, vmId, name);
      if (rows.length !== 1) throw new Error(rows.length ? "Snapshot name is ambiguous in inventory." : "Snapshot not found by exact name in inventory.");
      restore = rows[0]!;
      if (host.driver !== "simulator" && !restore.external_id) throw new SnapshotIdentityError();
      if (!["poweredOn", "poweredOff", "suspended"].includes(restore.power_state)) throw new Error("Snapshot power state is unsupported.");
      steps.push("Restore snapshot");
      break;
    }
    case "guest":
      if (spec.power_state !== "poweredOn") throw new Error("VM must be powered on for guest execution.");
      command = request.assignments ? request.assignments.find((entry) => entry.vm_id === vmId)?.command : request.command;
      if (!command) throw new Error("A guest command is required for the target VM.");
      assertGuestPlan(ctx, vmId, command, "Guest command");
      if (request.verify_command) assertGuestPlan(ctx, vmId, request.verify_command, "Guest verification command");
      if (request.checkpoint) {
        snapshotName(target, "fleet-checkpoint");
        steps.push("Create checkpoint");
      }
      steps.push("Run guest command");
      if (request.verify_command) steps.push("Verify guest command");
      break;
    default:
      throw new Error("Unsupported fleet action.");
  }

  // Do not bind current snapshot state: a guest worker may create its own checkpoint.
  const fingerprint = createHash("sha256").update(JSON.stringify([
    host.id, host.driver, host.address, binding?.id, binding?.api_url,
    spec.id, spec.external_id, spec.name, spec.power_state,
    restore && [request.snapshot_name, restore.id, restore.external_id, restore.power_state, restore.vcpus, restore.memory_mb, restore.created_at],
  ])).digest("hex");
  return { target, steps, fingerprint, restore, command };
}

export function planWorker(ctx: ParityServerContext, request: FleetRequest, vmId: string): { steps: string[]; fingerprint: string } {
  const { steps, fingerprint } = buildPlan(ctx, request, vmId);
  return { steps, fingerprint };
}

function observedLabel(value: unknown, known: readonly string[]): string {
  return typeof value === "string" && known.includes(value) ? value : "unknown";
}

function usage(value: unknown): string {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100 ? `${value.toFixed(1)}%` : "unavailable";
}

export function inspectWorker(ctx: ParityServerContext, vmId: string): string {
  const { host, vm, spec } = inventoryTarget(ctx, vmId);
  const simulated = host.driver === "simulator";
  const hostRow = ctx.db.prepare("SELECT status, maintenance_mode FROM hosts WHERE id = ?").get(host.id);
  const { count } = ctx.db.prepare(`SELECT count(*) AS count FROM alert_instances AS a JOIN alert_rules AS r ON r.id = a.rule_id
    WHERE r.enabled = 1 AND a.state IN ('firing', 'acknowledged', 'silenced')
      AND ((r.entity_type = 'vm' AND a.entity_id = ?) OR (r.entity_type = 'host' AND a.entity_id = ?))`).get(vmId, host.id) as { count: number };
  const power = observedLabel(spec.power_state, ["poweredOn", "poweredOff", "suspended", "migrating", "incoming"]);
  const status = observedLabel(hostRow?.status, ["connected", "disconnected", "notResponding", "maintenance", "degraded", "healthy", "online", "offline", "unreachable", "error"]);
  const maintenance = Number(hostRow?.maintenance_mode) === 1;
  const tools = observedLabel(vm.tools_status, ["toolsOk", "toolsOld", "toolsNotInstalled", "toolsNotRunning", "guestToolsRunning", "guestToolsNotRunning", "guestToolsExecutingScripts"]);
  const reportsTools = simulated || host.driver === "esxi-bridge";
  const consolidation = Number(vm.consolidation_needed) === 1;
  // Cached live stats are host-level provenance, not proof this VM had a sample.
  const cpu = simulated ? usage(vm.cpu_usage_pct) : "unavailable";
  const memory = simulated ? usage(vm.memory_usage_pct) : "unavailable";
  const next: string[] = [];
  if (count) next.push("review open alarms");
  if (maintenance || !["connected", "healthy", "online"].includes(status)) next.push("check host availability");
  if (consolidation) next.push("review snapshot consolidation");
  // Only vCenter reports tools status; elsewhere the field says nothing about the QEMU guest agent.
  if (power === "poweredOn" && reportsTools && !["toolsOk", "guestToolsRunning"].includes(tools)) next.push("check guest tools");
  if (!simulated) next.push("check live telemetry");
  return `${simulated ? "Simulator (simulated)" : host.driver} inventory: VM ${power}; host ${status}${maintenance ? " (maintenance)" : ""}; tools ${reportsTools ? tools : "not reported by this driver"}; consolidation ${consolidation ? "required" : "not flagged"}; ${count} open inventory alarm(s). CPU ${cpu}; memory ${memory}${simulated ? " (simulated)" : " (not measured by this inspection)"}. Recommendation: ${next.length ? next.join(", ") : "no change indicated by inventory"}.`;
}

async function livePower(ctx: ParityServerContext, { host, spec }: Target): Promise<Exclude<RemoteVmSummary["power_state"], "unknown">> {
  const driver = ctx.drivers.get(host.driver);
  let rows: RemoteVmSummary[];
  try {
    rows = await driver.listHostVms(host);
  } catch {
    throw new Error("Unable to read live VM inventory from the driver.");
  }
  const uuid = host.driver === "kvm-ssh" ? libvirtDomainUuid(spec.external_id) : undefined;
  const matches = rows.filter((row) => host.driver === "kvm-ssh" ? uuid && libvirtDomainUuid(row.external_id) === uuid
    : host.driver === "hyperv" && !spec.external_id ? row.name === spec.name
    : row.external_id === (spec.external_id ?? spec.id));
  const vm = matches[0];
  if (matches.length !== 1 || !vm || vm.is_template || vm.name !== spec.name) {
    throw new Error("Unable to confirm a unique live VM identity.");
  }
  let power = vm.power_state;
  if (driver.livePower) {
    try {
      power = await driver.livePower(host, spec);
    } catch {
      throw new Error("Unable to read live VM power from the driver.");
    }
  }
  if (power !== "poweredOn" && power !== "poweredOff" && power !== "suspended") {
    throw new Error("Live VM power state is unknown or transitional.");
  }
  return power;
}

function assertDriverReceipt(receipt: unknown, target: Target): DriverExecutionResult {
  const result = receipt as DriverExecutionResult | undefined;
  if (!result?.ok || result.driver !== target.host.driver || !result.live_executed || result.dry_run) {
    throw new Error("Driver did not confirm execution; dry runs do not count as success.");
  }
  return result;
}

/** A guest stops its own services first, so a shutdown gets minutes where a power-on gets seconds. */
const START_CONFIRM_MS = 10_000;
const SHUTDOWN_CONFIRM_MS = 180_000;

async function executePower(ctx: ParityServerContext, target: Target, start: boolean, actor: string, submit: () => void): Promise<string> {
  const { host, spec } = target;
  const desired = start ? "poweredOn" : "poweredOff";
  const action = start ? "on" : "shutdown";
  const dispatch = spec.power_state !== desired;
  if (dispatch) {
    submit();
    try {
      if (host.driver === "simulator") ctx.fleet.powerVm(spec.id, action, actor);
      else assertDriverReceipt((await ctx.fleet.powerVmAsync(spec.id, action, actor)).driver_execution, target);
    } catch (err) {
      throw dispatchError(err, start ? "start" : "graceful shutdown");
    }
  }
  if (host.driver === "simulator") {
    if (inventoryTarget(ctx, spec.id).spec.power_state !== desired) throw new Error("Simulated power state was not confirmed in inventory.");
    return `Simulated ${desired}; inventory readback verified.`;
  }
  const deadline = Date.now() + (start || !dispatch ? START_CONFIRM_MS : SHUTDOWN_CONFIRM_MS);
  do {
    // A transitional state or a failed read is just "not yet" until the deadline.
    if (await livePower(ctx, target).catch(() => undefined) === desired) {
      ctx.fleet.recordObservedPower(spec.id, desired);
      return `Live ${desired}; ${dispatch ? "driver completed and live readback verified" : "already in requested state on live readback"}.`;
    }
    await delay(start ? 500 : 2000);
  } while (Date.now() < deadline);
  if (!dispatch) throw new Error("The requested power state is in inventory but was not confirmed live; refresh and replan.");
  throw new OutcomeUnknown("Driver accepted the power action, but the requested state was not confirmed live; it may still take effect.");
}

async function esxiSnapshotTree(ctx: ParityServerContext, { host, spec }: Target) {
  try {
    return await getVmSnapshotTree(ctx.vcenterFor(host), host, spec);
  } catch {
    throw new Error("Unable to read the live vCenter snapshot tree.");
  }
}

async function executeSnapshot(
  ctx: ParityServerContext, target: Target, name: string, restore: Snapshot | undefined, actor: string, submit: () => void,
): Promise<string> {
  const { host, spec } = target;
  const simulated = host.driver === "simulator";
  if (host.driver === "esxi-bridge") {
    const before = await esxiSnapshotTree(ctx, target);
    const matches = before.snapshots.filter((item) => item.name === name);
    if (restore ? matches.length !== 1 || matches[0]?.external_id !== restore.external_id : matches.length !== 0) {
      throw new Error("The exact snapshot name or its identity conflicts with the live vCenter tree.");
    }
  }
  if (!restore && snapshotRows(ctx, spec.id, name).length) throw new Error("A snapshot with the exact name already exists.");
  submit();
  let receipt: Record<string, unknown>;
  try {
    receipt = restore
      ? host.driver === "esxi-bridge"
        ? await revertVmSnapshotTreeItem(ctx, spec.id, restore.id, actor)
        : await ctx.fleet.revertSnapshotAsync(spec.id, restore.id, actor, restore.external_id ?? undefined)
      : host.driver === "esxi-bridge"
        ? { ...await createVmSnapshotTreeItem(ctx, spec.id, { name }, actor) }
        : await ctx.fleet.createSnapshotAsync(spec.id, name, "Fleet Operator", actor);
  } catch (err) {
    if (err instanceof SnapshotIdentityError) throw err;
    throw dispatchError(err, `snapshot ${restore ? "restore" : "creation"}`);
  }
  const driverReceipt = assertDriverReceipt(receipt.driver_execution, target);
  const rows = snapshotRows(ctx, spec.id, name);
  const current = rows[0];
  if (rows.length !== 1 || !current || current.id !== (restore?.id ?? receipt.id) || current.is_current !== 1) {
    throw new Error("Driver completed, but the expected current snapshot was not confirmed in inventory.");
  }
  let verification = simulated ? "inventory readback verified" : "live driver completed; snapshot pointer verified in inventory only";
  if (host.driver === "esxi-bridge") {
    const after = await readBack(esxiSnapshotTree(ctx, target), `snapshot ${restore ? "restore" : "creation"}`);
    const matches = after.snapshots.filter((item) => item.name === name);
    const nativeId = restore?.external_id ?? current.external_id;
    if (matches.length !== 1 || !after.current_snapshot_external_id || matches[0]?.external_id !== after.current_snapshot_external_id ||
      (nativeId && after.current_snapshot_external_id !== nativeId)) {
      throw new Error("The expected current snapshot was not confirmed on live vCenter readback.");
    }
    verification = "live snapshot tree and inventory readback verified";
  } else if (!simulated) {
    if (!current.external_id || (!restore && driverReceipt.data?.external_id !== current.external_id)) throw new SnapshotIdentityError();
    verification = "live snapshot identity and inventory readback verified";
  }
  if (restore && (simulated ? inventoryTarget(ctx, spec.id).spec.power_state : await readBack(livePower(ctx, target), "snapshot restore")) !== restore.power_state) {
    throw new Error(`Snapshot restore completed, but the expected power state was not confirmed by ${simulated ? "inventory" : "live"} readback.`);
  }
  return `${simulated ? "Simulated " : ""}${restore ? "restored" : "created"} snapshot '${name}'; ${verification}${restore && !simulated ? "; live power verified" : ""}.`;
}

async function executeGuest(ctx: ParityServerContext, vmId: string, argv: string[], verification: boolean, actor: string, submit: () => void): Promise<string> {
  const label = verification ? "Guest verification" : "Guest command";
  submit();
  let started: ReturnType<typeof startGuestExec>;
  try {
    started = startGuestExec(ctx, guestArgs(vmId, argv), actor);
  } catch {
    throw new Error(`${label} was refused before it started.`);
  }
  let result: ReturnType<typeof getGuestExec> = started.exec;
  if (started.task_id) {
    try {
      await ctx.fleet.waitForTask(started.task_id);
      result = getGuestExec(ctx, started.exec.id);
    } catch {
      throw new OutcomeUnknown(`${label} was started, but its result could not be read; it may still be running.`);
    }
  }
  if (result?.agent_kind === "simulator" && result.stderr.startsWith("simulator: no guest OS;")) {
    throw new Error(`${label} is not supported by the simulator and was not run.`);
  }
  if (result?.status === "failed") {
    const reason = result.stderr.replace(/^\[opensphere\] /, "");
    if (LOST_ANSWER.test(reason)) throw new OutcomeUnknown(`${label} lost contact with the guest agent; it may still be running.`);
    throw new Error(`${label} could not be run by the guest agent (program missing or not executable, or the agent refused it).`);
  }
  if (result?.status !== "exited") throw new OutcomeUnknown(`${label} timed out; it may still be running in the guest.`);
  if (result.exit_code === null) throw new Error(`${label} ended without an exit status (killed by a signal).`);
  if (result.exit_code !== 0) throw new Error(`${label} failed (exit ${result.exit_code}).`);
  return `${label} ${result.agent_kind === "simulator" ? "simulated (no guest OS)" : "completed via the QEMU guest agent"}; exit 0 verified.`;
}

export async function runWorkerStep(ctx: ParityServerContext, request: FleetRequest, vmId: string, index: number, actor: string, gate: StepGate): Promise<string> {
  const plan = buildPlan(ctx, request, vmId);
  const step = plan.steps[index];
  if (!Number.isInteger(index) || !step) throw new Error("Unknown fleet worker step.");
  if (step === "Inspect inventory health") return inspectWorker(ctx, vmId);
  gate.check();
  if (plan.target.host.driver !== "simulator" && await livePower(ctx, plan.target) !== plan.target.spec.power_state) {
    gate.check();
    throw new Error("Live power differs from inventory; refresh and replan before dispatch.");
  }
  const submit = () => {
    gate.check();
    if (buildPlan(ctx, request, vmId).fingerprint !== plan.fingerprint) throw new Error("Fleet target or approved snapshot changed before dispatch.");
    gate.submit();
  };
  switch (step) {
    case "Start VM": return executePower(ctx, plan.target, true, actor, submit);
    case "Shut down guest gracefully": return executePower(ctx, plan.target, false, actor, submit);
    case "Create checkpoint": {
      const name = `fleet-${randomUUID().replaceAll("-", "")}`;
      return executeSnapshot(ctx, plan.target, snapshotName(plan.target, name), undefined, actor, submit);
    }
    case "Create snapshot": return executeSnapshot(ctx, plan.target, request.snapshot_name!, undefined, actor, submit);
    case "Restore snapshot": return executeSnapshot(ctx, plan.target, request.snapshot_name!, plan.restore!, actor, submit);
    case "Run guest command": return executeGuest(ctx, vmId, plan.command!, false, actor, submit);
    case "Verify guest command": return executeGuest(ctx, vmId, request.verify_command!, true, actor, submit);
  }
}
