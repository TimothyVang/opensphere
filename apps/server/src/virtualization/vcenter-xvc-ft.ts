import { changeFaultTolerance, crossVcenterRelocate, inspectFaultTolerance, type CrossVcenterInput } from "../drivers/vcenter/xvc-ft.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";

export function assertXvcFtAllowed(ctx: ParityServerContext, vmId: string): void {
  const reason = ctx.fleet.vmGuardReason(vmId, "reconfigure");
  if (reason) throw new Error(reason);
}

export async function getVmFaultTolerance(ctx: ParityServerContext, vmId: string): Promise<Record<string, unknown>> {
  const { host, spec } = ctx.getVmAndHost(vmId);
  if (host.driver === "simulator") return { state: "notConfigured", role: null, compatible: false, ft_logging_verified: false, compatibility_reasons: ["Fault tolerance requires an HA-enabled ESXi cluster and an FT-logging VMkernel adapter"] };
  if (host.driver !== "esxi-bridge") throw new Error("Fault tolerance requires an esxi-bridge host");
  return inspectFaultTolerance(ctx.vcenterFor(host), host, spec);
}

export async function setVmFaultTolerance(ctx: ParityServerContext, vmId: string, action: "enable" | "turn_off", actor: string, secondaryHostRef?: string, datastoreRef?: string, clientIp?: string): Promise<Record<string, unknown>> {
  assertXvcFtAllowed(ctx, vmId);
  const { host, spec } = ctx.getVmAndHost(vmId);
  if (host.driver !== "esxi-bridge") throw new Error("Fault tolerance requires an esxi-bridge host");
  const transport = ctx.vcenterFor(host);
  if (!transport.canExecuteLiveHttp()) return { ...transport.dryRun("changeFaultTolerance", [], "Fault tolerance change prepared") };
  if (action === "enable") {
    const status = await inspectFaultTolerance(transport, host, spec);
    if (!status.cluster_compatible) throw new Error("Fault tolerance requires at least two ESXi hosts in an HA-enabled cluster");
  }
  await changeFaultTolerance(transport, host, spec, action, secondaryHostRef, datastoreRef);
  ctx.sso.recordAudit(actor, "vm.fault_tolerance", vmId, "success", { action }, clientIp);
  return { vm_id: vmId, action };
}

export async function relocateVmCrossVcenter(ctx: ParityServerContext, vmId: string, input: CrossVcenterInput, actor: string, clientIp?: string): Promise<Record<string, unknown>> {
  assertXvcFtAllowed(ctx, vmId);
  const { host: source, spec } = ctx.getVmAndHost(vmId);
  const target = ctx.getHost(input.target_host_id);
  if (source.driver !== "esxi-bridge" || target.driver !== "esxi-bridge" || source.id === target.id) throw new Error("Cross-vCenter relocation requires two distinct esxi-bridge hosts");
  if (!input.target_datastore_ref) throw new Error("Target datastore ref is required");
  let externalId: string | null;
  try {
    const result = await crossVcenterRelocate(ctx.vcenterFor(source), ctx.vcenterFor(target), source, target, spec, input);
    if (typeof result === "object" && result !== null) return { ...result };
    externalId = result;
  } catch (error: unknown) {
    ctx.sso.recordAudit(actor, "vm.cross_vcenter_relocate", vmId, "error", { target_host_id: target.id }, clientIp);
    if (error instanceof Error && (error.message === "Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly" || error.message === "Target vCenter credentials (target_username and target_password) are required for cross-vCenter relocation")) throw error;
    throw new Error("Cross-vCenter relocation failed; inspect vCenter for details");
  }
  ctx.db.prepare("UPDATE vms SET host_id = ?, external_id = ? WHERE id = ?").run(target.id, externalId, vmId);
  await ctx.fleet.syncHostInventory(target.id, actor).catch(() => {});
  ctx.sso.recordAudit(actor, "vm.cross_vcenter_relocate", vmId, "success", { target_host_id: target.id }, clientIp);
  return { vm_id: vmId, host_id: target.id, external_id: externalId, ...(externalId ? {} : { warning: "Target VM identity could not be reconciled" }) };
}

export const xvcFtRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/vms\/([^/]+)\/(cross-vcenter-relocate|fault-tolerance)$/.exec(http.pathname);
  if (!match || (http.method !== "GET" && http.method !== "POST") || (match[2] === "cross-vcenter-relocate" && http.method !== "POST")) return false;
  const principal = http.requireAuth(http.method === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  const vmId = decodeURIComponent(match[1]);
  if (http.method === "GET") {
    http.sendJson(200, await getVmFaultTolerance(ctx, vmId));
    return true;
  }
  const body = await http.readJsonBody();
  if (match[2] === "fault-tolerance") {
    if (body.action !== "enable" && body.action !== "turn_off") throw new Error("Invalid fault tolerance action");
    http.sendJson(200, await setVmFaultTolerance(ctx, vmId, body.action, principal.username, typeof body.secondary_host_ref === "string" ? body.secondary_host_ref : undefined, typeof body.datastore_ref === "string" ? body.datastore_ref : undefined, http.clientIp));
  } else {
    http.sendJson(200, await relocateVmCrossVcenter(ctx, vmId, {
      target_host_id: String(body.target_host_id ?? ""), target_datastore_ref: String(body.target_datastore_ref ?? ""),
      target_esxi_host_ref: typeof body.target_esxi_host_ref === "string" ? body.target_esxi_host_ref : undefined,
      target_pool_ref: typeof body.target_pool_ref === "string" ? body.target_pool_ref : undefined,
      target_folder_ref: typeof body.target_folder_ref === "string" ? body.target_folder_ref : undefined,
      ssl_thumbprint: typeof body.ssl_thumbprint === "string" ? body.ssl_thumbprint : undefined,
      target_username: typeof body.target_username === "string" ? body.target_username : undefined,
      target_password: typeof body.target_password === "string" ? body.target_password : undefined,
    }, principal.username, http.clientIp));
  }
  return true;
};
