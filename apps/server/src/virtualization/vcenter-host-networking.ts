import type { HypervisorHost } from "../drivers/index.js";
import { assertHostNetworkingSafety, listEsxiNetworking, manageEsxiNetworking, type HostNetworkingSpec } from "../drivers/vcenter/host-networking.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";

function hostFor(ctx: ParityServerContext, hostId: string): HypervisorHost {
  const row = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
  if (!row) throw new Error(`Host ${hostId} not found`);
  const host: HypervisorHost = {
    id: String(row.id), name: String(row.name), address: String(row.address),
    driver: String(row.driver) as HypervisorHost["driver"], cpu_cores: Number(row.cpu_cores),
    memory_mb: Number(row.memory_mb), hypervisor_version: String(row.hypervisor_version ?? ""),
  };
  if (host.driver !== "esxi-bridge") throw new Error(`Host ${host.name} must use driver esxi-bridge`);
  return host;
}

const ACTIONS = new Set<HostNetworkingSpec["action"]>([
  "add_vswitch", "update_vswitch", "remove_vswitch", "add_portgroup", "update_portgroup", "remove_portgroup", "add_vnic", "update_vnic", "remove_vnic",
]);

export const hostNetworkingRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/networking$/.exec(http.pathname);
  if (!match || (http.method !== "GET" && http.method !== "POST")) return false;
  const principal = http.requireAuth(http.method === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  try {
    const hostId = decodeURIComponent(match[1]!);
    const host = hostFor(ctx, hostId);
    const esxiHostRef = http.method === "GET" ? http.url.searchParams.get("esxi_host_ref") ?? undefined : undefined;
    if (http.method === "GET") {
      const result = await listEsxiNetworking(ctx.vcenterFor(host), host, esxiHostRef);
      http.sendJson(200, result);
      return true;
    }
    const body = await http.readJsonBody();
    const action = body.action;
    if (typeof action !== "string" || !ACTIONS.has(action as HostNetworkingSpec["action"])) {
      http.sendProblem(400, "Invalid action", "A supported ESXi networking action is required");
      return true;
    }
    const spec = { ...body, action: action as HostNetworkingSpec["action"], esxi_host_ref: typeof body.esxi_host_ref === "string" ? body.esxi_host_ref : undefined } as HostNetworkingSpec;
    assertHostNetworkingSafety(spec);
    const result = await manageEsxiNetworking(ctx.vcenterFor(host), host, spec);
    if (!result.ok) throw new Error(result.detail);
    ctx.sso.recordAudit(principal.username, `host.networking.${action}`, host.id, "success", { spec, driver_execution: result }, http.clientIp);
    http.sendJson(200, { host_id: host.id, driver_execution: result });
    return true;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    http.sendProblem(message.includes("not found") ? 404 : message.includes("required") || message.includes("Invalid") || message.includes("Refusing") ? 400 : 502, "ESXi networking request failed", message);
    return true;
  }
};
