import type { HypervisorHost } from "../drivers/index.js";
import { browseDiagnosticLog, exportVmwareLog, generateSupportBundle, getEsxiHealth, queryDiagnosticLogs } from "../drivers/vcenter/health-logs-support.js";
import { type ParityRestHandler, type ParityServerContext } from "./parity-context.js";

function hostFor(ctx: ParityServerContext, id: string): HypervisorHost {
  const host = ctx.getHost(id);
  if (host.driver !== "esxi-bridge" && host.driver !== "simulator") throw new Error(`Unsupported driver: ${host.driver}`);
  return host;
}

function numberParam(value: string | null, fallback: number): number {
  if (value === null) return fallback;
  if (!/^\d+$/.test(value)) throw new Error("Expected a non-negative integer");
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new Error("Expected a safe integer");
  return parsed;
}

function simulatorHealth() {
  return { sensors: [], cpu_status: [], memory_status: [], storage_status: [], overall_status: "green" };
}

const simulatorLogs = [{ key: "hostd", file_name: "hostd.log", info: "Simulator diagnostic log", line_count: 0 }];

export async function getHealth(ctx: ParityServerContext, host: HypervisorHost, esxiHostRef?: string) {
  if (host.driver === "simulator") return simulatorHealth();
  return getEsxiHealth(ctx.vcenterFor(host), host, esxiHostRef);
}

export const healthLogsSupportRestHandler: ParityRestHandler = async (ctx, http) => {
  const hostMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/(health|logs|support-bundle)$/.exec(http.pathname);
  const vmMatch = /^\/api\/v1\/vms\/([^/]+)\/logs\/vmware$/.exec(http.pathname);
  if (!hostMatch && !vmMatch) return false;
  if (hostMatch && ((hostMatch[2] === "health" && http.method !== "GET") || (hostMatch[2] === "logs" && http.method !== "GET") || (hostMatch[2] === "support-bundle" && http.method !== "POST"))) return false;
  if (vmMatch && http.method !== "GET") return false;
  const section = hostMatch?.[2];
  const principal = http.requireAuth(section === "health" ? "ReadOnly" : section === "logs" || section === "support-bundle" ? "Administrator" : "Operator");
  if (!principal) return true;
  try {
    if (hostMatch) {
      const host = hostFor(ctx, decodeURIComponent(hostMatch[1]!));
      const ref = http.url.searchParams.get("esxi_host_ref") ?? undefined;
      if (section === "health") {
        http.sendJson(200, await getHealth(ctx, host, ref));
        return true;
      }
      if (section === "logs") {
        const key = http.url.searchParams.get("key");
        const start = numberParam(http.url.searchParams.get("start"), 0);
        const lines = numberParam(http.url.searchParams.get("lines"), 200);
        if (start > 2_147_483_647) throw new Error("start must be between 0 and 2147483647");
        if (lines < 1 || lines > 500) throw new Error("lines must be between 1 and 500");
        if (key !== null && (!key.trim() || key.length > 512)) throw new Error("Invalid diagnostic log key");
        if (host.driver === "simulator") {
          if (key === null) http.sendJson(200, { logs: simulatorLogs });
          else if (key !== "hostd") http.sendProblem(404, "Not found", "Diagnostic log key not found");
          else http.sendJson(200, { key, line_start: start, line_end: start, lines: [] });
          return true;
        }
        if (key === null) http.sendJson(200, { logs: await queryDiagnosticLogs(ctx.vcenterFor(host), host, ref) });
        else http.sendJson(200, await browseDiagnosticLog(ctx.vcenterFor(host), host, key, start, lines, ref));
        return true;
      }
      const body = await http.readJsonBody();
      if (body.include_default !== undefined && typeof body.include_default !== "boolean") throw new Error("include_default must be a boolean");
      const result = host.driver === "simulator" ? { task_ref: null, urls: [], cgi_fallback: null, simulated: true } : await generateSupportBundle(ctx.vcenterFor(host), host, body.include_default !== false, typeof body.esxi_host_ref === "string" ? body.esxi_host_ref : undefined);
      http.replyIdem(200, result);
      return true;
    }
    const vmId = decodeURIComponent(vmMatch![1]!);
    const { vm, host, spec } = ctx.getVmAndHost(vmId);
    const tailBytes = numberParam(http.url.searchParams.get("tail_bytes"), 65536);
    if (tailBytes < 1 || tailBytes > 524288) throw new Error("tail_bytes must be between 1 and 524288");
    if (host.driver === "simulator") {
      http.sendJson(200, { vm_id: vmId, log_path: `[simulator] ${String(vm.name ?? vmId)}/vmware.log`, content: "", size_bytes: 0 });
      return true;
    }
    if (host.driver !== "esxi-bridge") throw new Error(`VM log export is unsupported for driver ${host.driver}`);
    const result = await exportVmwareLog(ctx.vcenterFor(host), host, vmId, String(spec.external_id ?? vm.external_id ?? vmId), tailBytes);
    http.sendJson(200, result);
    return true;
  } catch (error) {
    http.sendProblem(400, "Health or log request failed", error instanceof Error ? error.message : String(error));
    return true;
  }
};
