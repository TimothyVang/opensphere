import type { AuthPrincipal } from "../sso/oidc.js";
import { browseDiagnosticLog, exportVmwareLog, generateSupportBundle, getEsxiHealth, queryDiagnosticLogs } from "../drivers/vcenter/health-logs-support.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type DryRunEnvelope, type ParityMcpModule, type ParityServerContext } from "../virtualization/parity-context.js";
import { getHealth } from "../virtualization/vcenter-health-logs-support.js";
import type { McpToolDef } from "./mcp-server.js";

const hostId = { ...SAFE_ID_PROP, description: "OpenSphere host ID." };
const vmId = { ...SAFE_ID_PROP, description: "OpenSphere VM ID." };
const hostRef = { type: "string", minLength: 1, maxLength: 192, description: "Optional ESXi HostSystem MoRef." };
const tools: McpToolDef[] = [
  { name: "opensphere_get_host_health_and_logs", title: "Get host health and logs", description: "Read an ESXi host's hardware health and list its logs. Give key to read lines from one log. For settings use opensphere_get_esxi_config. Read-only.", minRole: "Administrator", mutating: false, openWorld: true, tags: ["esxi", "health", "logs"], inputSchema: { type: "object", properties: { host_id: hostId, esxi_host_ref: hostRef, key: { type: "string", minLength: 1, maxLength: 512 }, start: { type: "integer", minimum: 0, maximum: 2147483647 }, lines: { type: "integer", minimum: 1, maximum: 500 } }, required: ["host_id"], additionalProperties: false } },
  { name: "opensphere_export_diagnostic_bundle", title: "Export diagnostic bundle", description: "Generate a support bundle for a host, or return the end of one VM's vmware.log. To read host logs line by line use opensphere_get_host_health_and_logs. Supports dry_run=true.", minRole: "Administrator", mutating: true, destructive: false, openWorld: true, tags: ["esxi", "diagnostics", "logs"], inputSchema: { type: "object", properties: { host_id: hostId, vm_id: vmId, esxi_host_ref: hostRef, include_default: { type: "boolean" }, tail_bytes: { type: "integer", minimum: 1, maximum: 524288 }, dry_run: DRY_RUN_PROP }, oneOf: [{ required: ["host_id"], not: { required: ["vm_id"] } }, { required: ["vm_id"], not: { required: ["host_id"] } }], additionalProperties: false } },
];

function hostFor(ctx: ParityServerContext, id: string) {
  const host = ctx.getHost(id);
  if (host.driver !== "esxi-bridge" && host.driver !== "simulator") throw new Error(`Unsupported driver: ${host.driver}`);
  return host;
}

export const healthLogsSupportMcpModule: ParityMcpModule = {
  tools,
  planDryRun(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, _principal: AuthPrincipal): DryRunEnvelope | undefined {
    if (toolName !== "opensphere_export_diagnostic_bundle") return undefined;
    const errors: string[] = [];
    try {
      const hasVm = args.vm_id !== undefined;
      const hasHost = args.host_id !== undefined;
      if (hasVm === hasHost) throw new Error("Provide exactly one of vm_id or host_id");
      if (hasVm) {
        if (typeof args.vm_id !== "string") throw new Error("Invalid vm_id");
        const { host } = ctx.getVmAndHost(args.vm_id);
        if (host.driver !== "esxi-bridge" && host.driver !== "simulator") throw new Error(`Unsupported driver: ${host.driver}`);
        if (args.tail_bytes !== undefined && (!Number.isInteger(args.tail_bytes) || Number(args.tail_bytes) < 1 || Number(args.tail_bytes) > 524288)) throw new Error("tail_bytes must be between 1 and 524288");
        return { valid: true, errors, warnings: [], plan: { operation: "export_vmware_log_tail", vm_id: args.vm_id, tail_bytes: args.tail_bytes ?? 65536 } };
      }
      const host = hostFor(ctx, typeof args.host_id === "string" ? args.host_id : "");
      if (args.include_default !== undefined && typeof args.include_default !== "boolean") throw new Error("include_default must be boolean");
      return { valid: true, errors, warnings: [], plan: { operation: "generate_support_bundle", host: { id: host.id, name: host.name }, include_default: args.include_default !== false, esxi_host_ref: args.esxi_host_ref ?? null } };
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
      return { valid: false, errors, warnings: [], plan: {} };
    }
  },
  async execute(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, _principal: AuthPrincipal): Promise<unknown> {
    if (toolName === "opensphere_get_host_health_and_logs") {
      const host = hostFor(ctx, typeof args.host_id === "string" ? args.host_id : "");
      const ref = typeof args.esxi_host_ref === "string" ? args.esxi_host_ref : undefined;
      if (args.key !== undefined) {
        const key = typeof args.key === "string" ? args.key : "";
        const start = typeof args.start === "number" ? args.start : 0;
        const lines = typeof args.lines === "number" ? args.lines : 200;
        if (host.driver === "simulator") return { health: await getHealth(ctx, host, ref), log: { key, line_start: start, line_end: start, lines: [] } };
        return { health: await getEsxiHealth(ctx.vcenterFor(host), host, ref), log: await browseDiagnosticLog(ctx.vcenterFor(host), host, key, start, lines, ref) };
      }
      if (host.driver === "simulator") return { health: await getHealth(ctx, host, ref), logs: [{ key: "hostd", file_name: "hostd.log", info: "Simulator diagnostic log", line_count: 0 }] };
      return { health: await getEsxiHealth(ctx.vcenterFor(host), host, ref), logs: await queryDiagnosticLogs(ctx.vcenterFor(host), host, ref) };
    }
    if (toolName === "opensphere_export_diagnostic_bundle") {
      if (typeof args.vm_id === "string") {
        const { vm, host, spec } = ctx.getVmAndHost(args.vm_id);
        if (host.driver === "simulator") return { vm_id: args.vm_id, log_path: `[simulator] ${String(vm.name ?? args.vm_id)}/vmware.log`, content: "", size_bytes: 0 };
        if (host.driver !== "esxi-bridge") throw new Error(`Unsupported driver: ${host.driver}`);
        return exportVmwareLog(ctx.vcenterFor(host), host, args.vm_id, String(spec.external_id ?? vm.external_id ?? args.vm_id), typeof args.tail_bytes === "number" ? args.tail_bytes : 65536);
      }
      const host = hostFor(ctx, typeof args.host_id === "string" ? args.host_id : "");
      if (host.driver === "simulator") return { task_ref: null, urls: [], cgi_fallback: null, simulated: true };
      return generateSupportBundle(ctx.vcenterFor(host), host, args.include_default !== false, typeof args.esxi_host_ref === "string" ? args.esxi_host_ref : undefined);
    }
    return undefined;
  },
};
