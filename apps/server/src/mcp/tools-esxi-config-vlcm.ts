import type { AuthPrincipal } from "../sso/oidc.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, type DryRunEnvelope, type ParityMcpModule, type ParityServerContext } from "../virtualization/parity-context.js";
import type { McpToolDef } from "./mcp-server.js";
import { configureEsxiLockdown, configureEsxiNtp, configureEsxiSyslog, getEsxiCertificateStatus, getEsxiLockdownInfo, getEsxiNtpAndSyslog, getEsxiProfilesAndVlcm, triggerVlcmOrProfileAction, validateHosts, validateLifecycleAction, validateLockdown, validateSyslog } from "../drivers/vcenter/esxi-config-vlcm.js";
import { replaceEsxiCertificateWithPolicy, validateEsxiCertificatePolicy } from "../virtualization/vcenter-esxi-config-vlcm.js";

const hostId = { ...SAFE_ID_PROP, description: "OpenSphere ESXi host ID." };
const hostRef = { type: "string", minLength: 1, maxLength: 192, description: "Optional HostSystem MoRef." };
const tools: McpToolDef[] = [
  { name: "opensphere_get_esxi_config", title: "Get ESXi configuration", description: "Read an ESXi host's NTP, syslog, lockdown, certificate, host profile and lifecycle settings. Call it before any of the tools that change them. Read-only.", minRole: "ReadOnly", mutating: false, openWorld: true, tags: ["esxi", "configuration", "read"], inputSchema: { type: "object", required: ["host_id"], properties: { host_id: hostId, esxi_host_ref: hostRef }, additionalProperties: false } },
  { name: "opensphere_configure_esxi_ntp_syslog", title: "Configure ESXi NTP and syslog", description: "Set the NTP servers, the remote syslog target, or both on an ESXi host. Read the current values first with opensphere_get_esxi_config. Supports dry_run=true.", minRole: "Administrator", mutating: true, destructive: false, openWorld: true, tags: ["esxi", "configuration"], inputSchema: { type: "object", required: ["host_id"], properties: { host_id: hostId, ntp_servers: { type: "array", maxItems: 16, items: { type: "string", minLength: 1, maxLength: 253 } }, log_host: { type: "string", minLength: 1, maxLength: 1024 }, log_dir: { type: "string", maxLength: 1024 }, default_rotate: { type: "integer", minimum: 1, maximum: 1000 }, esxi_host_ref: hostRef, dry_run: DRY_RUN_PROP }, additionalProperties: false } },
  { name: "opensphere_configure_esxi_lockdown", title: "Configure ESXi Lockdown Mode", description: "Set ESXi Lockdown Mode, which limits who can log in to the host directly, and optionally replace its list of exception users. Strict mode can lock you out if vCenter is lost. Supports dry_run=true.", minRole: "Administrator", mutating: true, destructive: true, openWorld: true, tags: ["esxi", "security"], inputSchema: { type: "object", required: ["host_id", "mode"], properties: { host_id: hostId, mode: { type: "string", enum: ["lockdownDisabled", "lockdownNormal", "lockdownStrict"] }, exception_users: { type: "array", maxItems: 128, items: { type: "string", minLength: 1, maxLength: 256 } }, esxi_host_ref: hostRef, dry_run: DRY_RUN_PROP }, additionalProperties: false } },
  { name: "opensphere_replace_esxi_certificate", title: "Replace ESXi host certificate", description: "Replace the TLS certificate of an ESXi host with your own PEM certificate or one issued by OpenSphere's certificate authority. Clients that pinned the old certificate must be updated. Supports dry_run=true.", minRole: "Administrator", mutating: true, destructive: true, openWorld: true, tags: ["esxi", "security", "certificate"], inputSchema: { type: "object", required: ["host_id", "mode"], properties: { host_id: hostId, mode: { type: "string", enum: ["openca", "custom"] }, common_name: { type: "string", minLength: 1, maxLength: 253 }, sans: { type: "array", maxItems: 32, items: { type: "string", minLength: 1, maxLength: 253 } }, certificate_pem: { type: "string", maxLength: 65536 }, ca_pem: { type: "string", maxLength: 65536 }, esxi_host_ref: hostRef, dry_run: DRY_RUN_PROP }, additionalProperties: false } },
  { name: "opensphere_manage_esxi_lifecycle", title: "Manage ESXi lifecycle", description: "Check a cluster against its vSphere Lifecycle Manager image, check a host against its host profile, or apply the profile. Only applying a profile changes the host. Supports dry_run=true.", minRole: "Administrator", mutating: true, destructive: false, openWorld: true, tags: ["esxi", "lifecycle"], inputSchema: { type: "object", required: ["host_id", "action"], properties: { host_id: hostId, action: { type: "string", enum: ["vlcm_scan", "profile_check", "profile_apply"] }, cluster_id: { type: "string", maxLength: 192 }, profile_ref: hostRef, esxi_host_ref: hostRef, dry_run: DRY_RUN_PROP }, additionalProperties: false } },
];

function argString(args: Record<string, unknown>, key: string): string {
  return typeof args[key] === "string" ? args[key] as string : "";
}
function findEsxiHost(ctx: ParityServerContext, args: Record<string, unknown>) {
  const host = ctx.getHost(argString(args, "host_id"));
  if (host.driver !== "esxi-bridge") throw new Error("ESXi configuration requires driver esxi-bridge");
  return host;
}
function planDryRun(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext): DryRunEnvelope | undefined {
  if (!toolName.startsWith("opensphere_") || toolName === "opensphere_get_esxi_config") return undefined;
  const errors: string[] = [];
  try {
    const host = findEsxiHost(ctx, args);
    switch (toolName) {
      case "opensphere_configure_esxi_ntp_syslog":
        if (args.ntp_servers === undefined && args.log_host === undefined) throw new Error("Provide ntp_servers or log_host");
        if (args.ntp_servers !== undefined) {
          if (!Array.isArray(args.ntp_servers) || args.ntp_servers.some((item) => typeof item !== "string")) throw new Error("Invalid NTP servers");
          validateHosts(args.ntp_servers as string[], "NTP servers");
        }
        if (args.log_host !== undefined) {
          if (typeof args.log_host !== "string") throw new Error("Invalid syslog log_host");
          validateSyslog({ log_host: args.log_host, ...(typeof args.log_dir === "string" ? { log_dir: args.log_dir } : {}), ...(typeof args.default_rotate === "number" ? { default_rotate: args.default_rotate } : {}) });
        }
        break;
      case "opensphere_configure_esxi_lockdown":
        if (args.exception_users !== undefined && (!Array.isArray(args.exception_users) || args.exception_users.some((item) => typeof item !== "string"))) throw new Error("Invalid lockdown exception users");
        validateLockdown(argString(args, "mode"), args.exception_users as string[] | undefined);
        break;
      case "opensphere_replace_esxi_certificate":
        if (args.mode !== "custom" && args.mode !== "openca") throw new Error("Invalid certificate mode");
        validateEsxiCertificatePolicy(args);
        break;
      case "opensphere_manage_esxi_lifecycle":
        validateLifecycleAction({ action: argString(args, "action"), clusterId: argString(args, "cluster_id"), profileRef: argString(args, "profile_ref") });
        break;
    }
    return { valid: true, errors, warnings: [], plan: { host: { id: host.id, name: host.name }, operation: toolName, arguments: Object.fromEntries(Object.entries(args).filter(([key]) => key !== "dry_run")) } };
  } catch (error: unknown) {
    errors.push(error instanceof Error ? error.message : String(error));
    return { valid: false, errors, warnings: [], plan: {} };
  }
}
async function execute(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, principal: AuthPrincipal): Promise<unknown> {
  const host = findEsxiHost(ctx, args);
  const transport = ctx.vcenterFor(host);
  const esxiHostRef = typeof args.esxi_host_ref === "string" ? args.esxi_host_ref : undefined;
  switch (toolName) {
    case "opensphere_get_esxi_config":
      return { ntp_syslog: await getEsxiNtpAndSyslog(transport, host, esxiHostRef), lockdown: await getEsxiLockdownInfo(transport, host, esxiHostRef), certificate: await getEsxiCertificateStatus(transport, host, esxiHostRef), lifecycle: await getEsxiProfilesAndVlcm(transport, host) };
    case "opensphere_configure_esxi_ntp_syslog": {
      const results: unknown[] = [];
      if (Array.isArray(args.ntp_servers)) results.push(await configureEsxiNtp(transport, host, args.ntp_servers.filter((item): item is string => typeof item === "string"), { esxiHostRef }));
      if (typeof args.log_host === "string") results.push(await configureEsxiSyslog(transport, host, { log_host: args.log_host, ...(typeof args.log_dir === "string" ? { log_dir: args.log_dir } : {}), ...(typeof args.default_rotate === "number" ? { default_rotate: args.default_rotate } : {}), esxiHostRef }));
      if (results.length === 0) throw new Error("Provide ntp_servers or log_host");
      return results;
    }
    case "opensphere_configure_esxi_lockdown":
      return configureEsxiLockdown(transport, host, args.mode as "lockdownDisabled" | "lockdownNormal" | "lockdownStrict", Array.isArray(args.exception_users) ? args.exception_users.filter((item): item is string => typeof item === "string") : undefined, esxiHostRef);
    case "opensphere_replace_esxi_certificate":
      return replaceEsxiCertificateWithPolicy(ctx, host.id, args, `agent:${principal.username}`);
    case "opensphere_manage_esxi_lifecycle":
      return triggerVlcmOrProfileAction(transport, host, { action: args.action as "vlcm_scan" | "profile_check" | "profile_apply", ...(typeof args.cluster_id === "string" ? { clusterId: args.cluster_id } : {}), ...(typeof args.profile_ref === "string" ? { profileRef: args.profile_ref } : {}), esxiHostRef });
    default: return undefined;
  }
}

export const esxiConfigVlcmMcpModule: ParityMcpModule = {
  tools,
  planDryRun(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, _principal: AuthPrincipal) { return planDryRun(toolName, args, ctx); },
  execute(toolName: string, args: Record<string, unknown>, ctx: ParityServerContext, principal: AuthPrincipal) { return execute(toolName, args, ctx, principal); },
};
