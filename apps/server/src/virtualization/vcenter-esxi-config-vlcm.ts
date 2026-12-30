import { PkiService } from "../sso/pki.js";
import {
  configureEsxiLockdown,
  configureEsxiNtp,
  configureEsxiSyslog,
  getEsxiCertificateStatus,
  getEsxiLockdownInfo,
  getEsxiNtpAndSyslog,
  getEsxiProfilesAndVlcm,
  replaceEsxiHostCertificate,
  triggerVlcmOrProfileAction,
  type ReplaceCertificateOptions,
} from "../drivers/vcenter/esxi-config-vlcm.js";
import type { HypervisorHost } from "../drivers/index.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";

function optionalString(value: unknown): string | undefined { return typeof value === "string" && value.trim() ? value.trim() : undefined; }

export function validateEsxiCertificatePolicy(body: Record<string, unknown>): void {
  if (body.mode !== undefined && body.mode !== "openca" && body.mode !== "custom") throw new Error("Invalid certificate mode");
  if (body.mode !== "openca" && (typeof body.certificate_pem !== "string" || !body.certificate_pem.trim())) throw new Error("certificate_pem is required for custom mode");
}

export async function replaceEsxiCertificateWithPolicy(ctx: ParityServerContext, hostId: string, body: Record<string, unknown>, actor: string) {
  const host = ctx.getHost(hostId);
  if (host.driver !== "esxi-bridge") throw new Error("ESXi configuration requires driver esxi-bridge");
  validateEsxiCertificatePolicy(body);
  const mode = body.mode === "openca" ? "openca" : "custom";
  let options: ReplaceCertificateOptions;
  if (mode === "openca") {
    const commonName = optionalString(body.common_name);
    const sans = Array.isArray(body.sans) ? body.sans.filter((item): item is string => typeof item === "string") : [];
    const pki = new PkiService(ctx.db);
    options = {
      mode,
      signCsr: (csrPem, hostName) => {
        const certificate = pki.signCsr(csrPem, { common_name: commonName ?? hostName, sans: Array.from(new Set([hostName, ...sans])), validity_days: 365 }, actor);
        return { certificatePem: certificate.pem_cert, caPem: certificate.ca_pem };
      },
    };
  } else {
    if (typeof body.certificate_pem !== "string") throw new Error("certificate_pem is required for custom mode");
    options = { mode, certificatePem: body.certificate_pem, ...(typeof body.ca_pem === "string" ? { caPem: body.ca_pem } : {}) };
  }
  return replaceEsxiHostCertificate(ctx.vcenterFor(host), host, options, optionalString(body.esxi_host_ref));
}

export const esxiConfigVlcmRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/(config|ntp|syslog|lockdown|certificate|lifecycle)$/.exec(http.pathname);
  if (!match) return false;
  const section = match[2]!;
  const methodAllowed =
    (section === "config" && http.method === "GET") ||
    ((section === "ntp" || section === "syslog") && http.method === "PATCH") ||
    ((section === "lockdown" || section === "certificate" || section === "lifecycle") && http.method === "POST");
  if (!methodAllowed) return false;
  const principal = http.requireAuth(section === "config" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  const hostId = decodeURIComponent(match[1]!);
  let host: HypervisorHost;
  try {
    host = ctx.getHost(hostId);
  } catch {
    http.sendProblem(404, "Not found", `Host ${hostId} not found`);
    return true;
  }
  if (host.driver !== "esxi-bridge") {
    http.sendProblem(400, "Unsupported driver", "ESXi configuration requires driver esxi-bridge");
    return true;
  }
  if (section === "config") {
    const ref = http.url.searchParams.get("esxi_host_ref") ?? undefined;
    const [ntpSyslog, lockdown, certificate, lifecycle] = await Promise.all([
      getEsxiNtpAndSyslog(ctx.vcenterFor(host), host, ref),
      getEsxiLockdownInfo(ctx.vcenterFor(host), host, ref),
      getEsxiCertificateStatus(ctx.vcenterFor(host), host, ref),
      getEsxiProfilesAndVlcm(ctx.vcenterFor(host), host),
    ]);
    http.sendJson(200, { ntp_syslog: ntpSyslog, lockdown, certificate, lifecycle });
    return true;
  }
  if (section === "ntp") {
    const body = await http.readJsonBody();
    if (!Array.isArray(body.servers) || body.servers.length > 16 || body.servers.some((server) => typeof server !== "string")) {
      http.sendProblem(400, "Invalid request", "servers must be an array of up to 16 hostnames or IP addresses");
      return true;
    }
    const result = await configureEsxiNtp(ctx.vcenterFor(host), host, body.servers as string[], { esxiHostRef: optionalString(body.esxi_host_ref) });
    http.replyIdem(200, result);
    return true;
  }
  if (section === "syslog") {
    const body = await http.readJsonBody();
    if (typeof body.log_host !== "string") {
      http.sendProblem(400, "Invalid request", "log_host is required");
      return true;
    }
    const result = await configureEsxiSyslog(ctx.vcenterFor(host), host, {
      log_host: body.log_host,
      ...(typeof body.log_dir === "string" ? { log_dir: body.log_dir } : {}),
      ...(typeof body.default_rotate === "number" ? { default_rotate: body.default_rotate } : {}),
      esxiHostRef: optionalString(body.esxi_host_ref),
    });
    http.replyIdem(200, result);
    return true;
  }
  if (section === "lockdown") {
    const body = await http.readJsonBody();
    if (body.mode !== "lockdownDisabled" && body.mode !== "lockdownNormal" && body.mode !== "lockdownStrict") {
      http.sendProblem(400, "Invalid request", "mode must be lockdownDisabled, lockdownNormal, or lockdownStrict");
      return true;
    }
    const users = body.exception_users;
    if (users !== undefined && (!Array.isArray(users) || users.some((user) => typeof user !== "string"))) {
      http.sendProblem(400, "Invalid request", "exception_users must be an array of strings");
      return true;
    }
    const result = await configureEsxiLockdown(ctx.vcenterFor(host), host, body.mode, users as string[] | undefined, optionalString(body.esxi_host_ref));
    http.replyIdem(200, result);
    return true;
  }
  if (section === "certificate") {
    const body = await http.readJsonBody();
    if (body.mode !== "openca" && typeof body.certificate_pem !== "string") {
      http.sendProblem(400, "Invalid request", "certificate_pem is required for custom mode");
      return true;
    }
    const result = await replaceEsxiCertificateWithPolicy(ctx, hostId, body, principal.username);
    http.replyIdem(200, result);
    return true;
  }
  if (section === "lifecycle") {
    const body = await http.readJsonBody();
    const action = body.action;
    if (action !== "vlcm_scan" && action !== "profile_check" && action !== "profile_apply") {
      http.sendProblem(400, "Invalid request", "Invalid lifecycle action");
      return true;
    }
    const result = await triggerVlcmOrProfileAction(ctx.vcenterFor(host), host, {
      action,
      ...(optionalString(body.cluster_id) ? { clusterId: optionalString(body.cluster_id) } : {}),
      ...(optionalString(body.profile_ref) ? { profileRef: optionalString(body.profile_ref) } : {}),
      esxiHostRef: optionalString(body.esxi_host_ref),
    });
    http.replyIdem(200, result);
    return true;
  }
  return false;
};
