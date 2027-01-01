import net from "node:net";
import type { DriverExecutionResult, HypervisorHost } from "./types.js";
import { VcenterTransport, xmlAllBlocks, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";

export interface EsxiConfigRefs {
  hostRef: string;
  hostName: string;
  dateTimeSystem: string;
  advancedOption: string;
  hostAccessManager: string;
  certificateManager: string;
}

function live(transport: VcenterTransport): void {
  if (!transport.canExecuteLiveHttp()) throw new Error("Live vCenter operations are disabled");
}

function value(xml: string, path: string): string | null {
  const names = path.split(".");
  let source = xml;
  for (const name of names) {
    const raw = xmlTag(source, name);
    if (raw === null) return null;
    source = raw;
  }
  return xmlUnescape(source).trim();
}

function decodeList(xml: string, tag: string): string[] {
  return xmlAllBlocks(xml, tag).map((block) => xmlUnescape(xmlTag(block, tag) ?? "").trim()).filter(Boolean);
}

export async function resolveEsxiConfigRefs(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<EsxiConfigRefs> {
  live(transport);
  return transport.withSoap(host, async (soap) => {
    const view = await soap.createContainerView("HostSystem");
    try {
      const refs = esxiHostRef ? [esxiHostRef] : view.refs;
      const hosts = await soap.retrieveProps("HostSystem", refs, ["name", "configManager"]);
      const address = host.address.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
      const matches = hosts.filter((row) => row.text("name") === host.name || row.text("name") === address);
      if (!esxiHostRef && (matches.length > 1 || (matches.length === 0 && hosts.length > 1))) throw new Error("Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly");
      const found = esxiHostRef ? hosts.find((row) => row.ref === esxiHostRef) : matches[0] ?? (hosts.length === 1 ? hosts[0] : undefined);
      if (!found) throw new Error(`ESXi HostSystem ${host.name} was not found`);
      const managers = found.props.get("configManager") ?? "";
      const get = (name: string) => {
        const block = xmlTag(managers, name);
        const ref = block ? xmlUnescape(block).trim() : "";
        if (!ref) throw new Error(`HostSystem configManager.${name} is unavailable`);
        return ref;
      };
      return { hostRef: found.ref, hostName: found.text("name")?.trim() || host.name, dateTimeSystem: get("dateTimeSystem"), advancedOption: get("advancedOption"), hostAccessManager: get("hostAccessManager"), certificateManager: get("certificateManager") };
    } finally { await view.destroy(); }
  });
}

export async function getEsxiNtpAndSyslog(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<Record<string, unknown>> {
  const refs = await resolveEsxiConfigRefs(transport, host, esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    const date = await soap.retrieveProps("HostDateTimeSystem", [refs.dateTimeSystem], ["dateTimeInfo"]);
    const info = date[0]?.props.get("dateTimeInfo") ?? "";
    const optionsXml = await soap.call(`<vim25:QueryOptions><vim25:_this type="OptionManager">${xmlEscape(refs.advancedOption)}</vim25:_this><vim25:name>Syslog.global</vim25:name></vim25:QueryOptions>`);
    const settings = xmlAllBlocks(xmlTag(optionsXml, "returnval") ?? optionsXml, "OptionValue");
    const getOption = (key: string) => {
      const match = settings.find((item) => xmlUnescape(xmlTag(item, "key") ?? "").trim() === key);
      return match ? xmlUnescape(xmlTag(match, "value") ?? "").trim() : null;
    };
    const clockXml = await soap.call(`<vim25:QueryDateTime><vim25:_this type="HostDateTimeSystem">${xmlEscape(refs.dateTimeSystem)}</vim25:_this></vim25:QueryDateTime>`);
    return { ntp_servers: decodeList(xmlTag(info, "ntpConfig") ?? "", "server"), time_zone: value(info, "timeZone.key"), utc_time: xmlUnescape(xmlTag(clockXml, "returnval") ?? "").trim(), syslog: { log_host: getOption("Syslog.global.logHost"), log_dir: getOption("Syslog.global.logDir"), default_rotate: Number(getOption("Syslog.global.defaultRotate") ?? 0) } };
  });
}

const HOST_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$|^(?:\d{1,3}\.){3}\d{1,3}$|^\[[0-9a-fA-F:]+\]$/;
function isHostnameOrIp(host: string): boolean {
  if (net.isIP(host) > 0) return true;
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return false;
  if (host.startsWith("[") && host.endsWith("]")) return net.isIP(host.slice(1, -1)) === 6;
  return HOST_RE.test(host);
}

export function validateHosts(values: string[], label: string): string[] {
  const normalized = values.map((item) => item.trim());
  if (!values.length || values.length > 16 || normalized.some((item) => item.length > 253 || !isHostnameOrIp(item))) {
    throw new Error(`${label} must contain 1-16 valid hostnames or IP addresses`);
  }
  return normalized;
}

export function validateSyslogHost(raw: string): void {
  const endpoint = /^(?:(?:udp|tcp|ssl):\/\/)?(?:\[([0-9a-fA-F:.]+)\]|([^:/?#\s]+))(?::(\d{1,5}))?$/i.exec(raw.trim());
  const address = endpoint?.[1] ? `[${endpoint[1]}]` : endpoint?.[2] ?? "";
  const port = endpoint?.[3] ? Number(endpoint[3]) : undefined;
  if (!endpoint || !isHostnameOrIp(address) || (port !== undefined && (port < 1 || port > 65535))) {
    throw new Error("Invalid syslog log_host");
  }
}

export async function configureEsxiNtp(transport: VcenterTransport, host: HypervisorHost, servers: string[], opts?: { esxiHostRef?: string }): Promise<DriverExecutionResult> {
  live(transport);
  const checked = validateHosts(servers, "NTP servers");
  const refs = await resolveEsxiConfigRefs(transport, host, opts?.esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    const xml = `<vim25:UpdateDateTimeConfig><vim25:_this type="HostDateTimeSystem">${xmlEscape(refs.dateTimeSystem)}</vim25:_this><vim25:config><vim25:ntpConfig>${checked.map((server) => `<vim25:server>${xmlEscape(server)}</vim25:server>`).join("")}</vim25:ntpConfig></vim25:config></vim25:UpdateDateTimeConfig>`;
    await soap.call(xml);
    return transport.okResult("esxi_ntp_configure", [{ cmd: "UpdateDateTimeConfig", args: checked }], `Configured NTP on ${host.name}`, { servers: checked });
  });
}

export function validateSyslog(spec: { log_host: string; log_dir?: string; default_rotate?: number }): void {
  validateSyslogHost(spec.log_host);
  if (spec.log_dir !== undefined && (spec.log_dir.length > 1024 || /[\r\n\0]/.test(spec.log_dir))) throw new Error("Invalid syslog log_dir");
  if (spec.default_rotate !== undefined && (!Number.isInteger(spec.default_rotate) || spec.default_rotate < 1 || spec.default_rotate > 1000)) throw new Error("default_rotate must be an integer from 1 to 1000");
}

export async function configureEsxiSyslog(transport: VcenterTransport, host: HypervisorHost, spec: { log_host: string; log_dir?: string; default_rotate?: number; esxiHostRef?: string }): Promise<DriverExecutionResult> {
  live(transport);
  validateSyslog(spec);
  const refs = await resolveEsxiConfigRefs(transport, host, spec.esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    const settings: Array<[string, string]> = [["Syslog.global.logHost", spec.log_host]];
    if (spec.log_dir !== undefined) settings.push(["Syslog.global.logDir", spec.log_dir]);
    if (spec.default_rotate !== undefined) settings.push(["Syslog.global.defaultRotate", String(spec.default_rotate)]);
    const values = settings.map(([key, val]) => `<vim25:OptionValue xsi:type="vim25:OptionValue"><vim25:key>${xmlEscape(key)}</vim25:key><vim25:value>${xmlEscape(val)}</vim25:value></vim25:OptionValue>`).join("");
    await soap.call(`<vim25:UpdateOptions><vim25:_this type="OptionManager">${xmlEscape(refs.advancedOption)}</vim25:_this><vim25:changedValue>${values}</vim25:changedValue></vim25:UpdateOptions>`);
    return transport.okResult("esxi_syslog_configure", [{ cmd: "UpdateOptions", args: settings.map(([key, val]) => `${key}=${val}`) }], `Configured syslog on ${host.name}`);
  });
}

export async function getEsxiLockdownInfo(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<Record<string, unknown>> {
  live(transport); const refs = await resolveEsxiConfigRefs(transport, host, esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    const rows = await soap.retrieveProps("HostSystem", [refs.hostRef], ["config.lockdownMode"]);
    const exceptions = await soap.call(`<vim25:QueryLockdownExceptions><vim25:_this type="HostAccessManager">${xmlEscape(refs.hostAccessManager)}</vim25:_this></vim25:QueryLockdownExceptions>`);
    return { mode: rows[0]?.text("config.lockdownMode") ?? null, exception_users: decodeList(xmlTag(exceptions, "returnval") ?? exceptions, "string") };
  });
}

export function validateLockdown(mode: string, users?: string[]): void {
  if (!["lockdownDisabled", "lockdownNormal", "lockdownStrict"].includes(mode)) throw new Error("Invalid lockdown mode");
  if (users && (users.length > 128 || users.some((u) => !u.trim() || u.length > 256 || /[\r\n\0]/.test(u)))) throw new Error("Invalid lockdown exception users");
}

export async function configureEsxiLockdown(transport: VcenterTransport, host: HypervisorHost, mode: "lockdownDisabled" | "lockdownNormal" | "lockdownStrict", exceptionUsers?: string[], esxiHostRef?: string): Promise<DriverExecutionResult> {
  live(transport);
  validateLockdown(mode, exceptionUsers);
  const refs = await resolveEsxiConfigRefs(transport, host, esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    if (exceptionUsers !== undefined) await soap.call(`<vim25:UpdateLockdownExceptions><vim25:_this type="HostAccessManager">${xmlEscape(refs.hostAccessManager)}</vim25:_this>${exceptionUsers.map((u) => `<vim25:users>${xmlEscape(u.trim())}</vim25:users>`).join("")}</vim25:UpdateLockdownExceptions>`);
    await soap.call(`<vim25:ChangeLockdownMode><vim25:_this type="HostAccessManager">${xmlEscape(refs.hostAccessManager)}</vim25:_this><vim25:mode>${mode}</vim25:mode></vim25:ChangeLockdownMode>`);
    return transport.okResult("esxi_lockdown_configure", [{ cmd: "ChangeLockdownMode", args: [mode] }], `Changed lockdown mode on ${host.name}`);
  });
}

export async function getEsxiCertificateStatus(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<Record<string, unknown>> {
  live(transport); const refs = await resolveEsxiConfigRefs(transport, host, esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    const rows = await soap.retrieveProps("HostCertificateManager", [refs.certificateManager], ["certificateInfo"]);
    const cert = rows[0]?.props.get("certificateInfo") ?? "";
    return Object.fromEntries(["subject", "issuer", "notBefore", "notAfter", "status", "thumbprint"].map((key) => [key, value(cert, key)]));
  });
}

export interface ReplaceCertificateOptions {
  certificatePem?: string;
  caPem?: string;
  mode?: "openca" | "custom";
  signCsr?: (csrPem: string, hostName: string) => { certificatePem: string; caPem: string } | Promise<{ certificatePem: string; caPem: string }>;
}

export async function replaceEsxiHostCertificate(transport: VcenterTransport, host: HypervisorHost, opts: ReplaceCertificateOptions, esxiHostRef?: string): Promise<DriverExecutionResult> {
  live(transport);
  const refs = await resolveEsxiConfigRefs(transport, host, esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    let certificatePem = opts.certificatePem;
    let caPem = opts.caPem;
    if (opts.mode === "openca") {
      if (!opts.signCsr) throw new Error("OpenCA CSR signer is required");
      const csrResult = await soap.call(`<vim25:GenerateCertificateSigningRequest><vim25:_this type="HostCertificateManager">${xmlEscape(refs.certificateManager)}</vim25:_this><vim25:useIpAddressAsCommonName>false</vim25:useIpAddressAsCommonName></vim25:GenerateCertificateSigningRequest>`);
      const csrPem = xmlUnescape(xmlTag(csrResult, "returnval") ?? "").trim();
      if (!csrPem) throw new Error("ESXi returned an empty certificate signing request");
      const signed = await opts.signCsr(csrPem, refs.hostName);
      certificatePem = signed.certificatePem;
      caPem = signed.caPem;
    }
    if (!certificatePem) throw new Error("certificatePem is required");
    if (caPem) await soap.call(`<vim25:ReplaceCACertificatesAndCRLs><vim25:_this type="HostCertificateManager">${xmlEscape(refs.certificateManager)}</vim25:_this><vim25:caCert>${xmlEscape(caPem)}</vim25:caCert></vim25:ReplaceCACertificatesAndCRLs>`);
    await soap.call(`<vim25:InstallServerCertificate><vim25:_this type="HostCertificateManager">${xmlEscape(refs.certificateManager)}</vim25:_this><vim25:cert>${xmlEscape(certificatePem)}</vim25:cert></vim25:InstallServerCertificate>`);
    return transport.okResult("esxi_certificate_replace", [{ cmd: "InstallServerCertificate", args: [opts.mode ?? "custom"] }], `Installed host certificate on ${host.name}`);
  });
}

export async function getEsxiProfilesAndVlcm(transport: VcenterTransport, host: HypervisorHost): Promise<Record<string, unknown>> {
  live(transport);
  const profiles = await transport.withSoap(host, async (soap) => {
    const hpmRef = soap.serviceContent.hostProfileManager;
    if (!hpmRef) return [];
    try {
      const rows = await soap.retrieveProps("HostProfileManager", [hpmRef], ["profile"]);
      return decodeList(rows[0]?.props.get("profile") ?? "", "ManagedObjectReference");
    } catch (error) {
      if (error instanceof Error && /^vCenter SOAP: (?!HTTP \d+$)/.test(error.message)) return [];
      throw error;
    }
  });
  return transport.withRestOr<Record<string, unknown>>(host, async (call) => {
    const clustersRes = await call("GET", "/api/vcenter/cluster");
    if (!clustersRes.ok) {
      if (clustersRes.status === 400 || clustersRes.status === 404) return { profiles, vlcm: { mode: "classic_baselines" } };
      throw new Error(`Unable to list vCenter clusters: HTTP ${clustersRes.status}`);
    }
    const clusters = await clustersRes.json() as Array<Record<string, unknown>>;
    const preferredCluster = host.cluster_id
      ? clusters.find((c) => c.cluster === host.cluster_id || c.name === host.cluster_id)
      : undefined;
    const picked = preferredCluster ?? clusters[0];
    const clusterId = typeof picked?.cluster === "string" ? picked.cluster : typeof picked?.name === "string" ? picked.name : null;
    if (!clusterId) return { profiles, vlcm: { mode: "classic_baselines" } };
    const path = `/api/esx/settings/clusters/${encodeURIComponent(clusterId)}/software`;
    const [state, compliance] = await Promise.all([call("GET", path), call("GET", `${path}/compliance`)]);
    if (state.status === 400 || state.status === 404 || compliance.status === 400 || compliance.status === 404) return { profiles, vlcm: { mode: "classic_baselines" } };
    if (!state.ok || !compliance.ok) throw new Error("Unable to read vLCM cluster software state");
    return { profiles, vlcm: { mode: "desired_state", software: await state.json(), compliance: await compliance.json() } };
  }, () => ({ profiles, vlcm: { mode: "classic_baselines" } }));
}

export type EsxiLifecycleAction =
  | "vlcm_scan"
  | "vlcm_precheck"
  | "vlcm_stage"
  | "vlcm_apply"
  | "vlcm_draft_update"
  | "profile_check"
  | "profile_apply"
  | "profile_extract"
  | "profile_attach";

export function validateLifecycleAction(spec: { action: string; clusterId?: string; profileRef?: string }): void {
  const allowed = ["vlcm_scan", "vlcm_precheck", "vlcm_stage", "vlcm_apply", "vlcm_draft_update", "profile_check", "profile_apply", "profile_extract", "profile_attach"];
  if (!allowed.includes(spec.action)) throw new Error("Invalid lifecycle action");
  if (spec.action.startsWith("vlcm_") && !spec.clusterId?.trim()) throw new Error("clusterId is required for vLCM actions");
  if (spec.action.startsWith("profile_") && spec.action !== "profile_extract" && !spec.profileRef?.trim()) throw new Error("profileRef is required");
}

export async function triggerVlcmOrProfileAction(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: {
    action: EsxiLifecycleAction;
    clusterId?: string;
    profileRef?: string;
    esxiHostRef?: string;
    hosts?: string[];
    acceptEula?: boolean;
    imageSpec?: Record<string, unknown>;
    answerFile?: Record<string, unknown>;
    profileName?: string;
  },
): Promise<DriverExecutionResult> {
  live(transport);
  validateLifecycleAction(spec);
  if (spec.action.startsWith("vlcm_")) {
    return transport.withRest(host, async (call) => {
      const base = `/api/esx/settings/clusters/${encodeURIComponent(spec.clusterId!)}/software`;
      if (spec.action === "vlcm_draft_update") {
        const res = await call("POST", `${base}/drafts`, { metadata: { description: "OpenSphere desired-state update" }, ...(spec.imageSpec ?? {}) });
        if (!res.ok) throw new Error(`vLCM draft update failed: HTTP ${res.status}`);
        return transport.okResult("esxi_vlcm_draft_update", [{ cmd: "POST", args: [`${base}/drafts`] }], "vLCM desired-state image draft created");
      }
      const verb = spec.action === "vlcm_scan" ? "check" : spec.action === "vlcm_precheck" ? "precheck" : spec.action === "vlcm_stage" ? "stage" : "apply";
      const path = `${base}?action=${verb}`;
      const body = verb === "apply" ? { accept_eula: spec.acceptEula !== false, ...(spec.hosts?.length ? { hosts: spec.hosts } : {}) } : undefined;
      const res = await call("POST", path, body);
      if (!res.ok) throw new Error(`vLCM ${verb} failed: HTTP ${res.status}`);
      return transport.okResult(`esxi_vlcm_${verb}`, [{ cmd: "POST", args: [path] }], `vLCM ${verb} started`);
    });
  }
  const refs = await resolveEsxiConfigRefs(transport, host, spec.esxiHostRef);
  return transport.withSoap(host, async (soap) => {
    const hpmRef = soap.serviceContent.hostProfileManager;
    if (spec.action === "profile_check") {
      const check = await soap.call(`<vim25:CheckProfileCompliance_Task><vim25:_this type="HostProfile">${xmlEscape(spec.profileRef!)}</vim25:_this><vim25:entity type="HostSystem">${xmlEscape(refs.hostRef)}</vim25:entity></vim25:CheckProfileCompliance_Task>`);
      const task = xmlUnescape(xmlTag(check, "returnval") ?? "").trim();
      return transport.okResult("esxi_profile_check", [{ cmd: "CheckProfileCompliance_Task", args: [spec.profileRef!] }], "Host profile compliance check started", { task });
    }
    if (!hpmRef) throw new Error("HostProfileManager is unavailable");
    if (spec.action === "profile_extract") {
      const name = spec.profileName?.trim() || `profile-${host.name}`;
      const res = await soap.call(`<vim25:CreateProfile><vim25:_this type="HostProfileManager">${xmlEscape(hpmRef)}</vim25:_this><vim25:createSpec xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="HostProfileHostBasedConfigSpec"><vim25:name>${xmlEscape(name)}</vim25:name><vim25:host type="HostSystem">${xmlEscape(refs.hostRef)}</vim25:host></vim25:createSpec></vim25:CreateProfile>`);
      return transport.okResult("esxi_profile_extract", [{ cmd: "CreateProfile", args: [name, refs.hostRef] }], `Extracted host profile ${name}`, { profile: xmlUnescape(xmlTag(res, "returnval") ?? "").trim() });
    }
    if (spec.action === "profile_attach") {
      await soap.call(`<vim25:AssociateProfile><vim25:_this type="HostProfile">${xmlEscape(spec.profileRef!)}</vim25:_this><vim25:entity type="HostSystem">${xmlEscape(refs.hostRef)}</vim25:entity></vim25:AssociateProfile>`);
      return transport.okResult("esxi_profile_attach", [{ cmd: "AssociateProfile", args: [spec.profileRef!, refs.hostRef] }], "Host profile attached");
    }
    const answerXml = spec.answerFile
      ? `<vim25:deferredParam>${Object.entries(spec.answerFile).map(([k, v]) => `<vim25:parameter><vim25:key>${xmlEscape(k)}</vim25:key><vim25:value>${xmlEscape(String(v))}</vim25:value></vim25:parameter>`).join("")}</vim25:deferredParam>`
      : "";
    const execute = await soap.call(`<vim25:ExecuteHostProfile><vim25:_this type="HostProfile">${xmlEscape(spec.profileRef!)}</vim25:_this><vim25:host type="HostSystem">${xmlEscape(refs.hostRef)}</vim25:host>${answerXml}</vim25:ExecuteHostProfile>`);
    const config = xmlTag(xmlTag(execute, "returnval") ?? "", "configSpec") ?? "";
    const applied = await soap.call(`<vim25:ApplyHostConfig_Task><vim25:_this type="HostProfileManager">${xmlEscape(hpmRef)}</vim25:_this><vim25:host type="HostSystem">${xmlEscape(refs.hostRef)}</vim25:host><vim25:configSpec>${config}</vim25:configSpec></vim25:ApplyHostConfig_Task>`);
    return transport.okResult("esxi_profile_apply", [{ cmd: "ApplyHostConfig_Task", args: [spec.profileRef!] }], "Host profile application started", { task: xmlUnescape(xmlTag(applied, "returnval") ?? "").trim() });
  });
}
