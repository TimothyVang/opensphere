import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import type { HypervisorHost } from "../apps/server/src/drivers/index.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { ParityHttpHelpers, ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { esxiConfigVlcmRestHandler } from "../apps/server/src/virtualization/vcenter-esxi-config-vlcm.js";
import { configureEsxiLockdown, configureEsxiNtp, configureEsxiSyslog, getEsxiLockdownInfo, getEsxiNtpAndSyslog, getEsxiProfilesAndVlcm, replaceEsxiHostCertificate, triggerVlcmOrProfileAction } from "../apps/server/src/drivers/vcenter/esxi-config-vlcm.js";
import { esxiConfigVlcmMcpModule } from "../apps/server/src/mcp/tools-esxi-config-vlcm.js";
import { derBitString, derInt, derNull, derOid, derSeq, derSet, derTag, derUtf8 } from "../apps/server/src/sso/crypto.js";

const host: HypervisorHost = { id: "host-id", name: "lab-vcenter", address: "vcenter.test", driver: "esxi-bridge", credentials: { username: "root", password: "secret" } };

function makeCsr(modulusLength = 2048) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength });
  const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8("esxi-01.lab.test"))));
  const info = derSeq(derInt(Buffer.from([0])), subject, publicKey.export({ format: "der", type: "spki" }) as Buffer, derTag(0xa0, Buffer.alloc(0)));
  const signatureAlgorithm = derSeq(derOid("1.2.840.113549.1.1.11"), derNull());
  const csrDer = derSeq(info, signatureAlgorithm, derBitString(crypto.sign("RSA-SHA256", info, privateKey)));
  const pem = `-----BEGIN CERTIFICATE REQUEST-----\n${csrDer.toString("base64").match(/.{1,64}/g)?.join("\n")}\n-----END CERTIFICATE REQUEST-----\n`;
  return { pem, publicKey };
}

test("ESXi config driver rejects every operation when live vCenter access is disabled", async () => {
  const transport = new VcenterTransport(async () => { throw new Error("fetch must not run"); }, false);
  await assert.rejects(getEsxiNtpAndSyslog(transport, host), /disabled/);
  await assert.rejects(configureEsxiNtp(transport, host, ["ntp.lab.test"]), /disabled/);
  await assert.rejects(configureEsxiSyslog(transport, host, { log_host: "logs.lab.test" }), /disabled/);
  await assert.rejects(getEsxiLockdownInfo(transport, host), /disabled/);
  await assert.rejects(configureEsxiLockdown(transport, host, "lockdownNormal"), /disabled/);
  await assert.rejects(replaceEsxiHostCertificate(transport, host, { certificatePem: "pem" }), /disabled/);
  await assert.rejects(triggerVlcmOrProfileAction(transport, host, { action: "profile_check", profileRef: "profile-1" }), /disabled/);
});

function fakeVcenter(options: { csrPem?: string; complianceStatus?: number; multiHost?: boolean; noProfiles?: boolean; profileFault?: boolean } = {}) {
  const operations: string[] = [];
  const requests: string[] = [];
  const restPaths: string[] = [];
  const fetcher = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const body = typeof init?.body === "string" ? init.body : "";
    if (url.endsWith("/api/session")) return init?.method === "DELETE" ? new Response(null, { status: 204 }) : new Response('"session-token"', { status: 200 });
    if (url.includes("/api/esx/settings/")) {
      restPaths.push(new URL(url).pathname + new URL(url).search);
      return new Response(JSON.stringify({ compliance: "COMPLIANT" }), { status: url.endsWith("/compliance") && options.complianceStatus ? options.complianceStatus : 200 });
    }
    if (url.includes("/api/vcenter/cluster")) return new Response(JSON.stringify([{ cluster: "domain-c1" }]), { status: 200 });
    const op = /<vim25:([A-Za-z0-9_]+)>/.exec(body)?.[1] ?? "";
    requests.push(body);
    operations.push(op);
    let result = "";
    if (op === "RetrieveServiceContent") result = `<returnval><sessionManager>SessionManager</sessionManager><propertyCollector>PropertyCollector</propertyCollector><rootFolder>group-d1</rootFolder><viewManager>ViewManager</viewManager><taskManager>TaskManager</taskManager>${options.noProfiles ? "" : "<hostProfileManager>profile-manager-1</hostProfileManager>"}</returnval>`;
    else if (op === "CreateContainerView") result = "<returnval>view-1</returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("ContainerView")) result = `<returnval><objects><obj type="ContainerView">view-1</obj><propSet><name>view</name><val><ManagedObjectReference>host-1</ManagedObjectReference>${options.multiHost ? "<ManagedObjectReference>host-2</ManagedObjectReference>" : ""}</val></propSet></objects></returnval>`;
    else if (op === "RetrievePropertiesEx" && body.includes("HostSystem")) result = `<returnval>${(options.multiHost ? [["host-1", "esxi-01.lab.test"], ["host-2", "esxi-02.lab.test"]] : [["host-1", "esxi-01.lab.test"]]).map(([ref, name]) => `<objects><obj type="HostSystem">${ref}</obj><propSet><name>name</name><val>${name}</val></propSet><propSet><name>configManager</name><val><dateTimeSystem>dateTime-1</dateTimeSystem><advancedOption>option-1</advancedOption><hostAccessManager>access-1</hostAccessManager><certificateManager>cert-1</certificateManager></val></propSet><propSet><name>config.lockdownMode</name><val>lockdownNormal</val></propSet></objects>`).join("")}</returnval>`;
    else if (op === "RetrievePropertiesEx" && body.includes("HostDateTimeSystem")) result = "<returnval><objects><obj type=\"HostDateTimeSystem\">dateTime-1</obj><propSet><name>dateTimeInfo</name><val><ntpConfig><server>ntp.lab.test</server></ntpConfig><timeZone><key>UTC</key></timeZone></val></propSet></objects></returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("OptionManager")) result = "<returnval><objects><obj type=\"OptionManager\">option-1</obj><propSet><name>setting</name><val><OptionValue><key>Syslog.global.logHost</key><value>logs.lab.test</value></OptionValue></val></propSet></objects></returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("HostCertificateManager")) result = "<returnval><objects><obj type=\"HostCertificateManager\">cert-1</obj><propSet><name>certificateInfo</name><val><subject>CN=esxi-01</subject><issuer>CN=OpenSphere</issuer><status>valid</status><thumbprint>AA</thumbprint></val></propSet></objects></returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("HostProfileManager")) {
      if (options.profileFault) return new Response("<Fault><faultstring>Not licensed</faultstring></Fault>", { status: 500 });
      result = '<returnval><objects><obj type="HostProfileManager">profile-manager-1</obj><propSet><name>profile</name><val><ManagedObjectReference type="HostProfile">profile-1</ManagedObjectReference></val></propSet></objects></returnval>';
    }
    else if (op === "QueryOptions") result = "<returnval><OptionValue><key>Syslog.global.logHost</key><value>logs.lab.test</value></OptionValue><OptionValue><key>Syslog.global.logDir</key><value>/var/log</value></OptionValue><OptionValue><key>Syslog.global.defaultRotate</key><value>10</value></OptionValue></returnval>";
    else if (op === "QueryDateTime") result = "<returnval>2026-01-01T00:00:00Z</returnval>";
    else if (op === "QueryLockdownExceptions") result = "<returnval><string>root</string></returnval>";
    else if (op === "CheckProfileCompliance_Task") result = "<returnval>task-1</returnval>";
    else if (op === "ExecuteHostProfile") result = "<returnval><configSpec><enabled>true</enabled></configSpec></returnval>";
    else if (op === "GenerateCertificateSigningRequest") result = `<returnval>${options.csrPem ?? ""}</returnval>`;
    return new Response(`<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>${result}</soapenv:Body></soapenv:Envelope>`, { status: 200, headers: { "set-cookie": "vmware_soap_session=abc; Path=/" } });
  };
  return { transport: new VcenterTransport(fetcher, true), operations, requests, restPaths };
}

test("ESXi config requires an explicit host for an ambiguous vCenter", async () => {
  await assert.rejects(getEsxiNtpAndSyslog(fakeVcenter({ multiHost: true }).transport, host), /Multiple ESXi HostSystems/);
  const result = await getEsxiNtpAndSyslog(fakeVcenter().transport, host);
  assert.deepEqual(result.ntp_servers, ["ntp.lab.test"]);
});

test("ESXi NTP, syslog and lockdown changes issue the intended SOAP operations", async () => {
  const { transport, operations, requests } = fakeVcenter();
  const values = await getEsxiNtpAndSyslog(transport, host);
  assert.deepEqual(values.ntp_servers, ["ntp.lab.test"]);
  assert.equal((values.syslog as Record<string, unknown>).log_host, "logs.lab.test");
  const lockdown = await getEsxiLockdownInfo(transport, host);
  assert.deepEqual(lockdown.exception_users, ["root"]);
  await configureEsxiNtp(transport, host, ["ntp2.lab.test"]);
  await configureEsxiSyslog(transport, host, { log_host: "logs2.lab.test", default_rotate: 10 });
  await configureEsxiLockdown(transport, host, "lockdownStrict", ["root"]);
  assert.ok(operations.includes("UpdateDateTimeConfig"));
  assert.ok(operations.includes("UpdateOptions"));
  assert.ok(operations.includes("UpdateLockdownExceptions"));
  assert.ok(operations.includes("ChangeLockdownMode"));
  for (const operation of ["QueryLockdownExceptions", "UpdateLockdownExceptions", "ChangeLockdownMode"]) {
    const request = requests.find((body) => body.includes(`<vim25:${operation}>`))!;
    assert.ok(request.includes('<vim25:_this type="HostAccessManager">access-1</vim25:_this>'));
    assert.ok(!request.includes("<vim25:host>"));
  }
  assert.ok(requests.some((body) => body.includes("<vim25:users>root</vim25:users>")));
  assert.ok(requests.some((body) => body.includes('<vim25:obj type="HostSystem">host-1</vim25:obj>')));
});

test("OpenCA signs ESXi's CSR, persists the certificate, and installs the matching public key", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const csr = makeCsr();
  const { transport, operations } = fakeVcenter({ csrPem: csr.pem });
  try {
    const issuance: { certificate?: { id: string; pem_cert: string; ca_pem: string } } = {};
    await replaceEsxiHostCertificate(transport, host, {
      mode: "openca",
      signCsr: (csrPem) => {
        const certificate = app.pki.signCsr(csrPem, { common_name: host.name, sans: [host.name] });
        issuance.certificate = certificate;
        return { certificatePem: certificate.pem_cert, caPem: certificate.ca_pem };
      },
    });
    assert.ok(issuance.certificate);
    const issued = issuance.certificate;
    const leaf = new crypto.X509Certificate(issued.pem_cert);
    const root = new crypto.X509Certificate(issued.ca_pem);
    assert.equal(leaf.verify(root.publicKey), true);
    assert.deepEqual(leaf.publicKey.export({ format: "der", type: "spki" }), csr.publicKey.export({ format: "der", type: "spki" }));
    const stored = app.db.sqlite.prepare("SELECT COUNT(*) AS n FROM certificates WHERE id = ?").get(issued.id) as { n: number } | undefined;
    assert.equal(stored?.n, 1);
    assert.ok(operations.indexOf("GenerateCertificateSigningRequest") < operations.indexOf("ReplaceCACertificatesAndCRLs"));
    assert.ok(operations.indexOf("ReplaceCACertificatesAndCRLs") < operations.indexOf("InstallServerCertificate"));
  } finally {
    app.db.sqlite.close();
  }
});

test("OpenCA rejects a weak RSA CSR without inserting a certificate", () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const before = app.pki.listCertificates().length;
    assert.throws(() => app.pki.signCsr(makeCsr(1024).pem, {}), /RSA.*2048/);
    assert.equal(app.pki.listCertificates().length, before);
  } finally {
    app.db.sqlite.close();
  }
});

test("OpenCA defaults certificate identity to the selected ESXi node, not vCenter", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const { transport, operations } = fakeVcenter({ csrPem: makeCsr().pem, multiHost: true });
  const vcenterHost = { ...host, name: "vcenter.lab.test" };
  const ctx = { db: app.db.sqlite, getHost: () => vcenterHost, vcenterFor: () => transport } as unknown as ParityServerContext;
  let status = 0;
  const http = {
    pathname: "/api/v1/hosts/host-id/esxi/certificate",
    method: "POST",
    requireAuth: () => ({ username: "admin", role: "Administrator" }),
    readJsonBody: async () => ({ mode: "openca", esxi_host_ref: "host-2" }),
    replyIdem: (code: number) => { status = code; },
  } as unknown as ParityHttpHelpers;
  try {
    assert.equal(await esxiConfigVlcmRestHandler(ctx, http), true);
    assert.equal(status, 200);
    const cert = app.pki.listCertificates().find((item) => item.cert_type === "host_mtls");
    assert.ok(cert);
    assert.equal(cert.common_name, "esxi-02.lab.test");
    assert.deepEqual(cert.sans, ["esxi-02.lab.test"]);
    const leaf = new crypto.X509Certificate(cert.pem_cert);
    assert.match(leaf.subject, /CN=esxi-02\.lab\.test/);
    assert.equal(leaf.subjectAltName, "DNS:esxi-02.lab.test");
    assert.ok(operations.includes("InstallServerCertificate"));
  } finally {
    app.db.sqlite.close();
  }
});

test("MCP OpenCA certificate includes the selected ESXi node alongside explicit SANs", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const { transport } = fakeVcenter({ csrPem: makeCsr().pem, multiHost: true });
  const ctx = { db: app.db.sqlite, getHost: () => ({ ...host, name: "vcenter.lab.test" }), vcenterFor: () => transport } as unknown as ParityServerContext;
  try {
    await esxiConfigVlcmMcpModule.execute("opensphere_replace_esxi_certificate", { host_id: host.id, mode: "openca", esxi_host_ref: "host-2", sans: ["alias.lab.test", "esxi-02.lab.test"] }, ctx, { username: "admin", role: "Administrator" } as AuthPrincipal);
    const cert = app.pki.listCertificates().find((item) => item.cert_type === "host_mtls");
    assert.ok(cert);
    assert.equal(cert.common_name, "esxi-02.lab.test");
    assert.deepEqual(cert.sans, ["esxi-02.lab.test", "alias.lab.test"]);
    assert.match(new crypto.X509Certificate(cert.pem_cert).subjectAltName ?? "", /DNS:esxi-02\.lab\.test/);
  } finally {
    app.db.sqlite.close();
  }
});

test("Host profiles, vLCM compliance, and classic-baseline fallback are read from the fake vCenter", async () => {
  const desired = fakeVcenter();
  await triggerVlcmOrProfileAction(desired.transport, host, { action: "profile_check", profileRef: "profile-1" });
  await triggerVlcmOrProfileAction(desired.transport, host, { action: "profile_apply", profileRef: "profile-1" });
  await triggerVlcmOrProfileAction(desired.transport, host, { action: "vlcm_scan", clusterId: "domain-c1" });
  await replaceEsxiHostCertificate(desired.transport, host, { mode: "custom", certificatePem: "cert", caPem: "ca&cert" });
  const state = await getEsxiProfilesAndVlcm(desired.transport, host);
  assert.deepEqual(state.profiles, ["profile-1"]);
  assert.equal((state.vlcm as Record<string, unknown>).mode, "desired_state");
  assert.ok(desired.restPaths.some((path) => path.endsWith("/software/compliance")));
  assert.ok(desired.operations.includes("CheckProfileCompliance_Task"));
  assert.ok(desired.operations.includes("InstallServerCertificate"));
  assert.ok(desired.requests.some((body) => body.includes("<vim25:type>HostProfileManager</vim25:type>") && body.includes("<vim25:pathSet>profile</vim25:pathSet>") && body.includes('type="HostProfileManager">profile-manager-1')));
  assert.ok(desired.requests.some((body) => body.includes('<vim25:CheckProfileCompliance_Task><vim25:_this type="HostProfile">profile-1</vim25:_this><vim25:entity type="HostSystem">host-1</vim25:entity>')));
  assert.ok(desired.requests.some((body) => body.includes('<vim25:ExecuteHostProfile><vim25:_this type="HostProfile">profile-1</vim25:_this><vim25:host type="HostSystem">host-1</vim25:host>')));
  assert.ok(desired.requests.some((body) => body.includes('<vim25:ApplyHostConfig_Task><vim25:_this type="HostProfileManager">profile-manager-1</vim25:_this><vim25:host type="HostSystem">host-1</vim25:host><vim25:configSpec><enabled>true</enabled></vim25:configSpec>')));
  assert.ok(desired.requests.some((body) => body.includes('<vim25:ReplaceCACertificatesAndCRLs><vim25:_this type="HostCertificateManager">cert-1</vim25:_this><vim25:caCert>ca&amp;cert</vim25:caCert>')));
  for (const option of [{ noProfiles: true }, { profileFault: true }]) {
    const unavailable = fakeVcenter(option);
    assert.deepEqual((await getEsxiProfilesAndVlcm(unavailable.transport, host)).profiles, []);
  }
  const fallback = fakeVcenter({ complianceStatus: 404 });
  const classic = await getEsxiProfilesAndVlcm(fallback.transport, host);
  assert.deepEqual(classic.vlcm, { mode: "classic_baselines" });
});

test("MCP tools enforce Administrator metadata and bounded dry-run schemas", async () => {
  for (const tool of esxiConfigVlcmMcpModule.tools) {
    if (!tool.name.includes("get_esxi_config")) assert.equal(tool.minRole, "Administrator");
    assert.equal(tool.inputSchema.additionalProperties, false);
  }
  const lockdown = esxiConfigVlcmMcpModule.tools.find((tool) => tool.name === "opensphere_configure_esxi_lockdown");
  assert.equal(lockdown?.destructive, true);
  const properties = lockdown?.inputSchema.properties as Record<string, unknown> | undefined;
  assert.ok(properties && "dry_run" in properties);
  const context = { getHost: () => host } as unknown as ParityServerContext;
  const principal = { username: "admin" } as AuthPrincipal;
  const plan = await esxiConfigVlcmMcpModule.planDryRun?.(
    "opensphere_configure_esxi_lockdown",
    { host_id: host.id, mode: "lockdownStrict", dry_run: true },
    context,
    principal,
  );
  assert.equal(plan?.valid, true);
  for (const [tool, args] of [
    ["opensphere_configure_esxi_ntp_syslog", { ntp_servers: ["bad host"] }],
    ["opensphere_configure_esxi_lockdown", { mode: "invalid" }],
    ["opensphere_replace_esxi_certificate", { mode: "custom" }],
    ["opensphere_manage_esxi_lifecycle", { action: "vlcm_scan" }],
    ["opensphere_manage_esxi_lifecycle", { action: "profile_apply" }],
  ] as const) {
    const invalid = await esxiConfigVlcmMcpModule.planDryRun?.(tool, { host_id: host.id, dry_run: true, ...args }, context, principal);
    assert.equal(invalid?.valid, false);
  }
});

test("REST handlers enforce ReadOnly and Administrator RBAC before looking up hosts", async () => {
  const roles: string[] = [];
  const ctx = { getHost: () => { throw new Error("host lookup must not run before auth"); } } as unknown as ParityServerContext;
  const makeHttp = (pathname: string, method: string) => ({
    req: null,
    res: null,
    url: new URL(`http://opensphere.test${pathname}`),
    pathname,
    method,
    clientIp: "127.0.0.1",
    requireAuth: (role: string) => { roles.push(role); return null; },
    readJsonBody: async () => ({}),
    readRawBuffer: async () => Buffer.alloc(0),
    sendJson: () => undefined,
    sendProblem: () => undefined,
    replyIdem: () => undefined,
  }) as unknown as ParityHttpHelpers;
  assert.equal(await esxiConfigVlcmRestHandler(ctx, makeHttp("/api/v1/hosts/host-id/esxi/config", "GET")), true);
  assert.equal(await esxiConfigVlcmRestHandler(ctx, makeHttp("/api/v1/hosts/host-id/esxi/ntp", "PATCH")), true);
  assert.deepEqual(roles, ["ReadOnly", "Administrator"]);
});
