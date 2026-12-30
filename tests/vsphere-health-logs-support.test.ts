import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import assert from "node:assert/strict";
import test from "node:test";
import type { HypervisorHost } from "../apps/server/src/drivers/index.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { browseDiagnosticLog, exportVmwareLog, generateSupportBundle, getEsxiHealth, parseNumericSensors, queryDiagnosticLogs, validateSupportBundleUrl } from "../apps/server/src/drivers/vcenter/health-logs-support.js";
import { healthLogsSupportRestHandler } from "../apps/server/src/virtualization/vcenter-health-logs-support.js";
import type { ParityHttpHelpers, ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { healthLogsSupportMcpModule } from "../apps/server/src/mcp/tools-health-logs-support.js";

const host: HypervisorHost = { id: "host-a", name: "esxi-01.lab.test", address: "esxi-01.lab.test", driver: "esxi-bridge", credentials: { username: "root", password: "secret" } };

test("HostNumericSensorInfo scales readings and preserves health state", () => {
  const sensors = parseNumericSensors(`<HostNumericSensorInfo><name>CPU temperature</name><healthState><key>green</key></healthState><currentReading>425</currentReading><unitModifier>-1</unitModifier><baseUnits>degrees C</baseUnits><rateUnits></rateUnits><sensorType>temperature</sensorType></HostNumericSensorInfo>`);
  assert.equal(sensors[0]?.value, 42.5);
  assert.equal(sensors[0]?.health_state, "green");
  assert.equal(sensors[0]?.base_units, "degrees C");
});

function fakeVcenter(_mode: "logs" | "bundle" | "vm-log" = "logs", options: { vmPathOnly?: boolean; folderResponse?: () => Response; datacenterFallback?: boolean; missingDatacenter?: boolean } = {}) {
  const requests: Array<{ url: string; body: string; headers: Headers }> = [];
  const fetcher = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const body = typeof init?.body === "string" ? init.body : "";
    const headers = new Headers(init?.headers);
    requests.push({ url, body, headers });
    if (url.endsWith("/api/session")) return init?.method === "DELETE" ? new Response(null, { status: 204 }) : new Response('"session-token"', { status: 200 });
    if (url.includes("/folder/")) return options.folderResponse?.() ?? new Response("vm log tail", { status: 206, headers: { "content-range": "bytes 9-20/21" } });
    const op = /<vim25:([A-Za-z0-9_]+)>/.exec(body)?.[1] ?? "";
    let result = "";
    if (op === "RetrieveServiceContent") result = "<returnval><sessionManager>sm-1</sessionManager><propertyCollector>pc-1</propertyCollector><rootFolder>root-1</rootFolder><viewManager>vm-1</viewManager><taskManager>tm-1</taskManager><diagnosticManager>diag-1</diagnosticManager></returnval>";
    else if (op === "CreateContainerView") result = "<returnval>view-1</returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("ContainerView")) result = options.missingDatacenter ? "<returnval/>" : `<returnval><objects><obj type="ContainerView">view-1</obj><propSet><name>view</name><val><ManagedObjectReference>${options.datacenterFallback ? "dc-1" : "host-1"}</ManagedObjectReference></val></propSet></objects></returnval>`;
    else if (op === "RetrievePropertiesEx" && body.includes("HostSystem")) {
      if (body.includes("VirtualMachine")) result = "";
      else if (body.includes("runtime.healthSystemRuntime")) result = "<returnval><objects><obj type=\"HostSystem\">host-1</obj><propSet><name>runtime.healthSystemRuntime</name><val><systemHealthInfo><overallStatus>green</overallStatus><numericSensorInfo><HostNumericSensorInfo><name>fan</name><healthState>green</healthState><currentReading>10</currentReading><unitModifier>0</unitModifier><baseUnits>RPM</baseUnits><sensorType>fan</sensorType></HostNumericSensorInfo></numericSensorInfo></systemHealthInfo><hardwareStatusInfo><cpuStatusInfo><name>CPU0</name><status><key>green</key></status></cpuStatusInfo></hardwareStatusInfo></val></propSet></objects></returnval>";
      else result = "<returnval><objects><obj type=\"HostSystem\">host-1</obj><propSet><name>name</name><val>esxi-01.lab.test</val></propSet></objects></returnval>";
    } else if (op === "QueryDescriptions") result = "<returnval><DiagnosticManagerLogDescriptor><key>hostd</key><fileName>hostd.log</fileName><summary>Host agent</summary><lineCount>42</lineCount></DiagnosticManagerLogDescriptor></returnval>";
    else if (op === "BrowseDiagnosticLog") result = "<returnval><lineStart>20</lineStart><lineEnd>21</lineEnd><lineText>one</lineText><lineText>two</lineText></returnval>";
    else if (op === "GenerateLogBundles_Task") result = "<returnval>task-1</returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("Task")) result = "<returnval><objects><obj type=\"Task\">task-1</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val><url>https://esxi-01.lab.test/bundle.tgz?token=x</url></val></propSet></objects></returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("VirtualMachine")) result = `<returnval><objects><obj type="VirtualMachine">vm-1</obj>${options.vmPathOnly ? "" : "<propSet><name>config.files.logDirectory</name><val>[datastore1] vm-folder</val></propSet>"}<propSet><name>config.files.vmPathName</name><val>[datastore1] vm-folder/vm.vmx</val></propSet><propSet><name>parent</name><val>folder-1</val></propSet></objects></returnval>`;
    else if (op === "RetrievePropertiesEx" && body.includes("Folder")) result = options.datacenterFallback || options.missingDatacenter ? "<returnval/>" : "<returnval><objects><obj type=\"Folder\">folder-1</obj><propSet><name>name</name><val>VM</val></propSet><propSet><name>parent</name><val>datacenter-1</val></propSet></objects></returnval>";
    else if (op === "RetrievePropertiesEx" && body.includes("Datacenter")) result = "<returnval><objects><obj type=\"Datacenter\">datacenter-1</obj><propSet><name>name</name><val>DC1</val></propSet></objects></returnval>";
    const resultBody = `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>${result}</soapenv:Body></soapenv:Envelope>`;
    return new Response(resultBody, { status: 200, headers: { "set-cookie": "vmware_soap_session=abc; Path=/" } });
  };
  return { transport: new VcenterTransport(fetcher, true), requests };
}
test("Host health parses runtime sensor and overall status", async () => {
  const health = await getEsxiHealth(fakeVcenter().transport, host);
  assert.equal(health.overall_status, "green");
  assert.equal(health.cpu_status[0]?.health_state, "green");
  assert.equal(health.sensors[0]?.health_state, "green");
});

test("QueryDescriptions and BrowseDiagnosticLog return descriptors and enforce line bounds", async () => {
  const fake = fakeVcenter();
  const descriptors = await queryDiagnosticLogs(fake.transport, host);
  assert.equal(descriptors[0]?.key, "hostd");
  const result = await browseDiagnosticLog(fake.transport, host, "hostd", 20, 2);
  assert.deepEqual(result.lines, ["one", "two"]);
  assert.ok(fake.requests.some((request) => request.body.includes("<vim25:lines>2</vim25:lines>")));
  await assert.rejects(browseDiagnosticLog(fake.transport, host, "hostd", 0, 501), /between 1 and 500/);
});

test("GenerateLogBundles_Task uses plural operation and validates returned URL hosts", async () => {
  const fake = fakeVcenter("bundle");
  const result = await generateSupportBundle(fake.transport, host);
  assert.ok(fake.requests.some((request) => request.body.includes("<vim25:GenerateLogBundles_Task>")));
  assert.deepEqual(result.urls, ["https://esxi-01.lab.test/bundle.tgz?token=x"]);
  assert.equal(result.cgi_fallback, "https://esxi-01.lab.test/cgi-bin/vm-support.cgi");
  assert.throws(() => validateSupportBundleUrl("https://evil.test/bundle.tgz", host), /untrusted host/);
  assert.equal(new URL(validateSupportBundleUrl("https://user:pass@esxi-01.lab.test/path", host)).username, "");
  assert.throws(() => validateSupportBundleUrl("http://esxi-01.lab.test/bundle.tgz", host), /scheme/);
  assert.throws(() => validateSupportBundleUrl("https://esxi-01.lab.test:8443/bundle.tgz", host), /port/);
  const customPortHost = { ...host, address: "https://vc.lab.test:8443" };
  assert.equal(validateSupportBundleUrl("https://vc.lab.test:8443/bundle", customPortHost), "https://vc.lab.test:8443/bundle");
  assert.throws(() => validateSupportBundleUrl("https://vc.lab.test:9443/bundle", customPortHost), /port/);
  assert.equal(validateSupportBundleUrl("https://esxi.lab.test/bundle", customPortHost, ["esxi.lab.test"]), "https://esxi.lab.test/bundle");
  assert.throws(() => validateSupportBundleUrl("https://esxi.lab.test:8443/bundle", customPortHost, ["esxi.lab.test"]), /port/);
  const localHost = { ...host, address: "http://127.0.0.1:8080" };
  assert.equal(validateSupportBundleUrl("http://127.0.0.1:8080/bundle", localHost), "http://127.0.0.1:8080/bundle");
  assert.throws(() => validateSupportBundleUrl("http://127.0.0.1:8081/bundle", localHost), /origin/);
  assert.throws(() => validateSupportBundleUrl("https://127.0.0.1:8080/bundle", localHost), /origin/);
});

test("vmware.log export streams a bounded /folder tail through the session cookie", async () => {
  const fake = fakeVcenter("vm-log");
  const result = await exportVmwareLog(fake.transport, host, "vm-1", "vm-1", 1024);
  assert.equal(result.content, "vm log tail");
  assert.equal(result.size_bytes, 11);
  const request = fake.requests.find((entry) => entry.url.includes("/folder/"));
  assert.ok(request?.url.includes("dcPath=DC1"));
  assert.ok(request?.headers.get("range") === "bytes=-1024");
});

test("vmware.log uses the parent folder of vmPathName when logDirectory is empty", async () => {
  const fake = fakeVcenter("vm-log", { vmPathOnly: true });
  const result = await exportVmwareLog(fake.transport, host, "vm-1", "vm-1");
  assert.equal(result.log_path, "[datastore1] vm-folder/vmware.log");
  assert.ok(fake.requests.some((request) => request.url.includes("/folder/vm-folder/vmware.log?")));
});

test("vmware.log resolves datacenter from the container view or the ESXi default", async () => {
  const view = fakeVcenter("vm-log", { datacenterFallback: true });
  await exportVmwareLog(view.transport, host, "vm-1", "vm-1");
  assert.ok(view.requests.some((request) => request.url.includes("dcPath=DC1")));
  const missing = fakeVcenter("vm-log", { missingDatacenter: true });
  await exportVmwareLog(missing.transport, host, "vm-1", "vm-1");
  assert.ok(missing.requests.some((request) => request.url.includes("dcPath=ha-datacenter")));
});

test("vmware.log cancels oversized streams at the hard limit", async () => {
  let cancelled = false;
  let pulls = 0;
  const fake = fakeVcenter("vm-log", { folderResponse: () => new Response(new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls += 1;
      controller.enqueue(new Uint8Array(65536).fill(65 + pulls % 26));
    },
    cancel() { cancelled = true; },
  }), { status: 200 }) });
  const result = await exportVmwareLog(fake.transport, host, "vm-1", "vm-1", 1024);
  assert.equal(result.size_bytes, 1024);
  assert.equal(result.content, String.fromCharCode(65 + 8 % 26).repeat(1024));
  assert.equal(cancelled, true);
  assert.ok(pulls <= 9);
});

test("simulator health/log fallback and REST auth levels are enforced before lookups", async () => {
  const authRoles: string[] = [];
  const http = {
    pathname: "/api/v1/hosts/missing/esxi/logs", method: "GET", url: new URL("http://local/api/v1/hosts/missing/esxi/logs"), clientIp: "127.0.0.1",
    requireAuth(role: string) { authRoles.push(role); return null; }, readJsonBody: async () => ({}), readRawBuffer: async () => Buffer.alloc(0), sendJson() {}, sendProblem() {}, replyIdem() {}, req: {} as never, res: {} as never,
  } as ParityHttpHelpers;
  const ctx = {} as ParityServerContext;
  assert.equal(await healthLogsSupportRestHandler(ctx, http), true);
  assert.deepEqual(authRoles, ["Administrator"]);
  const bundleAuth = { ...http, pathname: "/api/v1/hosts/missing/esxi/support-bundle", method: "POST", url: new URL("http://local/api/v1/hosts/missing/esxi/support-bundle") };
  assert.equal(await healthLogsSupportRestHandler({} as unknown as ParityServerContext, bundleAuth), true);
  assert.deepEqual(authRoles, ["Administrator", "Administrator"]);
  const simulator = { id: "sim", name: "sim", address: "sim", driver: "simulator", credentials: { username: "x", password: "x" } } as HypervisorHost;
  const simCtx = { getHost: () => simulator } as unknown as ParityServerContext;
  const healthHttp = { ...http, pathname: "/api/v1/hosts/sim/esxi/health", url: new URL("http://local/api/v1/hosts/sim/esxi/health"), requireAuth: () => ({ username: "admin", role: "ReadOnly" } as AuthPrincipal), sendJson(_status: number, value: unknown) { assert.equal((value as { overall_status: string }).overall_status, "green"); } } as ParityHttpHelpers;
  await healthLogsSupportRestHandler(simCtx, healthHttp);
  const logsHttp = { ...http, pathname: "/api/v1/hosts/sim/esxi/logs", url: new URL("http://local/api/v1/hosts/sim/esxi/logs"), requireAuth: () => ({ username: "admin", role: "Administrator" } as AuthPrincipal), sendJson(_status: number, value: unknown) { assert.equal(Array.isArray((value as { logs: unknown[] }).logs), true); } } as ParityHttpHelpers;
  await healthLogsSupportRestHandler(simCtx, logsHttp);
});

test("MCP diagnostic bundle dry-run validates operations without live execution", async () => {
  const ctx = { getHost: () => host } as unknown as ParityServerContext;
  const plan = await healthLogsSupportMcpModule.planDryRun?.("opensphere_export_diagnostic_bundle", { host_id: host.id, dry_run: true }, ctx, {} as never);
  assert.equal(plan?.valid, true);
  assert.equal(plan?.plan.operation, "generate_support_bundle");
  assert.ok(healthLogsSupportMcpModule.tools.every((tool) => tool.inputSchema.additionalProperties === false));
});
