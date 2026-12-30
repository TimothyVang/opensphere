import assert from "node:assert/strict";
import test from "node:test";
import { crossVcenterRelocate, inspectFaultTolerance, changeFaultTolerance } from "../apps/server/src/drivers/vcenter/xvc-ft.js";
import type { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { ParsedSoapObject, VcenterSoapSession } from "../apps/server/src/drivers/vcenter/types.js";
import type { HypervisorHost, HypervisorVmSpec } from "../apps/server/src/drivers/index.js";
import { xvcFtMcpModule } from "../apps/server/src/mcp/tools-xvc-ft.js";
import type { ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import { getVmFaultTolerance, relocateVmCrossVcenter, setVmFaultTolerance } from "../apps/server/src/virtualization/vcenter-xvc-ft.js";

function object(ref: string, values: Record<string, string>): ParsedSoapObject {
  return { ref, type: "", props: new Map(Object.entries(values)), text: (name) => values[name] ?? null, num: () => null, bool: (name) => values[name] === "true" ? true : values[name] === "false" ? false : null };
}

function harness(fail = false) {
  const calls: string[] = [];
  const soapHosts: HypervisorHost[] = [];
  const source = { id: "source", name: "source", address: "http://source", driver: "esxi-bridge" } as HypervisorHost;
  const target = { id: "target", name: "target", address: "http://target", driver: "esxi-bridge", credentials: { username: "private-user", password: "private-password" } } as HypervisorHost;
  const vm = { id: "vm", external_id: "vm-1" } as HypervisorVmSpec;
  const session = (isTarget: boolean): VcenterSoapSession => ({
    host: isTarget ? target : source, baseUrl: isTarget ? "http://target" : "http://source", cookie: "", serviceContent: { instanceUuid: "target-uuid" } as VcenterSoapSession["serviceContent"],
    call: async (xml) => { calls.push(xml); return "<returnval>task-1</returnval>"; },
    waitTask: async () => { if (fail) throw new Error("secret from remote error"); return { taskId: "task-1", resultXml: "" }; },
    createContainerView: async (type) => ({ viewRef: "view", refs: type === "HostSystem" ? ["host-1", "host-2"] : ["vm-2"], destroy: async () => {} }),
    retrieveProps: async (type, _refs, paths) => type === "HostSystem" ? (paths.includes("parent") ? [object("host-1", { parent: "domain-c1" })] : [object("host-1", { name: "target" }), object("host-2", { name: "other" })]) : type === "ClusterComputeResource" ? [object("domain-c1", { host: "<ManagedObjectReference>host-1</ManagedObjectReference><ManagedObjectReference>host-2</ManagedObjectReference>", "configuration.dasConfig.enabled": "true" })] : [object(isTarget ? "vm-2" : "vm-1", { "config.uuid": "vm-uuid", "config.ftInfo": "<role>primary</role><secondaryVM>vm-2</secondaryVM>", "runtime.faultToleranceState": "running", "runtime.host": "host-1" })],
    fetchWithCookie: async () => new Response(), resolveNfcUrl: (url) => url,
  });
  const transport = { canExecuteLiveHttp: () => true, withSoap: async <T>(host: HypervisorHost, fn: (soap: VcenterSoapSession) => Promise<T>) => { soapHosts.push(host); return fn(session(host.id !== source.id)); }, credentials: () => ({ user: "global-user", pass: "global-password" }), baseUrl: (host: HypervisorHost) => host.address, vmRef: (value: HypervisorVmSpec) => value.external_id ?? value.id } as unknown as VcenterTransport;
  return { calls, soapHosts, source, target, vm, transport };
}

test("cross-vCenter ServiceLocator follows XSD sequence and returns only target VM identity", async () => {
  const h = harness();
  const result = await crossVcenterRelocate(h.transport, h.transport, h.source, h.target, h.vm, { target_host_id: "target", target_datastore_ref: "datastore-1", target_pool_ref: "resgroup-1", target_folder_ref: "group-v1", ssl_thumbprint: "AA:BB" });
  assert.equal(result, "vm-2");
  const xml = h.calls.find((call) => call.includes("RelocateVM_Task"));
  assert.ok(xml);
  const positions = ["<vim25:instanceUuid>", "<vim25:url>", "<vim25:credential ", "<vim25:sslThumbprint>", "<vim25:folder ", "<vim25:datastore ", "<vim25:pool ", "<vim25:host "].map((tag) => xml.indexOf(tag));
  assert.ok(positions.every((position, index) => position >= 0 && (index === 0 || position > positions[index - 1])));
  assert.doesNotMatch(JSON.stringify(result), /private-user|private-password/);
  assert.doesNotMatch(xml, /migratePriority/);
});

test("cross-vCenter faults do not disclose remote fault text", async () => {
  const h = harness(true);
  await assert.rejects(() => crossVcenterRelocate(h.transport, h.transport, h.source, h.target, h.vm, { target_host_id: "target", target_datastore_ref: "datastore-1" }), (err: Error) => !err.message.includes("secret"));
});

test("fault tolerance reads status and invokes both task methods", async () => {
  const h = harness();
  const status = await inspectFaultTolerance(h.transport, h.source, h.vm);
  assert.equal(status.state, "running");
  assert.equal(status.role, "primary");
  assert.equal(status.compatible, false);
  assert.equal(status.ft_logging_verified, false);
  assert.equal(status.cluster_compatible, true);
  assert.ok(Array.isArray(status.compatibility_reasons));
  await changeFaultTolerance(h.transport, h.source, h.vm, "enable", "host-2");
  await changeFaultTolerance(h.transport, h.source, h.vm, "enable", "host-2", "datastore-1");
  await changeFaultTolerance(h.transport, h.source, h.vm, "turn_off");
  assert.ok(h.calls.some((xml) => xml.includes("CreateSecondaryVMEx_Task") && !xml.includes("<vim25:spec>")));
  assert.ok(h.calls.some((xml) => xml.includes("<vim25:metaDataPath><vim25:metaDataDatastore type=\"Datastore\">datastore-1</vim25:metaDataDatastore></vim25:metaDataPath><vim25:secondaryVmSpec><vim25:vmConfig type=\"Datastore\">datastore-1</vim25:vmConfig></vim25:secondaryVmSpec>")));
  assert.ok(h.calls.some((xml) => xml.includes("TurnOffFaultToleranceForVM_Task")));
});

test("an HA cluster may ask vCenter to admit FT when logging is unverified", async () => {
  const h = harness();
  const ctx = {
    getVmAndHost: () => ({ host: h.source, spec: h.vm }),
    vcenterFor: () => h.transport,
    fleet: { vmGuardReason: () => null },
    sso: { recordAudit: () => {} },
  } as unknown as ParityServerContext;
  await setVmFaultTolerance(ctx, "vm", "enable", "user");
  assert.ok(h.calls.some((xml) => xml.includes("CreateSecondaryVMEx_Task")));
});

test("dry run applies VM guard and excludes credentials", async () => {
  const ctx = { db: { prepare: () => ({ get: () => ({ host_id: "source", driver: "esxi-bridge" }) }) }, fleet: { vmGuardReason: () => "protected VM" } } as unknown as ParityServerContext;
  const plan = await xvcFtMcpModule.planDryRun?.("opensphere_manage_xvc_and_ft", { vm_id: "vm", action: "enable", ssl_thumbprint: "private-value", target_username: "secret-user", target_password: "secret-pass" }, ctx, {} as AuthPrincipal);
  assert.equal(plan?.valid, false);
  assert.ok(plan?.errors.includes("protected VM"));
  assert.doesNotMatch(JSON.stringify(plan), /private-value|secret-user|secret-pass/);
});

test("relocation commits host only after successful task and never audits credentials", async () => {
  for (const fail of [false, true]) {
    const h = harness(fail);
    const updates: unknown[][] = [];
    const audits: unknown[][] = [];
    const ctx = {
      getVmAndHost: () => ({ vm: { id: "vm" }, host: h.source, spec: h.vm }),
      getHost: () => h.target,
      vcenterFor: () => h.transport,
      db: { prepare: () => ({ run: (...values: unknown[]) => updates.push(values) }) },
      sso: { recordAudit: (...values: unknown[]) => audits.push(values) },
      fleet: { vmGuardReason: () => null, syncHostInventory: async () => ({}) },
    } as unknown as ParityServerContext;
    const operation = relocateVmCrossVcenter(ctx, "vm", { target_host_id: "target", target_datastore_ref: "datastore-1" }, "user");
    if (fail) await assert.rejects(operation);
    else {
      const result = await operation;
      assert.equal(result.host_id, "target");
      assert.deepEqual(updates, [["target", "vm-2", "vm"]]);
      assert.doesNotMatch(JSON.stringify(result), /private-user|private-password/);
    }
    if (fail) assert.equal(updates.length, 0);
    assert.doesNotMatch(JSON.stringify(audits), /private-user|private-password|secret/);
  }
});

test("offline operations do not open SOAP sessions or update inventory", async () => {
  const h = harness();
  let sessions = 0;
  let updates = 0;
  const offline = {
    canExecuteLiveHttp: () => false,
    withSoap: () => { sessions++; throw new Error("unexpected SOAP"); },
    dryRun: (operation: string) => ({ ok: true, operation, dry_run: true, live_executed: false }),
  } as unknown as VcenterTransport;
  const ctx = {
    getVmAndHost: () => ({ host: h.source, spec: h.vm }),
    getHost: () => h.target,
    vcenterFor: () => offline,
    db: { prepare: () => ({ run: () => { updates++; } }) },
    fleet: { vmGuardReason: () => null },
  } as unknown as ParityServerContext;
  const relocation = await relocateVmCrossVcenter(ctx, "vm", { target_host_id: "target", target_datastore_ref: "datastore-1" }, "user");
  const ft = await setVmFaultTolerance(ctx, "vm", "enable", "user");
  const directFt = await changeFaultTolerance(offline, h.source, h.vm, "enable");
  assert.ok(directFt && directFt.dry_run);
  assert.equal(relocation.dry_run, true);
  assert.equal(ft.dry_run, true);
  await assert.rejects(() => inspectFaultTolerance(offline, h.source, h.vm), /requires live vCenter access/);
  assert.equal(sessions, 0);
  assert.equal(updates, 0);
});

test("destination credentials never fall back to global credentials", async () => {
  const h = harness();
  const target = { ...h.target, id: "no-credentials-test", credentials: undefined };
  await assert.rejects(
    () => crossVcenterRelocate(h.transport, h.transport, h.source, target, h.vm, { target_host_id: "target", target_datastore_ref: "datastore-1" }),
    /Target vCenter credentials \(target_username and target_password\) are required for cross-vCenter relocation/,
  );
  assert.equal(h.calls.length, 0);
});

test("simulator fault tolerance inspection does not contact vCenter", async () => {
  const h = harness();
  const ctx = { getVmAndHost: () => ({ host: { ...h.source, driver: "simulator" }, spec: h.vm }), vcenterFor: () => { throw new Error("unexpected transport"); } } as unknown as ParityServerContext;
  const status = await getVmFaultTolerance(ctx, "vm");
  assert.equal(status.state, "notConfigured");
  assert.equal(status.compatible, false);
});

test("explicit destination credentials are used without appearing in the response", async () => {
  const h = harness();
  const result = await crossVcenterRelocate(h.transport, h.transport, h.source, { ...h.target, credentials: undefined }, h.vm, {
    target_host_id: "target", target_datastore_ref: "datastore-1", target_username: "explicit-user", target_password: "explicit-pass",
  });
  assert.equal(result, "vm-2");
  const xml = h.calls.find((call) => call.includes("RelocateVM_Task")) ?? "";
  assert.match(xml, /explicit-user/);
  assert.match(xml, /explicit-pass/);
  assert.equal(h.soapHosts[0].credentials?.username, "explicit-user");
  assert.equal(h.soapHosts[0].credentials?.password, "explicit-pass");
  assert.doesNotMatch(JSON.stringify(result), /explicit-user|explicit-pass/);
});

test("destination per-host environment credentials authenticate SOAP and ServiceLocator", async () => {
  const h = harness();
  const userKey = "OPENSPHERE_VCENTER_USER_TARGET_ENV_TEST";
  const passwordKey = "OPENSPHERE_VCENTER_PASSWORD_TARGET_ENV_TEST";
  const oldUser = process.env[userKey];
  const oldPassword = process.env[passwordKey];
  process.env[userKey] = "env-user";
  process.env[passwordKey] = "env-password";
  try {
    const target = { ...h.target, id: "target-env.test", credentials: undefined };
    const input = { target_host_id: target.id, target_datastore_ref: "datastore-1" };
    await crossVcenterRelocate(h.transport, h.transport, h.source, target, h.vm, input);
    assert.equal(h.soapHosts[0].credentials?.username, "env-user");
    assert.equal(h.soapHosts[0].credentials?.password, "env-password");
    const xml = h.calls.find((call) => call.includes("RelocateVM_Task")) ?? "";
    assert.match(xml, /<vim25:username>env-user<\/vim25:username>/);
    assert.match(xml, /<vim25:password>env-password<\/vim25:password>/);

    await crossVcenterRelocate(h.transport, h.transport, h.source, { ...target, credentials: h.target.credentials }, h.vm, { ...input, target_username: "partial-user" });
    assert.equal(h.soapHosts[2].credentials?.username, "private-user");
    assert.equal(h.soapHosts[2].credentials?.password, "private-password");
    await crossVcenterRelocate(h.transport, h.transport, h.source, target, h.vm, { ...input, target_username: "request-user", target_password: "request-password" });
    assert.equal(h.soapHosts[4].credentials?.username, "request-user");
    assert.equal(h.soapHosts[4].credentials?.password, "request-password");
  } finally {
    if (oldUser === undefined) delete process.env[userKey]; else process.env[userKey] = oldUser;
    if (oldPassword === undefined) delete process.env[passwordKey]; else process.env[passwordKey] = oldPassword;
  }
});
