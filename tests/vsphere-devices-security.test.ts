import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { ParityHttpHelpers, ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import { devicesSecurityMcpModule } from "../apps/server/src/mcp/tools-devices-security.js";
import { devicesSecurityRestHandler, inspectDevices, manageDevice, configureSecurity, unregisterVm, parseDevice, parseSecurity, parseRegister } from "../apps/server/src/virtualization/vcenter-devices-security.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { getVmDevicesAndSecurity, manageVmSpecializedDevice, configureVmSecurityAndPolicy, registerVmxOnHost, listVcenterStoragePolicies, listHostPassthroughDevices } from "../apps/server/src/drivers/vcenter/vm-devices-security.js";
import type { HypervisorHost, HypervisorVmSpec } from "../apps/server/src/drivers/index.js";

const host: HypervisorHost = { id: "host-1", name: "host", address: "vc.example", driver: "simulator" };
const spec: HypervisorVmSpec = { id: "vm-1", external_id: "vm-10", name: "guest", guest_os: "linux", vcpus: 2, memory_mb: 2048, disk_gb: 20, power_state: "poweredOff" };
function fixture() {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE vms (id TEXT PRIMARY KEY, name TEXT, power_state TEXT, managed_by TEXT); INSERT INTO vms VALUES ('vm-1','guest','poweredOff',NULL)");
  let reason: string | null = null;
  const operations: string[] = [];
  const context = { db, getVmAndHost: () => ({ vm: db.prepare("SELECT * FROM vms WHERE id='vm-1'").get(), host, spec }), getHost: () => host, fleet: { vmGuardReason: (_id: string, operation: string) => { operations.push(operation); const vm = db.prepare("SELECT managed_by FROM vms WHERE id='vm-1'").get() as { managed_by: string | null } | undefined; return reason ?? (vm?.managed_by === "terraform" && operation !== "power" ? "ERR_MANAGED_VM: terraform managed" : null); } }, sso: { recordAudit: () => undefined } } as unknown as ParityServerContext;
  return { db, context, operations, protect: (value: string | null) => { reason = value; } };
}

test("simulator manages every specialized device by key", async () => {
  const { db, context } = fixture();
  try {
    for (const kind of ["vtpm", "serial", "watchdog", "usb_xhci", "usb_device", "pci", "vgpu"]) {
      const op = parseDevice({ action: "add", kind, ...(kind === "pci" ? { bdf: "0000:02:00.0" } : {}), ...(kind === "usb_device" ? { bdf: "usb:1" } : {}), ...(kind === "vgpu" ? { profile: "nvidia-a10" } : {}) });
      await manageDevice(context, "vm-1", op, "test");
    }
    const snapshot = await inspectDevices(context, "vm-1") as { devices: Array<{ kind: string; key: string }> };
    assert.equal(snapshot.devices.length, 7);
    for (const device of snapshot.devices) await manageDevice(context, "vm-1", parseDevice({ action: "remove", kind: device.kind, device_key: device.key }), "test");
    assert.deepEqual((await inspectDevices(context, "vm-1") as { devices: unknown[] }).devices, []);
  } finally { db.close(); }
});

test("extraConfig is validated, redacted and combined with storage policy", async () => {
  const { db, context } = fixture();
  try {
    await configureSecurity(context, "vm-1", parseSecurity({ extra_config: { "guestinfo.mode": "safe", "guestinfo.token": "private", "guestinfo.userdata": "cloud-init", "guestinfo.metadata": "metadata", "display.mode": "visible" }, storage_policy_id: "policy-1" }), "test");
    const snapshot = await inspectDevices(context, "vm-1", true) as { extra_config: Record<string, string>; storage_policy: string };
    assert.equal(snapshot.extra_config["guestinfo.mode"], "[REDACTED]"); assert.equal(snapshot.extra_config["guestinfo.token"], "[REDACTED]"); assert.equal(snapshot.extra_config["guestinfo.userdata"], "[REDACTED]"); assert.equal(snapshot.extra_config["guestinfo.metadata"], "[REDACTED]"); assert.equal(snapshot.extra_config["display.mode"], "visible"); assert.equal(snapshot.storage_policy, "policy-1");
    const readonly = await devicesSecurityMcpModule.execute("opensphere_get_vm_devices", { vm_id: "vm-1" }, context, { username: "reader", role: "ReadOnly" } as AuthPrincipal) as { extra_config: Record<string, string> };
    assert.equal(readonly.extra_config["display.mode"], "[REDACTED]");
    const admin = await devicesSecurityMcpModule.execute("opensphere_get_vm_devices", { vm_id: "vm-1" }, context, { username: "admin", role: "Administrator" } as AuthPrincipal) as { extra_config: Record<string, string> };
    assert.equal(admin.extra_config["display.mode"], "visible");
    let restResult: unknown;
    await devicesSecurityRestHandler(context, { pathname: "/api/v1/vms/vm-1/devices", method: "GET", requireAuth: () => ({ username: "reader", role: "ReadOnly" }), sendJson: (_status: number, result: unknown) => { restResult = result; } } as unknown as ParityHttpHelpers);
    const restSnapshot = restResult as { extra_config: Record<string, string> };
    assert.equal(restSnapshot.extra_config["display.mode"], "[REDACTED]");
    await configureSecurity(context, "vm-1", { extra_config: { "display.mode": "[REDACTED]", "guestinfo.userdata": "[REDACTED]" } }, "test");
    const preserved = await inspectDevices(context, "vm-1", true) as { extra_config: Record<string, string> };
    assert.equal(preserved.extra_config["display.mode"], "visible");
    assert.deepEqual(parseSecurity({ extra_config: { "guestinfo.userdata": "[REDACTED]" } }), { extra_config: {} });
    assert.throws(() => parseSecurity({ extra_config: { "isolation.tools.copy.disable": "false" } }));
    assert.throws(() => parseSecurity({ extra_config: { "bad key": "x" } }));
    assert.throws(() => parseSecurity({ extra_config: { good: "x\ny" } }));
    assert.throws(() => parseRegister({ vmx_datastore_path: "[ds] folder/../bad.vmx" }));
    assert.equal(parseRegister({ vmx_datastore_path: "[ds] folder/guest.vmx" }).vmx_datastore_path, "[ds] folder/guest.vmx");
    assert.equal(parseRegister({ vmx_datastore_path: "[ds] folder/guest.vmx", esxi_host_ref: "host-2" }).esxi_host_ref, "host-2");
    assert.throws(() => parseRegister({ vmx_datastore_path: "[ds] folder/guest.vmx", esxi_host_ref: "../bad" }));
    const registerSchema = devicesSecurityMcpModule.tools.find((tool) => tool.name === "opensphere_register_vmx")?.inputSchema.properties as Record<string, unknown>;
    assert.ok(registerSchema.esxi_host_ref);
  } finally { db.close(); }
});

test("protected VM cannot mutate or unregister, and unregister preserves disks", async () => {
  const { db, context, protect } = fixture();
  try {
    protect("ERR_PROTECTED_VM: guest is protected");
    await assert.rejects(manageDevice(context, "vm-1", parseDevice({ action: "add", kind: "vtpm" }), "test"), /ERR_PROTECTED_VM/);
    await assert.rejects(unregisterVm(context, "vm-1", "test"), /ERR_PROTECTED_VM/);
    assert.ok(db.prepare("SELECT id FROM vms WHERE id='vm-1'").get());
    protect(null); await unregisterVm(context, "vm-1", "test"); assert.equal(db.prepare("SELECT id FROM vms WHERE id='vm-1'").get(), undefined);
  } finally { db.close(); }
});

test("Terraform-managed VMs reject device and security changes with the correct guard", async () => {
  const { db, context, operations } = fixture();
  try {
    db.prepare("UPDATE vms SET managed_by = 'terraform' WHERE id = 'vm-1'").run();
    await assert.rejects(manageDevice(context, "vm-1", parseDevice({ action: "add", kind: "vtpm" }), "test"), /ERR_MANAGED_VM/);
    await assert.rejects(manageDevice(context, "vm-1", parseDevice({ action: "remove", kind: "usb_controller", device_key: "123" }), "test"), /ERR_MANAGED_VM/);
    await assert.rejects(configureSecurity(context, "vm-1", { extra_config: { "guestinfo.mode": "safe" } }, "test"), /ERR_MANAGED_VM/);
    await assert.rejects(unregisterVm(context, "vm-1", "test"), /ERR_MANAGED_VM/);
    assert.deepEqual(operations, ["reconfigure", "reconfigure", "reconfigure", "delete"]);
  } finally { db.close(); }
});

test("vCenter removes an attached USB controller by its reported kind", async () => {
  const requests: string[] = [];
  const fake = new VcenterTransport(async (input, init) => {
    const url = String(input); const body = String(init?.body ?? ""); requests.push(body);
    if (url.endsWith("/api/session")) return Response.json("session");
    if (body.includes("config.hardware.device")) return new Response('<returnval><objects><obj type="VirtualMachine">vm-10</obj><propSet><name>config.hardware.device</name><val><VirtualDevice xsi:type="VirtualUSBController"><key>123</key></VirtualDevice></val></propSet></objects></returnval>');
    if (body.includes("ReconfigVM_Task")) return new Response("<returnval>task-1</returnval>");
    if (body.includes("info.state")) return new Response('<returnval><objects><obj type="Task">task-1</obj><propSet><name>info.state</name><val>success</val></propSet></objects></returnval>');
    return new Response("<returnval/>");
  });
  const result = await manageVmSpecializedDevice(fake, { ...host, driver: "esxi-bridge" }, spec, parseDevice({ action: "remove", kind: "usb_controller", device_key: "123" }));
  assert.equal(result.ok, true);
  assert.ok(requests.some(body => body.includes("VirtualUSBController") && body.includes("<vim25:operation>remove</vim25:operation>")));
});

test("MCP mutation dry-run is offline, validates guards and does not change devices", async () => {
  const { db, context, protect, operations } = fixture();
  try {
    const principal = { username: "test" } as AuthPrincipal;
    const args = { vm_id: "vm-1", action: "add", kind: "vtpm", dry_run: true };
    const plan = await devicesSecurityMcpModule.planDryRun!("opensphere_manage_vm_device", args, context, principal);
    assert.equal(plan?.valid, true); assert.deepEqual((await inspectDevices(context, "vm-1") as { devices: unknown[] }).devices, []);
    const removal = await devicesSecurityMcpModule.planDryRun!("opensphere_manage_vm_device", { vm_id: "vm-1", action: "remove", kind: "usb_controller", device_key: "123", dry_run: true }, context, principal);
    const security = await devicesSecurityMcpModule.planDryRun!("opensphere_configure_vm_security", { vm_id: "vm-1", extra_config: { "guestinfo.mode": "safe" }, dry_run: true }, context, principal);
    const unregister = await devicesSecurityMcpModule.planDryRun!("opensphere_unregister_vm", { vm_id: "vm-1", dry_run: true }, context, principal);
    assert.equal(removal?.valid, true); assert.equal(security?.valid, true); assert.equal(unregister?.valid, true);
    const registration = await devicesSecurityMcpModule.planDryRun!("opensphere_register_vmx", { host_id: host.id, vmx_datastore_path: "[ds] guest/guest.vmx", esxi_host_ref: "host-2", dry_run: true }, context, principal);
    assert.equal(registration?.valid, true);
    assert.equal(registration?.plan.esxi_host_ref, "host-2");
    assert.deepEqual(operations, ["reconfigure", "reconfigure", "reconfigure", "delete"]);
    protect("ERR_PROTECTED_VM: guest is protected");
    const denied = await devicesSecurityMcpModule.planDryRun!("opensphere_manage_vm_device", args, context, principal); assert.equal(denied?.valid, false);
  } finally { db.close(); }
});

test("vCenter redacts guestinfo cloud-init metadata and user data", async () => {
  const fake = new VcenterTransport(async (input, init) => {
    const url = String(input); const body = String(init?.body ?? "");
    if (url.endsWith("/api/session")) return Response.json("session");
    if (url.includes("/storage/policy")) return new Response("", { status: 404 });
    if (body.includes("RetrievePropertiesEx")) return new Response('<returnval><objects><obj type="VirtualMachine">vm-10</obj><propSet><name>config.extraConfig</name><val><OptionValue><key>guestinfo.userdata</key><value>cloud-init</value></OptionValue><OptionValue><key>guestinfo.metadata</key><value>metadata</value></OptionValue></val></propSet></objects></returnval>');
    return new Response("<returnval/>");
  });
  const snapshot = await getVmDevicesAndSecurity(fake, { ...host, driver: "esxi-bridge" }, spec);
  assert.equal(snapshot.extra_config["guestinfo.userdata"], "[REDACTED]");
  assert.equal(snapshot.extra_config["guestinfo.metadata"], "[REDACTED]");
});

test("vCenter driver does not contact network when live drivers are disabled", async () => {
  const old = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  try {
    const offline = new VcenterTransport(); const remote = { ...host, driver: "esxi-bridge" as const };
    const snapshot = await getVmDevicesAndSecurity(offline, remote, spec); assert.ok(snapshot);
    const result = await manageVmSpecializedDevice(offline, remote, spec, parseDevice({ action: "add", kind: "vtpm" }));
    assert.equal(result.live_executed, false); assert.equal(result.dry_run, true);
  } finally { if (old === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS; else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = old; }
});

test("fake vCenter device inspection redacts secrets and tolerates missing policy", async () => {
  const calls: string[] = [];
  const fake = new VcenterTransport(async (input, init) => {
    const url = String(input); const body = String(init?.body ?? ""); calls.push(`${init?.method ?? "GET"} ${url} ${body}`);
    if (url.endsWith("/api/session")) return new Response(JSON.stringify("session"), { status: 200 });
    if (url.includes("/storage/policy")) return new Response("", { status: 404 });
    if (url.endsWith("/sdk") && body.includes("RetrievePropertiesEx")) return new Response(`<returnval><objects><obj type="VirtualMachine">vm-10</obj><propSet><name>config.hardware.device</name><val><VirtualDevice xsi:type="VirtualTPM"><key>110</key></VirtualDevice><VirtualDevice xsi:type="VirtualSerialPort"><key>111</key></VirtualDevice><VirtualDevice xsi:type="VirtualWatchdog"><key>112</key></VirtualDevice><VirtualDevice xsi:type="VirtualUSBXHCIController"><key>113</key></VirtualDevice><VirtualDevice xsi:type="VirtualUSB"><key>114</key></VirtualDevice><VirtualDevice xsi:type="VirtualPCIPassthrough"><key>115</key><backing xsi:type="VirtualPCIPassthroughDeviceBackingInfo"><id>0000:02:00.0</id></backing></VirtualDevice><VirtualDevice xsi:type="VirtualPCIPassthrough"><key>116</key><backing xsi:type="VirtualPCIPassthroughVmiopBackingInfo"><vgpu>profile-a</vgpu></backing></VirtualDevice></val></propSet><propSet><name>config.extraConfig</name><val><OptionValue><key>guestinfo.token</key><value>secret</value></OptionValue></val></propSet></objects></returnval>`);
    return new Response("<returnval/>");
  });
  const snapshot = await getVmDevicesAndSecurity(fake, { ...host, driver: "esxi-bridge" }, spec);
  assert.deepEqual(snapshot.devices.map((d) => d.kind), ["vtpm", "serial", "watchdog", "usb_xhci", "usb_device", "pci", "vgpu"]);
  assert.notEqual(snapshot.extra_config["guestinfo.token"], "secret");
  assert.equal(snapshot.storage_policy, null);
  assert.ok(calls.some((call) => call.includes("config.flags.enableLogging")));
});

test("vCenter unregister fault leaves the inventory row untouched", async () => {
  const { db, context } = fixture();
  const remote = { ...host, driver: "esxi-bridge" as const };
  const fake = new VcenterTransport(async (input, init) => {
    const body = String(init?.body ?? "");
    if (String(input).endsWith("/sdk") && body.includes("UnregisterVM")) return new Response("<faultstring>permission denied</faultstring>", { status: 500 });
    if (body.includes("RetrievePropertiesEx")) return new Response('<returnval><objects><obj type="VirtualMachine">vm-10</obj><propSet><name>runtime.powerState</name><val>poweredOff</val></propSet></objects></returnval>');
    return new Response("<returnval/>");
  });
  const remoteContext = { ...context, getVmAndHost: () => ({ vm: db.prepare("SELECT * FROM vms WHERE id='vm-1'").get(), host: remote, spec }), vcenterFor: () => fake } as ParityServerContext;
  try {
    await assert.rejects(unregisterVm(remoteContext, "vm-1", "test"), /permission denied/);
    assert.ok(db.prepare("SELECT id FROM vms WHERE id='vm-1'").get());
  } finally { db.close(); }
});

test("fake vCenter configures policy and extraConfig and returns RegisterVM task result", async () => {
  const requests: string[] = [];
  const fake = new VcenterTransport(async (input, init) => {
    const url = String(input); const method = init?.method ?? "GET"; const body = String(init?.body ?? "");
    requests.push(`${method} ${url} ${body}`);
    if (url.endsWith("/api/session")) return new Response(JSON.stringify("session"));
    if (url.includes("/api/vcenter/storage/policies")) return Response.json([{ policy: "policy-1" }]);
    if (url.includes("/api/vcenter/folder")) return Response.json([{ folder: "group-v1", name: "vm" }]);
    if (url.includes("/api/vcenter/resource-pool")) return Response.json([{ resource_pool: "resgroup-1" }]);
    if (url.endsWith("/api/vcenter/host")) return Response.json([{ host: "host-2", name: "esxi-02.lab.test", connection_state: "DISCONNECTED" }, { host: "host-1", name: "esxi-01.lab.test", connection_state: "CONNECTED" }]);
    if (url.includes("/storage/policy")) return new Response(null, { status: 204 });
    if (body.includes("RetrievePropertiesEx") && body.includes("config.extraConfig")) return new Response('<returnval><objects><obj type="VirtualMachine">vm-10</obj><propSet><name>config.extraConfig</name><val/></propSet></objects></returnval>');
    if (body.includes("ReconfigVM_Task") || body.includes("RegisterVM_Task")) return new Response("<returnval>task-1</returnval>");
    if (body.includes("info.state")) return new Response('<returnval><objects><obj type="Task">task-1</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val><ManagedObjectReference type="VirtualMachine">vm-99</ManagedObjectReference></val></propSet></objects></returnval>');
    if (body.includes("<vim25:pathSet>parent</vim25:pathSet>")) return new Response('<returnval><objects><obj type="HostSystem">host-1</obj><propSet><name>parent</name><val>domain-c1</val></propSet></objects></returnval>');
    if (body.includes("<vim25:pathSet>resourcePool</vim25:pathSet>")) return new Response('<returnval><objects><obj type="ClusterComputeResource">domain-c1</obj><propSet><name>resourcePool</name><val>resgroup-1</val></propSet></objects></returnval>');
    return new Response("<returnval/>");
  });
  const remote = { ...host, name: "esxi-01.lab.test", address: "192.0.2.25", driver: "esxi-bridge" as const };
  assert.deepEqual(await listVcenterStoragePolicies(fake, remote), [{ policy: "policy-1" }]);
  const updated = await configureVmSecurityAndPolicy(fake, remote, spec, { extra_config: { "guestinfo.mode": "safe", "guestinfo.userdata": "[REDACTED]" }, storage_policy_id: "policy-1" });
  assert.equal(updated.ok, true);
  assert.ok(requests.some((request) => request.includes("PATCH") && request.includes("/storage/policy")));
  assert.ok(requests.some((request) => request.includes("guestinfo.mode")));
  assert.ok(requests.every((request) => !request.includes("[REDACTED]") && !request.includes("guestinfo.userdata")));
  const registered = await registerVmxOnHost(fake, remote, { vmx_datastore_path: "[ds] guest/guest.vmx" });
  assert.equal(registered.data?.vm_external_id, "vm-99");
  assert.ok(requests.some((request) => request.includes("RegisterVM_Task") && request.includes('<vim25:host type="HostSystem">host-1</vim25:host>')));
  await registerVmxOnHost(fake, remote, { vmx_datastore_path: "[ds] guest/guest.vmx", esxi_host_ref: "host-2" });
  assert.ok(requests.some((request) => request.includes("RegisterVM_Task") && request.includes('<vim25:host type="HostSystem">host-2</vim25:host>')));
});

test("failed storage policy update leaves extraConfig untouched and failed reconfiguration restores policy", async () => {
  const changes: string[] = [], policies: string[] = [];
  let failPolicy = true;
  const fake = new VcenterTransport(async (input, init) => {
    const url = String(input); const body = String(init?.body ?? "");
    if (url.endsWith("/api/session")) return Response.json("session");
    if (url.includes("/storage/policy")) {
      if (init?.method === "GET") return Response.json({ vm_home: { policy: "policy-old" } });
      policies.push(JSON.parse(body).policy as string);
      return failPolicy ? new Response("policy failed", { status: 500 }) : new Response(null, { status: 204 });
    }
    if (body.includes("ReconfigVM_Task")) { changes.push(body); return new Response("<faultstring>reconfiguration failed</faultstring>", { status: 500 }); }
    return new Response("<returnval/>");
  });
  const update = { extra_config: { "display.new": "new" }, storage_policy_id: "policy-1" };
  await assert.rejects(configureVmSecurityAndPolicy(fake, { ...host, driver: "esxi-bridge" }, spec, update), /storage\/policy: HTTP 500|policy failed/);
  assert.equal(changes.length, 0);
  failPolicy = false;
  await assert.rejects(configureVmSecurityAndPolicy(fake, { ...host, driver: "esxi-bridge" }, spec, update), /reconfiguration failed/);
  assert.equal(changes.length, 1);
  assert.deepEqual(policies, ["policy-1", "policy-1", "policy-old"]);
});

test("fake vCenter lists host PCI passthrough and vGPU profiles", async () => {
  const fake = new VcenterTransport(async (_input, init) => {
    const body = String(init?.body ?? "");
    if (body.includes("CreateContainerView")) return new Response("<returnval>view-1</returnval>");
    if (body.includes("<vim25:type>ContainerView</vim25:type>")) return new Response('<returnval><objects><obj type="ContainerView">view-1</obj><propSet><name>view</name><val><ManagedObjectReference type="HostSystem">host-1</ManagedObjectReference></val></propSet></objects></returnval>');
    if (body.includes("hardware.pciDevice")) return new Response('<returnval><objects><obj type="HostSystem">host-1</obj><propSet><name>hardware.pciDevice</name><val><HostPciDevice><id>0000:02:00.0</id><deviceName>GPU</deviceName><vendorId>4318</vendorId><deviceId>123</deviceId></HostPciDevice></val></propSet><propSet><name>config.pciPassthruInfo</name><val><HostPciPassthruInfo><id>0000:02:00.0</id><passthruEnabled>true</passthruEnabled></HostPciPassthruInfo></val></propSet><propSet><name>config.graphicsInfo</name><val><HostGraphicsInfo><pciId>0000:02:00.0</pciId><sharedPassthruGpuTypes>profile-a</sharedPassthruGpuTypes></HostGraphicsInfo></val></propSet></objects></returnval>');
    return new Response("<returnval/>");
  });
  const devices = await listHostPassthroughDevices(fake, { ...host, driver: "esxi-bridge" });
  assert.equal(devices[0]?.id, "0000:02:00.0");
  assert.equal(devices[0]?.passthrough_enabled, true);
  assert.deepEqual(devices[0]?.vgpu_profiles, ["profile-a"]);
});
