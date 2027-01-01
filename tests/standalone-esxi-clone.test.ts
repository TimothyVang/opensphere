import assert from "node:assert/strict";
import test from "node:test";
import { OpenSphereDB } from "../apps/server/src/db/database.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry, type HypervisorHost, type HypervisorVmSpec } from "../apps/server/src/drivers/index.js";
import { wrapConsoleText } from "../apps/server/src/console/rfb-server.js";
import { queryDiagnosticLogs } from "../apps/server/src/drivers/vcenter/health-logs-support.js";
import { listRemoteDatastores, listRemoteNetworks, listVmPlacementBindings } from "../apps/server/src/drivers/vcenter/storage-network.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { getVmDevicesAndSecurity, listVcenterStoragePolicies } from "../apps/server/src/drivers/vcenter/vm-devices-security.js";
import { getVmHardwareAndOptions } from "../apps/server/src/drivers/vcenter/vm-hardware.js";
import { SsoService } from "../apps/server/src/sso/oidc.js";
import { FleetEngine } from "../apps/server/src/virtualization/engine.js";
import { randomVmMac } from "../apps/server/src/virtualization/mac.js";
import { vmUsage } from "../apps/web/src/format.js";

const host: HypervisorHost = { id: "h", name: "esxi", address: "192.0.2.50", driver: "esxi-bridge", credentials: { username: "root", password: "pw" } };
const web: HypervisorVmSpec = { id: "v1", external_id: "1", name: "web", guest_os: "Ubuntu", vcpus: 1, memory_mb: 512, disk_gb: 2, mac_address: "00:50:56:01:02:03" };
const copy: HypervisorVmSpec = { ...web, id: "v2", external_id: undefined, name: "web-copy", mac_address: "00:50:56:0a:0b:0c" };

/** As ESXi 8.0.3 reports a VM with two snapshots: the disk in use is a delta whose backing lists its parents. */
const devices =
  `<VirtualDevice xsi:type="ParaVirtualSCSIController"><key>1000</key><controllerKey>100</controllerKey><unitNumber>3</unitNumber></VirtualDevice>` +
  `<VirtualDevice xsi:type="VirtualDisk"><key>2000</key><backing xsi:type="VirtualDiskFlatVer2BackingInfo">` +
  `<fileName>[datastore1] web/web-000002.vmdk</fileName><diskMode>persistent</diskMode><thinProvisioned>true</thinProvisioned>` +
  `<parent><fileName>[datastore1] web/web-000001.vmdk</fileName><diskMode>persistent</diskMode>` +
  `<parent><fileName>[datastore1] web/web.vmdk</fileName><diskMode>persistent</diskMode></parent></parent></backing>` +
  `<controllerKey>1000</controllerKey><unitNumber>0</unitNumber><capacityInKB>2097152</capacityInKB></VirtualDevice>` +
  `<VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><controllerKey>100</controllerKey><unitNumber>7</unitNumber>` +
  `<addressType>manual</addressType><macAddress>00:50:56:01:02:03</macAddress></VirtualDevice>` +
  `<VirtualDevice xsi:type="VirtualIDEController"><key>200</key></VirtualDevice>`;

function fakeEsxi(
  options: { powerState?: string; fail?: string | string[]; fault?: string; sessionStatus?: number; devices?: string; registerTask?: "error" | "lost" } = {},
) {
  const calls: { op: string; body: string }[] = [];
  const reply = (body: string, status = 200) => new Response(body, { status, headers: { "set-cookie": "vmware_soap_session=x; Path=/" } });
  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    if (init?.method === "HEAD" && String(input).includes("/folder/iso/tools.iso?dcPath=ha-datacenter&dsName=datastore1")) return new Response(null, { status: 200 });
    if (!String(input).endsWith("/sdk")) return new Response("Unsupported content type", { status: options.sessionStatus ?? 400 });
    const body = String(init?.body ?? "");
    const op = /<soapenv:Body><vim25:(\w+)/.exec(body)?.[1] ?? "";
    calls.push({ op, body });
    if ([options.fail].flat().includes(op)) {
      return reply(`<soapenv:Fault><faultstring>${options.fault}</faultstring><detail><${options.fault}Fault xsi:type="${options.fault}"/></detail></soapenv:Fault>`, 500);
    }
    if (op === "RetrieveServiceContent") {
      return reply(
        `<returnval><sessionManager>ha-sessionmgr</sessionManager><propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector><rootFolder>root</rootFolder>` +
          `<diagnosticManager>ha-diagnosticmanager</diagnosticManager><fileManager>ha-nfc-file-manager</fileManager><virtualDiskManager>ha-vdiskmanager</virtualDiskManager>` +
          `<about><fullName>VMware ESXi 8.0.3</fullName><apiType>HostAgent</apiType><apiVersion>8.0.3.0</apiVersion></about></returnval>`,
      );
    }
    if (op.startsWith("RetrieveProperties")) {
      if (!body.includes(">ha-property-collector</vim25:_this>")) {
        return reply("<soapenv:Fault><faultstring>The object 'vmodl.query.PropertyCollector:propertyCollector' has already been deleted</faultstring></soapenv:Fault>", 500);
      }
      const objects = (type: string, ref: string, props: string) => reply(`<objects><obj type="${type}">${ref}</obj>${props}</objects>`);
      const prop = (name: string, val: string) => `<propSet><name>${name}</name><val>${val}</val></propSet>`;
      if (body.includes("<vim25:type>Task</vim25:type>")) {
        if (options.registerTask && calls.at(-2)?.op === "RegisterVM_Task") {
          return options.registerTask === "error"
            ? objects("Task", "t", prop("info.state", "error") + prop("info.error", "<localizedMessage>The name is taken</localizedMessage>"))
            : reply("<soapenv:Fault><faultstring>The session is not authenticated</faultstring></soapenv:Fault>", 500);
        }
        return objects("Task", "t", prop("info.state", "success") + `<propSet><name>info.result</name><val type="VirtualMachine">2</val></propSet>`);
      }
      if (body.includes("<vim25:type>HostSystem</vim25:type>")) {
        return objects("HostSystem", "ha-host",
          prop("network", `<ManagedObjectReference type="Network">HaNetwork-Lab LAN</ManagedObjectReference>`) +
            prop("datastore", `<ManagedObjectReference type="Datastore">ds-1</ManagedObjectReference>`));
      }
      if (body.includes("<vim25:type>Network</vim25:type>")) return objects("Network", "HaNetwork-Lab LAN", prop("name", "Lab LAN"));
      if (body.includes("<vim25:type>ContainerView</vim25:type>")) {
        return objects("ContainerView", "view", prop("view", `<ManagedObjectReference type="VirtualMachine">1</ManagedObjectReference>`));
      }
      if (body.includes("<vim25:type>Datastore</vim25:type>")) return objects("Datastore", "ds-1", prop("name", "datastore1") + prop("summary.type", "VMFS") + prop("summary.capacity", "73014444032") + prop("summary.freeSpace", "70866960384"));
      return objects("VirtualMachine", "1",
        prop("config.files.vmPathName", "[datastore1] web/web.vmx") + prop("config.hardware.device", options.devices ?? devices) +
          prop("runtime.powerState", options.powerState ?? "poweredOff") +
          prop("summary.quickStats.overallCpuUsage", "320") + prop("summary.runtime.maxCpuUsage", "3200") +
          prop("summary.quickStats.guestMemoryUsage", "128") + prop("summary.config.memorySizeMB", "512"));
    }
    if (op === "QueryDescriptions") {
      return body.includes("<vim25:host")
        ? reply("<soapenv:Fault><faultstring>A specified parameter was not correct: host</faultstring></soapenv:Fault>", 500)
        : reply("<returnval><key>hostd</key><fileName>/var/log/hostd.log</fileName><creator>hostd</creator></returnval>");
    }
    if (op === "CreateContainerView") return reply("<returnval>view</returnval>");
    return reply(op.endsWith("_Task") ? '<returnval type="Task">t</returnval>' : "<ok/>");
  };
  const sent = (op: string) => calls.filter((call) => call.op === op).map((call) => call.body);
  return { adapter: new EsxiBridgeAdapter(undefined, fetchFn), transport: new VcenterTransport(fetchFn, true), sent };
}

test("cloning a VM with snapshots copies its one disk and gives the clone its own disk and MAC", async () => {
  const { adapter, sent } = fakeEsxi();
  const result = await adapter.cloneVm(host, web, copy);
  assert.equal(result.ok, true, result.detail);

  const copies = sent("CopyVirtualDisk_Task");
  assert.equal(copies.length, 1);
  assert.match(copies[0]!, /\[datastore1\] web\/web-000002\.vmdk/);

  const [reconfigure] = sent("ReconfigVM_Task");
  assert.ok(reconfigure);
  assert.match(reconfigure, /_this type="VirtualMachine">2</);
  assert.match(reconfigure, /<vim25:fileName>\[datastore1\] web-copy\/web-copy\.vmdk</);
  assert.doesNotMatch(reconfigure, /\] web\//, "the clone must not use a file of the source");
  assert.doesNotMatch(reconfigure, /00:50:56:01:02:03/, "the clone must not use the source's MAC address");
  assert.match(reconfigure, /00:50:56:0a:0b:0c/);
  assert.doesNotMatch(reconfigure, /destroy/, "removing the source's disk from the clone must not delete the file");
});

test("a clone never writes into a folder that already exists", async () => {
  const { adapter, sent } = fakeEsxi({ fail: "MakeDirectory", fault: "FileAlreadyExists" });
  const result = await adapter.cloneVm(host, web, copy);
  assert.equal(result.ok, false);
  assert.match(result.detail, /already exists on the host/);
  assert.equal(sent("CopyVirtualDisk_Task").length, 0);
  assert.equal(sent("DeleteDatastoreFile_Task").length, 0);
});

for (const powerState of ["poweredOn", "suspended"]) {
  test(`a ${powerState} VM is not cloned`, async () => {
    const { adapter, sent } = fakeEsxi({ powerState });
    const result = await adapter.cloneVm(host, web, copy);
    assert.equal(result.ok, false);
    assert.match(result.detail, /Power off web first/);
    assert.equal(sent("MakeDirectory").length, 0);
  });
}

test("a clone that fails after it was registered is unregistered, never destroyed", async () => {
  const { adapter, sent } = fakeEsxi({ fail: "ReconfigVM_Task", fault: "InvalidDeviceSpec" });
  const result = await adapter.cloneVm(host, web, copy);
  assert.equal(result.ok, false);
  assert.equal(sent("UnregisterVM").length, 1);
  assert.equal(sent("Destroy_Task").length, 0);
  const [cleanup] = sent("DeleteDatastoreFile_Task");
  assert.match(cleanup ?? "", /<vim25:name>\[datastore1\] web-copy</);
});

test("a clone's files are kept while the host may still have it registered", async () => {
  const lost = fakeEsxi({ registerTask: "lost" });
  const unknown = await lost.adapter.cloneVm(host, web, copy);
  assert.equal(unknown.ok, false);
  assert.equal(lost.sent("DeleteDatastoreFile_Task").length, 0);
  assert.match(unknown.detail, /could not be removed: \[datastore1\] web-copy/);

  const stuck = fakeEsxi({ fail: ["ReconfigVM_Task", "UnregisterVM"], fault: "InvalidState" });
  const registered = await stuck.adapter.cloneVm(host, web, copy);
  assert.equal(registered.ok, false);
  assert.equal(stuck.sent("DeleteDatastoreFile_Task").length, 0);
  assert.match(registered.detail, /could not be removed: VM 2, \[datastore1\] web-copy/);

  const refused = fakeEsxi({ registerTask: "error" });
  assert.match((await refused.adapter.cloneVm(host, web, copy)).detail, /The name is taken/);
  assert.equal(refused.sent("DeleteDatastoreFile_Task").length, 1, "a registration the host refused leaves nothing behind");
});

test("a disk and a CD drive added together on one SATA controller get different slots", async () => {
  const { adapter, sent } = fakeEsxi({ devices: `<VirtualDevice xsi:type="VirtualAHCIController"><key>15000</key></VirtualDevice>` });
  const result = await adapter.reconfigureVm(host, web, { add_disk_gb: 1, cdrom_iso: "[datastore1] iso/tools.iso" });
  assert.equal(result.ok, true, result.detail);
  const slots = [...(sent("ReconfigVM_Task")[0] ?? "").matchAll(/controllerKey>(\d+)<\/vim25:controllerKey><vim25:unitNumber>(\d+)</g)];
  assert.deepEqual(slots.map((slot) => [slot[1], slot[2]]), [["15000", "0"], ["15000", "1"]]);
});

test("a new VM uses a network the host really has, and an unknown one is named in the error", async () => {
  const { adapter, sent } = fakeEsxi();
  const created = await adapter.createVm(host, { ...web, external_id: undefined });
  assert.equal(created.ok, true, created.detail);
  assert.match(sent("CreateVM_Task")[0] ?? "", /Lab LAN/);

  const refused = await adapter.createVm(host, { ...web, external_id: undefined, network_name: "VLAN 99" });
  assert.equal(refused.ok, false);
  assert.match(refused.detail, /no network named "VLAN 99"\. It has: Lab LAN\./);
  assert.equal(sent("CreateVM_Task").length, 1);
});

test("the VM list reports the disk size and MAC address ESXi has", async () => {
  const { adapter } = fakeEsxi();
  const [vm] = await adapter.listHostVms(host);
  assert.equal(vm?.disk_gb, 2);
  assert.equal(vm?.mac_address, "00:50:56:01:02:03");
});

test("generated MAC addresses stay in the range ESXi accepts as manual", () => {
  for (let i = 0; i < 500; i++) assert.match(randomVmMac(), /^00:50:56:[0-3][0-9a-f](:[0-9a-f]{2}){2}$/);
});

test("renaming, adding a disk and mounting an ISO work on a standalone host", async () => {
  const { adapter, sent } = fakeEsxi();
  const result = await adapter.reconfigureVm(host, web, { name: "web2", vcpus: 2, add_disk_gb: 1, cdrom_iso: "[datastore1] iso/tools.iso" });
  assert.equal(result.ok, true, result.detail);
  assert.equal(sent("Rename_Task").length, 1, "a rename that already succeeded is not sent again");
  const [spec] = sent("ReconfigVM_Task");
  assert.ok(spec);
  assert.match(spec, /VirtualDisk".*<vim25:controllerKey>1000<\/vim25:controllerKey><vim25:unitNumber>1</, "unit 0 is taken by the first disk");
  assert.match(spec, /VirtualCdromIsoBackingInfo"><vim25:fileName>\[datastore1\] iso\/tools\.iso</);
});

test("mounting an ISO that is not on the datastore fails before anything changes", async () => {
  const { adapter, sent } = fakeEsxi();
  const result = await adapter.reconfigureVm(host, web, { cdrom_iso: "[datastore1] iso/missing.iso" });
  assert.equal(result.ok, false);
  assert.match(result.detail, /ISO not found on the datastore/);
  assert.equal(sent("ReconfigVM_Task").length, 0);
});

test("a new VM and a new disk go to the datastore and network picked, whatever name OpenSphere stores for them", async () => {
  // What a sync stores: ESXi mounts datastores by id, and a second host's network gets the host's name added.
  const stored = { datastore_path: "/vmfs/volumes/6b37ce70-a3b59bcc/", datastore_ref: "ds-1", network_name: "Lab LAN (esxi2)", network_ref: "HaNetwork-Lab LAN" };
  const { adapter, sent } = fakeEsxi();
  const created = await adapter.createVm(host, { ...copy, ...stored });
  assert.equal(created.ok, true, created.detail);
  assert.match(sent("CreateVM_Task")[0]!, /\[datastore1\]/);
  assert.match(sent("CreateVM_Task")[0]!, /<vim25:deviceName>Lab LAN</);
  const grown = await adapter.reconfigureVm(host, { ...web, ...stored }, { add_disk_gb: 1 });
  assert.equal(grown.ok, true, grown.detail);
  assert.match(sent("ReconfigVM_Task")[0]!, /<vim25:fileName>\[datastore1\]</);

  const other = await adapter.createVm(host, { ...copy, datastore_path: "/vmfs/volumes/other/", datastore_ref: "ds-9" });
  assert.equal(other.ok, false);
  assert.match(other.detail, /no datastore named "other"\. It has: datastore1/);
});

test("a VM whose MAC address is not known yet is created without one, so the host picks it", async () => {
  const live = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
  const db = new OpenSphereDB(":memory:");
  try {
    const drivers = new HypervisorDriverRegistry();
    const created: HypervisorVmSpec[] = [];
    drivers.get("esxi-bridge").createVm = async (_host, spec) => {
      created.push(spec);
      return { ok: true, driver: "esxi-bridge", operation: "createVm", live_executed: true, dry_run: false, commands: [], detail: "created", details: { external_id: "7" } };
    };
    const fleet = new FleetEngine(db.sqlite, new SsoService(db.sqlite), drivers);
    const idOf = (table: "clusters" | "datastores" | "networks") => String(db.sqlite.prepare(`SELECT id FROM ${table} LIMIT 1`).get()?.id);
    fleet.registerHost({ cluster_id: idOf("clusters"), name: "esxi", address: "192.0.2.50", driver: "esxi-bridge" }, "admin");
    const hostId = String(db.sqlite.prepare("SELECT id FROM hosts WHERE name = 'esxi'").get()?.id);
    fleet.createVm({ name: "fresh", host_id: hostId, datastore_id: idOf("datastores"), network_id: idOf("networks") }, "admin");
    await fleet.flushDriverOps();
    assert.deepEqual(created.map((spec) => [spec.name, spec.mac_address]), [["fresh", undefined]]);
  } finally {
    if (live === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = live;
    db.close();
  }
});

test("an ESXi without the vCenter REST API still reports its storage, networks, hardware, logs and usage", async () => {
  const { adapter, transport } = fakeEsxi();

  const [datastore] = await listRemoteDatastores(transport, host);
  assert.equal(datastore?.name, "datastore1");
  assert.equal(datastore?.external_id, "ds-1");
  assert.match(JSON.stringify(datastore), /VMFS/);

  const [network] = await listRemoteNetworks(transport, host);
  assert.equal(network?.name, "Lab LAN");
  assert.equal(network?.external_id, "HaNetwork-Lab LAN", "the network id keeps the space ESXi puts in it");

  const [binding] = await listVmPlacementBindings(transport, host, ["1"]);
  assert.equal(binding?.datastore_name, "datastore1");

  const hardware = JSON.stringify(await getVmHardwareAndOptions(transport, host, web));
  assert.match(hardware, /00:50:56:01:02:03/);
  assert.match(hardware, /web-000002\.vmdk/);

  assert.equal((await getVmDevicesAndSecurity(transport, host, web)).storage_policy, null);
  assert.deepEqual(await listVcenterStoragePolicies(transport, host), []);
  assert.deepEqual((await queryDiagnosticLogs(transport, host)).map((log) => log.key), ["hostd"]);
  assert.deepEqual(await adapter.vmQuickStats(host), [{ external_id: "1", cpu_usage_pct: 10, memory_usage_pct: 25 }]);
});

test("a refused vCenter sign-in is an error, not taken for a standalone ESXi", async () => {
  const { transport } = fakeEsxi({ sessionStatus: 401 });
  await assert.rejects(listRemoteDatastores(transport, host), /authentication failed/);
  await assert.rejects(listVcenterStoragePolicies(transport, host), /authentication failed/);
});

test("a vCenter that fails halfway is not sent the change again as if it were a standalone ESXi", async () => {
  const requests: string[] = [];
  const adapter = new EsxiBridgeAdapter(undefined, async (input: string | URL, init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    requests.push(`${init?.method} ${path}`);
    if (path === "/api/session") return new Response(init?.method === "POST" ? `"token"` : null, { status: init?.method === "POST" ? 201 : 204 });
    return new Response(null, { status: path.endsWith("/hardware/memory") ? 503 : 204 });
  });
  const result = await adapter.reconfigureVm(host, { ...web, external_id: "vm-7" }, { vcpus: 2, memory_mb: 1024 });
  assert.equal(result.ok, false);
  assert.match(result.detail, /memory/);
  assert.equal(requests.filter((request) => request.startsWith("PATCH")).length, 2);
  assert.ok(!requests.some((request) => request.endsWith("/sdk")), requests.join(", "));
});

test("CPU use is shown when only the guest memory figure is missing", () => {
  const vm = { power_state: "poweredOn", cpu_usage_pct: 20, memory_usage_pct: 0 };
  assert.equal(vmUsage(vm, "cpu_usage_pct"), 20);
  assert.equal(vmUsage(vm, "memory_usage_pct"), null);
  assert.equal(vmUsage({ ...vm, cpu_usage_pct: 0 }, "cpu_usage_pct"), null);
  assert.equal(vmUsage({ ...vm, cpu_usage_pct: 0, memory_usage_pct: 8 }, "cpu_usage_pct"), 0);
});

test("no account can take the name an MCP client's tasks are recorded under", () => {
  const sso = new SsoService(new OpenSphereDB(":memory:").sqlite);
  const account = { email: "x@test.local", display_name: "X", password: "Spoofing-Pass1!", role: "ReadOnly" as const };
  assert.throws(() => sso.createUser({ ...account, username: "agent:operator" }, "admin"), /cannot start with "agent:"/);
  assert.equal(sso.createUser({ ...account, username: "agent-smith" }, "admin").username, "agent-smith");
});

test("a long console message is wrapped without losing text", () => {
  const reason = "the host refused the console ticket because its certificate is not trusted by this server";
  const lines = wrapConsoleText(reason, 30);
  assert.ok(lines.every((line) => line.length <= 30));
  assert.equal(lines.join(" "), reason);
  assert.deepEqual(wrapConsoleText("x".repeat(25), 10), ["x".repeat(10), "x".repeat(10), "x".repeat(5)]);
});
