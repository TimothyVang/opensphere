import assert from "node:assert/strict";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry, type HypervisorHost } from "../apps/server/src/drivers/index.js";

type Json = Record<string, any>;

/** In-memory vCenter REST API (the subset the bridge uses), recording every call. */
function fakeVcenter(initial: Array<{ vm: string; name: string; power_state: string; cpu_count: number; memory_size_MiB: number }>) {
  const vms = new Map(initial.map((v) => [v.vm, { ...v }]));
  const calls: string[] = [];
  let sessions = 0;
  let nextId = 900;
  const snaps = new Map<string, Array<{ ref: string; name: string }>>();
  const soapOps: string[] = [];
  let soapSessions = 0;
  let snapSeq = 1;
  let lastSearch = "";
  const envelope = (inner: string, cookie?: string) =>
    new Response(`<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`, {
      status: 200,
      headers: { "content-type": "text/xml", ...(cookie ? { "set-cookie": cookie } : {}) },
    });
  const soap = (body: string, cookie?: string): Response => {
    const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "?";
    soapOps.push(op);
    if (op === "RetrieveServiceContent") return envelope(`<RetrieveServiceContentResponse><returnval><sessionManager type="SessionManager">SessionManager</sessionManager></returnval></RetrieveServiceContentResponse>`);
    if (op === "Login") return (soapSessions++, envelope("<LoginResponse/>", 'vmware_soap_session="abc"; Path=/; HttpOnly'));
    if (!cookie?.startsWith("vmware_soap_session")) return new Response("<faultstring>NotAuthenticated</faultstring>", { status: 500 });
    if (op === "Logout") return (soapSessions--, envelope("<LogoutResponse/>"));
    const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)</.exec(body)?.[1];
    const snapRef = /<vim25:_this type="VirtualMachineSnapshot">([^<]+)</.exec(body)?.[1];
    const task = (ok = true) => envelope(`<R><returnval type="Task">task-${ok ? "ok" : "bad"}</returnval></R>`);
    if (op === "CreateSnapshot_Task") {
      const name = /<vim25:name>([^<]+)</.exec(body)![1];
      snaps.set(vmRef!, [...(snaps.get(vmRef!) ?? []), { ref: `snapshot-${snapSeq++}`, name }]);
      return task();
    }
    if (op === "RevertToSnapshot_Task") return task();
    if (op === "RemoveSnapshot_Task") {
      for (const [k, list] of snaps) snaps.set(k, list.filter((x) => x.ref !== snapRef));
      return task();
    }
    if (op === "SearchDatastoreSubFolders_Task") {
      // Real vCenter rejects a SearchSpec whose <details> comes after <matchPattern>.
      if (body.indexOf("<vim25:details>") > body.indexOf("<vim25:matchPattern>")) return new Response("<faultstring>Unexpected element tag vim25:details</faultstring>", { status: 500 });
      lastSearch = /<vim25:datastorePath>\[([^\]]+)\]/.exec(body)![1]!;
      return task();
    }
    if (op === "RetrievePropertiesEx" && body.includes("<vim25:type>Datastore</vim25:type>")) {
      const ds = /<vim25:obj type="Datastore">([^<]+)</.exec(body)![1];
      return envelope(`<R><returnval><propSet><name>browser</name><val type="HostDatastoreBrowser">datastoreBrowser-${ds}</val></propSet></returnval></R>`);
    }
    if (op === "RetrievePropertiesEx" && body.includes("<vim25:pathSet>info.result</vim25:pathSet>")) {
      const results =
        lastSearch === "datastore1"
          ? `<HostDatastoreBrowserSearchResults><datastore type="Datastore">datastore-12</datastore><folderPath>[datastore1] packer_cache/</folderPath><file xsi:type="IsoImageFileInfo"><path>Win11_23H2_English_x64.iso</path><fileSize>6705000000</fileSize><modification>2026-08-01T10:00:00Z</modification></file></HostDatastoreBrowserSearchResults><HostDatastoreBrowserSearchResults><datastore type="Datastore">datastore-12</datastore><folderPath>[datastore1] demo-almalinux9</folderPath><file xsi:type="IsoImageFileInfo"><path>seed.iso</path><fileSize>1024</fileSize></file></HostDatastoreBrowserSearchResults>`
          : "";
      return envelope(`<R><returnval><propSet><name>info.result</name><val xsi:type="ArrayOfHostDatastoreBrowserSearchResults">${results}</val></propSet></returnval></R>`);
    }
    if (op === "RetrievePropertiesEx") {
      if (body.includes("<vim25:type>Task</vim25:type>")) return envelope(`<R><returnval><propSet><name>info.state</name><val xsi:type="TaskInfoState">success</val></propSet></returnval></R>`);
      const obj = /<vim25:obj type="VirtualMachine">([^<]+)</.exec(body)![1];
      const tree = (snaps.get(obj) ?? []).map((x) => `<rootSnapshotList><snapshot type="VirtualMachineSnapshot">${x.ref}</snapshot><vm type="VirtualMachine">${obj}</vm><name>${x.name}</name></rootSnapshotList>`).join("");
      return envelope(`<R><returnval><propSet><name>snapshot</name><val>${tree}</val></propSet></returnval></R>`);
    }
    return new Response(`<faultstring>unknown op ${op}</faultstring>`, { status: 500 });
  };
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const fetchFn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname + url.search;
    calls.push(`${method} ${path}`);
    if (path === "/api/session" && method === "POST") return (sessions++, json(201, "sid-1"));
    if (path === "/api/session" && method === "DELETE") return (sessions--, new Response(null, { status: 204 }));
    if (path === "/api/appliance/system/version") return json(200, { version: "8.0.2", build: "1" });
    if (path === "/sdk") return soap(String(init?.body ?? ""), (init?.headers as Record<string, string>)?.Cookie);
    if (path === "/api/vcenter/vm" && method === "GET") return json(200, [...vms.values()]);
    if (path.startsWith("/api/vcenter/folder")) return json(200, [{ folder: "group-v8", name: "Discovered virtual machine" }, { folder: "group-v4", name: "vm" }]);
    if (path === "/api/vcenter/resource-pool") return json(200, [{ resource_pool: "resgroup-1", name: "Resources" }]);
    if (path === "/api/vcenter/datastore") return json(200, [{ datastore: "datastore-12", name: "datastore1", free_space: 2e11 }, { datastore: "datastore-13", name: "datastore2", free_space: 8e13 }]);
    if (path === "/api/vcenter/vm" && method === "POST") {
      const spec = JSON.parse(String(init?.body));
      const id = `vm-${nextId++}`;
      vms.set(id, { vm: id, name: spec.name, power_state: "POWERED_OFF", cpu_count: spec.cpu.count, memory_size_MiB: spec.memory.size_MiB });
      (fetchFn as any).lastCreate = spec;
      return json(201, id);
    }
    const power = /^\/api\/vcenter\/vm\/([^/]+)\/power(\?action=(\w+))?$/.exec(path);
    if (power) {
      const vm = vms.get(power[1]);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") return json(200, { state: vm.power_state });
      const want = power[3] === "stop" ? "POWERED_OFF" : power[3] === "suspend" ? "SUSPENDED" : "POWERED_ON";
      // like vCenter 8: start/stop/suspend to the state the VM is already in is a 400, not a no-op
      if (power[3] !== "reset" && vm.power_state === want) {
        return json(400, { error_type: "ALREADY_IN_DESIRED_STATE", messages: [{ default_message: "Virtual machine is already powered off." }] });
      }
      vm.power_state = want;
      return new Response(null, { status: 204 });
    }
    // CD/DVD drives: the two lab VMs share one ISO on datastore2; ubuntu-2204 also has an empty client drive.
    const cdList = /^\/api\/vcenter\/vm\/([^/]+)\/hardware\/cdrom$/.exec(path);
    if (cdList && method === "GET") {
      if (!vms.has(cdList[1])) return json(404, { error_type: "NOT_FOUND" });
      return json(200, cdList[1] === "vm-1003" ? [{ cdrom: "16000" }] : cdList[1] === "vm-44" ? [{ cdrom: "16000" }, { cdrom: "16001" }] : []);
    }
    const cdOne = /^\/api\/vcenter\/vm\/([^/]+)\/hardware\/cdrom\/(\d+)$/.exec(path);
    if (cdOne && method === "GET") {
      if (cdOne[2] === "16001") return json(200, { label: "CD/DVD drive 2", state: "NOT_CONNECTED", backing: { type: "CLIENT_DEVICE" } });
      return json(200, { label: "CD/DVD drive 1", state: "CONNECTED", backing: { type: "ISO_FILE", iso_file: "[datastore2] ISO/Win11_24H2.iso" } });
    }
    const del = /^\/api\/vcenter\/vm\/([^/?]+)$/.exec(path);
    if (del && method === "DELETE") {
      const vm = vms.get(del[1]);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      if (vm.power_state !== "POWERED_OFF") return json(400, { error_type: "RESOURCE_IN_USE", messages: [{ default_message: "VM is powered on" }] });
      vms.delete(del[1]);
      return new Response(null, { status: 204 });
    }
    return json(404, { error_type: "NOT_FOUND" });
  };
  return { fetchFn, vms, calls, snaps, soapOps, openSessions: () => sessions, openSoapSessions: () => soapSessions };
}

const INITIAL = [
  { vm: "vm-35", name: "lab-builder", power_state: "POWERED_ON", cpu_count: 4, memory_size_MiB: 8192 },
  { vm: "vm-129", name: "lab-bastion", power_state: "POWERED_ON", cpu_count: 4, memory_size_MiB: 8192 },
  { vm: "vm-72", name: "vcenter", power_state: "POWERED_ON", cpu_count: 2, memory_size_MiB: 14336 },
  { vm: "vm-1003", name: "demo-almalinux9", power_state: "POWERED_ON", cpu_count: 2, memory_size_MiB: 2048 },
  { vm: "vm-44", name: "ubuntu-2204", power_state: "POWERED_OFF", cpu_count: 2, memory_size_MiB: 2048 },
];
const HOST: HypervisorHost = { id: "h", name: "lab-vcenter", address: "192.0.2.25", driver: "esxi-bridge" } as HypervisorHost;

test("vCenter bridge driver: real ids, placement, power-off before delete, SOAP snapshots, sessions closed", async () => {
  const vc = fakeVcenter(INITIAL);
  const d = new EsxiBridgeAdapter(undefined, vc.fetchFn as never);

  const listed = await d.listHostVms(HOST);
  assert.equal(listed.length, 5);
  assert.deepEqual(listed.find((v) => v.external_id === "vm-44"), { external_id: "vm-44", name: "ubuntu-2204", power_state: "poweredOff", vcpus: 2, memory_mb: 2048 });

  const on = await d.powerVm(HOST, { id: "vm-local-1", external_id: "vm-44", name: "ubuntu-2204", guest_os: "x", vcpus: 2, memory_mb: 2048, disk_gb: 0 }, "on");
  assert.equal(on.ok, true);
  assert.ok(vc.calls.includes("POST /api/vcenter/vm/vm-44/power?action=start"), "power uses vCenter's id, not OpenSphere's");
  // power to the state the VM is already in succeeds (vCenter says ALREADY_IN_DESIRED_STATE)
  const vm44 = { id: "vm-local-1", external_id: "vm-44", name: "ubuntu-2204", guest_os: "x", vcpus: 2, memory_mb: 2048, disk_gb: 0 };
  const onAgain = await d.powerVm(HOST, vm44, "on");
  assert.equal(onAgain.ok, true, onAgain.detail);
  assert.match(onAgain.detail, /already in that state/);
  assert.equal((await d.powerVm(HOST, vm44, "off")).ok, true);
  const offAgain = await d.powerVm(HOST, vm44, "off");
  assert.equal(offAgain.ok, true, offAgain.detail);
  assert.match(offAgain.detail, /already in that state/);
  await d.powerVm(HOST, vm44, "on");

  const created = await d.createVm(HOST, { id: "vm-local-2", name: "os-test-01", guest_os: "Ubuntu 24.04", vcpus: 1, memory_mb: 512, disk_gb: 2, power_state: "poweredOn" });
  assert.equal(created.ok, true);
  assert.equal(created.data?.external_id, "vm-900");
  const spec = (vc.fetchFn as any).lastCreate;
  assert.deepEqual(spec.placement, { folder: "group-v4", resource_pool: "resgroup-1", datastore: "datastore-13" }, "VM folder, first pool, roomiest datastore");
  assert.equal(spec.guest_OS, "UBUNTU_64");
  assert.equal(spec.disks[0].new_vmdk.capacity, 2 * 1024 ** 3);
  assert.equal(vc.vms.get("vm-900")?.power_state, "POWERED_ON", "power_on honoured after create");

  const del = await d.deleteVm(HOST, { id: "vm-local-2", external_id: "vm-900", name: "os-test-01", guest_os: "x", vcpus: 1, memory_mb: 512, disk_gb: 2 });
  assert.equal(del.ok, true, del.detail);
  assert.ok(!vc.vms.has("vm-900"));
  const stopIdx = vc.calls.indexOf("POST /api/vcenter/vm/vm-900/power?action=stop");
  assert.ok(stopIdx >= 0 && stopIdx < vc.calls.indexOf("DELETE /api/vcenter/vm/vm-900"), "powered off before delete");

  const spec44 = { id: "x", external_id: "vm-44", name: "n", guest_os: "x", vcpus: 1, memory_mb: 1, disk_gb: 0 };
  const snap = await d.createSnapshot(HOST, spec44, "before-modbus-write");
  assert.equal(snap.ok, true, snap.detail);
  assert.deepEqual(vc.snaps.get("vm-44")?.map((x) => x.name), ["before-modbus-write"]);
  assert.equal((await d.revertSnapshot(HOST, spec44, "before-modbus-write")).ok, true);
  const missing = await d.revertSnapshot(HOST, spec44, "no-such-snapshot");
  assert.equal(missing.ok, false);
  assert.match(missing.detail, /not found/);
  await d.createSnapshot(HOST, spec44, "dup");
  await d.createSnapshot(HOST, spec44, "dup");
  assert.match((await d.deleteSnapshot(HOST, spec44, "dup")).detail, /refusing to guess/);
  assert.equal((await d.deleteSnapshot(HOST, spec44, "before-modbus-write")).ok, true);
  assert.ok(!vc.snaps.get("vm-44")?.some((x) => x.name === "before-modbus-write"));
  assert.ok(vc.soapOps.includes("CreateSnapshot_Task") && vc.soapOps.includes("RevertToSnapshot_Task") && vc.soapOps.includes("RemoveSnapshot_Task"));
  assert.equal(vc.openSoapSessions(), 0, "every SOAP session was logged out");

  assert.equal(vc.openSessions(), 0, "every vCenter session was logged out");
});

test("vCenter host in OpenSphere: inventory sync, power through vCenter ids, protected VMs refused", async () => {
  const vc = fakeVcenter(INITIAL);
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn as never));
  const prev = process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_PROTECTED_VMS = "lab-bastion, lab-builder ,vcenter";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const api = async (method: string, p: string, body?: unknown) =>
      (await fetch(`${base}${p}`, { method, headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined })).json() as Promise<Json>;
    const mcp = async (name: string, args: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json).result;

    const inv0 = await api("GET", "/api/v1/inventory");
    const host = await api("POST", "/api/v1/hosts", { cluster_id: inv0.clusters[0].id, name: "lab-vcenter", address: "192.0.2.25", driver: "esxi-bridge", cpu_cores: 32, memory_mb: 262144 });
    assert.ok(host.id, JSON.stringify(host));

    const first = await api("POST", `/api/v1/hosts/${host.id}/sync`);
    assert.deepEqual([first.imported, first.updated, first.removed, first.total], [5, 0, 0, 5]);
    const again = await api("POST", `/api/v1/hosts/${host.id}/sync`);
    assert.deepEqual([again.imported, again.updated, again.removed], [0, 0, 0], "a second sync is a no-op");

    const vms = ((await api("GET", "/api/v1/inventory")).vms as Json[]).filter((v) => v.host_id === host.id);
    const byName = (n: string) => vms.find((v) => v.name === n)!;

    // Power an ordinary VM through MCP: the driver must address it by vCenter's id.
    const ok = await mcp("opensphere_power_vm", { vm_id: byName("ubuntu-2204").id, action: "on" });
    assert.notEqual(ok.isError, true, JSON.stringify(ok.content));
    assert.ok(vc.calls.includes("POST /api/vcenter/vm/vm-44/power?action=start"));

    // Protected VMs: refused before anything reaches vCenter, through MCP and REST alike.
    const before = vc.calls.length;
    for (const name of ["lab-bastion", "lab-builder", "vcenter"]) {
      const res = await mcp("opensphere_power_vm", { vm_id: byName(name).id, action: "off" });
      assert.equal(res.isError, true, `${name} power off must be refused`);
      assert.match(JSON.stringify(res.content), /ERR_PROTECTED_VM/);
    }
    const restDel = await fetch(`${base}/api/v1/vms/${byName("vcenter").id}`, { method: "DELETE", headers: { authorization: `Bearer ${admin}`, "idempotency-key": crypto.randomUUID() } });
    assert.equal(restDel.status, 403, "REST delete of a protected VM is refused as Forbidden");
    assert.match(((await restDel.json()) as Json).detail, /ERR_PROTECTED_VM: vcenter is protected/);
    assert.equal(vc.calls.slice(before).filter((c) => !c.includes("/api/session") && !c.startsWith("GET")).length, 0, "no mutating call reached vCenter");

    // Changes made outside OpenSphere show up on the next sync; deleted VMs disappear.
    vc.vms.get("vm-1003")!.power_state = "POWERED_OFF";
    vc.vms.delete("vm-44");
    vc.vms.set("vm-2000", { vm: "vm-2000", name: "made-in-vsphere", power_state: "POWERED_ON", cpu_count: 1, memory_size_MiB: 1024 });
    const sync = await mcp("opensphere_sync_host_inventory", { host_id: host.id });
    assert.notEqual(sync.isError, true, JSON.stringify(sync.content));
    const after = ((await api("GET", "/api/v1/inventory")).vms as Json[]).filter((v) => v.host_id === host.id);
    assert.equal(after.find((v) => v.name === "demo-almalinux9")?.power_state, "poweredOff");
    assert.ok(!after.some((v) => v.name === "ubuntu-2204"), "VM deleted in vSphere is removed");
    assert.ok(after.some((v) => v.name === "made-in-vsphere"), "VM created in vSphere is imported");
    assert.equal(vc.openSessions(), 0, "sessions closed");
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = prev;
    await app.close();
  }
});

test("Terraform-managed VMs and the MCP two-step delete", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const vc = fakeVcenter([
    ...INITIAL,
    { vm: "vm-500", name: "scratch-box", power_state: "POWERED_OFF", cpu_count: 1, memory_size_MiB: 512 },
  ]);
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn as never));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "owners-"));
  const ownersFile = path.join(dir, "owners.json");
  fs.writeFileSync(
    ownersFile,
    JSON.stringify([
      { external_id: "vm-1003", name: "demo-almalinux9", owner: "terraform:example/lab" },
      // Stale state: this id was reused by vCenter for a different VM, so it must NOT lock ubuntu-2204.
      { external_id: "vm-44", name: "Staging_win10_edge_0", owner: "terraform:example/Staging" },
    ]),
  );
  const prev = { owners: process.env.OPENSPHERE_EXTERNAL_OWNERS_FILE, prot: process.env.OPENSPHERE_PROTECTED_VMS };
  process.env.OPENSPHERE_EXTERNAL_OWNERS_FILE = ownersFile;
  process.env.OPENSPHERE_PROTECTED_VMS = "vcenter";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const api = async (method: string, p: string, body?: unknown) =>
      fetch(`${base}${p}`, { method, headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined });
    const mcp = async (name: string, args: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json).result;
    const inv0 = (await (await api("GET", "/api/v1/inventory")).json()) as Json;
    const host = (await (await api("POST", "/api/v1/hosts", { cluster_id: inv0.clusters[0].id, name: "lab-vcenter", address: "192.0.2.25", driver: "esxi-bridge", cpu_cores: 8, memory_mb: 65536 })).json()) as Json;
    await api("POST", `/api/v1/hosts/${host.id}/sync`);
    const vms = (((await (await api("GET", "/api/v1/inventory")).json()) as Json).vms as Json[]).filter((v) => v.host_id === host.id);
    const vm = (n: string) => vms.find((v) => v.name === n)!;

    assert.equal(vm("demo-almalinux9").managed_by, "terraform:example/lab", "id + name match marks the VM");
    assert.equal(vm("ubuntu-2204").managed_by ?? null, null, "a reused id with a different name is not locked");

    // Managed: power is allowed, delete/migrate are refused.
    const power = await mcp("opensphere_power_vm", { vm_id: vm("demo-almalinux9").id, action: "off" });
    assert.notEqual(power.isError, true, JSON.stringify(power.content));
    const restDel = await api("DELETE", `/api/v1/vms/${vm("demo-almalinux9").id}`);
    assert.equal(restDel.status, 403);
    assert.match(((await restDel.json()) as Json).detail, /ERR_MANAGED_VM: demo-almalinux9 is managed by terraform:example\/lab/);
    const managedPlan = (await mcp("opensphere_delete_vm", { vm_id: vm("demo-almalinux9").id, dry_run: true })).structuredContent;
    assert.equal(managedPlan.valid, false);
    assert.ok(!managedPlan.plan.plan_id, "no plan_id for a refused delete");

    // Two-step delete for an ordinary powered-off VM.
    const noPlan = await mcp("opensphere_delete_vm", { vm_id: vm("scratch-box").id });
    assert.equal(noPlan.isError, true);
    assert.match(JSON.stringify(noPlan.content), /ERR_PLAN_REQUIRED/);
    const plan = (await mcp("opensphere_delete_vm", { vm_id: vm("scratch-box").id, dry_run: true })).structuredContent;
    assert.equal(plan.valid, true, JSON.stringify(plan.errors));
    assert.equal(plan.plan.irreversible, true);
    const done = await mcp("opensphere_delete_vm", { vm_id: vm("scratch-box").id, plan_id: plan.plan.plan_id });
    assert.notEqual(done.isError, true, JSON.stringify(done.content));
    assert.ok(!vc.vms.has("vm-500"), "the VM is gone from vCenter");
    const reuse = await mcp("opensphere_delete_vm", { vm_id: vm("ubuntu-2204").id, plan_id: plan.plan.plan_id });
    assert.equal(reuse.isError, true, "a plan is single use and bound to its VM");

    // Protected VMs never get a plan either.
    const protPlan = (await mcp("opensphere_delete_vm", { vm_id: vm("vcenter").id, dry_run: true })).structuredContent;
    assert.equal(protPlan.valid, false);
    assert.match(protPlan.errors.join(" "), /ERR_PROTECTED_VM/);
  } finally {
    for (const [k, v] of Object.entries({ OPENSPHERE_EXTERNAL_OWNERS_FILE: prev.owners, OPENSPHERE_PROTECTED_VMS: prev.prot })) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Full access: OPENSPHERE_ALLOW_MANAGED_VM_CHANGES deletes Terraform VMs (with a drift warning); ISO paths are readable", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const vc = fakeVcenter(INITIAL);
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn as never));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "owners-"));
  const ownersFile = path.join(dir, "owners.json");
  fs.writeFileSync(ownersFile, JSON.stringify([{ external_id: "vm-1003", name: "demo-almalinux9", owner: "terraform:example/lab" }]));
  const keys = ["OPENSPHERE_EXTERNAL_OWNERS_FILE", "OPENSPHERE_PROTECTED_VMS", "OPENSPHERE_ALLOW_MANAGED_VM_CHANGES"] as const;
  const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.OPENSPHERE_EXTERNAL_OWNERS_FILE = ownersFile;
  delete process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES = "1";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const api = async (method: string, p: string, body?: unknown) =>
      (await fetch(`${base}${p}`, { method, headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined })).json() as Promise<Json>;
    const mcp = async (name: string, args: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json).result;
    const inv0 = await api("GET", "/api/v1/inventory");
    const host = await api("POST", "/api/v1/hosts", { cluster_id: inv0.clusters[0].id, name: "lab-vcenter", address: "192.0.2.25", driver: "esxi-bridge", cpu_cores: 8, memory_mb: 65536 });
    await api("POST", `/api/v1/hosts/${host.id}/sync`);
    const vms = ((await api("GET", "/api/v1/inventory")).vms as Json[]).filter((v) => v.host_id === host.id);
    const vm = (n: string) => vms.find((v) => v.name === n)!;

    // ISO paths straight from vCenter, grouped by file.
    const media = await mcp("opensphere_list_vm_media", { host_id: host.id });
    assert.notEqual(media.isError, true, JSON.stringify(media.content));
    const result = media.structuredContent.driver_tasks[0].result as Json;
    assert.equal(result.isos.length, 1, JSON.stringify(result.isos));
    assert.deepEqual([result.isos[0].iso_file, result.isos[0].datastore, result.isos[0].used_by_count], ["[datastore2] ISO/Win11_24H2.iso", "datastore2", 2]);
    assert.deepEqual([...result.isos[0].used_by].sort(), ["demo-almalinux9", "ubuntu-2204"]);
    const ubuntu = (result.vms as Json[]).find((v) => v.name === "ubuntu-2204")!;
    assert.deepEqual(ubuntu.drives.map((d: Json) => [d.backing_type, d.connected]), [["ISO_FILE", true], ["CLIENT_DEVICE", false]]);
    const narrowed = await mcp("opensphere_list_vm_media", { host_id: host.id, name_pattern: "^demo" });
    assert.equal(narrowed.structuredContent.driver_tasks[0].result.vms.length, 1, "name_pattern narrows the scan");
    assert.equal(vc.openSessions(), 0, "sessions closed");

    // ISO files on the datastores themselves, including unmounted ones; files in a managed VM's folder are flagged.
    const ds = await mcp("opensphere_find_datastore_files", { host_id: host.id });
    assert.notEqual(ds.isError, true, JSON.stringify(ds.content));
    const found = ds.structuredContent.driver_tasks[0].result as Json;
    assert.deepEqual(found.datastores, ["datastore1", "datastore2"]);
    assert.deepEqual(found.errors, []);
    assert.deepEqual(found.files.map((f: Json) => f.path).sort(), ["[datastore1] demo-almalinux9/seed.iso", "[datastore1] packer_cache/Win11_23H2_English_x64.iso"]);
    const win11 = found.files.find((f: Json) => f.name === "Win11_23H2_English_x64.iso");
    assert.deepEqual([win11.folder, win11.size_mb, "in_vm_folder" in win11], ["packer_cache", 6394, false], "ISO cache is not inside any VM folder");
    assert.deepEqual(found.in_managed_vm_folders, [{ path: "[datastore1] demo-almalinux9/seed.iso", vm: "demo-almalinux9", managed_by: "terraform:example/lab" }]);
    assert.equal(vc.openSoapSessions(), 0, "SOAP session logged out");

    // Managed VMs are still labelled, but delete is allowed: dry run warns about drift and issues a plan_id.
    assert.equal(vm("demo-almalinux9").managed_by, "terraform:example/lab");
    await mcp("opensphere_power_vm", { vm_id: vm("demo-almalinux9").id, action: "off" });
    const plan = (await mcp("opensphere_delete_vm", { vm_id: vm("demo-almalinux9").id, dry_run: true })).structuredContent;
    assert.equal(plan.valid, true, JSON.stringify(plan.errors));
    assert.match(plan.warnings.join(" "), /managed by terraform:example\/lab/);
    const done = await mcp("opensphere_delete_vm", { vm_id: vm("demo-almalinux9").id, plan_id: plan.plan.plan_id });
    assert.notEqual(done.isError, true, JSON.stringify(done.content));
    assert.ok(!vc.vms.has("vm-1003"), "the managed VM is gone from vCenter");

    // No protected list: the former Lab guard VMs can be powered.
    const p = await mcp("opensphere_power_vm", { vm_id: vm("vcenter").id, action: "off", dry_run: true });
    assert.equal(p.structuredContent.valid, true);
  } finally {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("virt-v2v vpx path is looked up in vCenter: Datacenter/Cluster/Host, or Datacenter/Host for a standalone host", async () => {
  // two datacenters; host-10 is in cluster "Prod Cluster" (DC "Site A"), host-20 is standalone in DC "ha-datacenter"
  const where: Record<string, string> = { "vm-1": "host-10", "vm-2": "host-20" };
  const hostDc: Record<string, string> = { "host-10": "dc-1", "host-20": "dc-2" };
  const hostCluster: Record<string, string> = { "host-10": "domain-c8" };
  const fetchFn = async (input: string | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    const q = (k: string) => u.searchParams.get(k);
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200, headers: { "content-type": "application/json" } });
    if (u.pathname === "/api/session") return init?.method === "DELETE" ? new Response(null, { status: 204 }) : json("sess-1");
    if (u.pathname === "/api/vcenter/vm") return json(Object.entries(where).filter(([vm, h]) => vm === q("vms") && h === q("hosts")).map(([vm]) => ({ vm })));
    if (u.pathname === "/api/vcenter/host") {
      const all = [{ host: "host-10", name: "esx10.lab" }, { host: "host-20", name: "192.0.2.24" }];
      return json(all.filter((h) => (!q("hosts") || h.host === q("hosts")) && (!q("datacenters") || hostDc[h.host] === q("datacenters")) && (!q("clusters") || hostCluster[h.host] === q("clusters"))));
    }
    if (u.pathname === "/api/vcenter/datacenter") return json([{ datacenter: "dc-1", name: "Site A" }, { datacenter: "dc-2", name: "ha-datacenter" }]);
    if (u.pathname === "/api/vcenter/cluster") return json([{ cluster: "domain-c8", name: "Prod Cluster" }]);
    return new Response(null, { status: 404 });
  };
  const d = new EsxiBridgeAdapter(undefined, fetchFn as never);
  const spec = (id: string) => ({ id, external_id: id, name: id, guest_os: "x", vcpus: 1, memory_mb: 512, disk_gb: 1 });
  assert.equal(await d.resolveVcenterPath(HOST, spec("vm-1")), "Site%20A/Prod%20Cluster/esx10.lab");
  assert.equal(await d.resolveVcenterPath(HOST, spec("vm-2")), "ha-datacenter/192.0.2.24");
  assert.equal(await d.resolveVcenterPath(HOST, spec("vm-404")), null);
});
