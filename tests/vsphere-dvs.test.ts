import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import {
  addDvPortgroup,
  buildDvPortgroupConfigSpecXml,
  buildDvsCreateSpecXml,
  buildDvsHostMemberSpecXml,
  buildDvsReconfigureSpecXml,
  createDistributedSwitch,
  deleteDistributedSwitch,
  deleteDvPortgroup,
  listDistributedSwitches,
  manageDvsHostMember,
  parseDvsCommand,
  reconfigureDistributedSwitch,
  reconfigureDvPortgroup,
  type DvsRecord,
  type DvPortgroupRecord,
} from "../apps/server/src/drivers/vcenter/dvs.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { FetchLike, HypervisorHost } from "../apps/server/src/drivers/vcenter/types.js";
import { dvsMcpModule } from "../apps/server/src/mcp/tools-dvs.js";
import type { ParityHttpHelpers, ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import { dvsRestHandler, listHostDvs, manageHostDvs } from "../apps/server/src/virtualization/vcenter-dvs.js";

const SIM_HOST: HypervisorHost = {
  id: "host-sim",
  name: "sim-host-01",
  address: "127.0.0.1",
  driver: "simulator",
  cpu_cores: 16,
  memory_mb: 32768,
  hypervisor_version: "8.0.3",
};

const VC_HOST: HypervisorHost = {
  id: "host-vc",
  name: "vcenter.lab",
  address: "https://vc.lab",
  driver: "esxi-bridge",
  cpu_cores: 32,
  memory_mb: 65536,
  hypervisor_version: "8.0.3",
};

interface AuditEntry {
  username: string;
  action: string;
  target: string;
  outcome: string;
  details: Record<string, unknown>;
}

function makeContext(
  host: HypervisorHost = SIM_HOST,
  transport?: VcenterTransport,
): { ctx: ParityServerContext; audits: AuditEntry[]; db: DatabaseSync } {
  const db = new DatabaseSync(":memory:");
  const audits: AuditEntry[] = [];
  const ctx: ParityServerContext = {
    db,
    sso: {
      recordAudit(
        username: string,
        action: string,
        target: string,
        outcome: string,
        details: Record<string, unknown>,
      ) {
        audits.push({ username, action, target, outcome, details });
      },
    } as unknown as ParityServerContext["sso"],
    fleet: {} as ParityServerContext["fleet"],
    sdn: {} as ParityServerContext["sdn"],
    drivers: {} as ParityServerContext["drivers"],
    dataDir: "",
    vcenterFor: () => transport ?? new VcenterTransport(),
    getHost(hostId: string) {
      if (hostId !== host.id) throw new Error(`Host ${hostId} not found`);
      return host;
    },
    getVmAndHost: () => {
      throw new Error("not used");
    },
  };
  return { ctx, audits, db };
}

function soapResponse(bodyXml: string): Response {
  const xml = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>${bodyXml}</soapenv:Body></soapenv:Envelope>`;
  return new Response(xml, {
    status: 200,
    headers: { "Content-Type": "text/xml; charset=utf-8", "set-cookie": "vmware_soap_session=abc; Path=/" },
  });
}

function makeSoapTransport(
  handler: (soapBody: string, calls: string[]) => string,
): { transport: VcenterTransport; calls: string[] } {
  const calls: string[] = [];
  const fetchFn: FetchLike = async (_input, init) => {
    const body = typeof init?.body === "string" ? init.body : "";
    calls.push(body);
    if (body.includes("<vim25:RetrieveServiceContent>")) {
      return soapResponse(
        "<RetrieveServiceContentResponse><returnval><sessionManager>SessionManager</sessionManager><propertyCollector>propertyCollector</propertyCollector><rootFolder>group-d1</rootFolder><viewManager>ViewManager</viewManager><taskManager>TaskManager</taskManager><eventManager>EventManager</eventManager><perfManager>PerfMgr</perfManager><fileManager>FileManager</fileManager><ovfManager>OvfManager</ovfManager><customizationSpecManager>CustomizationSpecManager</customizationSpecManager></returnval></RetrieveServiceContentResponse>",
      );
    }
    if (body.includes("<vim25:Login>")) {
      return soapResponse("<LoginResponse><returnval><key>sess-1</key></returnval></LoginResponse>");
    }
    if (body.includes("<vim25:Logout>")) {
      return soapResponse("<LogoutResponse/>");
    }
    if (body.includes("<vim25:DestroyView>")) {
      return soapResponse("<DestroyViewResponse/>");
    }
    return soapResponse(handler(body, calls));
  };
  return { transport: new VcenterTransport(fetchFn, true), calls };
}

test("DVS XML builders serialize vCenter 8.0 U3 VMODL specs accurately", () => {
  const createXml = buildDvsCreateSpecXml({
    action: "create_dvs",
    name: "DSwitch-Prod",
    max_mtu: 9000,
    uplink_names: ["UplinkA", "UplinkB"],
  });
  assert.match(createXml, /xsi:type="vim25:VMwareDVSConfigSpec"/);
  assert.match(createXml, /<vim25:name>DSwitch-Prod<\/vim25:name>/);
  assert.match(createXml, /xsi:type="vim25:DVSNameArrayUplinkPortPolicy"/);
  assert.match(createXml, /<vim25:uplinkPortName>UplinkA<\/vim25:uplinkPortName>/);
  assert.match(createXml, /<vim25:maxMtu>9000<\/vim25:maxMtu>/);

  const reconfXml = buildDvsReconfigureSpecXml("7", {
    action: "reconfigure_dvs",
    dvs_ref: "dvs-10",
    name: "DSwitch-Renamed",
    max_mtu: 8000,
  });
  assert.match(reconfXml, /<vim25:configVersion>7<\/vim25:configVersion>/);
  assert.match(reconfXml, /<vim25:name>DSwitch-Renamed<\/vim25:name>/);
  assert.match(reconfXml, /<vim25:maxMtu>8000<\/vim25:maxMtu>/);

  const singleVlanPg = buildDvPortgroupConfigSpecXml({
    name: "PG-App",
    num_ports: 64,
    type: "earlyBinding",
    vlan_id: 250,
  });
  assert.match(singleVlanPg, /xsi:type="vim25:VMwareDVSPortSetting"/);
  assert.match(singleVlanPg, /xsi:type="vim25:VmwareDistributedVirtualSwitchVlanIdSpec"/);
  assert.match(singleVlanPg, /<vim25:vlanId>250<\/vim25:vlanId>/);
  assert.match(singleVlanPg, /<vim25:type>earlyBinding<\/vim25:type>/);

  const trunkPg = buildDvPortgroupConfigSpecXml({
    name: "PG-Trunk",
    num_ports: 32,
    type: "ephemeral",
    vlan_trunk_ranges: [
      { start: 10, end: 20 },
      { start: 100, end: 110 },
    ],
  });
  assert.match(trunkPg, /xsi:type="vim25:VmwareDistributedVirtualSwitchTrunkVlanSpec"/);
  assert.match(trunkPg, /<vim25:start>10<\/vim25:start><vim25:end>20<\/vim25:end>/);
  assert.match(trunkPg, /<vim25:start>100<\/vim25:start><vim25:end>110<\/vim25:end>/);

  const addHostXml = buildDvsHostMemberSpecXml("3", {
    action: "add_host",
    dvs_ref: "dvs-10",
    host_ref: "host-21",
    pnic_devices: ["vmnic2", "vmnic3"],
  });
  assert.match(addHostXml, /<vim25:operation>add<\/vim25:operation>/);
  assert.match(addHostXml, /<vim25:host type="HostSystem">host-21<\/vim25:host>/);
  assert.match(addHostXml, /xsi:type="vim25:DistributedVirtualSwitchHostMemberPnicBacking"/);
  assert.match(addHostXml, /<vim25:pnicDevice>vmnic2<\/vim25:pnicDevice>/);
  assert.match(addHostXml, /<vim25:pnicDevice>vmnic3<\/vim25:pnicDevice>/);
});

test("Simulator DVS CRUD lifecycle and attached-host delete safety guard", async () => {
  const { ctx, db } = makeContext(SIM_HOST);
  try {
    const initial = await listHostDvs(ctx, SIM_HOST.id);
    assert.equal(initial.switches.length, 1);
    assert.equal(initial.switches[0]?.name, "DSwitch-Lab");
    assert.equal(initial.switches[0]?.portgroups[0]?.name, "DPortGroup-VLAN100");
    assert.deepEqual(initial.switches[0]?.used_vlan_ids, [100]);

    const created = await manageHostDvs(ctx, SIM_HOST.id, {
      action: "create_dvs",
      name: "DSwitch-Edge",
      max_mtu: 9000,
    });
    assert.equal(created.ok, true);
    const createdDvs = created.data?.dvs as DvsRecord;
    assert.equal(createdDvs.name, "DSwitch-Edge");
    assert.equal(createdDvs.max_mtu, 9000);

    const reconfDvs = await manageHostDvs(ctx, SIM_HOST.id, {
      action: "reconfigure_dvs",
      dvs_ref: createdDvs.ref,
      name: "DSwitch-Edge-Updated",
      max_mtu: 8500,
    });
    assert.equal(reconfDvs.ok, true);
    const updatedDvs = reconfDvs.data?.dvs as DvsRecord;
    assert.equal(updatedDvs.config_version, "2");

    const addedPg = await manageHostDvs(ctx, SIM_HOST.id, {
      action: "add_portgroup",
      dvs_ref: createdDvs.ref,
      name: "PG-Web",
      num_ports: 64,
      type: "earlyBinding",
      vlan_id: 200,
    });
    assert.equal(addedPg.ok, true);
    const createdPg = addedPg.data?.portgroup as DvPortgroupRecord;
    const pgRef = createdPg.ref;

    const reconfPg = await manageHostDvs(ctx, SIM_HOST.id, {
      action: "reconfigure_portgroup",
      portgroup_ref: pgRef,
      name: "PG-Web-Trunk",
      type: "ephemeral",
      vlan_trunk_ranges: [{ start: 300, end: 302 }],
    });
    assert.equal(reconfPg.ok, true);
    const updatedPg = reconfPg.data?.portgroup as DvPortgroupRecord;
    assert.deepEqual(updatedPg.vlan_trunk_ranges, [{ start: 300, end: 302 }]);
    const afterTrunk = await listHostDvs(ctx, SIM_HOST.id);
    const edgeSwitch = afterTrunk.switches.find((s) => s.ref === createdDvs.ref);
    assert.deepEqual(edgeSwitch?.used_vlan_ids, [300, 301, 302]);

    await manageHostDvs(ctx, SIM_HOST.id, {
      action: "add_host",
      dvs_ref: createdDvs.ref,
      host_ref: "host-esxi-1",
      pnic_devices: ["vmnic1"],
    });

    await assert.rejects(
      manageHostDvs(ctx, SIM_HOST.id, { action: "delete_dvs", dvs_ref: createdDvs.ref }),
      /Refusing to delete DVS/,
    );

    await manageHostDvs(ctx, SIM_HOST.id, {
      action: "remove_host",
      dvs_ref: createdDvs.ref,
      host_ref: "host-esxi-1",
    });

    await manageHostDvs(ctx, SIM_HOST.id, { action: "delete_portgroup", portgroup_ref: pgRef });
    await manageHostDvs(ctx, SIM_HOST.id, { action: "delete_dvs", dvs_ref: createdDvs.ref });

    const finalState = await listHostDvs(ctx, SIM_HOST.id);
    assert.equal(finalState.switches.some((s) => s.ref === createdDvs.ref), false);
  } finally {
    db.close();
  }
});

test("REST handler enforces roles, records audit events, and rejects invalid inputs", async () => {
  const { ctx, audits, db } = makeContext(SIM_HOST);
  try {
    let requiredRole = "";
    let status = 0;
    let payload: unknown = null;

    const makeHttp = (method: string, body: Record<string, unknown> = {}): ParityHttpHelpers =>
      ({
        pathname: `/api/v1/hosts/${SIM_HOST.id}/vcenter-dvs`,
        method,
        url: new URL(`http://localhost/api/v1/hosts/${SIM_HOST.id}/vcenter-dvs`),
        clientIp: "127.0.0.1",
        req: {},
        res: {},
        requireAuth(role: string) {
          requiredRole = role;
          return { username: "admin", role: "Administrator" };
        },
        readJsonBody: async () => body,
        readRawBuffer: async () => Buffer.alloc(0),
        sendJson(code: number, data: unknown) {
          status = code;
          payload = data;
        },
        sendProblem(code: number, _title: string, detail: string) {
          status = code;
          payload = { detail };
        },
        replyIdem: () => undefined,
      }) as unknown as ParityHttpHelpers;

    const handledGet = await dvsRestHandler(ctx, makeHttp("GET"));
    assert.equal(handledGet, true);
    assert.equal(requiredRole, "ReadOnly");
    assert.equal(status, 200);
    const getPayload = payload as { switches: DvsRecord[] };
    assert.equal(getPayload.switches.length, 1);

    const handledPost = await dvsRestHandler(
      ctx,
      makeHttp("POST", { action: "create_dvs", name: "DSwitch-Rest", max_mtu: 1500 }),
    );
    assert.equal(handledPost, true);
    assert.equal(requiredRole, "Administrator");
    assert.equal(status, 200);
    assert.equal(audits.length, 1);
    assert.equal(audits[0]?.action, "vcenter.dvs.create_dvs");

    await dvsRestHandler(
      ctx,
      makeHttp("POST", { action: "add_portgroup", dvs_ref: "dvs-1", name: "BadVlan", vlan_id: 4095 }),
    );
    assert.equal(status, 400);
    const errPayload = payload as { detail: string };
    assert.match(errPayload.detail, /0 and 4094/);
  } finally {
    db.close();
  }
});

test("MCP tools validate dry_run offline and reject unsafe refs, VLAN, and MTU bounds", async () => {
  const { ctx, db } = makeContext(SIM_HOST);
  try {
    const listTool = dvsMcpModule.tools.find((t) => t.name === "opensphere_list_vcenter_dvs");
    const manageTool = dvsMcpModule.tools.find((t) => t.name === "opensphere_manage_vcenter_dvs");
    assert.equal(listTool?.minRole, "ReadOnly");
    assert.equal(manageTool?.minRole, "Administrator");
    assert.equal(manageTool?.mutating, true);
    assert.equal(manageTool?.destructive, true);
    assert.equal(manageTool?.inputSchema.additionalProperties, false);

    const principal = { username: "admin", role: "Administrator" } as never;

    const missingHost = await dvsMcpModule.planDryRun?.(
      "opensphere_manage_vcenter_dvs",
      { host_id: "unknown-host", action: "create_dvs", name: "Test" },
      ctx,
      principal,
    );
    assert.equal(missingHost?.valid, false);
    assert.match(missingHost?.errors.join(" ") ?? "", /not found/);

    const badMtu = await dvsMcpModule.planDryRun?.(
      "opensphere_manage_vcenter_dvs",
      { host_id: SIM_HOST.id, action: "create_dvs", name: "Test", max_mtu: 1200 },
      ctx,
      principal,
    );
    assert.equal(badMtu?.valid, false);
    assert.match(badMtu?.errors.join(" ") ?? "", /1500 and 9000/);

    const badVlan = await dvsMcpModule.planDryRun?.(
      "opensphere_manage_vcenter_dvs",
      { host_id: SIM_HOST.id, action: "add_portgroup", dvs_ref: "dvs-1", name: "PG", vlan_id: 5000 },
      ctx,
      principal,
    );
    assert.equal(badVlan?.valid, false);
    assert.match(badVlan?.errors.join(" ") ?? "", /0 and 4094/);

    const unsafeRef = await dvsMcpModule.planDryRun?.(
      "opensphere_manage_vcenter_dvs",
      { host_id: SIM_HOST.id, action: "delete_dvs", dvs_ref: "dvs-1;rm -rf /" },
      ctx,
      principal,
    );
    assert.equal(unsafeRef?.valid, false);

    const validPlan = await dvsMcpModule.planDryRun?.(
      "opensphere_manage_vcenter_dvs",
      { host_id: SIM_HOST.id, action: "add_portgroup", dvs_ref: "dvs-1", name: "PG-Valid", vlan_id: 42 },
      ctx,
      principal,
    );
    assert.equal(validPlan?.valid, true);
    assert.equal(validPlan?.plan.action, "add_portgroup");

    const listed = (await dvsMcpModule.execute(
      "opensphere_list_vcenter_dvs",
      { host_id: SIM_HOST.id },
      ctx,
      principal,
    )) as { switches: unknown[] };
    assert.equal(listed.switches.length, 1);
  } finally {
    db.close();
  }
});

test("Mocked live SOAP executes list, CreateDVS_Task, AddDVPortgroup_Task, ReconfigureDvs_Task, and Destroy_Task", async () => {
  const { transport, calls } = makeSoapTransport((body) => {
    if (body.includes("<vim25:CreateContainerView>") && body.includes("<vim25:type>VmwareDistributedVirtualSwitch</vim25:type>")) {
      return "<CreateContainerViewResponse><returnval>session[1]dvs-view</returnval></CreateContainerViewResponse>";
    }
    if (body.includes("<vim25:CreateContainerView>") && body.includes("<vim25:type>DistributedVirtualPortgroup</vim25:type>")) {
      return "<CreateContainerViewResponse><returnval>session[1]pg-view</returnval></CreateContainerViewResponse>";
    }
    if (body.includes("<vim25:CreateContainerView>") && body.includes("<vim25:type>Datacenter</vim25:type>")) {
      return "<CreateContainerViewResponse><returnval>session[1]dc-view</returnval></CreateContainerViewResponse>";
    }
    if (body.includes("session[1]dvs-view")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">session[1]dvs-view</obj><propSet><name>view</name><val><ManagedObjectReference type="VmwareDistributedVirtualSwitch">dvs-42</ManagedObjectReference></val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    if (body.includes("session[1]pg-view")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">session[1]pg-view</obj><propSet><name>view</name><val><ManagedObjectReference type="DistributedVirtualPortgroup">dvportgroup-43</ManagedObjectReference></val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    if (body.includes("session[1]dc-view")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">session[1]dc-view</obj><propSet><name>view</name><val><ManagedObjectReference type="Datacenter">datacenter-2</ManagedObjectReference></val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    if (body.includes("<vim25:type>Datacenter</vim25:type>")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="Datacenter">datacenter-2</obj><propSet><name>networkFolder</name><val type="Folder">group-n6</val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    if (body.includes("<vim25:pathSet>config.configVersion</vim25:pathSet>") && !body.includes("<vim25:pathSet>uuid</vim25:pathSet>") && !body.includes("<vim25:pathSet>config.distributedVirtualSwitch</vim25:pathSet>")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="VmwareDistributedVirtualSwitch">dvs-42</obj><propSet><name>config.configVersion</name><val>12</val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    if (body.includes("<vim25:pathSet>config.host</vim25:pathSet>") && !body.includes("<vim25:pathSet>uuid</vim25:pathSet>")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="VmwareDistributedVirtualSwitch">dvs-42</obj><propSet><name>config.host</name><val><DistributedVirtualSwitchHostMember><config><host type="HostSystem">host-99</host></config></DistributedVirtualSwitchHostMember></val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    if (body.includes("<vim25:type>VmwareDistributedVirtualSwitch</vim25:type>")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="VmwareDistributedVirtualSwitch">dvs-42</obj>' +
        "<propSet><name>name</name><val>DSwitch-Live</val></propSet>" +
        "<propSet><name>uuid</name><val>50 10 aa bb-00 00 00 00-00 00 00 00-00 00 cc dd</val></propSet>" +
        "<propSet><name>config.configVersion</name><val>12</val></propSet>" +
        "<propSet><name>config.maxMtu</name><val>9000</val></propSet>" +
        "<propSet><name>config.numPorts</name><val>256</val></propSet>" +
        "<propSet><name>config.productInfo.version</name><val>8.0.3</val></propSet>" +
        '<propSet><name>config.uplinkPortgroup</name><val><ManagedObjectReference type="DistributedVirtualPortgroup">dvportgroup-42-up</ManagedObjectReference></val></propSet>' +
        '<propSet><name>config.host</name><val><DistributedVirtualSwitchHostMember><config><host type="HostSystem">host-99</host></config></DistributedVirtualSwitchHostMember></val></propSet>' +
        '<propSet><name>portgroup</name><val><ManagedObjectReference type="DistributedVirtualPortgroup">dvportgroup-43</ManagedObjectReference></val></propSet>' +
        "</objects></returnval></RetrievePropertiesExResponse>";
    }
    if (body.includes("<vim25:type>DistributedVirtualPortgroup</vim25:type>")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="DistributedVirtualPortgroup">dvportgroup-43</obj>' +
        "<propSet><name>name</name><val>PG-Live-100</val></propSet>" +
        "<propSet><name>key</name><val>dvportgroup-43</val></propSet>" +
        '<propSet><name>config.distributedVirtualSwitch</name><val type="VmwareDistributedVirtualSwitch">dvs-42</val></propSet>' +
        "<propSet><name>config.type</name><val>earlyBinding</val></propSet>" +
        "<propSet><name>config.numPorts</name><val>128</val></propSet>" +
        '<propSet><name>config.defaultPortConfig</name><val><vlan xsi:type="VmwareDistributedVirtualSwitchVlanIdSpec"><inherited>false</inherited><vlanId>100</vlanId></vlan></val></propSet>' +
        "<propSet><name>config.configVersion</name><val>4</val></propSet>" +
        "</objects></returnval></RetrievePropertiesExResponse>";
    }
    if (body.includes("<vim25:QueryUsedVlanIdInDvs>")) {
      return "<QueryUsedVlanIdInDvsResponse><returnval>100</returnval><returnval>200</returnval></QueryUsedVlanIdInDvsResponse>";
    }
    if (body.includes("<vim25:CreateDVS_Task>")) {
      return "<CreateDVS_TaskResponse><returnval>task-101</returnval></CreateDVS_TaskResponse>";
    }
    if (body.includes("<vim25:AddDVPortgroup_Task>")) {
      return "<AddDVPortgroup_TaskResponse><returnval>task-102</returnval></AddDVPortgroup_TaskResponse>";
    }
    if (body.includes("<vim25:ReconfigureDvs_Task>")) {
      return "<ReconfigureDvs_TaskResponse><returnval>task-103</returnval></ReconfigureDvs_TaskResponse>";
    }
    if (body.includes("<vim25:ReconfigureDVPortgroup_Task>")) {
      return "<ReconfigureDVPortgroup_TaskResponse><returnval>task-104</returnval></ReconfigureDVPortgroup_TaskResponse>";
    }
    if (body.includes("<vim25:Destroy_Task>")) {
      return "<Destroy_TaskResponse><returnval>task-105</returnval></Destroy_TaskResponse>";
    }
    if (body.includes("<vim25:type>Task</vim25:type>")) {
      return '<RetrievePropertiesExResponse><returnval><objects><obj type="Task">task-101</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val>dvs-99</val></propSet></objects></returnval></RetrievePropertiesExResponse>';
    }
    throw new Error(`Unexpected SOAP request: ${body}`);
  });

  const switches = await listDistributedSwitches(transport, VC_HOST);
  assert.equal(switches.length, 1);
  assert.equal(switches[0]?.name, "DSwitch-Live");
  assert.equal(switches[0]?.max_mtu, 9000);
  assert.deepEqual(switches[0]?.host_member_refs, ["host-99"]);
  assert.deepEqual(switches[0]?.used_vlan_ids, [100, 200]);
  assert.equal(switches[0]?.portgroups[0]?.vlan_id, 100);

  const created = await createDistributedSwitch(transport, VC_HOST, {
    action: "create_dvs",
    name: "DSwitch-New",
    max_mtu: 9000,
    uplink_names: ["Uplink1"],
  });
  assert.equal(created.ok, true);
  assert.equal(calls.some((c) => c.includes('<vim25:_this type="Folder">group-n6</vim25:_this>') && c.includes("<vim25:CreateDVS_Task>")), true);

  const addedPg = await addDvPortgroup(transport, VC_HOST, {
    action: "add_portgroup",
    dvs_ref: "dvs-42",
    name: "PG-New",
    num_ports: 64,
    type: "earlyBinding",
    vlan_id: 300,
  });
  assert.equal(addedPg.ok, true);
  assert.equal(calls.some((c) => c.includes("<vim25:AddDVPortgroup_Task>") && c.includes("<vim25:vlanId>300</vim25:vlanId>")), true);

  const reconf = await reconfigureDistributedSwitch(transport, VC_HOST, {
    action: "reconfigure_dvs",
    dvs_ref: "dvs-42",
    max_mtu: 8000,
  });
  assert.equal(reconf.ok, true);
  assert.equal(calls.some((c) => c.includes("<vim25:ReconfigureDvs_Task>") && c.includes("<vim25:configVersion>12</vim25:configVersion>")), true);

  const hostAdd = await manageDvsHostMember(transport, VC_HOST, {
    action: "add_host",
    dvs_ref: "dvs-42",
    host_ref: "host-100",
    pnic_devices: ["vmnic4"],
  });
  assert.equal(hostAdd.ok, true);
  assert.equal(calls.some((c) => c.includes("<vim25:operation>add</vim25:operation>") && c.includes("<vim25:pnicDevice>vmnic4</vim25:pnicDevice>")), true);

  const reconfPg = await reconfigureDvPortgroup(transport, VC_HOST, {
    action: "reconfigure_portgroup",
    portgroup_ref: "dvportgroup-43",
    vlan_id: 400,
  });
  assert.equal(reconfPg.ok, true);
  assert.equal(calls.some((c) => c.includes("<vim25:ReconfigureDVPortgroup_Task>") && c.includes("<vim25:vlanId>400</vim25:vlanId>")), true);

  const delPg = await deleteDvPortgroup(transport, VC_HOST, {
    action: "delete_portgroup",
    portgroup_ref: "dvportgroup-43",
  });
  assert.equal(delPg.ok, true);
  assert.equal(calls.some((c) => c.includes('<vim25:_this type="DistributedVirtualPortgroup">dvportgroup-43</vim25:_this>')), true);

  const refusedDelete = await deleteDistributedSwitch(transport, VC_HOST, {
    action: "delete_dvs",
    dvs_ref: "dvs-42",
  });
  assert.equal(refusedDelete.ok, false);
  assert.match(refusedDelete.detail, /Refusing to delete DVS/);

  const forcedDelete = await deleteDistributedSwitch(transport, VC_HOST, {
    action: "delete_dvs",
    dvs_ref: "dvs-42",
    force: true,
  });
  assert.equal(forcedDelete.ok, true);
  assert.equal(calls.some((c) => c.includes('<vim25:_this type="VmwareDistributedVirtualSwitch">dvs-42</vim25:_this>') && c.includes("<vim25:Destroy_Task>")), true);
});

test("parseDvsCommand rejects invalid actions and conflicting VLAN specs", () => {
  assert.throws(() => parseDvsCommand({ action: "bogus" }), /Invalid action/);
  assert.throws(
    () =>
      parseDvsCommand({
        action: "add_portgroup",
        dvs_ref: "dvs-1",
        name: "PG-Conflict",
        vlan_id: 100,
        vlan_trunk_ranges: [{ start: 10, end: 20 }],
      }),
    /not both/,
  );
  assert.throws(
    () =>
      parseDvsCommand({
        action: "add_portgroup",
        dvs_ref: "dvs-1",
        name: "PG-BadRange",
        vlan_trunk_ranges: [{ start: 50, end: 10 }],
      }),
    /start \(50\) must be <= end \(10\)/,
  );
});
