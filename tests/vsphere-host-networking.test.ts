import assert from "node:assert/strict";
import test from "node:test";
import {
  assertHostNetworkingSafety,
  buildHostPortGroupSpec,
  buildHostVirtualNicSpec,
  buildHostVirtualSwitchSpec,
  manageEsxiNetworking,
  resolveHostNetworkSystemRef,
} from "../apps/server/src/drivers/vcenter/host-networking.js";
import type { HypervisorHost, ParsedSoapObject, VcenterSoapSession } from "../apps/server/src/drivers/vcenter/types.js";
import type { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { hostNetworkingRestHandler } from "../apps/server/src/virtualization/vcenter-host-networking.js";
import { hostNetworkingMcpModule } from "../apps/server/src/mcp/tools-host-networking.js";
import type { ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

const HOST: HypervisorHost = { id: "host-vc", name: "vcenter.lab", address: "https://vc.lab", driver: "esxi-bridge", cpu_cores: 32, memory_mb: 65536, hypervisor_version: "8.0.3" };

test("Host networking specs serialize 8.0 U3 XSD child sequences exactly", () => {
  assert.equal(buildHostVirtualSwitchSpec({ action: "add_vswitch", name: "vSwitch2", mtu: 9000 }), "<vim25:spec><vim25:numPorts>128</vim25:numPorts><vim25:mtu>9000</vim25:mtu></vim25:spec>");
  assert.equal(buildHostPortGroupSpec({ action: "add_portgroup", name: "Apps", vlan_id: 42, vswitch_name: "vSwitch2" }), "<vim25:name>Apps</vim25:name><vim25:vlanId>42</vim25:vlanId><vim25:vswitchName>vSwitch2</vim25:vswitchName><vim25:policy/>");
  assert.equal(buildHostVirtualNicSpec({ action: "add_vnic", dhcp: false, ip_address: "192.0.2.8", subnet_mask: "255.255.255.0", portgroup: "Management", mtu: 1500 }), "<vim25:ip><vim25:dhcp>false</vim25:dhcp><vim25:ipAddress>192.0.2.8</vim25:ipAddress><vim25:subnetMask>255.255.255.0</vim25:subnetMask></vim25:ip><vim25:portgroup>Management</vim25:portgroup><vim25:mtu>1500</vim25:mtu>");
  assert.equal(buildHostVirtualSwitchSpec({ action: "add_vswitch", name: "vSwitch2", bridge_nic_device: "vmnic1" }), '<vim25:spec><vim25:numPorts>128</vim25:numPorts><vim25:bridge xsi:type="vim25:HostVirtualSwitchSimpleBridge"><vim25:nicDevice>vmnic1</vim25:nicDevice></vim25:bridge></vim25:spec>');
  assert.equal(buildHostVirtualNicSpec({ action: "add_vnic", dhcp: true, distributed_virtual_port: { switch_uuid: "uuid", portgroup_key: "pg-key", port_key: "port-key" }, portgroup: "Management" }), "<vim25:ip><vim25:dhcp>true</vim25:dhcp></vim25:ip><vim25:distributedVirtualPort><vim25:switchUuid>uuid</vim25:switchUuid><vim25:portgroupKey>pg-key</vim25:portgroupKey><vim25:portKey>port-key</vim25:portKey></vim25:distributedVirtualPort><vim25:portgroup>Management</vim25:portgroup>");
});

test("management vmk0 and vSwitch0 operations require explicit disruption permission", () => {
  assert.throws(() => assertHostNetworkingSafety({ action: "remove_vnic", device: "vmk0" }), /allow_management_disruption=true/);
  assert.throws(() => assertHostNetworkingSafety({ action: "update_vnic", device: "vmk0" }), /allow_management_disruption=true/);
  assert.throws(() => assertHostNetworkingSafety({ action: "remove_vswitch", name: "vSwitch0" }), /allow_management_disruption=true/);
  assert.throws(() => assertHostNetworkingSafety({ action: "update_vswitch", name: "vSwitch0", mtu: 9000 }), /allow_management_disruption=true/);
  assert.throws(() => assertHostNetworkingSafety({ action: "remove_vnic", device: " vmk0 " }), /allow_management_disruption=true/);
  assert.throws(() => assertHostNetworkingSafety({ action: "update_vnic", device: " vmk0 " }), /allow_management_disruption=true/);
  assert.throws(() => assertHostNetworkingSafety({ action: "remove_vswitch", name: " vSwitch0 " }), /allow_management_disruption=true/);
  assert.doesNotThrow(() => assertHostNetworkingSafety({ action: "remove_vnic", device: " vmk0 ", allow_management_disruption: true }));
  assert.doesNotThrow(() => assertHostNetworkingSafety({ action: "remove_vswitch", name: " vSwitch0 ", allow_management_disruption: true }));
  assert.doesNotThrow(() => assertHostNetworkingSafety({ action: "remove_vnic", device: "vmk0", allow_management_disruption: true }));
  assert.doesNotThrow(() => assertHostNetworkingSafety({ action: "remove_vswitch", name: "vSwitch0", allow_management_disruption: true }));
});

function parsed(ref: string, name: string | null, props: Record<string, string> = {}): ParsedSoapObject {
  return { type: "HostSystem", ref, props: new Map(Object.entries(props)), text: (key) => props[key] ?? (key === "name" ? name : null), num: () => null, bool: () => null };
}

test("network system resolution fails closed for multiple unmatched HostSystems", async () => {
  const soap = {
    createContainerView: async () => ({ viewRef: "view", refs: ["host-1", "host-2"], destroy: async () => undefined }),
    retrieveProps: async (_type: string, refs: string[], paths: string[]) => paths[0] === "name"
      ? [parsed(refs[0]!, "node-a"), parsed(refs[1]!, "node-b")]
      : [],
  } as unknown as VcenterSoapSession;
  await assert.rejects(resolveHostNetworkSystemRef(soap, {} as VcenterTransport, HOST), { message: "Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly" });
});

test("management-tagged vnics and their backing networks require disruption permission", async () => {
  for (const selected of ["vmk1", "key-vim.host.VirtualNic-vmk1"]) {
    const calls: string[] = [];
    const soap = {
      retrieveProps: async (type: string, _refs: string[], paths: string[]) => type === "HostSystem"
        ? [parsed("host-1", null, paths[0] === "configManager" || paths[0] === "configManager.networkSystem"
          ? { "configManager.networkSystem": "network-1", configManager: "<networkSystem>network-1</networkSystem>" }
          : { "config.virtualNicManagerInfo": `<netConfig><nicType>management</nicType><selectedVnic>${selected}</selectedVnic></netConfig><netConfig><nicType>vmotion</nicType><selectedVnic>vmk2</selectedVnic></netConfig>` })]
        : [parsed("network-1", null, { networkInfo: "<vnic><device>vmk1</device><portgroup>Management 2</portgroup></vnic><portgroup><spec><name>Management 2</name><vswitchName>vSwitch-mgmt</vswitchName></spec></portgroup>" })],
      call: async (body: string) => { calls.push(body); return ""; },
    };
    const transport = {
      canExecuteLiveHttp: () => true, baseUrl: () => "https://vc.lab",
      withSoap: async (_host: unknown, fn: (session: typeof soap) => unknown) => fn(soap),
      okResult: () => ({ ok: true }),
      failResult: (_op: string, _commands: unknown, err: unknown) => { throw err; },
    } as unknown as VcenterTransport;
    for (const spec of [
      { action: "remove_vnic", device: "vmk1" },
      { action: "update_vnic", device: "vmk1" },
      { action: "update_portgroup", name: "Management 2", vlan_id: 99, vswitch_name: "vSwitch-mgmt" },
      { action: "remove_portgroup", name: "Management 2" },
      { action: "update_vswitch", name: "vSwitch-mgmt", mtu: 9000 },
      { action: "remove_vswitch", name: "vSwitch-mgmt" },
    ] as const) {
      const target = "device" in spec ? spec.device : spec.name;
      await assert.rejects(manageEsxiNetworking(transport, HOST, { ...spec, esxi_host_ref: "host-1" }), {
        message: `Refusing to disrupt management network (${target}); pass allow_management_disruption=true to override`,
      });
    }
    assert.equal(calls.length, 0);
    await manageEsxiNetworking(transport, HOST, { action: "remove_vnic", device: "vmk2", esxi_host_ref: "host-1" });
    await manageEsxiNetworking(transport, HOST, { action: "remove_vswitch", name: "vSwitch-mgmt", esxi_host_ref: "host-1", allow_management_disruption: true });
    assert.equal(calls.length, 2);
  }
});

function contextWithHost(): ParityServerContext {
  const row = { id: HOST.id, name: HOST.name, address: HOST.address, driver: HOST.driver, cpu_cores: HOST.cpu_cores, memory_mb: HOST.memory_mb, hypervisor_version: HOST.hypervisor_version };
  return {
    db: { prepare: () => ({ get: () => row }) } as unknown as ParityServerContext["db"],
    sso: { recordAudit: () => undefined } as unknown as ParityServerContext["sso"],
    fleet: {} as ParityServerContext["fleet"], sdn: {} as ParityServerContext["sdn"], drivers: {} as ParityServerContext["drivers"], dataDir: "",
    vcenterFor: () => ({} as VcenterTransport), getHost: () => HOST, getVmAndHost: () => ({ vm: {}, host: HOST, spec: {} as never }),
  };
}

test("REST networking mutations require Administrator and reject locked targets", async () => {
  const ctx = contextWithHost();
  let requiredRole = "";
  let status = 0;
  const http = {
    pathname: `/api/v1/hosts/${HOST.id}/esxi/networking`, method: "POST", url: new URL("http://localhost/api"), clientIp: "127.0.0.1",
    req: {}, res: {}, requireAuth(role: string) { requiredRole = role; return { username: "admin", role: "Administrator" }; },
    readJsonBody: async () => ({ action: "remove_vnic", device: "vmk0" }), readRawBuffer: async () => Buffer.alloc(0),
    sendJson: () => undefined, sendProblem(code: number) { status = code; }, replyIdem: () => undefined,
  } as unknown as Parameters<typeof hostNetworkingRestHandler>[1];
  await hostNetworkingRestHandler(ctx, http);
  assert.equal(requiredRole, "Administrator");
  assert.equal(status, 400);
});

test("MCP host networking mutations are Administrator-only and dry-run and execution reject locked targets", async () => {
  const tool = hostNetworkingMcpModule.tools.find((item) => item.name === "opensphere_manage_esxi_networking");
  assert.equal(tool?.minRole, "Administrator");
  assert.equal(tool?.mutating, true);
  const ctx = contextWithHost();
  const args = { host_id: HOST.id, action: "remove_vswitch", name: "vSwitch0" };
  const principal = { username: "admin", role: "Administrator" } as never;
  const planned = await hostNetworkingMcpModule.planDryRun?.("opensphere_manage_esxi_networking", args, ctx, principal);
  assert.equal(planned?.valid, false);
  assert.match(planned?.errors.join(" ") ?? "", /allow_management_disruption=true/);
  assert.equal(tool?.inputSchema.additionalProperties, false);
  await assert.rejects(Promise.resolve(hostNetworkingMcpModule.execute("opensphere_manage_esxi_networking", args, ctx, principal)), /allow_management_disruption=true/);
});
