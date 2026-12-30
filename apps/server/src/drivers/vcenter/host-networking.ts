import type { DriverExecutionResult, HypervisorHost, VcenterSoapSession } from "./types.js";
import { assertVcenterSafeId, xmlAllBlocks, xmlEscape, xmlTag, xmlUnescape, VcenterTransport } from "./transport.js";

export type HostNetworkingAction =
  | "add_vswitch" | "update_vswitch" | "remove_vswitch"
  | "add_portgroup" | "update_portgroup" | "remove_portgroup"
  | "add_vnic" | "update_vnic" | "remove_vnic";

export interface HostNetworkingSpec {
  action: HostNetworkingAction;
  esxi_host_ref?: string;
  name?: string;
  num_ports?: number;
  bridge_nic_device?: string;
  mtu?: number;
  vlan_id?: number;
  vswitch_name?: string;
  portgroup?: string;
  device?: string;
  dhcp?: boolean;
  ip_address?: string;
  subnet_mask?: string;
  allow_promiscuous?: boolean;
  mac_changes?: boolean;
  forged_transmits?: boolean;
  allow_management_disruption?: boolean;
  distributed_virtual_port?: { switch_uuid?: string; portgroup_key?: string; port_key?: string };
}

function text(xml: string, tag: string): string | null {
  const raw = xmlTag(xml, tag);
  return raw === null ? null : xmlUnescape(raw).trim();
}

function blocks(xml: string, tag: string): string[] {
  return xmlAllBlocks(xml, tag);
}

function values(xml: string, tag: string): string[] {
  return blocks(xml, tag).map((block) => text(block, tag) ?? "").filter(Boolean);
}

export function buildHostVirtualSwitchSpec(spec: HostNetworkingSpec): string {
  const numPorts = spec.num_ports ?? 128;
  if (!Number.isInteger(numPorts) || numPorts < 1 || numPorts > 4096) throw new Error("num_ports must be an integer from 1 to 4096");
  if (spec.mtu !== undefined && (!Number.isInteger(spec.mtu) || spec.mtu < 576 || spec.mtu > 9000)) throw new Error("mtu must be an integer from 576 to 9000");
  const bridge = spec.bridge_nic_device ? `<vim25:bridge xsi:type="vim25:HostVirtualSwitchSimpleBridge"><vim25:nicDevice>${xmlEscape(spec.bridge_nic_device)}</vim25:nicDevice></vim25:bridge>` : "";
  return `<vim25:spec><vim25:numPorts>${numPorts}</vim25:numPorts>${bridge}${spec.mtu === undefined ? "" : `<vim25:mtu>${spec.mtu}</vim25:mtu>`}</vim25:spec>`;
}

export function buildHostPortGroupSpec(spec: HostNetworkingSpec): string {
  const name = requireText(spec.name, "name");
  const vswitch = requireText(spec.vswitch_name, "vswitch_name");
  const vlan = spec.vlan_id ?? 0;
  if (!Number.isInteger(vlan) || vlan < 0 || vlan > 4095) throw new Error("vlan_id must be an integer from 0 to 4095");
  const security = [spec.allow_promiscuous, spec.mac_changes, spec.forged_transmits];
  const policy = security.some((item) => item !== undefined)
    ? `<vim25:policy><vim25:security><vim25:allowPromiscuous>${security[0] ?? false}</vim25:allowPromiscuous><vim25:macChanges>${security[1] ?? false}</vim25:macChanges><vim25:forgedTransmits>${security[2] ?? false}</vim25:forgedTransmits></vim25:security></vim25:policy>`
    : "<vim25:policy/>";
  return `<vim25:name>${xmlEscape(name)}</vim25:name><vim25:vlanId>${vlan}</vim25:vlanId><vim25:vswitchName>${xmlEscape(vswitch)}</vim25:vswitchName>${policy}`;
}

export function buildHostVirtualNicSpec(spec: HostNetworkingSpec): string {
  const dhcp = spec.dhcp ?? true;
  if (!dhcp && (!spec.ip_address || !spec.subnet_mask)) throw new Error("ip_address and subnet_mask are required when dhcp is false");
  if (spec.mtu !== undefined && (!Number.isInteger(spec.mtu) || spec.mtu < 576 || spec.mtu > 9000)) throw new Error("mtu must be an integer from 576 to 9000");
  const ip = `<vim25:ip><vim25:dhcp>${dhcp}</vim25:dhcp>${dhcp ? "" : `<vim25:ipAddress>${xmlEscape(spec.ip_address!)}</vim25:ipAddress><vim25:subnetMask>${xmlEscape(spec.subnet_mask!)}</vim25:subnetMask>`}</vim25:ip>`;
  const distributed = spec.distributed_virtual_port
    ? `<vim25:distributedVirtualPort>${spec.distributed_virtual_port.switch_uuid ? `<vim25:switchUuid>${xmlEscape(spec.distributed_virtual_port.switch_uuid)}</vim25:switchUuid>` : ""}${spec.distributed_virtual_port.portgroup_key ? `<vim25:portgroupKey>${xmlEscape(spec.distributed_virtual_port.portgroup_key)}</vim25:portgroupKey>` : ""}${spec.distributed_virtual_port.port_key ? `<vim25:portKey>${xmlEscape(spec.distributed_virtual_port.port_key)}</vim25:portKey>` : ""}</vim25:distributedVirtualPort>`
    : "";
  const portgroup = spec.portgroup ? `<vim25:portgroup>${xmlEscape(spec.portgroup)}</vim25:portgroup>` : "";
  const mtu = spec.mtu === undefined ? "" : `<vim25:mtu>${spec.mtu}</vim25:mtu>`;
  return `${ip}${distributed}${portgroup}${mtu}`;
}

function requireText(value: string | undefined, label: string): string {
  const clean = value?.trim() ?? "";
  if (!clean || clean.length > 128 || /[<>\r\n\0]/.test(clean)) throw new Error(`${label} is required and must be valid text`);
  return clean;
}

export function assertHostNetworkingSafety(spec: HostNetworkingSpec): void {
  const locked = ((spec.action === "remove_vnic" || spec.action === "update_vnic") && spec.device?.trim() === "vmk0") || ((spec.action === "remove_vswitch" || spec.action === "update_vswitch") && spec.name?.trim() === "vSwitch0");
  if (locked && spec.allow_management_disruption !== true) {
    throw new Error(`Refusing ${spec.action} on ${spec.device ?? spec.name}; allow_management_disruption=true is required`);
  }
}

export async function resolveHostNetworkSystemRef(
  soap: VcenterSoapSession,
  _transport: VcenterTransport,
  host: HypervisorHost,
  esxiHostRef?: string,
): Promise<{ hostRef: string; networkSystemRef: string }> {
  let hostRef: string;
  if (esxiHostRef?.trim()) {
    hostRef = assertVcenterSafeId(esxiHostRef, "ESXi host ref");
  } else {
    const view = await soap.createContainerView("HostSystem");
    try {
      const refs = view.refs.map((ref) => assertVcenterSafeId(ref, "HostSystem ref"));
      if (refs.length === 0) throw new Error(`No ESXi HostSystem found on ${host.name} (${host.address})`);
      const hosts = await soap.retrieveProps("HostSystem", refs, ["name"]);
      const address = host.address.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "").trim().toLowerCase();
      const matches = hosts.filter((item) => {
        const name = item.text("name")?.trim().toLowerCase();
        return name === host.name.trim().toLowerCase() || name === address;
      });
      const found = matches.length === 1 ? matches[0] : matches.length === 0 && hosts.length === 1 ? hosts[0] : undefined;
      if (!found) throw new Error("Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly");
      hostRef = assertVcenterSafeId(found.ref, "HostSystem ref");
    } finally {
      await view.destroy();
    }
  }
  const row = (await soap.retrieveProps("HostSystem", [hostRef], ["configManager"]))[0];
  const networkSystemRef = (row?.text("configManager.networkSystem") ?? text(row?.props.get("configManager") ?? "", "networkSystem"))?.trim();
  if (!networkSystemRef) throw new Error("HostSystem configManager.networkSystem is unavailable");
  return { hostRef, networkSystemRef: assertVcenterSafeId(networkSystemRef, "HostNetworkSystem ref") };
}

export async function listEsxiNetworking(transport: VcenterTransport, host: HypervisorHost, esxiHostRef?: string): Promise<Record<string, unknown>> {
  if (!transport.canExecuteLiveHttp()) throw new Error("Live vCenter operations are disabled");
  return transport.withSoap(host, async (soap) => {
    const target = await resolveHostNetworkSystemRef(soap, transport, host, esxiHostRef);
    const row = (await soap.retrieveProps("HostNetworkSystem", [target.networkSystemRef], ["networkInfo"]))[0];
    const network = row?.props.get("networkInfo") ?? "";
    return {
      host_external_id: target.hostRef,
      vswitches: blocks(network, "vswitch").filter((block) => xmlTag(block, "name") !== null).map((block) => ({ name: text(block, "name"), num_ports: Number(text(block, "numPorts") ?? 0), mtu: Number(text(block, "mtu") ?? 0), pnics: values(block, "pnic") })),
      portgroups: blocks(network, "portgroup").map((block) => {
        const specXml = xmlTag(block, "spec") ?? "";
        return { name: text(specXml, "name") ?? text(block, "name"), vswitch_name: text(specXml, "vswitchName"), vlan_id: Number(text(specXml, "vlanId") ?? 0) };
      }),
      pnics: blocks(network, "pnic").map((block) => ({ device: text(block, "device"), link_speed_mbps: Number(text(xmlTag(block, "linkSpeed") ?? "", "speedMb") ?? 0), link_up: text(block, "linkUp") === "true", mac: text(block, "mac") })),
      vnics: blocks(network, "vnic").map((block) => {
        const specXml = xmlTag(block, "spec") ?? "";
        const ipXml = xmlTag(specXml, "ip") ?? "";
        return { device: text(block, "device"), portgroup: text(block, "portgroup") ?? text(specXml, "portgroup"), ip_address: text(ipXml, "ipAddress"), subnet_mask: text(ipXml, "subnetMask"), mtu: Number(text(specXml, "mtu") ?? 0) };
      }),
    };
  });
}

function operationFor(action: HostNetworkingAction): string {
  return ({ add_vswitch: "AddVirtualSwitch", update_vswitch: "UpdateVirtualSwitch", remove_vswitch: "RemoveVirtualSwitch", add_portgroup: "AddPortGroup", update_portgroup: "UpdatePortGroup", remove_portgroup: "RemovePortGroup", add_vnic: "AddVirtualNic", update_vnic: "UpdateVirtualNic", remove_vnic: "RemoveVirtualNic" })[action];
}

async function assertLiveManagementSafety(
  soap: VcenterSoapSession,
  target: { hostRef: string; networkSystemRef: string },
  spec: HostNetworkingSpec,
): Promise<void> {
  if (spec.allow_management_disruption === true || !["update_vnic", "remove_vnic", "update_portgroup", "remove_portgroup", "update_vswitch", "remove_vswitch"].includes(spec.action)) return;

  const info = (await soap.retrieveProps("HostSystem", [target.hostRef], ["config.virtualNicManagerInfo"]))[0]?.props.get("config.virtualNicManagerInfo");
  if (info === undefined) throw new Error("HostSystem config.virtualNicManagerInfo is unavailable");
  const configs = [...blocks(info, "VirtualNicManagerNetConfig"), ...blocks(info, "netConfig")];
  const managementVnics = new Set(["vmk0", ...configs.filter((block) => text(block, "nicType") === "management")
    .flatMap((block) => values(block, "selectedVnic").map((value) => value.replace(/^key-vim\.host\.VirtualNic-/, "")))]);
  const targetName = spec.action === "update_vnic" || spec.action === "remove_vnic"
    ? requireText(spec.device, "device") : requireText(spec.name, "name");
  let locked = managementVnics.has(targetName) && (spec.action === "update_vnic" || spec.action === "remove_vnic");
  if (spec.action === "update_portgroup" || spec.action === "remove_portgroup" || spec.action === "update_vswitch" || spec.action === "remove_vswitch") {
    const network = (await soap.retrieveProps("HostNetworkSystem", [target.networkSystemRef], ["networkInfo"]))[0]?.props.get("networkInfo");
    if (network === undefined) throw new Error("HostNetworkSystem networkInfo is unavailable");
    const managementPortgroups = new Set(blocks(network, "vnic")
      .filter((block) => managementVnics.has(text(block, "device") ?? ""))
      .map((block) => text(block, "portgroup") ?? text(xmlTag(block, "spec") ?? "", "portgroup"))
      .filter((name): name is string => Boolean(name)));
    locked = (spec.action === "update_portgroup" || spec.action === "remove_portgroup") ? managementPortgroups.has(targetName)
      : blocks(network, "portgroup").some((block) => {
        const portgroupSpec = xmlTag(block, "spec") ?? "";
        const name = text(portgroupSpec, "name") ?? text(block, "name");
        return name !== null && managementPortgroups.has(name) && text(portgroupSpec, "vswitchName") === targetName;
      });
  }
  if (locked) throw new Error(`Refusing to disrupt management network (${targetName}); pass allow_management_disruption=true to override`);
}

export async function manageEsxiNetworking(transport: VcenterTransport, host: HypervisorHost, spec: HostNetworkingSpec): Promise<DriverExecutionResult> {
  assertHostNetworkingSafety(spec);
  const op = operationFor(spec.action);
  const targetLabel = spec.device ?? spec.name ?? spec.portgroup ?? "network";
  const commands: DriverExecutionResult["commands"] = [{ cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, op, targetLabel] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun(`esxi.networking.${spec.action}`, commands, `${op} prepared for ${targetLabel}`, { ...spec, live_executed: false });
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const target = await resolveHostNetworkSystemRef(soap, transport, host, spec.esxi_host_ref);
      await assertLiveManagementSafety(soap, target, spec);
      const base = `<vim25:_this type="HostNetworkSystem">${xmlEscape(target.networkSystemRef)}</vim25:_this>`;
      let body: string;
      switch (spec.action) {
        case "add_vswitch": body = `<vim25:AddVirtualSwitch>${base}<vim25:vswitchName>${xmlEscape(requireText(spec.name, "name"))}</vim25:vswitchName>${buildHostVirtualSwitchSpec(spec)}</vim25:AddVirtualSwitch>`; break;
        case "update_vswitch": body = `<vim25:UpdateVirtualSwitch>${base}<vim25:vswitchName>${xmlEscape(requireText(spec.name, "name"))}</vim25:vswitchName>${buildHostVirtualSwitchSpec(spec)}</vim25:UpdateVirtualSwitch>`; break;
        case "remove_vswitch": body = `<vim25:RemoveVirtualSwitch>${base}<vim25:vswitchName>${xmlEscape(requireText(spec.name, "name"))}</vim25:vswitchName></vim25:RemoveVirtualSwitch>`; break;
        case "add_portgroup": body = `<vim25:AddPortGroup>${base}<vim25:portgrp>${buildHostPortGroupSpec(spec)}</vim25:portgrp></vim25:AddPortGroup>`; break;
        case "update_portgroup": body = `<vim25:UpdatePortGroup>${base}<vim25:pgName>${xmlEscape(requireText(spec.name, "name"))}</vim25:pgName><vim25:portgrp>${buildHostPortGroupSpec(spec)}</vim25:portgrp></vim25:UpdatePortGroup>`; break;
        case "remove_portgroup": body = `<vim25:RemovePortGroup>${base}<vim25:pgName>${xmlEscape(requireText(spec.name, "name"))}</vim25:pgName></vim25:RemovePortGroup>`; break;
        case "add_vnic": body = `<vim25:AddVirtualNic>${base}<vim25:portgroup>${xmlEscape(requireText(spec.portgroup, "portgroup"))}</vim25:portgroup><vim25:nic>${buildHostVirtualNicSpec(spec)}</vim25:nic></vim25:AddVirtualNic>`; break;
        case "update_vnic": body = `<vim25:UpdateVirtualNic>${base}<vim25:device>${xmlEscape(requireText(spec.device, "device"))}</vim25:device><vim25:nic>${buildHostVirtualNicSpec(spec)}</vim25:nic></vim25:UpdateVirtualNic>`; break;
        case "remove_vnic": body = `<vim25:RemoveVirtualNic>${base}<vim25:device>${xmlEscape(requireText(spec.device, "device"))}</vim25:device></vim25:RemoveVirtualNic>`; break;
      }
      await soap.call(body);
      return target.hostRef;
    });
    return transport.okResult(`esxi.networking.${spec.action}`, commands, `${op} completed on ${outcome}`, { host_external_id: outcome, live_executed: true });
  } catch (err: unknown) {
    return transport.failResult(`esxi.networking.${spec.action}`, commands, err);
  }
}
