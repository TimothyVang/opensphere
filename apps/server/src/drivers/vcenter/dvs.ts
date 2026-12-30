import type { DriverExecutionResult, HypervisorHost, VcenterSoapSession } from "./types.js";
import { assertVcenterSafeId, xmlAllBlocks, xmlAttr, xmlEscape, xmlTag, xmlUnescape, VcenterTransport } from "./transport.js";

export type DvPortgroupType = "earlyBinding" | "ephemeral";

export interface VlanTrunkRange {
  start: number;
  end: number;
}

export interface DvPortgroupRecord {
  ref: string;
  key: string;
  name: string;
  dvs_ref: string;
  type: DvPortgroupType;
  num_ports: number;
  vlan_id: number | null;
  vlan_trunk_ranges: VlanTrunkRange[];
  config_version: string;
}

export interface DvsRecord {
  ref: string;
  uuid: string;
  name: string;
  version: string;
  max_mtu: number;
  num_ports: number;
  config_version: string;
  uplink_portgroup_refs: string[];
  host_member_refs: string[];
  portgroups: DvPortgroupRecord[];
  used_vlan_ids: number[];
}

export type DvsAction =
  | "create_dvs"
  | "reconfigure_dvs"
  | "delete_dvs"
  | "add_portgroup"
  | "reconfigure_portgroup"
  | "delete_portgroup"
  | "add_host"
  | "remove_host";

export const DVS_ACTIONS: readonly DvsAction[] = [
  "create_dvs",
  "reconfigure_dvs",
  "delete_dvs",
  "add_portgroup",
  "reconfigure_portgroup",
  "delete_portgroup",
  "add_host",
  "remove_host",
] as const;

export type DvsCommand =
  | {
      action: "create_dvs";
      name: string;
      max_mtu?: number;
      uplink_names?: string[];
      datacenter_ref?: string;
    }
  | {
      action: "reconfigure_dvs";
      dvs_ref: string;
      name?: string;
      max_mtu?: number;
    }
  | {
      action: "delete_dvs";
      dvs_ref: string;
      force?: boolean;
    }
  | {
      action: "add_portgroup";
      dvs_ref: string;
      name: string;
      num_ports?: number;
      type?: DvPortgroupType;
      vlan_id?: number | null;
      vlan_trunk_ranges?: VlanTrunkRange[];
    }
  | {
      action: "reconfigure_portgroup";
      portgroup_ref: string;
      name?: string;
      num_ports?: number;
      type?: DvPortgroupType;
      vlan_id?: number | null;
      vlan_trunk_ranges?: VlanTrunkRange[];
    }
  | {
      action: "delete_portgroup";
      portgroup_ref: string;
    }
  | {
      action: "add_host";
      dvs_ref: string;
      host_ref: string;
      pnic_devices?: string[];
    }
  | {
      action: "remove_host";
      dvs_ref: string;
      host_ref: string;
    };

const ACTION_MAP: Record<DvsAction, true> = {
  create_dvs: true,
  reconfigure_dvs: true,
  delete_dvs: true,
  add_portgroup: true,
  reconfigure_portgroup: true,
  delete_portgroup: true,
  add_host: true,
  remove_host: true,
};
const PORTGROUP_TYPE_MAP: Record<DvPortgroupType, true> = {
  earlyBinding: true,
  ephemeral: true,
};

function text(xml: string, tag: string): string | null {
  const raw = xmlTag(xml, tag);
  return raw === null ? null : xmlUnescape(raw).trim();
}

function requireName(value: unknown, label: string): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${label} is required`);
  }
  const trimmed = value.trim();
  if (trimmed.length > 128) {
    throw new Error(`${label} must be 128 characters or fewer`);
  }
  return trimmed;
}

function optionalName(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  return requireName(value, label);
}

function requireSafeRef(value: unknown, label: string): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${label} is required`);
  }
  return assertVcenterSafeId(value.trim(), label);
}

function optionalSafeRef(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  return requireSafeRef(value, label);
}

export function assertValidVlanId(value: number, label = "vlan_id"): number {
  if (!Number.isInteger(value) || value < 0 || value > 4094) {
    throw new Error(`Invalid ${label}: must be an integer between 0 and 4094`);
  }
  return value;
}

export function assertValidVlanTrunkRanges(raw: unknown): VlanTrunkRange[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error("Invalid vlan_trunk_ranges: must be a non-empty array of { start, end } ranges");
  }
  return raw.map((entry, index) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(`Invalid vlan_trunk_ranges[${index}]: must be an object with start and end`);
    }
    const rec = entry as Record<string, unknown>;
    if (typeof rec.start !== "number" || typeof rec.end !== "number") {
      throw new Error(`Invalid vlan_trunk_ranges[${index}]: start and end must be integers`);
    }
    const start = assertValidVlanId(rec.start, `vlan_trunk_ranges[${index}].start`);
    const end = assertValidVlanId(rec.end, `vlan_trunk_ranges[${index}].end`);
    if (start > end) {
      throw new Error(`Invalid vlan_trunk_ranges[${index}]: start (${start}) must be <= end (${end})`);
    }
    return { start, end };
  });
}

export function assertValidMtu(value: number): number {
  if (!Number.isInteger(value) || value < 1500 || value > 9000) {
    throw new Error("Invalid max_mtu: must be an integer between 1500 and 9000");
  }
  return value;
}

export function assertValidNumPorts(value: number): number {
  if (!Number.isInteger(value) || value < 1 || value > 60000) {
    throw new Error("Invalid num_ports: must be an integer between 1 and 60000");
  }
  return value;
}

function parseOptionalMtu(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number") throw new Error("Invalid max_mtu: must be an integer between 1500 and 9000");
  return assertValidMtu(value);
}

function parseOptionalNumPorts(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number") throw new Error("Invalid num_ports: must be an integer between 1 and 60000");
  return assertValidNumPorts(value);
}

function parseOptionalPortgroupType(value: unknown): DvPortgroupType | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || !Object.hasOwn(PORTGROUP_TYPE_MAP, value)) {
    throw new Error("Invalid type: must be earlyBinding or ephemeral");
  }
  return value as DvPortgroupType;
}

function parseOptionalVlanConfig(input: Record<string, unknown>): {
  vlan_id?: number | null;
  vlan_trunk_ranges?: VlanTrunkRange[];
} {
  const hasVlanId = input.vlan_id !== undefined && input.vlan_id !== null;
  const hasTrunk = input.vlan_trunk_ranges !== undefined;
  if (hasVlanId && hasTrunk) {
    throw new Error("Invalid VLAN config: specify either vlan_id or vlan_trunk_ranges, not both");
  }
  if (hasVlanId) {
    if (typeof input.vlan_id !== "number") {
      throw new Error("Invalid vlan_id: must be an integer between 0 and 4094");
    }
    return { vlan_id: assertValidVlanId(input.vlan_id) };
  }
  if (hasTrunk) {
    return { vlan_trunk_ranges: assertValidVlanTrunkRanges(input.vlan_trunk_ranges) };
  }
  if (input.vlan_id === null) {
    return { vlan_id: null };
  }
  return {};
}

function parseOptionalStringArray(value: unknown, label: string, validateSafeId = false): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new Error(`Invalid ${label}: must be an array of strings`);
  return value.map((item, idx) => {
    if (typeof item !== "string" || !item.trim()) {
      throw new Error(`Invalid ${label}[${idx}]: must be a non-empty string`);
    }
    const trimmed = item.trim();
    return validateSafeId ? assertVcenterSafeId(trimmed, `${label}[${idx}]`) : trimmed;
  });
}

export function parseDvsCommand(input: Record<string, unknown>): DvsCommand {
  const action = input.action;
  if (typeof action !== "string" || !Object.hasOwn(ACTION_MAP, action)) {
    throw new Error(`Invalid action: expected one of ${DVS_ACTIONS.join(", ")}`);
  }
  switch (action as DvsAction) {
    case "create_dvs":
      return {
        action: "create_dvs",
        name: requireName(input.name, "name"),
        max_mtu: parseOptionalMtu(input.max_mtu),
        uplink_names: parseOptionalStringArray(input.uplink_names, "uplink_names"),
        datacenter_ref: optionalSafeRef(input.datacenter_ref, "datacenter_ref"),
      };
    case "reconfigure_dvs": {
      const name = optionalName(input.name, "name");
      const max_mtu = parseOptionalMtu(input.max_mtu);
      if (name === undefined && max_mtu === undefined) {
        throw new Error("reconfigure_dvs requires at least one of name or max_mtu");
      }
      return {
        action: "reconfigure_dvs",
        dvs_ref: requireSafeRef(input.dvs_ref, "dvs_ref"),
        name,
        max_mtu,
      };
    }
    case "delete_dvs":
      return {
        action: "delete_dvs",
        dvs_ref: requireSafeRef(input.dvs_ref, "dvs_ref"),
        force: input.force === true,
      };
    case "add_portgroup":
      return {
        action: "add_portgroup",
        dvs_ref: requireSafeRef(input.dvs_ref, "dvs_ref"),
        name: requireName(input.name, "name"),
        num_ports: parseOptionalNumPorts(input.num_ports),
        type: parseOptionalPortgroupType(input.type),
        ...parseOptionalVlanConfig(input),
      };
    case "reconfigure_portgroup": {
      const name = optionalName(input.name, "name");
      const num_ports = parseOptionalNumPorts(input.num_ports);
      const type = parseOptionalPortgroupType(input.type);
      const vlan = parseOptionalVlanConfig(input);
      if (
        name === undefined &&
        num_ports === undefined &&
        type === undefined &&
        vlan.vlan_id === undefined &&
        vlan.vlan_trunk_ranges === undefined
      ) {
        throw new Error("reconfigure_portgroup requires at least one field to update");
      }
      return {
        action: "reconfigure_portgroup",
        portgroup_ref: requireSafeRef(input.portgroup_ref, "portgroup_ref"),
        name,
        num_ports,
        type,
        ...vlan,
      };
    }
    case "delete_portgroup":
      return {
        action: "delete_portgroup",
        portgroup_ref: requireSafeRef(input.portgroup_ref, "portgroup_ref"),
      };
    case "add_host":
      return {
        action: "add_host",
        dvs_ref: requireSafeRef(input.dvs_ref, "dvs_ref"),
        host_ref: requireSafeRef(input.host_ref, "host_ref"),
        pnic_devices: parseOptionalStringArray(input.pnic_devices, "pnic_devices", true),
      };
    case "remove_host":
      return {
        action: "remove_host",
        dvs_ref: requireSafeRef(input.dvs_ref, "dvs_ref"),
        host_ref: requireSafeRef(input.host_ref, "host_ref"),
      };
  }
}

export function buildDvsCreateSpecXml(spec: Extract<DvsCommand, { action: "create_dvs" }>): string {
  const uplinks = spec.uplink_names && spec.uplink_names.length > 0 ? spec.uplink_names : ["dvUplink1", "dvUplink2"];
  const uplinkXml = uplinks.map((name) => `<vim25:uplinkPortName>${xmlEscape(name)}</vim25:uplinkPortName>`).join("");
  const maxMtu = spec.max_mtu ?? 1500;
  return (
    `<vim25:spec>` +
    `<vim25:configSpec xsi:type="vim25:VMwareDVSConfigSpec">` +
    `<vim25:name>${xmlEscape(spec.name)}</vim25:name>` +
    `<vim25:uplinkPortPolicy xsi:type="vim25:DVSNameArrayUplinkPortPolicy">${uplinkXml}</vim25:uplinkPortPolicy>` +
    `<vim25:maxMtu>${maxMtu}</vim25:maxMtu>` +
    `</vim25:configSpec>` +
    `</vim25:spec>`
  );
}

export function buildDvsReconfigureSpecXml(
  configVersion: string,
  spec: Extract<DvsCommand, { action: "reconfigure_dvs" }>,
): string {
  const parts: string[] = [`<vim25:configVersion>${xmlEscape(configVersion)}</vim25:configVersion>`];
  if (spec.name !== undefined) {
    parts.push(`<vim25:name>${xmlEscape(spec.name)}</vim25:name>`);
  }
  if (spec.max_mtu !== undefined) {
    parts.push(`<vim25:maxMtu>${spec.max_mtu}</vim25:maxMtu>`);
  }
  return `<vim25:spec xsi:type="vim25:VMwareDVSConfigSpec">${parts.join("")}</vim25:spec>`;
}

export function buildDvPortgroupConfigSpecXml(spec: {
  configVersion?: string;
  name?: string;
  num_ports?: number;
  type?: DvPortgroupType;
  vlan_id?: number | null;
  vlan_trunk_ranges?: VlanTrunkRange[];
}): string {
  const parts: string[] = [];
  if (spec.configVersion !== undefined) {
    parts.push(`<vim25:configVersion>${xmlEscape(spec.configVersion)}</vim25:configVersion>`);
  }
  if (spec.name !== undefined) {
    parts.push(`<vim25:name>${xmlEscape(spec.name)}</vim25:name>`);
  }
  if (spec.num_ports !== undefined) {
    parts.push(`<vim25:numPorts>${spec.num_ports}</vim25:numPorts>`);
  }
  if (spec.vlan_trunk_ranges && spec.vlan_trunk_ranges.length > 0) {
    const rangesXml = spec.vlan_trunk_ranges
      .map((r) => `<vim25:vlanId><vim25:start>${r.start}</vim25:start><vim25:end>${r.end}</vim25:end></vim25:vlanId>`)
      .join("");
    parts.push(
      `<vim25:defaultPortConfig xsi:type="vim25:VMwareDVSPortSetting">` +
        `<vim25:vlan xsi:type="vim25:VmwareDistributedVirtualSwitchTrunkVlanSpec"><vim25:inherited>false</vim25:inherited>${rangesXml}</vim25:vlan>` +
        `</vim25:defaultPortConfig>`,
    );
  } else if (typeof spec.vlan_id === "number") {
    parts.push(
      `<vim25:defaultPortConfig xsi:type="vim25:VMwareDVSPortSetting">` +
        `<vim25:vlan xsi:type="vim25:VmwareDistributedVirtualSwitchVlanIdSpec"><vim25:inherited>false</vim25:inherited><vim25:vlanId>${spec.vlan_id}</vim25:vlanId></vim25:vlan>` +
        `</vim25:defaultPortConfig>`,
    );
  }
  if (spec.type !== undefined) {
    parts.push(`<vim25:type>${xmlEscape(spec.type)}</vim25:type>`);
  }
  return `<vim25:spec>${parts.join("")}</vim25:spec>`;
}

export function buildDvsHostMemberSpecXml(
  configVersion: string,
  spec: Extract<DvsCommand, { action: "add_host" | "remove_host" }>,
): string {
  const operation = spec.action === "add_host" ? "add" : "remove";
  let backingXml = "";
  if (spec.action === "add_host" && spec.pnic_devices && spec.pnic_devices.length > 0) {
    const pnics = spec.pnic_devices
      .map((device) => `<vim25:pnicSpec><vim25:pnicDevice>${xmlEscape(device)}</vim25:pnicDevice></vim25:pnicSpec>`)
      .join("");
    backingXml = `<vim25:backing xsi:type="vim25:DistributedVirtualSwitchHostMemberPnicBacking">${pnics}</vim25:backing>`;
  }
  return (
    `<vim25:spec xsi:type="vim25:VMwareDVSConfigSpec">` +
    `<vim25:configVersion>${xmlEscape(configVersion)}</vim25:configVersion>` +
    `<vim25:host>` +
    `<vim25:operation>${operation}</vim25:operation>` +
    `<vim25:host type="HostSystem">${xmlEscape(spec.host_ref)}</vim25:host>` +
    `${backingXml}` +
    `</vim25:host>` +
    `</vim25:spec>`
  );
}

function extractMorValues(xml: string, tag: string): string[] {
  return xmlAllBlocks(xml, tag)
    .map((block) => text(block, tag) ?? "")
    .filter((ref) => ref.length > 0);
}

function extractHostMemberRefs(hostConfigXml: string): string[] {
  const memberBlocks = xmlAllBlocks(hostConfigXml, "DistributedVirtualSwitchHostMember");
  if (memberBlocks.length > 0) {
    return memberBlocks
      .map((block) => {
        const configXml = xmlTag(block, "config") ?? block;
        return text(configXml, "host") ?? "";
      })
      .filter((ref) => ref.length > 0);
  }
  return extractMorValues(hostConfigXml, "host");
}

function parsePortgroupVlan(defaultPortConfigXml: string): {
  vlan_id: number | null;
  vlan_trunk_ranges: VlanTrunkRange[];
} {
  const vlanBlock = xmlAllBlocks(defaultPortConfigXml, "vlan")[0] ?? "";
  if (!vlanBlock) return { vlan_id: null, vlan_trunk_ranges: [] };
  const xsiType = xmlAttr(vlanBlock, "vlan", "xsi:type") ?? xmlAttr(vlanBlock, "vlan", "type") ?? "";
  if (xsiType.includes("TrunkVlanSpec")) {
    const ranges = xmlAllBlocks(vlanBlock, "vlanId")
      .map((rangeBlock) => {
        const startRaw = text(rangeBlock, "start");
        const endRaw = text(rangeBlock, "end");
        const start = startRaw !== null ? Number(startRaw) : NaN;
        const end = endRaw !== null ? Number(endRaw) : NaN;
        return Number.isInteger(start) && Number.isInteger(end) ? { start, end } : null;
      })
      .filter((item): item is VlanTrunkRange => item !== null);
    return { vlan_id: null, vlan_trunk_ranges: ranges };
  }
  const vlanIdRaw = text(vlanBlock, "vlanId");
  const vlanId = vlanIdRaw !== null && vlanIdRaw !== "" ? Number(vlanIdRaw) : NaN;
  return {
    vlan_id: Number.isInteger(vlanId) ? vlanId : null,
    vlan_trunk_ranges: [],
  };
}

function parseUsedVlans(xml: string): number[] {
  const unique = new Set<number>();
  for (const block of xmlAllBlocks(xml, "returnval")) {
    const raw = text(block, "returnval");
    if (raw !== null && raw !== "") {
      const parsed = Number(raw);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 4094) {
        unique.add(parsed);
      }
    }
  }
  return [...unique].sort((a, b) => a - b);
}

function parseTaskRef(xml: string, operation: string): string {
  const raw = text(xml, "returnval");
  if (!raw) throw new Error(`vCenter ${operation} returned no Task reference`);
  return assertVcenterSafeId(raw, "task ref");
}

async function resolveNetworkFolderRef(soap: VcenterSoapSession, datacenterRef?: string): Promise<string> {
  if (datacenterRef) {
    const rows = await soap.retrieveProps("Datacenter", [datacenterRef], ["networkFolder"]);
    const folderRef = rows[0]?.text("networkFolder")?.trim();
    if (!folderRef) throw new Error(`Datacenter ${datacenterRef} has no networkFolder`);
    return assertVcenterSafeId(folderRef, "networkFolder ref");
  }
  const view = await soap.createContainerView("Datacenter");
  try {
    if (view.refs.length === 0) throw new Error("No Datacenter found in vCenter inventory");
    const rows = await soap.retrieveProps("Datacenter", [view.refs[0]!], ["networkFolder"]);
    const folderRef = rows[0]?.text("networkFolder")?.trim();
    if (!folderRef) throw new Error(`Datacenter ${view.refs[0]} has no networkFolder`);
    return assertVcenterSafeId(folderRef, "networkFolder ref");
  } finally {
    await view.destroy();
  }
}

async function fetchLiveConfigVersion(
  soap: VcenterSoapSession,
  moType: "VmwareDistributedVirtualSwitch" | "DistributedVirtualPortgroup",
  ref: string,
): Promise<string> {
  const rows = await soap.retrieveProps(moType, [ref], ["config.configVersion"]);
  const version = rows[0]?.text("config.configVersion")?.trim();
  if (!version) throw new Error(`${moType} ${ref} config.configVersion is unavailable`);
  return version;
}

export async function listDistributedSwitches(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<DvsRecord[]> {
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  return transport.withSoap(host, async (soap) => {
    const dvsView = await soap.createContainerView("VmwareDistributedVirtualSwitch");
    const pgView = await soap.createContainerView("DistributedVirtualPortgroup");
    try {
      const [dvsObjects, pgObjects] = await Promise.all([
        soap.retrieveProps("VmwareDistributedVirtualSwitch", dvsView.refs, [
          "name",
          "uuid",
          "config.configVersion",
          "config.maxMtu",
          "config.numPorts",
          "config.productInfo.version",
          "config.uplinkPortgroup",
          "config.host",
          "portgroup",
        ]),
        soap.retrieveProps("DistributedVirtualPortgroup", pgView.refs, [
          "name",
          "key",
          "config.distributedVirtualSwitch",
          "config.type",
          "config.numPorts",
          "config.defaultPortConfig",
          "config.configVersion",
        ]),
      ]);

      const portgroupsByDvs = new Map<string, DvPortgroupRecord[]>();
      const portgroupsByRef = new Map<string, DvPortgroupRecord>();
      for (const obj of pgObjects) {
        const dvsRef = obj.text("config.distributedVirtualSwitch")?.trim() ?? "";
        const rawType = obj.text("config.type")?.trim();
        const type: DvPortgroupType = rawType === "ephemeral" ? "ephemeral" : "earlyBinding";
        const vlan = parsePortgroupVlan(obj.props.get("config.defaultPortConfig") ?? "");
        const record: DvPortgroupRecord = {
          ref: obj.ref,
          key: obj.text("key")?.trim() || obj.ref,
          name: obj.text("name")?.trim() || obj.ref,
          dvs_ref: dvsRef,
          type,
          num_ports: obj.num("config.numPorts") ?? 0,
          vlan_id: vlan.vlan_id,
          vlan_trunk_ranges: vlan.vlan_trunk_ranges,
          config_version: obj.text("config.configVersion")?.trim() ?? "0",
        };
        portgroupsByRef.set(record.ref, record);
        if (dvsRef) {
          const list = portgroupsByDvs.get(dvsRef) ?? [];
          list.push(record);
          portgroupsByDvs.set(dvsRef, list);
        }
      }

      const switches: DvsRecord[] = [];
      for (const obj of dvsObjects) {
        const uplinkXml = obj.props.get("config.uplinkPortgroup") ?? "";
        const hostXml = obj.props.get("config.host") ?? "";
        const pgXml = obj.props.get("portgroup") ?? "";

        const uplinkRefs = extractMorValues(uplinkXml, "ManagedObjectReference");
        const hostMemberRefs = extractHostMemberRefs(hostXml);
        const explicitPgRefs = extractMorValues(pgXml, "ManagedObjectReference");

        const attachedPortgroups =
          portgroupsByDvs.get(obj.ref) ??
          explicitPgRefs
            .map((pgRef) => portgroupsByRef.get(pgRef))
            .filter((pg): pg is DvPortgroupRecord => pg !== undefined);

        let usedVlanIds: number[] = [];
        try {
          const vlanXml = await soap.call(
            `<vim25:QueryUsedVlanIdInDvs><vim25:_this type="VmwareDistributedVirtualSwitch">${xmlEscape(obj.ref)}</vim25:_this></vim25:QueryUsedVlanIdInDvs>`,
          );
          usedVlanIds = parseUsedVlans(vlanXml);
        } catch {
          usedVlanIds = [];
        }

        switches.push({
          ref: obj.ref,
          uuid: obj.text("uuid")?.trim() ?? "",
          name: obj.text("name")?.trim() || obj.ref,
          version: obj.text("config.productInfo.version")?.trim() ?? "",
          max_mtu: obj.num("config.maxMtu") ?? 1500,
          num_ports: obj.num("config.numPorts") ?? 0,
          config_version: obj.text("config.configVersion")?.trim() ?? "0",
          uplink_portgroup_refs: uplinkRefs,
          host_member_refs: hostMemberRefs,
          portgroups: attachedPortgroups,
          used_vlan_ids: usedVlanIds,
        });
      }

      return switches;
    } finally {
      await Promise.all([dvsView.destroy(), pgView.destroy()]);
    }
  });
}

export async function createDistributedSwitch(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "create_dvs" }>,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "CreateDVS_Task", spec.name] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("vcenter.dvs.create_dvs", commands, `CreateDVS_Task prepared for ${spec.name}`, {
      ...spec,
      live_executed: false,
    });
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const folderRef = await resolveNetworkFolderRef(soap, spec.datacenter_ref);
      const taskXml = await soap.call(
        `<vim25:CreateDVS_Task>` +
          `<vim25:_this type="Folder">${xmlEscape(folderRef)}</vim25:_this>` +
          `${buildDvsCreateSpecXml(spec)}` +
          `</vim25:CreateDVS_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "CreateDVS_Task");
      const task = await soap.waitTask(taskId);
      const dvsRef = text(task.resultXml, "result") ?? text(task.resultXml, "returnval") ?? task.resultXml.trim();
      return { taskId, dvsRef: dvsRef || undefined, folderRef };
    });
    return transport.okResult("vcenter.dvs.create_dvs", commands, `Distributed switch ${spec.name} created`, {
      ...outcome,
      live_executed: true,
    });
  } catch (err: unknown) {
    return transport.failResult("vcenter.dvs.create_dvs", commands, err);
  }
}

export async function reconfigureDistributedSwitch(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "reconfigure_dvs" }>,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "ReconfigureDvs_Task", spec.dvs_ref] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("vcenter.dvs.reconfigure_dvs", commands, `ReconfigureDvs_Task prepared for ${spec.dvs_ref}`, {
      ...spec,
      live_executed: false,
    });
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const configVersion = await fetchLiveConfigVersion(soap, "VmwareDistributedVirtualSwitch", spec.dvs_ref);
      const taskXml = await soap.call(
        `<vim25:ReconfigureDvs_Task>` +
          `<vim25:_this type="VmwareDistributedVirtualSwitch">${xmlEscape(spec.dvs_ref)}</vim25:_this>` +
          `${buildDvsReconfigureSpecXml(configVersion, spec)}` +
          `</vim25:ReconfigureDvs_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "ReconfigureDvs_Task");
      await soap.waitTask(taskId);
      return { taskId, dvs_ref: spec.dvs_ref, previous_config_version: configVersion };
    });
    return transport.okResult("vcenter.dvs.reconfigure_dvs", commands, `Distributed switch ${spec.dvs_ref} reconfigured`, {
      ...outcome,
      live_executed: true,
    });
  } catch (err: unknown) {
    return transport.failResult("vcenter.dvs.reconfigure_dvs", commands, err);
  }
}

export async function deleteDistributedSwitch(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "delete_dvs" }>,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "Destroy_Task", spec.dvs_ref] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("vcenter.dvs.delete_dvs", commands, `Destroy_Task prepared for ${spec.dvs_ref}`, {
      ...spec,
      live_executed: false,
    });
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      if (!spec.force) {
        const rows = await soap.retrieveProps("VmwareDistributedVirtualSwitch", [spec.dvs_ref], ["config.host"]);
        const attachedHosts = extractHostMemberRefs(rows[0]?.props.get("config.host") ?? "");
        if (attachedHosts.length > 0) {
          throw new Error(
            `Refusing to delete DVS ${spec.dvs_ref} while ${attachedHosts.length} host member(s) are attached (${attachedHosts.join(", ")}); remove hosts first or pass force=true`,
          );
        }
      }
      const taskXml = await soap.call(
        `<vim25:Destroy_Task><vim25:_this type="VmwareDistributedVirtualSwitch">${xmlEscape(spec.dvs_ref)}</vim25:_this></vim25:Destroy_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "Destroy_Task");
      await soap.waitTask(taskId);
      return { taskId, dvs_ref: spec.dvs_ref };
    });
    return transport.okResult("vcenter.dvs.delete_dvs", commands, `Distributed switch ${spec.dvs_ref} deleted`, {
      ...outcome,
      live_executed: true,
    });
  } catch (err: unknown) {
    return transport.failResult("vcenter.dvs.delete_dvs", commands, err);
  }
}

export async function addDvPortgroup(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "add_portgroup" }>,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "AddDVPortgroup_Task", spec.dvs_ref, spec.name] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("vcenter.dvs.add_portgroup", commands, `AddDVPortgroup_Task prepared for ${spec.name}`, {
      ...spec,
      live_executed: false,
    });
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const pgSpecXml = buildDvPortgroupConfigSpecXml({
        name: spec.name,
        num_ports: spec.num_ports ?? 128,
        type: spec.type ?? "earlyBinding",
        vlan_id: spec.vlan_id,
        vlan_trunk_ranges: spec.vlan_trunk_ranges,
      });
      const taskXml = await soap.call(
        `<vim25:AddDVPortgroup_Task>` +
          `<vim25:_this type="VmwareDistributedVirtualSwitch">${xmlEscape(spec.dvs_ref)}</vim25:_this>` +
          `${pgSpecXml}` +
          `</vim25:AddDVPortgroup_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "AddDVPortgroup_Task");
      await soap.waitTask(taskId);
      return { taskId, dvs_ref: spec.dvs_ref, name: spec.name };
    });
    return transport.okResult("vcenter.dvs.add_portgroup", commands, `DVPortgroup ${spec.name} added to ${spec.dvs_ref}`, {
      ...outcome,
      live_executed: true,
    });
  } catch (err: unknown) {
    return transport.failResult("vcenter.dvs.add_portgroup", commands, err);
  }
}

export async function reconfigureDvPortgroup(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "reconfigure_portgroup" }>,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "ReconfigureDVPortgroup_Task", spec.portgroup_ref] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "vcenter.dvs.reconfigure_portgroup",
      commands,
      `ReconfigureDVPortgroup_Task prepared for ${spec.portgroup_ref}`,
      { ...spec, live_executed: false },
    );
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const configVersion = await fetchLiveConfigVersion(soap, "DistributedVirtualPortgroup", spec.portgroup_ref);
      const pgSpecXml = buildDvPortgroupConfigSpecXml({
        configVersion,
        name: spec.name,
        num_ports: spec.num_ports,
        type: spec.type,
        vlan_id: spec.vlan_id,
        vlan_trunk_ranges: spec.vlan_trunk_ranges,
      });
      const taskXml = await soap.call(
        `<vim25:ReconfigureDVPortgroup_Task>` +
          `<vim25:_this type="DistributedVirtualPortgroup">${xmlEscape(spec.portgroup_ref)}</vim25:_this>` +
          `${pgSpecXml}` +
          `</vim25:ReconfigureDVPortgroup_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "ReconfigureDVPortgroup_Task");
      await soap.waitTask(taskId);
      return { taskId, portgroup_ref: spec.portgroup_ref, previous_config_version: configVersion };
    });
    return transport.okResult(
      "vcenter.dvs.reconfigure_portgroup",
      commands,
      `DVPortgroup ${spec.portgroup_ref} reconfigured`,
      { ...outcome, live_executed: true },
    );
  } catch (err: unknown) {
    return transport.failResult("vcenter.dvs.reconfigure_portgroup", commands, err);
  }
}

export async function deleteDvPortgroup(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "delete_portgroup" }>,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "Destroy_Task", spec.portgroup_ref] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("vcenter.dvs.delete_portgroup", commands, `Destroy_Task prepared for ${spec.portgroup_ref}`, {
      ...spec,
      live_executed: false,
    });
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const taskXml = await soap.call(
        `<vim25:Destroy_Task><vim25:_this type="DistributedVirtualPortgroup">${xmlEscape(spec.portgroup_ref)}</vim25:_this></vim25:Destroy_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "Destroy_Task");
      await soap.waitTask(taskId);
      return { taskId, portgroup_ref: spec.portgroup_ref };
    });
    return transport.okResult("vcenter.dvs.delete_portgroup", commands, `DVPortgroup ${spec.portgroup_ref} deleted`, {
      ...outcome,
      live_executed: true,
    });
  } catch (err: unknown) {
    return transport.failResult("vcenter.dvs.delete_portgroup", commands, err);
  }
}

export async function manageDvsHostMember(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: Extract<DvsCommand, { action: "add_host" | "remove_host" }>,
): Promise<DriverExecutionResult> {
  const operation = `vcenter.dvs.${spec.action}`;
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, "ReconfigureDvs_Task", spec.dvs_ref, spec.host_ref] },
  ];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(operation, commands, `ReconfigureDvs_Task (${spec.action}) prepared for ${spec.dvs_ref}`, {
      ...spec,
      live_executed: false,
    });
  }
  try {
    const outcome = await transport.withSoap(host, async (soap) => {
      const configVersion = await fetchLiveConfigVersion(soap, "VmwareDistributedVirtualSwitch", spec.dvs_ref);
      const taskXml = await soap.call(
        `<vim25:ReconfigureDvs_Task>` +
          `<vim25:_this type="VmwareDistributedVirtualSwitch">${xmlEscape(spec.dvs_ref)}</vim25:_this>` +
          `${buildDvsHostMemberSpecXml(configVersion, spec)}` +
          `</vim25:ReconfigureDvs_Task>`,
      );
      const taskId = parseTaskRef(taskXml, "ReconfigureDvs_Task");
      await soap.waitTask(taskId);
      return { taskId, dvs_ref: spec.dvs_ref, host_ref: spec.host_ref, previous_config_version: configVersion };
    });
    const verb = spec.action === "add_host" ? "added to" : "removed from";
    return transport.okResult(operation, commands, `Host ${spec.host_ref} ${verb} ${spec.dvs_ref}`, {
      ...outcome,
      live_executed: true,
    });
  } catch (err: unknown) {
    return transport.failResult(operation, commands, err);
  }
}

export async function executeDvsCommand(
  transport: VcenterTransport,
  host: HypervisorHost,
  command: DvsCommand,
): Promise<DriverExecutionResult> {
  switch (command.action) {
    case "create_dvs":
      return createDistributedSwitch(transport, host, command);
    case "reconfigure_dvs":
      return reconfigureDistributedSwitch(transport, host, command);
    case "delete_dvs":
      return deleteDistributedSwitch(transport, host, command);
    case "add_portgroup":
      return addDvPortgroup(transport, host, command);
    case "reconfigure_portgroup":
      return reconfigureDvPortgroup(transport, host, command);
    case "delete_portgroup":
      return deleteDvPortgroup(transport, host, command);
    case "add_host":
    case "remove_host":
      return manageDvsHostMember(transport, host, command);
  }
}
