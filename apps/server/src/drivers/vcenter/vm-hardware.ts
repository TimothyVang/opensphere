import {
  VcenterTransport,
  assertVcenterSafeId,
  xmlAllBlocks,
  xmlAttr,
  xmlEscape,
  xmlTag,
  xmlUnescape,
} from "./transport.js";
import type {
  DriverExecutionResult,
  HypervisorHost,
  HypervisorVmSpec,
  ParsedSoapObject,
  VcenterRestCall,
  VmBootOptions,
  VmControllerDetail,
  VmDiskDetail,
  VmHardwareAndOptions,
  VmNicDetail,
  VmToolsOptions,
} from "./types.js";

export interface VmNicCreateSpec {
  network_external_id: string;
  type?: "VMXNET3" | "E1000E";
  start_connected?: boolean;
  mac_type?: "GENERATED" | "MANUAL";
  mac_address?: string;
}

export interface VmNicUpdateSpec {
  network_external_id?: string;
  start_connected?: boolean;
  connected?: boolean;
}

export interface VmControllerCreateSpec {
  category: "scsi" | "sata" | "nvme";
  type?: string;
  bus?: number;
  sharing?: "NONE" | "VIRTUAL" | "PHYSICAL";
}

export type VmToolsMutableOptions = Omit<VmToolsOptions, "tools_status" | "tools_version">;

export interface VmBootAndToolsUpdate {
  boot?: Partial<VmBootOptions>;
  tools?: Partial<VmToolsMutableOptions>;
}

type JsonObject = Record<string, unknown>;

const MAC_ADDRESS_RE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;
const ALLOWED_BOOT_DEVICES: Record<string, true> = {
  DISK: true,
  CDROM: true,
  ETHERNET: true,
  FLOPPY: true,
};

function asJsonObject(value: unknown): JsonObject | null {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as JsonObject;
  }
  return null;
}

function unwrapRestValue(value: unknown): unknown {
  const obj = asJsonObject(value);
  if (obj && Object.keys(obj).length === 1 && "value" in obj) {
    return obj.value;
  }
  return value;
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : typeof value === "number" ? String(value) : fallback;
}

function asNumber(value: unknown, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallback;
}

function asBoolean(value: unknown, fallback = false): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const lower = value.trim().toLowerCase();
    if (lower === "true" || lower === "1") return true;
    if (lower === "false" || lower === "0") return false;
  }
  return fallback;
}

function parseXmlBool(raw: string | null | undefined, fallback = false): boolean {
  if (raw === null || raw === undefined) return fallback;
  const lower = raw.trim().toLowerCase();
  if (lower === "true" || lower === "1") return true;
  if (lower === "false" || lower === "0") return false;
  return fallback;
}

function resolveNetworkBackingType(networkExternalId: string): "DISTRIBUTED_PORTGROUP" | "OPAQUE_NETWORK" | "STANDARD_PORTGROUP" {
  if (networkExternalId.startsWith("dvportgroup-")) {
    return "DISTRIBUTED_PORTGROUP";
  }
  if (networkExternalId.startsWith("network-o")) {
    return "OPAQUE_NETWORK";
  }
  return "STANDARD_PORTGROUP";
}

function extractCreatedId(raw: unknown, fieldName: string): string {
  const unwrapped = unwrapRestValue(raw);
  if (typeof unwrapped === "string" && unwrapped.trim().length > 0) {
    return unwrapped.trim();
  }
  if (typeof unwrapped === "number" && Number.isFinite(unwrapped)) {
    return String(unwrapped);
  }
  const obj = asJsonObject(unwrapped);
  if (obj) {
    const candidate = obj[fieldName] ?? obj.id ?? obj.key ?? obj.value;
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate.trim();
    }
    if (typeof candidate === "number" && Number.isFinite(candidate)) {
      return String(candidate);
    }
  }
  return "";
}

function entriesFromSummaryCollection(
  collection: unknown,
  idField: string,
): Array<{ id: string; data: JsonObject }> | null {
  const unwrapped = unwrapRestValue(collection);
  if (unwrapped === undefined || unwrapped === null) return null;

  if (Array.isArray(unwrapped)) {
    const items: Array<{ id: string; data: JsonObject }> = [];
    for (const entry of unwrapped) {
      const entryObj = asJsonObject(entry);
      if (!entryObj) continue;
      const nestedVal = asJsonObject(entryObj.value);
      if ("key" in entryObj && nestedVal) {
        const id = asString(entryObj.key);
        if (id) items.push({ id, data: nestedVal });
        continue;
      }
      const id = asString(entryObj[idField] ?? entryObj.key ?? entryObj.id);
      if (id) items.push({ id, data: entryObj });
    }
    return items;
  }

  const mapObj = asJsonObject(unwrapped);
  if (mapObj) {
    const items: Array<{ id: string; data: JsonObject }> = [];
    for (const [key, val] of Object.entries(mapObj)) {
      const valObj = asJsonObject(val);
      if (valObj) {
        items.push({ id: key, data: valObj });
      }
    }
    return items;
  }

  return null;
}

function mapNicDetail(id: string, data: JsonObject): VmNicDetail {
  const backing = asJsonObject(data.backing) ?? {};
  const networkId = asString(backing.network ?? backing.distributed_port ?? data.network_id);
  const networkName = asString(backing.network_name ?? data.network_name ?? networkId);
  const state = asString(data.state).toUpperCase();
  const connected = state ? state === "CONNECTED" : asBoolean(data.connected, false);
  return {
    nic_id: id,
    label: asString(data.label, `Network adapter ${id}`),
    type: asString(data.type, "VMXNET3"),
    mac_type: asString(data.mac_type, "GENERATED"),
    mac_address: asString(data.mac_address),
    network_id: networkId,
    network_name: networkName,
    start_connected: asBoolean(data.start_connected, true),
    connected,
    upt_compatibility_enabled: asBoolean(data.upt_compatibility_enabled, false),
  };
}

function mapControllerDetail(
  id: string,
  category: "scsi" | "sata" | "nvme",
  data: JsonObject,
): VmControllerDetail {
  const defaultType = category === "scsi" ? "PVSCSI" : category === "sata" ? "AHCI" : "NVME";
  const scsiSub = asJsonObject(data.scsi);
  const busNumber = asNumber(data.bus ?? scsiSub?.bus ?? data.bus_number, 0);
  const sharing = typeof data.sharing === "string" && data.sharing.length > 0 ? data.sharing : undefined;
  return {
    controller_id: id,
    category,
    label: asString(data.label, `${category.toUpperCase()} controller ${busNumber}`),
    type: asString(data.type, defaultType),
    bus_number: busNumber,
    ...(sharing !== undefined ? { sharing } : {}),
  };
}

function mapDiskDetail(id: string, data: JsonObject): VmDiskDetail {
  const backing = asJsonObject(data.backing) ?? {};
  const capacityBytes = asNumber(data.capacity ?? data.capacity_bytes, 0);
  const capacityGb =
    capacityBytes > 0 ? Math.round((capacityBytes / 1024 ** 3) * 100) / 100 : asNumber(data.capacity_gb, 0);

  const scsi = asJsonObject(data.scsi);
  const sata = asJsonObject(data.sata);
  const nvme = asJsonObject(data.nvme);
  const ide = asJsonObject(data.ide);

  let controllerType: string | null = typeof data.type === "string" ? data.type : null;
  let bus: number | null = null;
  let unit: number | null = null;

  if (scsi) {
    controllerType = controllerType ?? "SCSI";
    bus = asNumber(scsi.bus, 0);
    unit = asNumber(scsi.unit, 0);
  } else if (sata) {
    controllerType = controllerType ?? "SATA";
    bus = asNumber(sata.bus, 0);
    unit = asNumber(sata.unit, 0);
  } else if (nvme) {
    controllerType = controllerType ?? "NVME";
    bus = asNumber(nvme.bus, 0);
    unit = asNumber(nvme.unit, 0);
  } else if (ide) {
    controllerType = controllerType ?? "IDE";
    bus = asBoolean(ide.primary, true) ? 0 : 1;
    unit = asBoolean(ide.master, true) ? 0 : 1;
  }

  const vmdkFile = typeof backing.vmdk_file === "string" && backing.vmdk_file.length > 0 ? backing.vmdk_file : null;

  return {
    disk_id: id,
    label: asString(data.label, `Hard disk ${id}`),
    capacity_bytes: capacityBytes,
    capacity_gb: capacityGb,
    vmdk_file: vmdkFile,
    controller_type: controllerType,
    bus,
    unit,
  };
}

async function resolveCollectionItems(
  transport: VcenterTransport,
  call: VcenterRestCall,
  summaryEntries: Array<{ id: string; data: JsonObject }> | null,
  listPath: string,
  idField: string,
  hasFullDetail: (data: JsonObject) => boolean,
  optionalEndpoint = false,
): Promise<Array<{ id: string; data: JsonObject }>> {
  let entries = summaryEntries;
  if (entries === null) {
    const res = await call("GET", listPath);
    if (!res.ok) {
      if (optionalEndpoint && (res.status === 404 || res.status === 400 || res.status === 501)) {
        return [];
      }
      throw new Error(`vCenter GET ${listPath}: ${await VcenterTransport.errorText(res)}`);
    }
    const text = (await res.text()).trim();
    const rawList: unknown = text ? JSON.parse(text) : [];
    entries = entriesFromSummaryCollection(rawList, idField) ?? [];
  }

  const resolved: Array<{ id: string; data: JsonObject }> = [];
  for (const entry of entries) {
    const safeEntryId = assertVcenterSafeId(entry.id, idField);
    if (hasFullDetail(entry.data)) {
      resolved.push({ id: safeEntryId, data: entry.data });
      continue;
    }
    const detailRaw = await transport.restJson<unknown>(call, "GET", `${listPath}/${safeEntryId}`);
    const detailUnwrapped = unwrapRestValue(detailRaw);
    const detailObj = asJsonObject(detailUnwrapped);
    resolved.push({
      id: safeEntryId,
      data: detailObj ?? entry.data,
    });
  }
  return resolved;
}

function parseBootDeviceOrder(raw: unknown): string[] {
  const unwrapped = unwrapRestValue(raw);
  const unwrappedObj = asJsonObject(unwrapped);
  const list = Array.isArray(unwrapped)
    ? unwrapped
    : unwrappedObj && Array.isArray(unwrappedObj.devices)
      ? unwrappedObj.devices
      : [];
  const order: string[] = [];
  for (const item of list) {
    if (typeof item === "string" && item.trim().length > 0) {
      order.push(item.trim().toUpperCase());
    } else {
      const itemObj = asJsonObject(item);
      if (itemObj && typeof itemObj.type === "string" && itemObj.type.trim().length > 0) {
        order.push(itemObj.type.trim().toUpperCase());
      }
    }
  }
  return order;
}

function parseSoapBootAndTools(obj: ParsedSoapObject | undefined): {
  secureBoot: boolean;
  tools: VmToolsOptions;
} {
  const bootOptionsXml = obj?.props.get("config.bootOptions") ?? "";
  const secureBoot =
    obj?.bool("config.bootOptions.efiSecureBootEnabled") ??
    parseXmlBool(xmlTag(bootOptionsXml, "efiSecureBootEnabled"), false);

  const toolsXml = obj?.props.get("config.tools") ?? "";
  const rawUpgradePolicy = (
    obj?.text("config.tools.toolsUpgradePolicy") ??
    xmlTag(toolsXml, "toolsUpgradePolicy") ??
    ""
  ).trim();
  const upgradePolicy: VmToolsOptions["upgrade_policy"] =
    rawUpgradePolicy === "upgradeAtPowerCycle" ? "upgradeAtPowerCycle" : "manual";

  const readToolsBool = (propName: string, fallback = false): boolean => {
    const direct = obj?.bool(`config.tools.${propName}`);
    if (direct !== null && direct !== undefined) return direct;
    return parseXmlBool(xmlTag(toolsXml, propName), fallback);
  };

  const toolsStatus = (
    obj?.text("guest.toolsStatus") ??
    xmlTag(toolsXml, "toolsStatus") ??
    "toolsNotInstalled"
  ).trim() || "toolsNotInstalled";

  const rawVersion = (
    obj?.text("guest.toolsVersion") ??
    xmlTag(toolsXml, "toolsVersion") ??
    ""
  ).trim();

  return {
    secureBoot,
    tools: {
      tools_status: toolsStatus,
      tools_version: rawVersion.length > 0 ? rawVersion : null,
      upgrade_policy: upgradePolicy,
      sync_time_with_host: readToolsBool("syncTimeWithHost", false),
      before_guest_shutdown: readToolsBool("beforeGuestShutdown", false),
      after_power_on: readToolsBool("afterPowerOn", false),
      after_resume: readToolsBool("afterResume", false),
      before_guest_standby: readToolsBool("beforeGuestStandby", false),
    },
  };
}

interface ParsedVirtualDiskXml {
  innerXml: string;
  currentKb: number;
}

function findVirtualDiskBlock(hardwareXml: string, diskKey: number): ParsedVirtualDiskXml | null {
  const deviceBlockRe =
    /<(?:[A-Za-z0-9_.-]+:)?(VirtualDevice|device|VirtualDisk)\b([^>]*)>([\s\S]*?)<\/(?:[A-Za-z0-9_.-]+:)?\1\s*>/g;

  for (const match of hardwareXml.matchAll(deviceBlockRe)) {
    const tagName = match[1] ?? "";
    const attrs = match[2] ?? "";
    const innerXml = match[3] ?? "";
    const keyVal = xmlTag(innerXml, "key")?.trim();
    if (keyVal !== String(diskKey)) continue;

    const isVirtualDisk =
      tagName === "VirtualDisk" ||
      /VirtualDisk/.test(attrs) ||
      xmlTag(innerXml, "capacityInKB") !== null ||
      xmlTag(innerXml, "capacityInBytes") !== null;
    if (!isVirtualDisk) continue;

    const kbRaw = xmlTag(innerXml, "capacityInKB");
    const bytesRaw = xmlTag(innerXml, "capacityInBytes");
    let currentKb = 0;
    if (kbRaw !== null && kbRaw.trim().length > 0) {
      currentKb = Number(kbRaw.trim());
    } else if (bytesRaw !== null && bytesRaw.trim().length > 0) {
      currentKb = Math.round(Number(bytesRaw.trim()) / 1024);
    }

    return { innerXml, currentKb: Number.isFinite(currentKb) ? currentKb : 0 };
  }
  return null;
}

function replaceOrAppendXmlTag(xml: string, tag: string, newValue: string): string {
  const re = new RegExp(`<([A-Za-z0-9_.-]+:)?${tag}(?:\\s[^>]*?)?>[\\s\\S]*?<\\/([A-Za-z0-9_.-]+:)?${tag}\\s*>`);
  if (re.test(xml)) {
    return xml.replace(re, (_full, prefix: string | undefined) => {
      const p = prefix ?? "";
      return `<${p}${tag}>${xmlEscape(newValue)}</${p}${tag}>`;
    });
  }
  return `${xml}<vim25:${tag}>${xmlEscape(newValue)}</vim25:${tag}>`;
}

const SOAP_NIC_TYPES: Record<string, string> = {
  VirtualE1000: "E1000",
  VirtualE1000e: "E1000E",
  VirtualVmxnet2: "VMXNET2",
  VirtualVmxnet3: "VMXNET3",
  VirtualPCNet32: "PCNET32",
};

const SOAP_CONTROLLER_TYPES: Record<string, { category: "scsi" | "sata" | "nvme"; type: string }> = {
  ParaVirtualSCSIController: { category: "scsi", type: "PVSCSI" },
  VirtualLsiLogicController: { category: "scsi", type: "LSILOGIC" },
  VirtualLsiLogicSASController: { category: "scsi", type: "LSILOGICSAS" },
  VirtualBusLogicController: { category: "scsi", type: "BUSLOGIC" },
  VirtualAHCIController: { category: "sata", type: "AHCI" },
  VirtualNVMEController: { category: "nvme", type: "NVME" },
};

const SOAP_BUS_SHARING: Record<string, string> = {
  noSharing: "NONE",
  virtualSharing: "VIRTUAL",
  physicalSharing: "PHYSICAL",
};

const SOAP_BOOT_DEVICES: Record<string, string> = {
  VirtualMachineBootOptionsBootableDiskDevice: "DISK",
  VirtualMachineBootOptionsBootableCdromDevice: "CDROM",
  VirtualMachineBootOptionsBootableEthernetDevice: "ETHERNET",
  VirtualMachineBootOptionsBootableFloppyDevice: "FLOPPY",
};

/** The same hardware view as the vCenter REST reads, from the vim25 properties a standalone ESXi offers. */
async function readHardwareFromSoap(transport: VcenterTransport, host: HypervisorHost, ref: string) {
  return transport.withSoap(host, async (soap) => {
    const vm = (
      await soap.retrieveProps("VirtualMachine", [ref], ["config.hardware.device", "config.firmware", "config.bootOptions"])
    )[0];
    if (!vm) throw new Error(`VM ${ref} not found on host ${host.name}`);

    const nics: VmNicDetail[] = [];
    const controllers: VmControllerDetail[] = [];
    const disks: VmDiskDetail[] = [];
    const buses = new Map<string, { type: string; bus: number }>();
    const devices = xmlAllBlocks(vm.props.get("config.hardware.device") ?? "", "VirtualDevice").map((xml) => ({
      xml,
      type: soapType(xml, "VirtualDevice"),
      key: readXmlText(xml, "key"),
      label: readXmlText(xmlTag(xml, "deviceInfo") ?? "", "label"),
    }));

    for (const { xml, type, key, label } of devices) {
      const bus = Number(readXmlText(xml, "busNumber"));
      const controller = SOAP_CONTROLLER_TYPES[type];
      if (type === "VirtualIDEController") buses.set(key, { type: "IDE", bus });
      if (!controller) continue;
      buses.set(key, { type: controller.category.toUpperCase(), bus });
      const sharing = SOAP_BUS_SHARING[readXmlText(xml, "sharedBus")];
      controllers.push({
        controller_id: key,
        category: controller.category,
        label,
        type: controller.type,
        bus_number: bus,
        ...(sharing ? { sharing } : {}),
      });
    }

    for (const { xml, type, key, label } of devices) {
      const backing = xmlTag(xml, "backing") ?? "";
      const nicType = SOAP_NIC_TYPES[type];
      if (nicType) {
        const connection = xmlTag(xml, "connectable") ?? "";
        const networkName = readXmlText(backing, "deviceName");
        nics.push({
          nic_id: key,
          label,
          type: nicType,
          mac_type: readXmlText(xml, "addressType").toUpperCase(),
          mac_address: readXmlText(xml, "macAddress"),
          network_id: readXmlText(backing, "network") || networkName,
          network_name: networkName,
          start_connected: parseXmlBool(xmlTag(connection, "startConnected"), false),
          connected: parseXmlBool(xmlTag(connection, "connected"), false),
          upt_compatibility_enabled: parseXmlBool(xmlTag(xml, "uptCompatibilityEnabled"), false),
        });
      } else if (type === "VirtualDisk") {
        const capacityBytes =
          Number(readXmlText(xml, "capacityInBytes")) || Number(readXmlText(xml, "capacityInKB")) * 1024;
        const controller = buses.get(readXmlText(xml, "controllerKey"));
        disks.push({
          disk_id: key,
          label,
          capacity_bytes: capacityBytes,
          capacity_gb: Math.round((capacityBytes / 1024 ** 3) * 100) / 100,
          vmdk_file: readXmlText(backing, "fileName") || null,
          controller_type: controller?.type ?? null,
          bus: controller?.bus ?? null,
          unit: controller ? Number(readXmlText(xml, "unitNumber")) : null,
        });
      }
    }

    const bootXml = vm.props.get("config.bootOptions") ?? "";
    const firmware: "bios" | "efi" = vm.text("config.firmware")?.trim() === "efi" ? "efi" : "bios";
    return {
      nics,
      controllers,
      disks,
      bootBase: {
        firmware,
        efi_legacy_boot: false,
        delay_ms: Number(readXmlText(bootXml, "bootDelay")),
        retry: parseXmlBool(xmlTag(bootXml, "bootRetryEnabled"), false),
        retry_delay_ms: Number(readXmlText(bootXml, "bootRetryDelay") || 10_000),
        enter_setup_mode: parseXmlBool(xmlTag(bootXml, "enterBIOSSetup"), false),
        boot_order: xmlAllBlocks(bootXml, "bootOrder").flatMap(
          (block) => SOAP_BOOT_DEVICES[soapType(block, "bootOrder")] ?? [],
        ),
      },
    };
  });
}

/** The xsi:type of a block, without its namespace prefix. */
function soapType(xml: string, tag: string): string {
  return (xmlAttr(xml, tag, "xsi:type") ?? "").split(":").pop() ?? "";
}

function readXmlText(xml: string, tag: string): string {
  return xmlUnescape(xmlTag(xml, tag) ?? "").trim();
}

export async function getVmHardwareAndOptions(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
): Promise<VmHardwareAndOptions> {
  const ref = transport.vmRef(vm);
  if (!transport.canExecuteLiveHttp()) {
    const diskGb = Math.max(0, Number(vm.disk_gb ?? 0));
    const running = vm.power_state === "poweredOn";
    const netName = vm.network_name ?? "VM Network";
    const dsPrefix = vm.datastore_path ? `[${vm.datastore_path}]` : "[datastore1]";
    return {
      vm_external_id: ref,
      nics: vm.mac_address
        ? [
            {
              nic_id: "4000",
              label: "Network adapter 1",
              type: "VMXNET3",
              mac_type: "GENERATED",
              mac_address: vm.mac_address,
              network_id: netName,
              network_name: netName,
              start_connected: true,
              connected: running,
              upt_compatibility_enabled: false,
            },
          ]
        : [],
      controllers: [
        {
          controller_id: "1000",
          category: "scsi",
          label: "SCSI controller 0",
          type: "PVSCSI",
          bus_number: 0,
          sharing: "NONE",
        },
      ],
      disks: [
        {
          disk_id: "2000",
          label: "Hard disk 1",
          capacity_bytes: Math.round(diskGb * 1024 ** 3),
          capacity_gb: diskGb,
          vmdk_file: `${dsPrefix} ${vm.name}/${vm.name}.vmdk`,
          controller_type: "SCSI",
          bus: 0,
          unit: 0,
        },
      ],
      boot: {
        firmware: "bios",
        efi_legacy_boot: false,
        secure_boot: false,
        delay_ms: 0,
        retry: false,
        retry_delay_ms: 10_000,
        enter_setup_mode: false,
        boot_order: ["DISK", "CDROM", "ETHERNET"],
      },
      tools: {
        tools_status: "toolsNotRunning",
        tools_version: null,
        upgrade_policy: "manual",
        sync_time_with_host: false,
        before_guest_shutdown: false,
        after_power_on: false,
        after_resume: false,
        before_guest_standby: false,
      },
    };
  }

  const restHardware = await transport.withRestOr(host, async (call) => {
    let vmSummary: JsonObject = {};
    const summaryRes = await call("GET", `/api/vcenter/vm/${ref}`);
    if (summaryRes.ok) {
      const summaryText = (await summaryRes.text()).trim();
      const parsedSummary = summaryText ? asJsonObject(unwrapRestValue(JSON.parse(summaryText))) : null;
      if (parsedSummary) {
        vmSummary = parsedSummary;
      }
    } else if (summaryRes.status === 404) {
      throw new Error(`vCenter GET /api/vcenter/vm/${ref}: ${await VcenterTransport.errorText(summaryRes)}`);
    }

    const nicItems = await resolveCollectionItems(
      transport,
      call,
      entriesFromSummaryCollection(vmSummary.nics, "nic"),
      `/api/vcenter/vm/${ref}/hardware/ethernet`,
      "nic",
      (d) => asJsonObject(d.backing) !== null || typeof d.mac_address === "string",
    );

    const diskItems = await resolveCollectionItems(
      transport,
      call,
      entriesFromSummaryCollection(vmSummary.disks, "disk"),
      `/api/vcenter/vm/${ref}/hardware/disk`,
      "disk",
      (d) => d.capacity !== undefined || d.capacity_bytes !== undefined,
    );

    const scsiItems = await resolveCollectionItems(
      transport,
      call,
      entriesFromSummaryCollection(vmSummary.scsi_adapters, "adapter"),
      `/api/vcenter/vm/${ref}/hardware/adapter/scsi`,
      "adapter",
      (d) => typeof d.type === "string" || asJsonObject(d.scsi) !== null || d.bus !== undefined,
    );

    const sataItems = await resolveCollectionItems(
      transport,
      call,
      entriesFromSummaryCollection(vmSummary.sata_adapters, "adapter"),
      `/api/vcenter/vm/${ref}/hardware/adapter/sata`,
      "adapter",
      (d) => typeof d.type === "string" || d.bus !== undefined,
    );

    const nvmeItems = await resolveCollectionItems(
      transport,
      call,
      entriesFromSummaryCollection(vmSummary.nvme_adapters, "adapter"),
      `/api/vcenter/vm/${ref}/hardware/adapter/nvme`,
      "adapter",
      (d) => d.bus !== undefined || typeof d.label === "string",
      true,
    );

    let bootObj: JsonObject = asJsonObject(unwrapRestValue(vmSummary.boot)) ?? {};
    if (Object.keys(bootObj).length === 0) {
      const bootRaw = asJsonObject(
        unwrapRestValue(await transport.restJson<unknown>(call, "GET", `/api/vcenter/vm/${ref}/hardware/boot`)),
      );
      if (bootRaw) bootObj = bootRaw;
    }

    let bootOrder: string[];
    if (vmSummary.boot_devices !== undefined) {
      bootOrder = parseBootDeviceOrder(vmSummary.boot_devices);
    } else {
      const bootDevRaw = await transport.restJson<unknown>(call, "GET", `/api/vcenter/vm/${ref}/hardware/boot/device`);
      bootOrder = parseBootDeviceOrder(bootDevRaw);
    }

    const firmwareRaw = asString(bootObj.type ?? bootObj.firmware, "BIOS").toLowerCase();
    const firmware: "bios" | "efi" = firmwareRaw === "efi" ? "efi" : "bios";

    return {
      nics: nicItems.map((item) => mapNicDetail(item.id, item.data)),
      controllers: [
        ...scsiItems.map((item) => mapControllerDetail(item.id, "scsi", item.data)),
        ...sataItems.map((item) => mapControllerDetail(item.id, "sata", item.data)),
        ...nvmeItems.map((item) => mapControllerDetail(item.id, "nvme", item.data)),
      ],
      disks: diskItems.map((item) => mapDiskDetail(item.id, item.data)),
      bootBase: {
        firmware,
        efi_legacy_boot: asBoolean(bootObj.efi_legacy_boot, false),
        delay_ms: asNumber(bootObj.delay ?? bootObj.delay_ms, 0),
        retry: asBoolean(bootObj.retry, false),
        retry_delay_ms: asNumber(bootObj.retry_delay ?? bootObj.retry_delay_ms, 10_000),
        enter_setup_mode: asBoolean(bootObj.enter_setup_mode, false),
        boot_order: bootOrder,
      },
    };
  }, () => readHardwareFromSoap(transport, host, ref));

  const soapInfo = await transport.withSoap(host, async (soap) => {
    const props = await soap.retrieveProps("VirtualMachine", [ref], [
      "config.bootOptions.efiSecureBootEnabled",
      "config.tools",
      "guest.toolsStatus",
      "guest.toolsVersion",
    ]);
    return parseSoapBootAndTools(props[0]);
  });

  return {
    vm_external_id: ref,
    nics: restHardware.nics,
    controllers: restHardware.controllers,
    disks: restHardware.disks,
    boot: {
      ...restHardware.bootBase,
      secure_boot: soapInfo.secureBoot,
    },
    tools: soapInfo.tools,
  };
}

export async function addVmNic(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  spec: VmNicCreateSpec,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  const netId = assertVcenterSafeId(spec.network_external_id, "network external id");
  const nicType = spec.type ?? "VMXNET3";
  const macType = spec.mac_type ?? "GENERATED";
  if (spec.mac_address !== undefined && !MAC_ADDRESS_RE.test(spec.mac_address)) {
    throw new Error(`Invalid MAC address: ${spec.mac_address}`);
  }
  if (macType === "MANUAL" && !spec.mac_address) {
    throw new Error("mac_address is required when mac_type is MANUAL");
  }

  const backingType = resolveNetworkBackingType(netId);
  const path = `/api/vcenter/vm/${ref}/hardware/ethernet`;
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "HTTPS POST", args: [`${base}${path}`, nicType, backingType, netId] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("addVmNic", commands, `vCenter add NIC (${nicType} on ${netId}) prepared`, {
      backing_type: backingType,
      network_external_id: netId,
      type: nicType,
    });
  }

  const nicSpec = {
    type: nicType,
    start_connected: spec.start_connected ?? true,
    mac_type: macType,
    ...(spec.mac_address ? { mac_address: spec.mac_address } : {}),
    backing: {
      type: backingType,
      network: netId,
    },
  };

  const nicId = await transport.withRest(host, async (call) => {
    const res = await transport.restJson<unknown>(call, "POST", path, nicSpec);
    return extractCreatedId(res, "nic");
  });

  return transport.okResult("addVmNic", commands, `Added ${nicType} NIC ${nicId || "(new)"} on ${netId}`, {
    nic_id: nicId,
    backing_type: backingType,
    network_external_id: netId,
    type: nicType,
  });
}

export async function updateVmNic(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  nicId: string,
  spec: VmNicUpdateSpec,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  const safeNicId = assertVcenterSafeId(nicId, "NIC id");

  if (
    spec.network_external_id === undefined &&
    spec.start_connected === undefined &&
    spec.connected === undefined
  ) {
    throw new Error("Nothing to update on NIC: provide network_external_id, start_connected, or connected");
  }

  const patchSpec: JsonObject = {};
  if (spec.start_connected !== undefined) {
    patchSpec.start_connected = spec.start_connected;
  }
  if (spec.network_external_id !== undefined) {
    const netId = assertVcenterSafeId(spec.network_external_id, "network external id");
    patchSpec.backing = {
      type: resolveNetworkBackingType(netId),
      network: netId,
    };
  }

  const nicPath = `/api/vcenter/vm/${ref}/hardware/ethernet/${safeNicId}`;
  const commands: DriverExecutionResult["commands"] = [];
  if (Object.keys(patchSpec).length > 0) {
    commands.push({ cmd: "HTTPS PATCH", args: [`${base}${nicPath}`] });
  }
  if (spec.connected !== undefined) {
    commands.push({
      cmd: "HTTPS POST",
      args: [`${base}${nicPath}?action=${spec.connected ? "connect" : "disconnect"}`],
    });
  }

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("updateVmNic", commands, `vCenter update NIC ${safeNicId} prepared`, {
      nic_id: safeNicId,
    });
  }

  await transport.withRest(host, async (call) => {
    if (Object.keys(patchSpec).length > 0) {
      await transport.restJson<unknown>(call, "PATCH", nicPath, patchSpec);
    }
    if (spec.connected !== undefined) {
      const action = spec.connected ? "connect" : "disconnect";
      await transport.restJson<unknown>(call, "POST", `${nicPath}?action=${action}`);
    }
  });

  return transport.okResult("updateVmNic", commands, `Updated NIC ${safeNicId} on ${ref}`, {
    nic_id: safeNicId,
  });
}

export async function deleteVmNic(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  nicId: string,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  const safeNicId = assertVcenterSafeId(nicId, "NIC id");
  const path = `/api/vcenter/vm/${ref}/hardware/ethernet/${safeNicId}`;
  const commands: DriverExecutionResult["commands"] = [{ cmd: "HTTPS DELETE", args: [`${base}${path}`] }];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("deleteVmNic", commands, `vCenter delete NIC ${safeNicId} prepared`, {
      nic_id: safeNicId,
    });
  }

  await transport.withRest(host, async (call) => {
    await transport.restJson<unknown>(call, "DELETE", path);
  });

  return transport.okResult("deleteVmNic", commands, `Deleted NIC ${safeNicId} from ${ref}`, {
    nic_id: safeNicId,
  });
}

export async function addVmController(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  spec: VmControllerCreateSpec,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  if (spec.category !== "scsi" && spec.category !== "sata" && spec.category !== "nvme") {
    throw new Error(`Invalid controller category: ${String(spec.category)}`);
  }

  const adapterType =
    spec.type ?? (spec.category === "scsi" ? "PVSCSI" : spec.category === "sata" ? "AHCI" : "NVME");
  const adapterSpec: JsonObject = {};
  if (spec.category === "scsi") {
    adapterSpec.type = adapterType;
    if (spec.bus !== undefined) adapterSpec.bus = spec.bus;
    if (spec.sharing !== undefined) adapterSpec.sharing = spec.sharing;
  } else if (spec.category === "sata") {
    adapterSpec.type = adapterType;
    if (spec.bus !== undefined) adapterSpec.bus = spec.bus;
  } else {
    if (spec.bus !== undefined) adapterSpec.bus = spec.bus;
  }

  const path = `/api/vcenter/vm/${ref}/hardware/adapter/${spec.category}`;
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "HTTPS POST", args: [`${base}${path}`, adapterType] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("addVmController", commands, `vCenter add ${spec.category} controller prepared`, {
      category: spec.category,
      type: adapterType,
    });
  }

  const controllerId = await transport.withRest(host, async (call) => {
    const res = await transport.restJson<unknown>(call, "POST", path, adapterSpec);
    return extractCreatedId(res, "adapter");
  });

  return transport.okResult(
    "addVmController",
    commands,
    `Added ${spec.category.toUpperCase()} controller ${controllerId || "(new)"} (${adapterType}) on ${ref}`,
    {
      controller_id: controllerId,
      category: spec.category,
      type: adapterType,
    },
  );
}

export async function deleteVmController(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  category: "scsi" | "sata" | "nvme",
  controllerId: string,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  if (category !== "scsi" && category !== "sata" && category !== "nvme") {
    throw new Error(`Invalid controller category: ${String(category)}`);
  }
  const safeId = assertVcenterSafeId(controllerId, "controller id");
  const path = `/api/vcenter/vm/${ref}/hardware/adapter/${category}/${safeId}`;
  const commands: DriverExecutionResult["commands"] = [{ cmd: "HTTPS DELETE", args: [`${base}${path}`] }];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("deleteVmController", commands, `vCenter delete ${category} controller ${safeId} prepared`, {
      category,
      controller_id: safeId,
    });
  }

  await transport.withRest(host, async (call) => {
    await transport.restJson<unknown>(call, "DELETE", path);
  });

  return transport.okResult(
    "deleteVmController",
    commands,
    `Deleted ${category.toUpperCase()} controller ${safeId} from ${ref}`,
    {
      category,
      controller_id: safeId,
    },
  );
}

export async function resizeVmDisk(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  diskId: string,
  newCapacityGb: number,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  const safeDiskId = assertVcenterSafeId(diskId, "disk id");
  const diskKey = Number(safeDiskId);
  if (!Number.isInteger(diskKey) || diskKey <= 0) {
    throw new Error(`Invalid vSphere VirtualDisk key: ${safeDiskId}`);
  }
  if (!Number.isFinite(newCapacityGb) || newCapacityGb <= 0 || newCapacityGb > 65536) {
    throw new Error("newCapacityGb must be between 1 and 65536");
  }

  const newCapacityKb = Math.round(newCapacityGb * 1024 * 1024);
  const newCapacityBytes = Math.round(newCapacityGb * 1024 ** 3);
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP", args: [`${base}/sdk`, "ReconfigVM_Task", ref, `disk:${diskKey}`, `${newCapacityGb}GB`] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("resizeVmDisk", commands, `vCenter grow disk ${diskKey} to ${newCapacityGb} GB prepared`, {
      disk_id: String(diskKey),
      capacity_gb: newCapacityGb,
      capacity_kb: newCapacityKb,
    });
  }

  const previousGb = await transport.withSoap(host, async (soap) => {
    const props = await soap.retrieveProps("VirtualMachine", [ref], ["config.hardware.device"]);
    const hardwareXml = props[0]?.props.get("config.hardware.device") ?? "";
    const diskBlock = findVirtualDiskBlock(hardwareXml, diskKey);
    if (!diskBlock) {
      throw new Error(`VirtualDisk ${diskKey} not found on VM ${ref}`);
    }

    const currentGb =
      diskBlock.currentKb > 0 ? Math.round((diskBlock.currentKb / (1024 * 1024)) * 100) / 100 : 0;
    if (diskBlock.currentKb > 0 && newCapacityKb < diskBlock.currentKb) {
      throw new Error(
        `Cannot shrink virtual disk ${diskKey} from ${currentGb} GB to ${newCapacityGb} GB; vSphere only supports growing virtual disks`,
      );
    }

    let updatedDeviceInner = replaceOrAppendXmlTag(diskBlock.innerXml, "capacityInKB", String(newCapacityKb));
    if (xmlTag(diskBlock.innerXml, "capacityInBytes") !== null) {
      updatedDeviceInner = replaceOrAppendXmlTag(updatedDeviceInner, "capacityInBytes", String(newCapacityBytes));
    }

    const reconfigXml = await soap.call(
      `<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:spec><vim25:deviceChange><vim25:operation>edit</vim25:operation><vim25:device xmlns="urn:vim25" xsi:type="vim25:VirtualDisk">${updatedDeviceInner}</vim25:device></vim25:deviceChange></vim25:spec></vim25:ReconfigVM_Task>`,
    );
    const rawTaskId = xmlTag(reconfigXml, "returnval");
    const taskId = rawTaskId ? xmlUnescape(rawTaskId).trim() : "";
    if (!taskId) {
      throw new Error(`vCenter ReconfigVM_Task for disk ${diskKey} returned no task reference`);
    }
    await soap.waitTask(taskId, 120_000);
    return currentGb;
  });

  return transport.okResult(
    "resizeVmDisk",
    commands,
    `Resized VirtualDisk ${diskKey} on ${ref} from ${previousGb} GB to ${newCapacityGb} GB`,
    {
      disk_id: String(diskKey),
      previous_capacity_gb: previousGb,
      capacity_gb: newCapacityGb,
      capacity_kb: newCapacityKb,
    },
  );
}

export async function deleteVmDisk(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  diskId: string,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  const safeDiskId = assertVcenterSafeId(diskId, "disk id");
  const path = `/api/vcenter/vm/${ref}/hardware/disk/${safeDiskId}`;
  const commands: DriverExecutionResult["commands"] = [{ cmd: "HTTPS DELETE", args: [`${base}${path}`] }];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("deleteVmDisk", commands, `vCenter delete disk ${safeDiskId} prepared`, {
      disk_id: safeDiskId,
    });
  }

  await transport.withRest(host, async (call) => {
    await transport.restJson<unknown>(call, "DELETE", path);
  });

  return transport.okResult("deleteVmDisk", commands, `Deleted disk ${safeDiskId} from ${ref}`, {
    disk_id: safeDiskId,
  });
}

export async function configureVmBootAndTools(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  update: VmBootAndToolsUpdate,
): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const base = transport.baseUrl(host);
  const boot = update.boot;
  const tools = update.tools;

  if (boot?.secure_boot === true && boot.firmware === "bios") {
    throw new Error("EFI Secure Boot cannot be enabled when firmware is BIOS");
  }

  const restBootSpec: JsonObject = {};
  if (boot?.firmware !== undefined) {
    if (boot.firmware !== "bios" && boot.firmware !== "efi") {
      throw new Error(`Invalid boot firmware: ${String(boot.firmware)}`);
    }
    restBootSpec.type = boot.firmware.toUpperCase();
  }
  if (boot?.efi_legacy_boot !== undefined) restBootSpec.efi_legacy_boot = boot.efi_legacy_boot;
  if (boot?.delay_ms !== undefined) restBootSpec.delay = boot.delay_ms;
  if (boot?.retry !== undefined) restBootSpec.retry = boot.retry;
  if (boot?.retry_delay_ms !== undefined) restBootSpec.retry_delay = boot.retry_delay_ms;
  if (boot?.enter_setup_mode !== undefined) restBootSpec.enter_setup_mode = boot.enter_setup_mode;

  let normalizedBootOrder: string[] | undefined;
  if (boot?.boot_order !== undefined) {
    normalizedBootOrder = boot.boot_order.map((entry) => entry.trim().toUpperCase());
    for (const dev of normalizedBootOrder) {
      if (!ALLOWED_BOOT_DEVICES[dev]) {
        throw new Error(`Unsupported boot device type: ${dev}`);
      }
    }
  }

  // vim25 ToolsConfigInfo XSD element sequence: afterPowerOn, afterResume, beforeGuestStandby,
  // beforeGuestShutdown, toolsUpgradePolicy, syncTimeWithHost.
  const toolsElements: string[] = [];
  if (tools?.after_power_on !== undefined) {
    toolsElements.push(`<vim25:afterPowerOn>${tools.after_power_on ? "true" : "false"}</vim25:afterPowerOn>`);
  }
  if (tools?.after_resume !== undefined) {
    toolsElements.push(`<vim25:afterResume>${tools.after_resume ? "true" : "false"}</vim25:afterResume>`);
  }
  if (tools?.before_guest_standby !== undefined) {
    toolsElements.push(
      `<vim25:beforeGuestStandby>${tools.before_guest_standby ? "true" : "false"}</vim25:beforeGuestStandby>`,
    );
  }
  if (tools?.before_guest_shutdown !== undefined) {
    toolsElements.push(
      `<vim25:beforeGuestShutdown>${tools.before_guest_shutdown ? "true" : "false"}</vim25:beforeGuestShutdown>`,
    );
  }
  if (tools?.upgrade_policy !== undefined) {
    if (tools.upgrade_policy !== "manual" && tools.upgrade_policy !== "upgradeAtPowerCycle") {
      throw new Error(`Invalid tools upgrade_policy: ${String(tools.upgrade_policy)}`);
    }
    toolsElements.push(`<vim25:toolsUpgradePolicy>${xmlEscape(tools.upgrade_policy)}</vim25:toolsUpgradePolicy>`);
  }
  if (tools?.sync_time_with_host !== undefined) {
    toolsElements.push(
      `<vim25:syncTimeWithHost>${tools.sync_time_with_host ? "true" : "false"}</vim25:syncTimeWithHost>`,
    );
  }

  const hasRestBoot = Object.keys(restBootSpec).length > 0;
  const hasRestBootOrder = normalizedBootOrder !== undefined;
  const hasSoapBoot = boot?.secure_boot !== undefined;
  const hasSoapTools = toolsElements.length > 0;

  if (!hasRestBoot && !hasRestBootOrder && !hasSoapBoot && !hasSoapTools) {
    throw new Error("Provide at least one boot or VMware Tools option to update");
  }

  const commands: DriverExecutionResult["commands"] = [];
  if (hasRestBoot) {
    commands.push({ cmd: "HTTPS PATCH", args: [`${base}/api/vcenter/vm/${ref}/hardware/boot`] });
  }
  if (hasRestBootOrder) {
    commands.push({ cmd: "HTTPS PUT", args: [`${base}/api/vcenter/vm/${ref}/hardware/boot/device`] });
  }
  if (hasSoapBoot || hasSoapTools) {
    commands.push({ cmd: "SOAP", args: [`${base}/sdk`, "ReconfigVM_Task", ref, "bootAndTools"] });
  }

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("configureVmBootAndTools", commands, `vCenter boot/tools options for ${ref} prepared`);
  }

  if (hasRestBoot || hasRestBootOrder) {
    await transport.withRest(host, async (call) => {
      if (hasRestBoot) {
        await transport.restJson<unknown>(call, "PATCH", `/api/vcenter/vm/${ref}/hardware/boot`, restBootSpec);
      }
      if (hasRestBootOrder && normalizedBootOrder !== undefined) {
        await transport.restJson<unknown>(call, "PUT", `/api/vcenter/vm/${ref}/hardware/boot/device`, {
          devices: normalizedBootOrder.map((t) => ({ type: t })),
        });
      }
    });
  }

  if (hasSoapBoot || hasSoapTools) {
    // vim25 VirtualMachineConfigSpec XSD sequence places <tools> before <bootOptions>.
    const toolsConfigXml = hasSoapTools ? `<vim25:tools>${toolsElements.join("")}</vim25:tools>` : "";
    const bootOptionsXml = hasSoapBoot
      ? `<vim25:bootOptions><vim25:efiSecureBootEnabled>${boot?.secure_boot ? "true" : "false"}</vim25:efiSecureBootEnabled></vim25:bootOptions>`
      : "";

    await transport.withSoap(host, async (soap) => {
      const respXml = await soap.call(
        `<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:spec>${toolsConfigXml}${bootOptionsXml}</vim25:spec></vim25:ReconfigVM_Task>`,
      );
      const rawTaskId = xmlTag(respXml, "returnval");
      const taskId = rawTaskId ? xmlUnescape(rawTaskId).trim() : "";
      if (!taskId) {
        throw new Error(`vCenter ReconfigVM_Task for ${ref} options returned no task reference`);
      }
      await soap.waitTask(taskId, 120_000);
    });
  }

  return transport.okResult("configureVmBootAndTools", commands, `Configured boot/tools options on ${ref}`);
}
