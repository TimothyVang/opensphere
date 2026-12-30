import assert from "node:assert/strict";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { vmHardwareMcpModule } from "../apps/server/src/mcp/tools-vm-hardware.js";
import { vmHardwareRestHandler } from "../apps/server/src/virtualization/vcenter-vm-hardware.js";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import {
  EsxiBridgeAdapter,
  HypervisorDriverRegistry,
  type HypervisorHost,
  type HypervisorVmSpec,
} from "../apps/server/src/drivers/index.js";
import { getVmHardwareAndOptions } from "../apps/server/src/drivers/vcenter/vm-hardware.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";

if (!PARITY_MCP_MODULES.some((m) => m === vmHardwareMcpModule)) {
  PARITY_MCP_MODULES.push(vmHardwareMcpModule);
  for (const tool of vmHardwareMcpModule.tools) {
    if (!MCP_TOOLS.some((existing) => existing.name === tool.name)) {
      MCP_TOOLS.push(tool);
    }
  }
}
if (!PARITY_REST_HANDLERS.some((h) => h === vmHardwareRestHandler)) {
  PARITY_REST_HANDLERS.push(vmHardwareRestHandler);
}

interface FakeNicState {
  label: string;
  type: string;
  mac_type: string;
  mac_address: string;
  backing: { type: string; network: string; network_name?: string };
  start_connected: boolean;
  state: "CONNECTED" | "NOT_CONNECTED";
  upt_compatibility_enabled: boolean;
}

interface FakeControllerState {
  label: string;
  type: string;
  bus: number;
  sharing?: string;
}

interface FakeDiskState {
  label: string;
  capacity: number;
  backing: { type: string; vmdk_file: string };
  scsi?: { bus: number; unit: number };
}

interface FakeVmState {
  vm: string;
  name: string;
  omitSummaryCollections?: boolean;
  nics: Record<string, FakeNicState>;
  scsi_adapters: Record<string, FakeControllerState>;
  sata_adapters: Record<string, FakeControllerState>;
  nvme_adapters: Record<string, FakeControllerState>;
  disks: Record<string, FakeDiskState>;
  boot: {
    type: "BIOS" | "EFI";
    efi_legacy_boot: boolean;
    delay: number;
    retry: boolean;
    retry_delay: number;
    enter_setup_mode: boolean;
  };
  boot_devices: Array<{ type: string }>;
  secure_boot: boolean;
  tools: {
    tools_status: string;
    tools_version: string;
    upgrade_policy: "manual" | "upgradeAtPowerCycle";
    sync_time_with_host: boolean;
    before_guest_shutdown: boolean;
    after_power_on: boolean;
    after_resume: boolean;
    before_guest_standby: boolean;
  };
}

interface FakeVcenterHardwareServer {
  fetchFn: (input: string | URL, init?: RequestInit) => Promise<Response>;
  vms: Map<string, FakeVmState>;
  calls: string[];
  restPayloads: Array<{ method: string; path: string; body: Record<string, unknown> }>;
  soapReconfigBodies: string[];
  openRestSessions: () => number;
  openSoapSessions: () => number;
}

function createFakeVcenterHardwareServer(): FakeVcenterHardwareServer {
  const calls: string[] = [];
  const restPayloads: Array<{ method: string; path: string; body: Record<string, unknown> }> = [];
  const soapReconfigBodies: string[] = [];
  let restSessions = 0;
  let soapSessions = 0;
  let nextDeviceKey = 4100;

  const vms = new Map<string, FakeVmState>([
    [
      "vm-10",
      {
        vm: "vm-10",
        name: "vc-prod-web-01",
        nics: {
          "4000": {
            label: "Network adapter 1",
            type: "VMXNET3",
            mac_type: "GENERATED",
            mac_address: "00:50:56:aa:10:01",
            backing: { type: "STANDARD_PORTGROUP", network: "network-15", network_name: "VM Network" },
            start_connected: true,
            state: "CONNECTED",
            upt_compatibility_enabled: false,
          },
        },
        scsi_adapters: {
          "1000": { label: "SCSI controller 0", type: "PVSCSI", bus: 0, sharing: "NONE" },
        },
        sata_adapters: {
          "15000": { label: "SATA controller 0", type: "AHCI", bus: 0 },
        },
        nvme_adapters: {},
        disks: {
          "2000": {
            label: "Hard disk 1",
            capacity: 40 * 1024 ** 3,
            backing: { type: "VMDK_FILE", vmdk_file: "[datastore1] vc-prod-web-01/vc-prod-web-01.vmdk" },
            scsi: { bus: 0, unit: 0 },
          },
          "2001": {
            label: "Hard disk 2",
            capacity: 20 * 1024 ** 3,
            backing: { type: "VMDK_FILE", vmdk_file: "[datastore1] vc-prod-web-01/vc-prod-web-01_1.vmdk" },
            scsi: { bus: 0, unit: 1 },
          },
        },
        boot: {
          type: "BIOS",
          efi_legacy_boot: false,
          delay: 0,
          retry: false,
          retry_delay: 10_000,
          enter_setup_mode: false,
        },
        boot_devices: [{ type: "DISK" }, { type: "ETHERNET" }],
        secure_boot: false,
        tools: {
          tools_status: "toolsOk",
          tools_version: "12389",
          upgrade_policy: "manual",
          sync_time_with_host: false,
          before_guest_shutdown: true,
          after_power_on: false,
          after_resume: false,
          before_guest_standby: false,
        },
      },
    ],
    [
      "vm-11",
      {
        vm: "vm-11",
        name: "vc-fallback-vm",
        omitSummaryCollections: true,
        nics: {
          "4000": {
            label: "Network adapter 1",
            type: "E1000E",
            mac_type: "MANUAL",
            mac_address: "00:50:56:bb:20:02",
            backing: { type: "DISTRIBUTED_PORTGROUP", network: "dvportgroup-42", network_name: "DVS-Prod" },
            start_connected: true,
            state: "NOT_CONNECTED",
            upt_compatibility_enabled: false,
          },
        },
        scsi_adapters: {
          "1000": { label: "SCSI controller 0", type: "LSILOGIC_SAS", bus: 0, sharing: "NONE" },
        },
        sata_adapters: {},
        nvme_adapters: {
          "31000": { label: "NVMe controller 0", type: "NVME", bus: 0 },
        },
        disks: {
          "2000": {
            label: "Hard disk 1",
            capacity: 60 * 1024 ** 3,
            backing: { type: "VMDK_FILE", vmdk_file: "[datastore2] vc-fallback-vm/vc-fallback-vm.vmdk" },
            scsi: { bus: 0, unit: 0 },
          },
        },
        boot: {
          type: "EFI",
          efi_legacy_boot: false,
          delay: 1500,
          retry: true,
          retry_delay: 15_000,
          enter_setup_mode: false,
        },
        boot_devices: [{ type: "CDROM" }, { type: "DISK" }],
        secure_boot: true,
        tools: {
          tools_status: "toolsOk",
          tools_version: "12400",
          upgrade_policy: "upgradeAtPowerCycle",
          sync_time_with_host: true,
          before_guest_shutdown: false,
          after_power_on: true,
          after_resume: true,
          before_guest_standby: false,
        },
      },
    ],
    [
      "vm-72",
      {
        vm: "vm-72",
        name: "vcenter-appliance",
        nics: {},
        scsi_adapters: {},
        sata_adapters: {},
        nvme_adapters: {},
        disks: {},
        boot: {
          type: "EFI",
          efi_legacy_boot: false,
          delay: 0,
          retry: false,
          retry_delay: 10_000,
          enter_setup_mode: false,
        },
        boot_devices: [{ type: "DISK" }],
        secure_boot: true,
        tools: {
          tools_status: "toolsOk",
          tools_version: "12400",
          upgrade_policy: "manual",
          sync_time_with_host: true,
          before_guest_shutdown: false,
          after_power_on: false,
          after_resume: false,
          before_guest_standby: false,
        },
      },
    ],
  ]);

  const soapEnvelope = (inner: string, cookie?: string): Response =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
      {
        status: 200,
        headers: {
          "content-type": "text/xml; charset=utf-8",
          ...(cookie ? { "set-cookie": cookie } : {}),
        },
      },
    );

  const handleSoap = (body: string, cookie?: string): Response => {
    const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "unknown";
    calls.push(`SOAP ${op}`);

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        `<RetrieveServiceContentResponse><returnval><sessionManager type="SessionManager">SessionManager</sessionManager><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector></returnval></RetrieveServiceContentResponse>`,
      );
    }
    if (op === "Login") {
      soapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="vc-hw-soap"; Path=/; HttpOnly');
    }
    if (!cookie?.startsWith("vmware_soap_session=")) {
      return new Response("<faultstring>NotAuthenticated</faultstring>", { status: 500 });
    }
    if (op === "Logout") {
      soapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }

    if (op === "RetrievePropertiesEx") {
      if (body.includes("<vim25:type>Task</vim25:type>")) {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">task-hw-1</obj><propSet><name>info.state</name><val xsi:type="TaskInfoState">success</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      const vmRef = /<vim25:obj type="VirtualMachine">([^<]+)</.exec(body)?.[1] ?? "";
      const vm = vms.get(vmRef);
      if (!vm) {
        return new Response(`<faultstring>ManagedObjectNotFound: ${vmRef}</faultstring>`, { status: 500 });
      }

      if (body.includes("config.hardware.device")) {
        const diskXml = Object.entries(vm.disks)
          .map(([key, d]) => {
            const kb = Math.round(d.capacity / 1024);
            return `<VirtualDevice xsi:type="VirtualDisk"><key>${key}</key><deviceInfo><label>${d.label}</label></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>${d.backing.vmdk_file}</fileName><diskMode>persistent</diskMode></backing><controllerKey>1000</controllerKey><unitNumber>${d.scsi?.unit ?? 0}</unitNumber><capacityInKB>${kb}</capacityInKB><capacityInBytes>${d.capacity}</capacityInBytes></VirtualDevice>`;
          })
          .join("");
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="VirtualMachine">${vmRef}</obj><propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">${diskXml}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      const toolsVal = `<afterPowerOn>${vm.tools.after_power_on}</afterPowerOn><afterResume>${vm.tools.after_resume}</afterResume><beforeGuestStandby>${vm.tools.before_guest_standby}</beforeGuestStandby><beforeGuestShutdown>${vm.tools.before_guest_shutdown}</beforeGuestShutdown><toolsUpgradePolicy>${vm.tools.upgrade_policy}</toolsUpgradePolicy><syncTimeWithHost>${vm.tools.sync_time_with_host}</syncTimeWithHost>`;
      return soapEnvelope(
        `<RetrievePropertiesExResponse><returnval><objects><obj type="VirtualMachine">${vmRef}</obj><propSet><name>config.bootOptions.efiSecureBootEnabled</name><val xsi:type="xsd:boolean">${vm.secure_boot}</val></propSet><propSet><name>config.tools</name><val xsi:type="ToolsConfigInfo">${toolsVal}</val></propSet><propSet><name>guest.toolsStatus</name><val>${vm.tools.tools_status}</val></propSet><propSet><name>guest.toolsVersion</name><val>${vm.tools.tools_version}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
      );
    }

    if (op === "ReconfigVM_Task") {
      soapReconfigBodies.push(body);
      const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)</.exec(body)?.[1] ?? "";
      const vm = vms.get(vmRef);
      if (!vm) {
        return new Response(`<faultstring>ManagedObjectNotFound: ${vmRef}</faultstring>`, { status: 500 });
      }

      if (body.includes("<vim25:tools>") && body.includes("<vim25:bootOptions>")) {
        if (body.indexOf("<vim25:tools>") > body.indexOf("<vim25:bootOptions>")) {
          return new Response("<faultstring>Invalid vim25 XSD order: tools must precede bootOptions</faultstring>", {
            status: 500,
          });
        }
      }

      if (body.includes("VirtualDisk")) {
        if (!body.includes('<vim25:device xmlns="urn:vim25"')) {
          return new Response('<faultstring>Missing xmlns="urn:vim25" on ReconfigVM_Task device</faultstring>', {
            status: 500,
          });
        }
        const key = /<(?:vim25:)?key>(\d+)</.exec(body)?.[1] ?? "";
        const kbRaw = /<(?:vim25:)?capacityInKB>(\d+)</.exec(body)?.[1];
        const disk = vm.disks[key];
        if (!disk || !kbRaw) {
          return new Response("<faultstring>InvalidDeviceSpec</faultstring>", { status: 500 });
        }
        disk.capacity = Number(kbRaw) * 1024;
      }

      const secBootMatch = /<vim25:efiSecureBootEnabled>(true|false)<\/vim25:efiSecureBootEnabled>/.exec(body);
      if (secBootMatch) {
        vm.secure_boot = secBootMatch[1] === "true";
      }
      const upgMatch = /<vim25:toolsUpgradePolicy>([^<]+)<\/vim25:toolsUpgradePolicy>/.exec(body);
      if (upgMatch && (upgMatch[1] === "manual" || upgMatch[1] === "upgradeAtPowerCycle")) {
        vm.tools.upgrade_policy = upgMatch[1];
      }
      const syncMatch = /<vim25:syncTimeWithHost>(true|false)<\/vim25:syncTimeWithHost>/.exec(body);
      if (syncMatch) {
        vm.tools.sync_time_with_host = syncMatch[1] === "true";
      }

      return soapEnvelope(`<ReconfigVM_TaskResponse><returnval type="Task">task-hw-1</returnval></ReconfigVM_TaskResponse>`);
    }

    return new Response(`<faultstring>Unsupported SOAP op: ${op}</faultstring>`, { status: 500 });
  };

  const json = (status: number, payload: unknown): Response =>
    new Response(JSON.stringify(payload), { status, headers: { "content-type": "application/json" } });

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const urlStr = typeof input === "string" ? input : input.toString();
    const url = new URL(urlStr);
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname + url.search;
    calls.push(`${method} ${path}`);

    if (path === "/sdk" && method === "POST") {
      const headersRecord = (init?.headers ?? {}) as Record<string, string>;
      return handleSoap(String(init?.body ?? ""), headersRecord.Cookie ?? headersRecord.cookie);
    }

    if (path === "/api/session" && method === "POST") {
      restSessions += 1;
      return json(201, "vc-rest-session-token");
    }
    if (path === "/api/session" && method === "DELETE") {
      restSessions -= 1;
      return new Response(null, { status: 204 });
    }

    const parsedBody =
      typeof init?.body === "string" && init.body.trim().length > 0
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : {};
    if (method !== "GET" && method !== "DELETE") {
      restPayloads.push({ method, path, body: parsedBody });
    }

    const vmDetailMatch = /^\/api\/vcenter\/vm\/([^/?]+)$/.exec(path);
    if (vmDetailMatch && method === "GET") {
      const vm = vms.get(vmDetailMatch[1]!);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      if (vm.omitSummaryCollections) {
        return json(200, { name: vm.name, power_state: "POWERED_OFF" });
      }
      return json(200, {
        name: vm.name,
        nics: vm.nics,
        scsi_adapters: vm.scsi_adapters,
        sata_adapters: vm.sata_adapters,
        nvme_adapters: vm.nvme_adapters,
        disks: vm.disks,
        boot: vm.boot,
        boot_devices: vm.boot_devices,
      });
    }

    const ethCollMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/ethernet$/.exec(path);
    if (ethCollMatch) {
      const vm = vms.get(ethCollMatch[1]!);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") {
        return json(200, Object.keys(vm.nics).map((nic) => ({ nic })));
      }
      if (method === "POST") {
        if ("spec" in parsedBody) {
          return json(400, { error_type: "INVALID_ARGUMENT", message: "Unexpected legacy spec wrapper" });
        }
        const backing = (parsedBody.backing ?? {}) as Record<string, unknown>;
        const id = String(nextDeviceKey++);
        vm.nics[id] = {
          label: `Network adapter ${Object.keys(vm.nics).length + 1}`,
          type: String(parsedBody.type ?? "VMXNET3"),
          mac_type: String(parsedBody.mac_type ?? "GENERATED"),
          mac_address: String(parsedBody.mac_address ?? `00:50:56:cc:00:${id.slice(-2)}`),
          backing: {
            type: String(backing.type ?? "STANDARD_PORTGROUP"),
            network: String(backing.network ?? ""),
          },
          start_connected: Boolean(parsedBody.start_connected ?? true),
          state: Boolean(parsedBody.start_connected ?? true) ? "CONNECTED" : "NOT_CONNECTED",
          upt_compatibility_enabled: false,
        };
        return json(201, { value: id });
      }
    }

    const ethActionMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/ethernet\/([^/?]+)\?action=(connect|disconnect)$/.exec(path);
    if (ethActionMatch && method === "POST") {
      const vm = vms.get(ethActionMatch[1]!);
      const nic = vm?.nics[ethActionMatch[2]!];
      if (!nic) return json(404, { error_type: "NOT_FOUND" });
      nic.state = ethActionMatch[3] === "connect" ? "CONNECTED" : "NOT_CONNECTED";
      return new Response(null, { status: 204 });
    }

    const ethItemMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/ethernet\/([^/?]+)$/.exec(path);
    if (ethItemMatch) {
      const vm = vms.get(ethItemMatch[1]!);
      const nicId = ethItemMatch[2]!;
      const nic = vm?.nics[nicId];
      if (!vm || !nic) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") return json(200, nic);
      if (method === "PATCH") {
        if ("spec" in parsedBody) {
          return json(400, { error_type: "INVALID_ARGUMENT", message: "Unexpected legacy spec wrapper" });
        }
        if (typeof parsedBody.start_connected === "boolean") nic.start_connected = parsedBody.start_connected;
        if (parsedBody.backing && typeof parsedBody.backing === "object") {
          const b = parsedBody.backing as Record<string, unknown>;
          nic.backing = { type: String(b.type), network: String(b.network) };
        }
        return new Response(null, { status: 204 });
      }
      if (method === "DELETE") {
        delete vm.nics[nicId];
        return new Response(null, { status: 204 });
      }
    }

    const adapterCollMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/adapter\/(scsi|sata|nvme)$/.exec(path);
    if (adapterCollMatch) {
      const vm = vms.get(adapterCollMatch[1]!);
      const cat = adapterCollMatch[2] as "scsi" | "sata" | "nvme";
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      const map = cat === "scsi" ? vm.scsi_adapters : cat === "sata" ? vm.sata_adapters : vm.nvme_adapters;
      if (method === "GET") {
        return json(200, Object.keys(map).map((adapter) => ({ adapter })));
      }
      if (method === "POST") {
        if ("spec" in parsedBody) {
          return json(400, { error_type: "INVALID_ARGUMENT", message: "Unexpected legacy spec wrapper" });
        }
        const id = String(nextDeviceKey++);
        const bus = typeof parsedBody.bus === "number" ? parsedBody.bus : Object.keys(map).length;
        map[id] = {
          label: `${cat.toUpperCase()} controller ${bus}`,
          type: String(parsedBody.type ?? (cat === "scsi" ? "PVSCSI" : cat === "sata" ? "AHCI" : "NVME")),
          bus,
          ...(typeof parsedBody.sharing === "string" ? { sharing: parsedBody.sharing } : {}),
        };
        return json(201, id);
      }
    }

    const adapterItemMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/adapter\/(scsi|sata|nvme)\/([^/?]+)$/.exec(path);
    if (adapterItemMatch) {
      const vm = vms.get(adapterItemMatch[1]!);
      const cat = adapterItemMatch[2] as "scsi" | "sata" | "nvme";
      const id = adapterItemMatch[3]!;
      const map = vm ? (cat === "scsi" ? vm.scsi_adapters : cat === "sata" ? vm.sata_adapters : vm.nvme_adapters) : null;
      if (!map || !map[id]) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") return json(200, map[id]);
      if (method === "DELETE") {
        delete map[id];
        return new Response(null, { status: 204 });
      }
    }

    const diskCollMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/disk$/.exec(path);
    if (diskCollMatch && method === "GET") {
      const vm = vms.get(diskCollMatch[1]!);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      return json(200, Object.keys(vm.disks).map((disk) => ({ disk })));
    }

    const diskItemMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/disk\/([^/?]+)$/.exec(path);
    if (diskItemMatch) {
      const vm = vms.get(diskItemMatch[1]!);
      const diskId = diskItemMatch[2]!;
      if (!vm || !vm.disks[diskId]) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") return json(200, vm.disks[diskId]);
      if (method === "DELETE") {
        delete vm.disks[diskId];
        return new Response(null, { status: 204 });
      }
    }

    const bootMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/boot$/.exec(path);
    if (bootMatch) {
      const vm = vms.get(bootMatch[1]!);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") return json(200, vm.boot);
      if (method === "PATCH") {
        if ("spec" in parsedBody) {
          return json(400, { error_type: "INVALID_ARGUMENT", message: "Unexpected legacy spec wrapper" });
        }
        if (parsedBody.type === "BIOS" || parsedBody.type === "EFI") vm.boot.type = parsedBody.type;
        if (typeof parsedBody.efi_legacy_boot === "boolean") vm.boot.efi_legacy_boot = parsedBody.efi_legacy_boot;
        if (typeof parsedBody.delay === "number") vm.boot.delay = parsedBody.delay;
        if (typeof parsedBody.retry === "boolean") vm.boot.retry = parsedBody.retry;
        if (typeof parsedBody.retry_delay === "number") vm.boot.retry_delay = parsedBody.retry_delay;
        if (typeof parsedBody.enter_setup_mode === "boolean") vm.boot.enter_setup_mode = parsedBody.enter_setup_mode;
        return new Response(null, { status: 204 });
      }
    }

    const bootDevMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/boot\/device$/.exec(path);
    if (bootDevMatch) {
      const vm = vms.get(bootDevMatch[1]!);
      if (!vm) return json(404, { error_type: "NOT_FOUND" });
      if (method === "GET") return json(200, vm.boot_devices);
      if (method === "PUT") {
        if ("spec" in parsedBody) {
          return json(400, { error_type: "INVALID_ARGUMENT", message: "Unexpected legacy spec wrapper" });
        }
        const devices = Array.isArray(parsedBody.devices)
          ? (parsedBody.devices as Array<{ type: string }>)
          : [];
        vm.boot_devices = devices.map((d) => ({ type: String(d.type) }));
        return new Response(null, { status: 204 });
      }
    }

    return json(404, { error_type: "NOT_FOUND", path });
  };

  return {
    fetchFn,
    vms,
    calls,
    restPayloads,
    soapReconfigBodies,
    openRestSessions: () => restSessions,
    openSoapSessions: () => soapSessions,
  };
}

async function setupAppWithFakeVcenter(vc: FakeVcenterHardwareServer) {
  const drivers = new HypervisorDriverRegistry(undefined, vc.fetchFn);
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = async (username: string, password: string): Promise<string> => {
      const res = await fetch(`${base}/api/v1/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as { access_token: string };
      return body.access_token;
    };

    const admin = await login("admin", "OpenSphere!2026");
    const auditor = await login("auditor", "Auditor!2026");

    const now = new Date().toISOString();
    app.db.sqlite
      .prepare(
        "INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, status, cpu_cores, cpu_mhz, memory_mb, memory_used_mb, maintenance_mode, hypervisor_version, created_at) VALUES (?, 'cls-prod', 'vc-host-01', '10.20.30.40', 'esxi-bridge', 'Intel Xeon Gold 6430', 'connected', 32, 3000, 131072, 16384, 0, '8.0.3', ?)",
      )
      .run("host-vc-1", now);

    app.db.sqlite
      .prepare(
        "INSERT INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated, external_id, host_id, network_type) VALUES ('net-vc-std', 'dc-01', 'VM Network', 'vSwitch0', 0, '10.20.0.0/24', 0, 'network-15', 'host-vc-1', 'STANDARD_PORTGROUP')",
      )
      .run();
    app.db.sqlite
      .prepare(
        "INSERT INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated, external_id, host_id, network_type) VALUES ('net-vc-dvs', 'dc-01', 'DVS-Prod', 'DSwitch-01', 120, '10.20.120.0/24', 0, 'dvportgroup-42', 'host-vc-1', 'DISTRIBUTED_PORTGROUP')",
      )
      .run();

    app.db.sqlite
      .prepare(
        "INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, created_at, external_id, boot_firmware, secure_boot) VALUES ('vm-vc-10', 'host-vc-1', 'ds-nvme-01', 'net-vc-std', 'vc-prod-web-01', 'Ubuntu 24.04', 4, 8192, 60, 'poweredOn', '10.20.0.10', '00:50:56:aa:10:01', ?, 'vm-10', 'bios', 0)",
      )
      .run(now);

    app.db.sqlite
      .prepare(
        "INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, created_at, external_id, boot_firmware, secure_boot) VALUES ('vm-vc-72', 'host-vc-1', 'ds-nvme-01', 'net-vc-std', 'vcenter-appliance', 'Photon OS', 2, 14336, 100, 'poweredOn', '10.20.0.2', '00:50:56:aa:72:01', ?, 'vm-72', 'efi', 1)",
      )
      .run(now);

    return { app, base, admin, auditor };
  } catch (e) {
    await app.close();
    throw e;
  }
}

test("driver getVmHardwareAndOptions: top-level summary, per-collection fallback, SOAP boot/tools, and session logout", async () => {
  const vc = createFakeVcenterHardwareServer();
  const adapter = new EsxiBridgeAdapter(undefined, vc.fetchFn);
  const host: HypervisorHost = {
    id: "host-vc-1",
    name: "vc-host-01",
    address: "10.20.30.40",
    driver: "esxi-bridge",
  };

  const vmSummarySpec: HypervisorVmSpec = {
    id: "vm-vc-10",
    external_id: "vm-10",
    name: "vc-prod-web-01",
    guest_os: "Ubuntu 24.04",
    vcpus: 4,
    memory_mb: 8192,
    disk_gb: 60,
  };
  const hw10 = await getVmHardwareAndOptions(adapter.transport, host, vmSummarySpec);
  assert.equal(hw10.vm_external_id, "vm-10");
  assert.equal(hw10.nics.length, 1);
  assert.equal(hw10.nics[0]?.network_id, "network-15");
  assert.equal(hw10.nics[0]?.connected, true);
  assert.equal(hw10.controllers.length, 2);
  assert.equal(hw10.disks.length, 2);
  assert.equal(hw10.disks[0]?.capacity_gb, 40);
  assert.equal(hw10.boot.firmware, "bios");
  assert.equal(hw10.boot.secure_boot, false);
  assert.deepEqual(hw10.boot.boot_order, ["DISK", "ETHERNET"]);
  assert.equal(hw10.tools.upgrade_policy, "manual");
  assert.equal(hw10.tools.sync_time_with_host, false);

  const vmFallbackSpec: HypervisorVmSpec = {
    id: "vm-vc-11",
    external_id: "vm-11",
    name: "vc-fallback-vm",
    guest_os: "RHEL 9",
    vcpus: 2,
    memory_mb: 4096,
    disk_gb: 60,
  };
  const hw11 = await getVmHardwareAndOptions(adapter.transport, host, vmFallbackSpec);
  assert.equal(hw11.nics[0]?.type, "E1000E");
  assert.equal(hw11.nics[0]?.network_id, "dvportgroup-42");
  assert.equal(hw11.nics[0]?.connected, false);
  assert.ok(vc.calls.includes("GET /api/vcenter/vm/vm-11/hardware/ethernet"));
  assert.ok(vc.calls.includes("GET /api/vcenter/vm/vm-11/hardware/disk"));
  assert.ok(vc.calls.includes("GET /api/vcenter/vm/vm-11/hardware/boot"));
  assert.ok(vc.calls.includes("GET /api/vcenter/vm/vm-11/hardware/boot/device"));
  assert.ok(hw11.controllers.some((c) => c.category === "nvme" && c.controller_id === "31000"));
  assert.equal(hw11.boot.firmware, "efi");
  assert.equal(hw11.boot.secure_boot, true);
  assert.equal(hw11.tools.upgrade_policy, "upgradeAtPowerCycle");
  assert.equal(hw11.tools.sync_time_with_host, true);

  assert.equal(vc.openRestSessions(), 0, "all REST sessions logged out");
  assert.equal(vc.openSoapSessions(), 0, "all SOAP sessions logged out");
});

test("driver getVmHardwareAndOptions offline gate: zero network calls when OPENSPHERE_ENABLE_LIVE_DRIVERS is unset", async () => {
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  const prevFetch = globalThis.fetch;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  let networkCalls = 0;
  globalThis.fetch = (async () => {
    networkCalls += 1;
    throw new Error("Unexpected network call while live drivers are disabled");
  }) as typeof fetch;

  try {
    const offlineTransport = new VcenterTransport();
    const host: HypervisorHost = {
      id: "host-vc-offline",
      name: "vc-offline",
      address: "10.99.99.99",
      driver: "esxi-bridge",
    };
    const hwWithMac = await getVmHardwareAndOptions(offlineTransport, host, {
      id: "vm-off-1",
      external_id: "vm-55",
      name: "offline-web",
      guest_os: "Ubuntu 24.04",
      vcpus: 2,
      memory_mb: 4096,
      disk_gb: 50,
      mac_address: "00:50:56:11:22:33",
    });
    assert.equal(networkCalls, 0, "made zero network calls");
    assert.equal(hwWithMac.vm_external_id, "vm-55");
    assert.equal(hwWithMac.nics.length, 1);
    assert.equal(hwWithMac.nics[0]?.mac_address, "00:50:56:11:22:33");
    assert.equal(hwWithMac.controllers.length, 1);
    assert.equal(hwWithMac.controllers[0]?.category, "scsi");
    assert.equal(hwWithMac.disks.length, 1);
    assert.equal(hwWithMac.disks[0]?.capacity_gb, 50);
    assert.equal(hwWithMac.boot.firmware, "bios");
    assert.equal(hwWithMac.tools.tools_status, "toolsNotRunning");

    const hwNoMac = await getVmHardwareAndOptions(offlineTransport, host, {
      id: "vm-off-2",
      external_id: "vm-56",
      name: "offline-headless",
      guest_os: "Ubuntu 24.04",
      vcpus: 2,
      memory_mb: 4096,
      disk_gb: 30,
    });
    assert.equal(networkCalls, 0);
    assert.equal(hwNoMac.nics.length, 0);
    assert.equal(hwNoMac.disks[0]?.capacity_gb, 30);
  } finally {
    globalThis.fetch = prevFetch;
    if (prevLive !== undefined) process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
  }
});

test("REST VM hardware & options on esxi-bridge: NICs (std vs DVS, switch, connect/disconnect, delete), controllers, disk grow & shrink refusal, EFI Secure Boot & Tools", async () => {
  const vc = createFakeVcenterHardwareServer();
  const { app, base, admin } = await setupAppWithFakeVcenter(vc);
  const authHeaders = { Authorization: `Bearer ${admin}`, "Content-Type": "application/json" };

  try {
    const initialRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware`, { headers: authHeaders });
    assert.equal(initialRes.status, 200);
    const initialHw = (await initialRes.json()) as {
      nics: Array<{ nic_id: string; network_id: string; connected: boolean }>;
      disks: Array<{ disk_id: string; capacity_gb: number }>;
    };
    assert.equal(initialHw.nics.length, 1);
    assert.equal(initialHw.disks.length, 2);

    const addStdRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/nics`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ network_external_id: "network-15", type: "VMXNET3", start_connected: true }),
    });
    assert.equal(addStdRes.status, 201);
    const addStdBody = (await addStdRes.json()) as { nic_id: string };
    assert.ok(addStdBody.nic_id);
    const stdPayload = vc.restPayloads.at(-1)?.body as { spec?: unknown; backing: { type: string; network: string } };
    assert.equal(stdPayload.spec, undefined, "unwrapped vCenter 8 JSON body");
    assert.deepEqual(stdPayload.backing, { type: "STANDARD_PORTGROUP", network: "network-15" });

    const addDvsRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/nics`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ network_external_id: "dvportgroup-42", type: "E1000E", start_connected: false }),
    });
    assert.equal(addDvsRes.status, 201);
    const addDvsBody = (await addDvsRes.json()) as { nic_id: string };
    const dvsPayload = vc.restPayloads.at(-1)?.body as { spec?: unknown; backing: { type: string; network: string } };
    assert.equal(dvsPayload.spec, undefined, "unwrapped vCenter 8 JSON body");
    assert.deepEqual(dvsPayload.backing, { type: "DISTRIBUTED_PORTGROUP", network: "dvportgroup-42" });

    const switchNicRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/nics/4000`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ network_external_id: "dvportgroup-42", connected: false, start_connected: false }),
    });
    assert.equal(switchNicRes.status, 200);
    assert.ok(vc.calls.includes("PATCH /api/vcenter/vm/vm-10/hardware/ethernet/4000"));
    assert.ok(vc.calls.includes("POST /api/vcenter/vm/vm-10/hardware/ethernet/4000?action=disconnect"));
    assert.equal(vc.vms.get("vm-10")?.nics["4000"]?.state, "NOT_CONNECTED");
    const dbVmAfterNetSwitch = app.db.sqlite
      .prepare("SELECT network_id FROM vms WHERE id = 'vm-vc-10'")
      .get() as { network_id: string };
    assert.equal(dbVmAfterNetSwitch.network_id, "net-vc-dvs");

    const reconnectRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/nics/4000`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ connected: true }),
    });
    assert.equal(reconnectRes.status, 200);
    assert.ok(vc.calls.includes("POST /api/vcenter/vm/vm-10/hardware/ethernet/4000?action=connect"));
    assert.equal(vc.vms.get("vm-10")?.nics["4000"]?.state, "CONNECTED");

    const delNicRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/nics/${addDvsBody.nic_id}`, {
      method: "DELETE",
      headers: authHeaders,
    });
    assert.equal(delNicRes.status, 200);
    assert.equal(vc.vms.get("vm-10")?.nics[addDvsBody.nic_id], undefined);

    const addScsiRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/controllers`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ category: "scsi", type: "PVSCSI", bus: 1, sharing: "VIRTUAL" }),
    });
    assert.equal(addScsiRes.status, 201);
    const addScsiBody = (await addScsiRes.json()) as { controller_id: string };
    assert.equal(vc.vms.get("vm-10")?.scsi_adapters[addScsiBody.controller_id]?.sharing, "VIRTUAL");

    const addNvmeRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/controllers`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ category: "nvme", bus: 0 }),
    });
    assert.equal(addNvmeRes.status, 201);
    const addNvmeBody = (await addNvmeRes.json()) as { controller_id: string };
    assert.ok(vc.vms.get("vm-10")?.nvme_adapters[addNvmeBody.controller_id]);

    const delCtrlRes = await fetch(
      `${base}/api/v1/vms/vm-vc-10/hardware/controllers/nvme/${addNvmeBody.controller_id}`,
      { method: "DELETE", headers: authHeaders },
    );
    assert.equal(delCtrlRes.status, 200);
    assert.equal(vc.vms.get("vm-10")?.nvme_adapters[addNvmeBody.controller_id], undefined);

    const growDiskRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/disks/2000`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ capacity_gb: 80 }),
    });
    assert.equal(growDiskRes.status, 200);
    assert.equal(vc.vms.get("vm-10")?.disks["2000"]?.capacity, 80 * 1024 ** 3);
    assert.match(vc.soapReconfigBodies.at(-1) ?? "", /<vim25:device xmlns="urn:vim25" xsi:type="vim25:VirtualDisk">/);
    const dbVmAfterGrow = app.db.sqlite
      .prepare("SELECT disk_gb FROM vms WHERE id = 'vm-vc-10'")
      .get() as { disk_gb: number };
    assert.equal(dbVmAfterGrow.disk_gb, 100);

    const shrinkDiskRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/disks/2000`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ capacity_gb: 50 }),
    });
    assert.equal(shrinkDiskRes.status, 400);
    const shrinkProblem = (await shrinkDiskRes.json()) as { detail: string };
    assert.match(shrinkProblem.detail, /Cannot shrink virtual disk 2000/i);
    assert.equal(vc.vms.get("vm-10")?.disks["2000"]?.capacity, 80 * 1024 ** 3);

    const delDiskRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/disks/2001`, {
      method: "DELETE",
      headers: authHeaders,
    });
    assert.equal(delDiskRes.status, 200);
    assert.equal(vc.vms.get("vm-10")?.disks["2001"], undefined);

    const badSecBootRes = await fetch(`${base}/api/v1/vms/vm-vc-10/options`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ boot: { firmware: "bios", secure_boot: true } }),
    });
    assert.equal(badSecBootRes.status, 400);

    const optsRes = await fetch(`${base}/api/v1/vms/vm-vc-10/options`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({
        boot: {
          firmware: "efi",
          secure_boot: true,
          delay_ms: 2500,
          enter_setup_mode: true,
          boot_order: ["CDROM", "DISK", "ETHERNET"],
        },
        tools: {
          upgrade_policy: "upgradeAtPowerCycle",
          sync_time_with_host: true,
        },
      }),
    });
    assert.equal(optsRes.status, 200);

    const updatedHwRes = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware`, { headers: authHeaders });
    const updatedHw = (await updatedHwRes.json()) as {
      boot: { firmware: string; secure_boot: boolean; delay_ms: number; enter_setup_mode: boolean; boot_order: string[] };
      tools: { upgrade_policy: string; sync_time_with_host: boolean };
    };
    assert.equal(updatedHw.boot.firmware, "efi");
    assert.equal(updatedHw.boot.secure_boot, true);
    assert.equal(updatedHw.boot.delay_ms, 2500);
    assert.equal(updatedHw.boot.enter_setup_mode, true);
    assert.deepEqual(updatedHw.boot.boot_order, ["CDROM", "DISK", "ETHERNET"]);
    assert.equal(updatedHw.tools.upgrade_policy, "upgradeAtPowerCycle");
    assert.equal(updatedHw.tools.sync_time_with_host, true);

    const dbVmOpts = app.db.sqlite
      .prepare("SELECT boot_firmware, secure_boot FROM vms WHERE id = 'vm-vc-10'")
      .get() as { boot_firmware: string; secure_boot: number };
    assert.equal(dbVmOpts.boot_firmware, "efi");
    assert.equal(dbVmOpts.secure_boot, 1);

    assert.equal(vc.openRestSessions(), 0);
    assert.equal(vc.openSoapSessions(), 0);
  } finally {
    await app.close();
  }
});

test("Simulator VM hardware synthesis & persistence: NICs, controllers, disk grow/shrink, and EFI Secure Boot", async () => {
  const vc = createFakeVcenterHardwareServer();
  const { app, base, admin } = await setupAppWithFakeVcenter(vc);
  const authHeaders = { Authorization: `Bearer ${admin}`, "Content-Type": "application/json" };

  try {
    const hwRes = await fetch(`${base}/api/v1/vms/vm-101/hardware`, { headers: authHeaders });
    assert.equal(hwRes.status, 200);
    const hw = (await hwRes.json()) as {
      nics: Array<{ nic_id: string }>;
      controllers: Array<{ controller_id: string; type: string }>;
      disks: Array<{ disk_id: string; capacity_gb: number }>;
    };
    assert.equal(hw.nics.length, 1);
    assert.equal(hw.controllers[0]?.type, "PVSCSI");
    const initialDiskGb = hw.disks[0]!.capacity_gb;

    const shrinkSim = await fetch(`${base}/api/v1/vms/vm-101/hardware/disks/2000`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ capacity_gb: Math.max(1, initialDiskGb - 5) }),
    });
    assert.equal(shrinkSim.status, 400);

    const growSim = await fetch(`${base}/api/v1/vms/vm-101/hardware/disks/2000`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ capacity_gb: initialDiskGb + 25 }),
    });
    assert.equal(growSim.status, 200);

    const optSim = await fetch(`${base}/api/v1/vms/vm-101/options`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ boot: { firmware: "efi", secure_boot: true } }),
    });
    assert.equal(optSim.status, 200);

    const simRow = app.db.sqlite
      .prepare("SELECT disk_gb, boot_firmware, secure_boot FROM vms WHERE id = 'vm-101'")
      .get() as { disk_gb: number; boot_firmware: string; secure_boot: number };
    assert.equal(simRow.disk_gb, initialDiskGb + 25);
    assert.equal(simRow.boot_firmware, "efi");
    assert.equal(simRow.secure_boot, 1);
  } finally {
    await app.close();
  }
});

test("Protected VM refusal, managed_by guard, RBAC, and MCP dry_run + execution", async () => {
  const prevProtected = process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_PROTECTED_VMS = "vcenter-appliance";
  try {
    const vc = createFakeVcenterHardwareServer();
    const { app, base, admin, auditor } = await setupAppWithFakeVcenter(vc);

    const callMcp = async (token: string, name: string, args: Record<string, unknown>) => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      return (await res.json()) as {
        error?: { code: number; message: string };
        result?: { isError?: boolean; content: Array<{ text: string }>; structuredContent?: Record<string, unknown> };
      };
    };

    try {
    const callsBeforeProtected = vc.calls.length;
    const protRest = await fetch(`${base}/api/v1/vms/vm-vc-72/hardware/nics`, {
      method: "POST",
      headers: { Authorization: `Bearer ${admin}`, "Content-Type": "application/json" },
      body: JSON.stringify({ network_external_id: "network-15" }),
    });
    assert.equal(protRest.status, 403);
    const protBody = (await protRest.json()) as { detail: string };
    assert.match(protBody.detail, /^ERR_PROTECTED_VM:/);
    assert.equal(vc.calls.length, callsBeforeProtected, "protected VM refused before touching vCenter");

    const protPlan = await callMcp(admin, "opensphere_manage_vm_disk", {
      vm_id: "vm-vc-72",
      action: "remove",
      disk_id: "2000",
      dry_run: true,
    });
    assert.equal(protPlan.result?.structuredContent?.valid, false);
    const protErrors = protPlan.result?.structuredContent?.errors as string[];
    assert.ok(protErrors.some((e) => e.startsWith("ERR_PROTECTED_VM:")));

    app.db.sqlite.prepare("UPDATE vms SET managed_by = 'terraform:prod' WHERE id = 'vm-vc-10'").run();
    const managedDiskRemove = await fetch(`${base}/api/v1/vms/vm-vc-10/hardware/disks/2000`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${admin}` },
    });
    assert.equal(managedDiskRemove.status, 403);
    app.db.sqlite.prepare("UPDATE vms SET managed_by = NULL WHERE id = 'vm-vc-10'").run();

    const auditorRead = await callMcp(auditor, "opensphere_get_vm_hardware", { vm_id: "vm-vc-10" });
    assert.equal(auditorRead.result?.isError ?? false, false);
    assert.equal(auditorRead.result?.structuredContent?.vm_external_id, "vm-10");

    const auditorMutate = await callMcp(auditor, "opensphere_manage_vm_nic", {
      vm_id: "vm-vc-10",
      action: "add",
      network_external_id: "network-15",
      dry_run: true,
    });
    assert.equal(auditorMutate.error?.code, -32003);

    const callsBeforeDryRuns = vc.calls.length;
    const nicPlan = await callMcp(admin, "opensphere_manage_vm_nic", {
      vm_id: "vm-vc-10",
      action: "add",
      network_external_id: "dvportgroup-42",
      type: "VMXNET3",
      dry_run: true,
    });
    assert.equal(nicPlan.result?.structuredContent?.valid, true);
    assert.equal((nicPlan.result?.structuredContent?.plan as Record<string, unknown>).backing_type, "DISTRIBUTED_PORTGROUP");

    const ctrlPlan = await callMcp(admin, "opensphere_manage_vm_controller", {
      vm_id: "vm-vc-10",
      action: "add",
      category: "scsi",
      type: "PVSCSI",
      dry_run: true,
    });
    assert.equal(ctrlPlan.result?.structuredContent?.valid, true);

    const diskPlan = await callMcp(admin, "opensphere_manage_vm_disk", {
      vm_id: "vm-vc-10",
      action: "resize",
      disk_id: "2000",
      capacity_gb: 64,
      dry_run: true,
    });
    assert.equal(diskPlan.result?.structuredContent?.valid, true);

    const optsPlan = await callMcp(admin, "opensphere_configure_vm_options", {
      vm_id: "vm-vc-10",
      boot: { firmware: "efi", secure_boot: true, boot_order: ["DISK", "CDROM"] },
      tools: { upgrade_policy: "upgradeAtPowerCycle", sync_time_with_host: true },
      dry_run: true,
    });
    assert.equal(optsPlan.result?.structuredContent?.valid, true);
    assert.equal(vc.calls.length, callsBeforeDryRuns, "dry_run plans never contact vCenter");

    const liveMcpNic = await callMcp(admin, "opensphere_manage_vm_nic", {
      vm_id: "vm-vc-10",
      action: "add",
      network_external_id: "dvportgroup-42",
      type: "VMXNET3",
    });
    assert.equal(liveMcpNic.result?.isError ?? false, false);
    assert.ok(liveMcpNic.result?.structuredContent?.nic_id);
    } finally {
      await app.close();
    }
  } finally {
    if (prevProtected === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = prevProtected;
  }
});
