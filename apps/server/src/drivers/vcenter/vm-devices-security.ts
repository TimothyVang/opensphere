import { resolveTargetEsxiHostRef } from "./host-system.js";
import { assertVcenterSafeId, VcenterTransport, xmlAllBlocks, xmlAttr, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { DriverExecutionResult, HypervisorHost, HypervisorVmSpec, VcenterSoapSession } from "./types.js";

export type SpecializedDeviceKind = "vtpm" | "serial" | "watchdog" | "usb_xhci" | "usb_controller" | "usb_device" | "pci" | "vgpu";
export interface SpecializedDeviceOperation {
  action: "add" | "remove";
  kind: SpecializedDeviceKind;
  device_key?: string;
  bdf?: string;
  profile?: string;
}
export interface VmDevicesAndSecurity {
  devices: Array<{ kind: string; key: string; label: string; backing: string }>;
  extra_config: Record<string, string>;
  encrypted: boolean;
  enable_logging: boolean | null;
  storage_policy: unknown;
}
export interface VmSecurityAndPolicyUpdate {
  extra_config?: Record<string, string>;
  storage_policy_id?: string;
}
export interface RegisterVmxSpec {
  vmx_datastore_path: string;
  name?: string;
  as_template?: boolean;
  esxi_host_ref?: string;
}
export interface HostPassthroughDevice {
  id: string;
  vendor_name: string;
  device_name: string;
  vendor_id: number | null;
  device_id: number | null;
  passthrough_active: boolean;
  passthrough_enabled: boolean;
  vgpu_profiles: string[];
}

const deviceTypes: Record<SpecializedDeviceKind, string> = {
  vtpm: "VirtualTPM", serial: "VirtualSerialPort", watchdog: "VirtualWDT",
  usb_xhci: "VirtualUSBXHCIController", usb_controller: "VirtualUSBController", usb_device: "VirtualUSB", pci: "VirtualPCIPassthrough", vgpu: "VirtualPCIPassthrough",
};

function text(xml: string, tag: string): string {
  return xmlUnescape(xmlTag(xml, tag) ?? "").trim();
}
function kindOf(block: string): SpecializedDeviceKind | "usb_controller" | null {
  const type = (xmlAttr(block, "VirtualDevice", "xsi:type") ?? xmlAttr(block, "device", "xsi:type") ?? "").split(":").pop();
  switch (type) {
    case "VirtualTPM": return "vtpm";
    case "VirtualSerialPort": return "serial";
    case "VirtualWDT": case "VirtualWatchdog": return "watchdog";
    case "VirtualUSBXHCIController": return "usb_xhci";
    case "VirtualUSBController": return "usb_controller";
    case "VirtualUSB": return "usb_device";
    case "VirtualPCIPassthrough": return /VmiopBackingInfo|vgpu/i.test(block) ? "vgpu" : "pci";
    default: return null;
  }
}
function deviceBlocks(xml: string): string[] {
  const blocks = xmlAllBlocks(xml, "VirtualDevice");
  return blocks.length ? blocks : xmlAllBlocks(xml, "device");
}
function unwrap(value: unknown): unknown {
  return value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === 1 && "value" in value ? value.value : value;
}
async function waitForTask(soap: VcenterSoapSession, response: string, operation: string): Promise<string> {
  const task = text(response, "returnval");
  if (!task) throw new Error(`vCenter ${operation} returned no task reference`);
  const result = await soap.waitTask(assertVcenterSafeId(task, "task reference"), 120_000);
  return result.resultXml;
}
function validateUpdate(update: VmSecurityAndPolicyUpdate): void {
  if (!update || typeof update !== "object" || Array.isArray(update)) throw new Error("Invalid security update");
  if (update.storage_policy_id !== undefined) assertVcenterSafeId(update.storage_policy_id, "storage policy id");
  if (update.extra_config !== undefined) {
    if (!update.extra_config || typeof update.extra_config !== "object" || Array.isArray(update.extra_config)) throw new Error("Invalid extraConfig");
    for (const [key, value] of Object.entries(update.extra_config)) {
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(key) || typeof value !== "string" || value.length > 4096 || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`Invalid extraConfig entry: ${key}`);
      if (/^isolation\.tools\..*disable$/i.test(key) && /^(false|0)$/i.test(value.trim())) throw new Error(`Cannot disable isolation protection: ${key}`);
    }
  }
  if (update.storage_policy_id === undefined && update.extra_config === undefined) throw new Error("No security or policy changes supplied");
}

export async function getVmDevicesAndSecurity(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<VmDevicesAndSecurity> {
  const ref = transport.vmRef(vm);
  if (!transport.canExecuteLiveHttp()) return { devices: [], extra_config: {}, encrypted: false, enable_logging: null, storage_policy: null };
  const [props, policy] = await Promise.all([
    transport.withSoap(host, async soap => (await soap.retrieveProps("VirtualMachine", [ref], ["config.hardware.device", "config.extraConfig", "config.keyId", "config.flags.enableLogging"]))[0]),
    transport.withRestOr<unknown>(host, async call => {
      const path = `/api/vcenter/vm/${encodeURIComponent(ref)}/storage/policy`;
      const response = await call("GET", path);
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`vCenter GET ${path}: ${await VcenterTransport.errorText(response)}`);
      const body = (await response.text()).trim();
      return body ? JSON.parse(body) as unknown : null;
    }, () => null),
  ]);
  if (!props) throw new Error(`VM ${ref} not found`);
  const devices = deviceBlocks(props.props.get("config.hardware.device") ?? "").flatMap(block => {
    const kind = kindOf(block);
    if (!kind) return [];
    return [{ kind, key: text(block, "key"), label: text(block, "label"), backing: text(block, "deviceName") || text(block, "vgpu") || text(block, "id") }];
  });
  const extra_config: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const block of xmlAllBlocks(props.props.get("config.extraConfig") ?? "", "OptionValue")) {
    const key = text(block, "key");
    if (key) extra_config[key] = /password|passwd|secret|token|key|passphrase|credential|auth|private|nvram|userdata|vendordata|ovfenv|^guestinfo\./i.test(key) ? "[REDACTED]" : xmlUnescape(xmlTag(block, "value") ?? "");
  }
  return { devices, extra_config, encrypted: props.props.has("config.keyId") && !!(props.props.get("config.keyId") ?? "").trim(), enable_logging: props.bool("config.flags.enableLogging"), storage_policy: unwrap(policy) };
}

export async function manageVmSpecializedDevice(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec, spec: SpecializedDeviceOperation): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  if (!spec || (spec.action !== "add" && spec.action !== "remove") || !Object.hasOwn(deviceTypes, spec.kind)) throw new Error("Invalid specialized device operation");
  if (spec.action === "add" && spec.kind === "usb_controller") throw new Error("USB controllers can only be removed");
  if (spec.action === "remove" && (!spec.device_key || !/^(0|[1-9]\d{0,9})$/.test(spec.device_key))) throw new Error("A numeric device key is required for removal");
  if (spec.action === "add" && spec.kind === "pci" && (!spec.bdf || !/^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$/.test(spec.bdf))) throw new Error("A PCI BDF is required");
  if (spec.action === "add" && spec.kind === "usb_device" && !spec.bdf) throw new Error("A host USB device name is required in bdf");
  if (spec.bdf && (spec.bdf.length > 255 || /[\x00-\x1f\x7f]/.test(spec.bdf))) throw new Error("Invalid device identifier");
  if (spec.action === "add" && spec.kind === "vgpu" && (!spec.profile || !/^[A-Za-z0-9_.-]{1,128}$/.test(spec.profile))) throw new Error("A valid vGPU profile is required");
  const commands = [{ cmd: "SOAP ReconfigVM_Task", args: [`${transport.baseUrl(host)}/sdk`, ref, spec.action, spec.kind] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun("manageVmSpecializedDevice", commands, "vCenter specialized device change prepared");
  await transport.withSoap(host, async soap => {
    let device: string;
    if (spec.action === "remove") {
      const props = await soap.retrieveProps("VirtualMachine", [ref], ["config.hardware.device"]);
      const block = deviceBlocks(props[0]?.props.get("config.hardware.device") ?? "").find(item => text(item, "key") === spec.device_key && kindOf(item) === spec.kind);
      if (!block) throw new Error(`Device ${spec.device_key} of type ${spec.kind} not found`);
      const actualType = (xmlAttr(block, "VirtualDevice", "xsi:type") ?? xmlAttr(block, "device", "xsi:type") ?? deviceTypes[spec.kind]).split(":").pop()!;
      const tag = xmlAllBlocks(block, "VirtualDevice").length ? "VirtualDevice" : "device";
      device = `<vim25:device xmlns="urn:vim25" xsi:type="vim25:${actualType}">${xmlTag(block, tag) ?? `<key>${xmlEscape(spec.device_key!)}</key>`}</vim25:device>`;
    } else {
      let backing = "";
      if (spec.kind === "serial") {
        const vmProps = await soap.retrieveProps("VirtualMachine", [ref], ["config.files.vmPathName"]);
        const vmxPath = vmProps[0]?.text("config.files.vmPathName")?.trim() ?? "";
        const logPath = vmxPath.includes("/") ? `${vmxPath.slice(0, vmxPath.lastIndexOf("/"))}/serial.log` : "[datastore1] serial.log";
        backing = `<vim25:backing xsi:type="vim25:VirtualSerialPortFileBackingInfo"><vim25:fileName>${xmlEscape(logPath)}</vim25:fileName></vim25:backing><vim25:yieldOnPoll>false</vim25:yieldOnPoll>`;
      }
      if (spec.kind === "usb_device") {
        const props = await soap.retrieveProps("VirtualMachine", [ref], ["config.hardware.device"]);
        const controller = deviceBlocks(props[0]?.props.get("config.hardware.device") ?? "").find(item => kindOf(item) === "usb_xhci");
        const key = controller ? text(controller, "key") : "";
        if (!/^\d+$/.test(key)) throw new Error("An xHCI controller is required for a USB device");
        backing = `<vim25:backing xsi:type="vim25:VirtualUSBUSBBackingInfo"><vim25:deviceName>${xmlEscape(spec.bdf!)}</vim25:deviceName><vim25:useAutoDetect>false</vim25:useAutoDetect></vim25:backing><vim25:controllerKey>${key}</vim25:controllerKey>`;
      }
      if (spec.kind === "pci") {
        const vmProps = await soap.retrieveProps("VirtualMachine", [ref], ["runtime.host"]);
        const hostId = vmProps[0]?.text("runtime.host")?.trim();
        if (!hostId) throw new Error("VM has no runtime host for PCI passthrough");
        const hostProps = await soap.retrieveProps("HostSystem", [assertVcenterSafeId(hostId, "host reference")], ["hardware.pciDevice", "hardware.systemInfo.uuid"]);
        const pci = xmlAllBlocks(hostProps[0]?.props.get("hardware.pciDevice") ?? "", "HostPciDevice").find(item => text(item, "id").toLowerCase() === spec.bdf!.toLowerCase());
        const uuid = hostProps[0]?.text("hardware.systemInfo.uuid")?.trim();
        if (!pci || !uuid || !text(pci, "vendorId") || !text(pci, "deviceId")) throw new Error("PCI device or host identity not found");
        backing = `<vim25:backing xsi:type="vim25:VirtualPCIPassthroughDeviceBackingInfo"><vim25:id>${xmlEscape(spec.bdf!)}</vim25:id><vim25:deviceId>${xmlEscape(text(pci, "deviceId"))}</vim25:deviceId><vim25:vendorId>${xmlEscape(text(pci, "vendorId"))}</vim25:vendorId><vim25:systemId>${xmlEscape(uuid)}</vim25:systemId></vim25:backing>`;
      }
      if (spec.kind === "vgpu") backing = `<vim25:backing xsi:type="vim25:VirtualPCIPassthroughVmiopBackingInfo"><vim25:vgpu>${xmlEscape(spec.profile!)}</vim25:vgpu></vim25:backing>`;
      if (spec.kind === "usb_xhci") backing = "<vim25:busNumber>0</vim25:busNumber>";
      if (spec.kind === "watchdog") backing = "<vim25:runOnBoot>true</vim25:runOnBoot><vim25:running>false</vim25:running>";
      device = `<vim25:device xsi:type="vim25:${deviceTypes[spec.kind]}"><vim25:key>-100</vim25:key>${backing}</vim25:device>`;
    }
    const response = await soap.call(`<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:spec xmlns="urn:vim25"><vim25:deviceChange><vim25:operation>${spec.action}</vim25:operation>${device}</vim25:deviceChange></vim25:spec></vim25:ReconfigVM_Task>`);
    await waitForTask(soap, response, "ReconfigVM_Task");
  });
  return transport.okResult("manageVmSpecializedDevice", commands, `vCenter ${spec.action} ${spec.kind} completed`);
}

export async function listHostPassthroughDevices(transport: VcenterTransport, host: HypervisorHost): Promise<HostPassthroughDevice[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  return transport.withSoap(host, async soap => {
    const ref = await resolveTargetEsxiHostRef(soap, transport, host);
    const props = (await soap.retrieveProps("HostSystem", [ref], ["hardware.pciDevice", "config.pciPassthruInfo", "config.graphicsInfo"]))[0];
    if (!props) throw new Error(`Host ${ref} not found`);
    const info = xmlAllBlocks(props.props.get("config.pciPassthruInfo") ?? "", "HostPciPassthruInfo");
    const graphics = xmlAllBlocks(props.props.get("config.graphicsInfo") ?? "", "HostGraphicsInfo");
    return xmlAllBlocks(props.props.get("hardware.pciDevice") ?? "", "HostPciDevice").map(block => {
      const id = text(block, "id");
      const state = info.find(item => text(item, "id") === id) ?? "";
      const number = (tag: string): number | null => { const value = text(block, tag); return value && Number.isFinite(Number(value)) ? Number(value) : null; };
      const gpu = graphics.filter(item => text(item, "pciId") === id || text(item, "id") === id);
      const vgpu_profiles = gpu.flatMap(item => xmlAllBlocks(item, "sharedPassthruGpuTypes").map(entry => xmlUnescape(entry.replace(/<[^>]+>/g, "")).trim()).filter(Boolean));
      return { id, vendor_name: text(block, "vendorName"), device_name: text(block, "deviceName"), vendor_id: number("vendorId"), device_id: number("deviceId"), passthrough_active: text(state, "passthruActive") === "true", passthrough_enabled: text(state, "passthruEnabled") === "true", vgpu_profiles };
    });
  });
}

export async function listVcenterStoragePolicies(transport: VcenterTransport, host: HypervisorHost): Promise<unknown[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  const result = unwrap(await transport.withRestOr<unknown>(host, call => transport.restJson<unknown>(call, "GET", "/api/vcenter/storage/policies"), () => []));
  if (!Array.isArray(result)) throw new Error("Invalid vCenter storage policy response");
  return result;
}

export async function configureVmSecurityAndPolicy(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec, update: VmSecurityAndPolicyUpdate): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  validateUpdate(update);
  const entries = Object.entries(update.extra_config ?? {}).filter(([, value]) => value !== "[REDACTED]");
  const base = transport.baseUrl(host);
  const commands: DriverExecutionResult["commands"] = [];
  if (update.storage_policy_id !== undefined) commands.push({ cmd: "HTTPS PATCH", args: [`${base}/api/vcenter/vm/${encodeURIComponent(ref)}/storage/policy`] });
  if (entries.length) commands.push({ cmd: "SOAP ReconfigVM_Task", args: [`${base}/sdk`, ref, "extraConfig"] });
  if (!transport.canExecuteLiveHttp()) return transport.dryRun("configureVmSecurityAndPolicy", commands, "vCenter security and policy update prepared");
  const path = `/api/vcenter/vm/${encodeURIComponent(ref)}/storage/policy`;
  let previousPolicy: string | undefined;
  if (update.storage_policy_id !== undefined) {
    await transport.withRest(host, async call => {
      if (entries.length) {
        const response = await call("GET", path);
        if (!response.ok && response.status !== 404) throw new Error(`vCenter GET ${path}: ${await VcenterTransport.errorText(response)}`);
        const body = response.ok ? (await response.text()).trim() : "";
        const raw = unwrap(body ? JSON.parse(body) as unknown : null);
        if (raw && typeof raw === "object" && "vm_home" in raw) {
          const home = (raw as Record<string, unknown>).vm_home;
          if (typeof home === "string") previousPolicy = home;
          else if (home && typeof home === "object" && typeof (home as Record<string, unknown>).policy === "string") previousPolicy = (home as Record<string, string>).policy;
        }
      }
      await transport.restJson<unknown>(call, "PATCH", path, { policy: update.storage_policy_id });
    });
  }
  const reconfigure = async (values: Array<[string, string]>) => {
    const options = values.map(([key, value]) => `<vim25:extraConfig><vim25:key>${xmlEscape(key)}</vim25:key><vim25:value xsi:type="xsd:string">${xmlEscape(value)}</vim25:value></vim25:extraConfig>`).join("");
    await transport.withSoap(host, async soap => {
      const response = await soap.call(`<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:spec xmlns="urn:vim25">${options}</vim25:spec></vim25:ReconfigVM_Task>`);
      await waitForTask(soap, response, "ReconfigVM_Task");
    });
  };
  try {
    if (entries.length) await reconfigure(entries);
  } catch (error) {
    if (previousPolicy !== undefined) {
      try { await transport.withRest(host, call => transport.restJson<unknown>(call, "PATCH", path, { policy: previousPolicy })); }
      catch (rollbackError) { throw new AggregateError([error, rollbackError], "VM reconfiguration failed and storage policy rollback failed"); }
    }
    throw error;
  }
  return transport.okResult("configureVmSecurityAndPolicy", commands, "vCenter security and policy update completed");
}

export async function unregisterVmKeepDisks(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
  const ref = transport.vmRef(vm);
  const commands = [{ cmd: "SOAP UnregisterVM", args: [`${transport.baseUrl(host)}/sdk`, ref] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun("unregisterVmKeepDisks", commands, "vCenter inventory-only unregister prepared");
  await transport.withSoap(host, async soap => {
    const props = await soap.retrieveProps("VirtualMachine", [ref], ["runtime.powerState"]);
    if (props[0]?.text("runtime.powerState")?.trim() !== "poweredOff") throw new Error("VM must be powered off before unregistering");
    await soap.call(`<vim25:UnregisterVM><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this></vim25:UnregisterVM>`);
  });
  return transport.okResult("unregisterVmKeepDisks", commands, `Unregistered ${ref}; datastore files retained`);
}

export async function registerVmxOnHost(transport: VcenterTransport, host: HypervisorHost, spec: RegisterVmxSpec): Promise<DriverExecutionResult> {
  if (!spec || typeof spec.vmx_datastore_path !== "string" || !/^\[[^\]\r\n]+\] [^\r\n]+\.(?:vmx|vmtx)$/i.test(spec.vmx_datastore_path) || spec.vmx_datastore_path.includes("..") || /[\x00-\x1f\x7f\\]/.test(spec.vmx_datastore_path)) throw new Error("Invalid datastore VMX/VMTX path");
  if (spec.name !== undefined && (typeof spec.name !== "string" || !spec.name.trim() || spec.name.length > 255 || /[\x00-\x1f\x7f]/.test(spec.name))) throw new Error("Invalid VM name");
  if (spec.as_template !== undefined && typeof spec.as_template !== "boolean") throw new Error("Invalid template flag");
  const commands = [{ cmd: "SOAP RegisterVM_Task", args: [`${transport.baseUrl(host)}/sdk`, spec.vmx_datastore_path] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun("registerVmxOnHost", commands, "vCenter registration prepared");
  const { folder, hostRef } = await transport.withRestOr(host, async call => {
    const [foldersRaw, hostsRaw] = await Promise.all([
      transport.restJson<unknown>(call, "GET", "/api/vcenter/folder?type=VIRTUAL_MACHINE"),
      transport.restJson<unknown>(call, "GET", "/api/vcenter/host"),
    ]);
    const rows = (raw: unknown): Record<string, unknown>[] => {
      const value = unwrap(raw);
      if (!Array.isArray(value)) throw new Error("Invalid vCenter placement response");
      return value.filter((item): item is Record<string, unknown> => item !== null && typeof item === "object" && !Array.isArray(item));
    };
    const folders = rows(foldersRaw);
    const folder = (folders.find(item => item.name === "vm") ?? folders[0])?.folder;
    const candidates = rows(hostsRaw);
    const address = host.address.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "").toLowerCase();
    const names = new Set([host.name.trim().toLowerCase(), address]);
    const matches = candidates.filter(item => typeof item.name === "string" && names.has(item.name.toLowerCase()));
    if (!spec.esxi_host_ref && (matches.length > 1 || (matches.length === 0 && candidates.length > 1))) throw new Error("Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly");
    const selected = spec.esxi_host_ref
      ? candidates.find(item => item.host === spec.esxi_host_ref)
      : matches[0] ?? (candidates.length === 1 ? candidates[0] : undefined);
    const hostRef = selected?.host;
    if (typeof folder !== "string" || typeof hostRef !== "string") throw new Error("vCenter registration placement is incomplete");
    return { folder: assertVcenterSafeId(folder, "folder reference"), hostRef: assertVcenterSafeId(hostRef, "host reference") };
  }, () => ({ folder: "ha-folder-vm", hostRef: "ha-host" }));
  const result = await transport.withSoap(host, async soap => {
    let pool = "";
    if (!spec.as_template) {
      const hostProps = await soap.retrieveProps("HostSystem", [hostRef], ["parent"]);
      const parent = hostProps[0]?.text("parent")?.trim();
      if (!parent) throw new Error("ESXi host has no compute resource");
      const parentRef = assertVcenterSafeId(parent, "compute resource reference");
      const parentType = parentRef.startsWith("domain-c") ? "ClusterComputeResource" : "ComputeResource";
      const computeProps = await soap.retrieveProps(parentType, [parentRef], ["resourcePool"]);
      const poolRef = computeProps[0]?.text("resourcePool")?.trim();
      if (!poolRef) throw new Error("ESXi host has no resource pool");
      pool = assertVcenterSafeId(poolRef, "resource pool reference");
    }
    const response = await soap.call(`<vim25:RegisterVM_Task><vim25:_this type="Folder">${xmlEscape(folder)}</vim25:_this><vim25:path>${xmlEscape(spec.vmx_datastore_path)}</vim25:path>${spec.name ? `<vim25:name>${xmlEscape(spec.name)}</vim25:name>` : ""}<vim25:asTemplate>${spec.as_template === true}</vim25:asTemplate>${!spec.as_template ? `<vim25:pool type="ResourcePool">${xmlEscape(pool)}</vim25:pool><vim25:host type="HostSystem">${xmlEscape(hostRef)}</vim25:host>` : ""}</vim25:RegisterVM_Task>`);
    const resultXml = await waitForTask(soap, response, "RegisterVM_Task");
    const external_id = xmlUnescape((xmlTag(resultXml, "ManagedObjectReference") ?? xmlTag(resultXml, "val") ?? xmlTag(resultXml, "result") ?? resultXml).replace(/<[^>]+>/g, "")).trim();
    if (!external_id) throw new Error("vCenter RegisterVM_Task completed without a VM reference");
    return assertVcenterSafeId(external_id, "registered VM reference");
  });
  return transport.okResult("registerVmxOnHost", commands, `Registered ${result}`, { vm_external_id: result });
}
