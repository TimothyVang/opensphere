import { setTimeout as delay } from "node:timers/promises";

import {
  elements, escapeXml, maybe, mor, one, QualificationError, refXml, requireEvidence, same, text,
  type Mor, type QualificationSession, type TaskState, type Xml,
} from "./qualification-soap.js";

export type Placement = {
  host: Mor;
  datastore: Mor;
  pool: Mor;
  folder: Mor;
  datacenter: Mor;
  guestId: string;
  hardwareVersion: string;
  minFreeBytes: number;
};

export type Scratch = {
  name: string;
  marker: string;
  datastoreName: string;
  directory: string;
  vmx: string;
  defaultDevices: string;
  spec: string;
  createArgs: string;
};

type Properties = ReadonlyMap<string, Xml>;
const VIM = "urn:vim25";
const XSD = "http://www.w3.org/2001/XMLSchema";
const DELETE_VM = "VirtualMachine.Inventory.Delete";
const MEMORY_MB = 128;
const DISKLESS_DEVICES = [
  "VirtualIDEController", "VirtualPS2Controller", "VirtualPCIController", "VirtualSIOController",
  "VirtualKeyboard", "VirtualPointingDevice", "VirtualMachineVideoCard", "VirtualMachineVMCIDevice",
];
const FILE_TYPES = ["FileInfo", "VmConfigFileInfo", "VmLogFileInfo", "VmNvramFileInfo"];
const LAYOUT_EXTENSIONS = new Map([
  ["config", "vmx"], ["extendedConfig", "vmxf"], ["nvram", "nvram"], ["snapshotList", "vmsd"],
]);
const LOG_NAME = /^vmware(?:-\d+)?\.log$/;

// DynamicProperty.val and TaskInfo.result are xsd:anyType; concrete WSDL fields may omit xsi:type.
function typed(node: Xml, name: string, ns = VIM): Xml {
  requireEvidence(node.type?.ns === ns && node.type.name === name, "unexpected_type");
  return node;
}

function declared(node: Xml, name: string, ns = VIM): Xml {
  return node.type ? typed(node, name, ns) : node;
}

function structure(node: Xml, allowed?: readonly string[]): void {
  requireEvidence(!node.attrs.type && !node.attrs.serverGuid && !node.text.trim() &&
    node.children.every(child => child.ns === VIM && (!allowed || allowed.includes(child.name))), "unexpected_structure");
}

function prop(values: Properties, key: string, type: string, ns = VIM): Xml {
  const value = values.get(key);
  requireEvidence(value, "missing_property");
  return typed(value, type, ns);
}

function scalar(node: Xml): string {
  const value = text(node);
  requireEvidence(!node.attrs.type && !node.attrs.serverGuid && value === value.trim(), "ambiguous_scalar");
  return value;
}

function field(node: Xml, key: string, type = "string"): string {
  return scalar(declared(one(node, key), type, XSD));
}

function value(values: Properties, key: string, type = "string"): string {
  return scalar(prop(values, key, type, XSD));
}

function natural(s: string, max = 2_147_483_647n): bigint {
  requireEvidence(/^(?:0|[1-9][0-9]{0,18})$/.test(s), "invalid_integer");
  const n = BigInt(s);
  requireEvidence(n <= max, "invalid_integer");
  return n;
}

function reference(values: Properties, key: string, type?: string): Mor {
  return mor(prop(values, key, "ManagedObjectReference"), type);
}

function array(values: Properties, key: string, type: string): Xml[] {
  const list = prop(values, key, `ArrayOf${type}`);
  structure(list, [type === "String" ? "string" : type]);
  return list.children;
}

function references(values: Properties, key: string, expected: Mor): Mor[] {
  const refs = array(values, key, "ManagedObjectReference").map(item => mor(item, expected.type));
  requireEvidence(refs.some(ref => same(ref, expected)) && new Set(refs.map(ref => ref.id)).size === refs.length,
    "inventory_membership");
  return refs;
}

async function privileges(session: QualificationSession, entity: Mor, ...ids: string[]): Promise<void> {
  const answers = await session.call("HasPrivilegeOnEntity",
    refXml("_this", session.authorizationManager) + refXml("entity", entity) +
    `<sessionId>${escapeXml(session.sessionKey)}</sessionId>` + ids.map(id => `<privId>${id}</privId>`).join(""));
  requireEvidence(answers.length === ids.length && answers.every(answer =>
    scalar(declared(answer, "boolean", XSD)) === "true"), "insufficient_privileges");
}

export async function checkDestroyPermission(session: QualificationSession, vm: Mor, folder: Mor): Promise<void> {
  requireEvidence(vm.type === "VirtualMachine", "unexpected_vm");
  const parent = reference(await session.properties(vm, ["parent"]), "parent", "Folder");
  requireEvidence(same(parent, folder), "vm_placement_mismatch");
  await privileges(session, folder, DELETE_VM);
  await privileges(session, vm, DELETE_VM);
}

async function findChild(session: QualificationSession, folder: Mor, name: string): Promise<Mor | null> {
  const found = await session.call("FindChild", refXml("_this", session.searchIndex) +
    refXml("entity", folder) + `<name>${escapeXml(name)}</name>`);
  requireEvidence(found.length <= 1, "ambiguous_child");
  return found.length ? mor(found[0]) : null;
}

async function checkAncestry(session: QualificationSession, folder: Mor, root: Mor): Promise<void> {
  const seen = new Set<string>();
  let current = folder;
  while (!same(current, root)) {
    requireEvidence(seen.size < 32 && !seen.has(current.id), "folder_ancestry");
    seen.add(current.id);
    current = reference(await session.properties(current, ["parent"]), "parent", "Folder");
  }
}

async function computeBrowser(session: QualificationSession, placement: Placement, dc: Properties): Promise<Mor> {
  const { folder, host, pool } = placement;
  const vmRoot = reference(dc, "vmFolder", "Folder");
  const hostRoot = reference(dc, "hostFolder", "Folder");
  requireEvidence(!same(vmRoot, hostRoot), "folder_ancestry");
  await checkAncestry(session, folder, vmRoot);
  const types = array(await session.properties(folder, ["childType"]), "childType", "String")
    .map(child => scalar(declared(child, "string", XSD)));
  requireEvidence(types.filter(type => type === "VirtualMachine" || type === "vim.VirtualMachine").length === 1,
    "not_vm_folder");

  const state = await session.properties(host,
    ["parent", "overallStatus", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode"],
    ["runtime.inQuarantineMode"]);
  requireEvidence(scalar(prop(state, "overallStatus", "ManagedEntityStatus")) === "green" &&
    scalar(prop(state, "runtime.connectionState", "HostSystemConnectionState")) === "connected" &&
    scalar(prop(state, "runtime.powerState", "HostSystemPowerState")) === "poweredOn" &&
    value(state, "runtime.inMaintenanceMode", "boolean") === "false" &&
    (!state.has("runtime.inQuarantineMode") || value(state, "runtime.inQuarantineMode", "boolean") === "false"),
  "host_unavailable");
  const compute = reference(state, "parent");
  requireEvidence((compute.type === "ComputeResource" || compute.type === "ClusterComputeResource") &&
    same(compute, reference(await session.properties(pool, ["owner"]), "owner")), "pool_owner");
  const environment = await session.properties(compute, ["host", "parent", "environmentBrowser"]);
  references(environment, "host", host);
  await checkAncestry(session, reference(environment, "parent", "Folder"), hostRoot);
  return reference(environment, "environmentBrowser", "EnvironmentBrowser");
}

async function datastoreName(session: QualificationSession, placement: Placement, dc: Properties): Promise<string> {
  const { datastore } = placement;
  const stores = references(dc, "datastore", datastore);
  requireEvidence(stores.length <= 128, "datastore_scope_too_large");
  const name = value(await session.properties(datastore, ["name"]), "name");
  requireEvidence(/^[A-Za-z0-9_][A-Za-z0-9_ .()-]{0,127}$/.test(name) && !name.endsWith("."), "unsafe_datastore_name");
  for (const other of stores) {
    if (same(other, datastore)) continue;
    const otherName = value(await session.properties(other, ["name"]), "name");
    requireEvidence(otherName.toLowerCase() !== name.toLowerCase(), "ambiguous_datastore_name");
  }
  return name;
}

async function datastoreBrowser(session: QualificationSession, placement: Placement, scratch: Scratch,
  checkCapacity: boolean): Promise<Mor> {
  const { datastore, host } = placement;
  const hostProps = await session.properties(host, ["datastore", "datastoreBrowser"]);
  references(hostProps, "datastore", datastore);
  const fields = ["name", "host", "summary.accessible", "summary.maintenanceMode"];
  if (checkCapacity) fields.push("summary.capacity", "summary.freeSpace");
  const store = await session.properties(datastore, fields);
  requireEvidence(value(store, "name") === scratch.datastoreName && value(store, "summary.accessible", "boolean") === "true" &&
    value(store, "summary.maintenanceMode") === "normal", "datastore_unavailable");
  const mounts = array(store, "host", "DatastoreHostMount").filter(item => {
    structure(declared(item, "DatastoreHostMount"));
    return same(mor(one(item, "key"), "HostSystem"), host);
  });
  requireEvidence(mounts.length === 1, "host_mount");
  const mount = declared(one(mounts[0], "mountInfo"), "HostMountInfo");
  structure(mount);
  const mounted = maybe(mount, "mounted");
  requireEvidence(field(mount, "accessMode") === "readWrite" && field(mount, "accessible", "boolean") === "true" &&
    (!mounted || ["true", "1"].includes(scalar(declared(mounted, "boolean", XSD)))) &&
    !maybe(mount, "inaccessibleReason") && !maybe(mount, "mountFailedReason"), "host_mount");
  if (checkCapacity) {
    const maxLong = 9_223_372_036_854_775_807n;
    const capacity = natural(value(store, "summary.capacity", "long"), maxLong);
    const free = natural(value(store, "summary.freeSpace", "long"), maxLong);
    requireEvidence(free <= capacity && free >= BigInt(placement.minFreeBytes), "insufficient_capacity");
  }
  return reference(hostProps, "datastoreBrowser", "HostDatastoreBrowser");
}

function deviceFingerprint(devices: Xml[]): string {
  requireEvidence(devices.length > 0, "missing_devices");
  const keys = new Set<bigint>();
  const entries: string[] = [];
  for (const device of devices) {
    structure(device);
    requireEvidence(device.type?.ns === VIM && DISKLESS_DEVICES.includes(device.type.name), "unexpected_device");
    const key = natural(field(device, "key", "int"));
    requireEvidence(!keys.has(key), "duplicate_device");
    keys.add(key);
    entries.push(`${key}:${device.type.name}`);
    const backing = maybe(device, "backing");
    if (backing) {
      requireEvidence(device.type.name === "VirtualPointingDevice", "unexpected_backing");
      typed(backing, "VirtualPointingDeviceDeviceBackingInfo");
    }
  }
  return entries.sort().join(",");
}

async function checkDefaults(session: QualificationSession, placement: Placement, browser: Mor): Promise<string> {
  const { hardwareVersion, host, guestId } = placement;
  const options = await session.call("QueryConfigOptionEx", refXml("_this", browser) +
    `<spec><key>${escapeXml(hardwareVersion)}</key>${refXml("host", host)}<guestId>${escapeXml(guestId)}</guestId></spec>`);
  requireEvidence(options.length === 1, "missing_config_option");
  const option = declared(options[0], "VirtualMachineConfigOption");
  structure(option);
  const guest = declared(one(option, "guestOSDescriptor"), "GuestOsDescriptor");
  structure(guest);
  requireEvidence(field(option, "version") === hardwareVersion && field(guest, "id") === guestId &&
    field(guest, "supportedForCreate", "boolean") === "true" && natural(field(guest, "supportedMaxCPUs", "int")) >= 1n &&
    natural(field(guest, "supportedMinMemMB", "int")) <= MEMORY_MB &&
    natural(field(guest, "supportedMaxMemMB", "int")) >= MEMORY_MB, "unsupported_guest_hardware");
  return deviceFingerprint(elements(option, "defaultDevice"));
}

async function readTask(session: QualificationSession,
  task: Mor): Promise<Extract<TaskState, { state: "success" | "error" }>> {
  const deadline = performance.now() + 15_000;
  while (performance.now() < deadline) {
    const status = await session.task(task);
    if (performance.now() >= deadline) break;
    if (status.state === "success" || status.state === "error") return status;
    await delay(250);
  }
  throw new QualificationError("read_task_timeout");
}

async function checkCompatibility(session: QualificationSession, placement: Placement, scratch: Scratch): Promise<void> {
  const tasks = await session.call("CheckVmConfig_Task", refXml("_this", session.vmCompatibilityChecker) +
    `<spec>${scratch.spec}</spec>` + refXml("host", placement.host) + refXml("pool", placement.pool));
  requireEvidence(tasks.length === 1, "ambiguous_task");
  const task = await readTask(session, mor(tasks[0], "Task"));
  requireEvidence(task.state === "success" && task.result, "config_check_failed");
  structure(typed(task.result, "ArrayOfCheckResult"), ["CheckResult"]);
  const check = declared(one(task.result, "CheckResult"), "CheckResult");
  structure(check, ["host"]);
  requireEvidence(same(mor(one(check, "host"), "HostSystem"), placement.host), "config_check_host");
}

async function searchDirectory(session: QualificationSession, placement: Placement, scratch: Scratch,
  checkCapacity: boolean): Promise<string[] | null> {
  const browser = await datastoreBrowser(session, placement, scratch, checkCapacity);
  const ref = await session.searchDatastore(browser, scratch.directory);
  const task = ref ? await readTask(session, ref) : null;
  const directories = [scratch.directory, `${scratch.directory}/`];
  if (!task || task.state === "error") {
    requireEvidence(!task || (task.fault === "FileNotFound" && task.file && directories.includes(task.file)), "datastore_search_failed");
    // Unlike a successful result, the fault names a path but carries no datastore MOR.
    const store = await session.properties(placement.datastore, ["name"]);
    requireEvidence(value(store, "name") === scratch.datastoreName, "datastore_changed");
    return null;
  }
  requireEvidence(task.result, "missing_search_result");
  const result = typed(task.result, "HostDatastoreBrowserSearchResults");
  structure(result, ["datastore", "folderPath", "file"]);
  requireEvidence(same(mor(one(result, "datastore"), "Datastore"), placement.datastore) &&
    directories.includes(field(result, "folderPath")), "datastore_search_mismatch");
  const files: string[] = [];
  const seen = new Set<string>();
  for (const file of elements(result, "file")) {
    structure(file);
    requireEvidence(!file.type || (file.type.ns === VIM && FILE_TYPES.includes(file.type.name)), "unexpected_file_type");
    const path = field(file, "path");
    const key = path.toLowerCase();
    requireEvidence(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$/.test(path) && !path.endsWith(".") && !seen.has(key), "unsafe_file");
    seen.add(key);
    files.push(path);
  }
  return files;
}

export async function scratchFiles(session: QualificationSession, placement: Placement, scratch: Scratch): Promise<string[] | null> {
  const dc = await session.properties(placement.datacenter, ["datastore"]);
  requireEvidence(await datastoreName(session, placement, dc) === scratch.datastoreName, "datastore_changed");
  return searchDirectory(session, placement, scratch, false);
}

function buildScratch(placement: Placement, name: string, marker: string, datastoreName: string, defaultDevices: string): Scratch {
  const directory = `[${datastoreName}] ${name}`;
  const vmx = `${directory}/${name}.vmx`;
  const spec = `<name>${escapeXml(name)}</name><version>${escapeXml(placement.hardwareVersion)}</version>` +
    `<guestId>${escapeXml(placement.guestId)}</guestId><annotation>${escapeXml(marker)}</annotation>` +
    `<files><vmPathName>${escapeXml(vmx)}</vmPathName></files><numCPUs>1</numCPUs><memoryMB>${MEMORY_MB}</memoryMB>`;
  const createArgs = refXml("_this", placement.folder) + `<config>${spec}</config>` +
    refXml("pool", placement.pool) + refXml("host", placement.host);
  return Object.freeze({ name, marker, datastoreName, directory, vmx, defaultDevices, spec, createArgs });
}

export async function prepareScratch(session: QualificationSession, placement: Placement, name: string,
  marker: string, prior?: Scratch): Promise<Scratch> {
  const { host, datastore, pool, folder, datacenter, minFreeBytes } = placement;
  requireEvidence(host.type === "HostSystem" && datastore.type === "Datastore" && pool.type === "ResourcePool" &&
    folder.type === "Folder" && datacenter.type === "Datacenter" && Number.isSafeInteger(minFreeBytes) && minFreeBytes > 0 &&
    /^vmx-[1-9][0-9]*$/.test(placement.hardwareVersion) && /^[A-Za-z0-9_-]+$/.test(placement.guestId) &&
    /^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$/.test(name) && marker.trim() === marker && marker.length > 0, "invalid_placement");
  await privileges(session, folder, "VirtualMachine.Inventory.Create", DELETE_VM);
  await privileges(session, pool, "Resource.AssignVMToPool");
  await privileges(session, datastore, "Datastore.AllocateSpace", "Datastore.Browse");
  const dc = await session.properties(datacenter, ["vmFolder", "hostFolder", "datastore"]);
  const browser = await computeBrowser(session, placement, dc);
  const storeName = await datastoreName(session, placement, dc);
  const defaults = await checkDefaults(session, placement, browser);
  const resolved = buildScratch(placement, name, marker, storeName, defaults);
  if (prior) {
    requireEvidence(prior.name === name && prior.marker === marker && prior.datastoreName === storeName &&
      prior.directory === resolved.directory && prior.vmx === resolved.vmx && prior.spec === resolved.spec &&
      prior.createArgs === resolved.createArgs && prior.defaultDevices === defaults, "scratch_plan_changed");
  }
  const scratch = prior ?? resolved;
  await checkCompatibility(session, placement, scratch);
  requireEvidence(await searchDirectory(session, placement, scratch, true) === null, "directory_collision");
  requireEvidence(await findChild(session, folder, name) === null, "inventory_collision");
  return scratch;
}

export function ownedFile(name: string, path: string): boolean {
  for (const ext of LAYOUT_EXTENSIONS.values()) {
    if (path === `${name}.${ext}`) return true;
  }
  return LOG_NAME.test(path);
}

function checkFileOwnership(props: Properties, scratch: Scratch) {
  const directories = ["snapshotDirectory", "suspendDirectory", "logDirectory", "ftMetadataDirectory"];
  const config = prop(props, "config.files", "VirtualMachineFileInfo");
  structure(config, ["vmPathName", ...directories]);
  requireEvidence(field(config, "vmPathName") === scratch.vmx, "ownership_mismatch");
  for (const key of directories) {
    const dir = maybe(config, key);
    if (!dir) continue;
    const path = scalar(declared(dir, "string", XSD));
    requireEvidence(path === scratch.directory || path === `${scratch.directory}/`, "external_vm_file_directory");
  }

  const layout = prop(props, "layoutEx", "VirtualMachineFileLayoutEx");
  structure(layout, ["file", "timestamp"]);
  field(layout, "timestamp", "dateTime");
  const prefix = `${scratch.directory}/`;
  const names = new Set<string>();
  for (const file of elements(layout, "file")) {
    declared(file, "VirtualMachineFileLayoutExFileInfo");
    structure(file, ["key", "name", "type", "size", "uniqueSize", "backingObjectId", "accessible"]);
    const path = field(file, "name");
    const type = field(file, "type");
    const ext = LAYOUT_EXTENSIONS.get(type);
    const accessible = maybe(file, "accessible");
    requireEvidence(path.startsWith(prefix) && !names.has(path) && !maybe(file, "backingObjectId") &&
      (!accessible || scalar(declared(accessible, "boolean", XSD)) === "true"), "unsafe_vm_file_layout");
    const name = path.slice(prefix.length);
    requireEvidence(type === "log" ? LOG_NAME.test(name) : ext !== undefined && name === `${scratch.name}.${ext}`,
      "unsafe_vm_file_layout");
    names.add(path);
  }
  requireEvidence(names.has(scratch.vmx), "missing_vm_file_layout");
}

export async function inspectScratch(session: QualificationSession, placement: Placement, scratch: Scratch,
  expected?: Mor): Promise<{ vm: Mor; instanceUuid: string } | null> {
  requireEvidence(!expected || expected.type === "VirtualMachine", "unexpected_vm");
  const vm = await findChild(session, placement.folder, scratch.name);
  if (!vm) {
    requireEvidence(!expected || await session.absent(expected), "vm_absence_unproven");
    return null;
  }
  requireEvidence(vm.type === "VirtualMachine" && (!expected || same(vm, expected)), "unexpected_vm");
  const props = await session.properties(vm, [
    "name", "parent", "resourcePool", "runtime.host", "runtime.powerState", "runtime.connectionState", "datastore",
    "config.name", "config.instanceUuid", "config.annotation", "config.files", "config.template", "config.version",
    "config.guestId", "config.hardware.numCPU", "config.hardware.memoryMB", "config.hardware.device", "layoutEx",
  ], ["snapshot"]);
  const instanceUuid = value(props, "config.instanceUuid");
  requireEvidence(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(instanceUuid) && /[1-9a-f]/i.test(instanceUuid) &&
    value(props, "name") === scratch.name && value(props, "config.name") === scratch.name &&
    value(props, "config.annotation") === scratch.marker,
  "ownership_mismatch");
  requireEvidence(same(reference(props, "parent", "Folder"), placement.folder) &&
    same(reference(props, "resourcePool", "ResourcePool"), placement.pool) &&
    same(reference(props, "runtime.host", "HostSystem"), placement.host) &&
    references(props, "datastore", placement.datastore).length === 1, "vm_placement_mismatch");
  requireEvidence(scalar(prop(props, "runtime.powerState", "VirtualMachinePowerState")) === "poweredOff" &&
    scalar(prop(props, "runtime.connectionState", "VirtualMachineConnectionState")) === "connected" &&
    value(props, "config.template", "boolean") === "false" && !props.has("snapshot"), "unsafe_vm_state");
  requireEvidence(value(props, "config.version") === placement.hardwareVersion &&
    value(props, "config.guestId") === placement.guestId && value(props, "config.hardware.numCPU", "int") === "1" &&
    value(props, "config.hardware.memoryMB", "int") === String(MEMORY_MB), "vm_hardware_mismatch");
  requireEvidence(deviceFingerprint(array(props, "config.hardware.device", "VirtualDevice")) === scratch.defaultDevices,
    "vm_devices_changed");
  checkFileOwnership(props, scratch);
  return { vm, instanceUuid };
}
