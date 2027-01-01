/**
 * Standalone ESXi (`HostAgent`) Pure-SOAP Operations (SPEC-10) — Clean-Room MIT.
 * Standalone ESXi hosts expose ONLY `/sdk` (vim25 SOAP) with `about.apiType === "HostAgent"`
 * and `ha-property-collector`, `ha-folder-vm`, `ha-root-pool`, `ha-host` — they have NO `/api/session` REST API
 * and NO `CloneVM_Task`. This module enables full OpenSphere management of standalone & free ESXi hosts.
 */
import { randomUUID } from "node:crypto";
import type {
  ConsoleEndpointInfo,
  DriverExecutionResult,
  HostProbeResult,
  HypervisorHost,
  HypervisorPowerAction,
  HypervisorVmSpec,
  RemoteVmSummary,
  VmReconfigure,
} from "../index.js";
import { assertVcenterSafeId, VcenterTaskError, VcenterTransport, xmlAllBlocks, xmlAttr, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { VcenterSoapSession } from "./types.js";

export function isRestrictedFreeEsxiFault(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /RestrictedVersionFault|Current license or ESXi version prohibits/i.test(msg);
}

function extractTaskResultRef(resultXml: string | undefined): string | undefined {
  if (!resultXml) return undefined;
  const raw = xmlTag(resultXml, "val") ?? resultXml;
  const cleaned = xmlUnescape(raw.replace(/<[^>]+>/g, "")).trim();
  return cleaned || undefined;
}

export async function probeStandaloneEsxi(transport: VcenterTransport, host: HypervisorHost): Promise<HostProbeResult> {
  const t0 = Date.now();
  try {
    return await transport.withSoap(host, async (soap) => {
      const apiType = soap.serviceContent.apiType ?? "HostAgent";
      const version = soap.serviceContent.aboutName || `ESXi ${soap.serviceContent.aboutVersion || "HostAgent"}`;
      const vms = await soap.createContainerView("VirtualMachine").catch(() => ({ refs: [] as string[], viewRef: "", destroy: async () => undefined }));
      await vms.destroy().catch(() => undefined);
      // Detect free ESXi read-only license by checking license features via serviceContent.licenseManager
      let licenseReadOnly = false;
      try {
        const licenseManagerRef = soap.serviceContent.licenseManager ?? "ha-license-manager";
        const licXml = await soap.call(
          `<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">${xmlEscape(soap.serviceContent.propertyCollector)}</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>LicenseManager</vim25:type><vim25:pathSet>licenses</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="LicenseManager">${xmlEscape(licenseManagerRef)}</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>`,
        );
        if (/VMware vSphere \d+ Hypervisor/i.test(licXml) && !/vSphere API/i.test(licXml)) {
          licenseReadOnly = true;
        }
      } catch {
        // optional license probe
      }
      return {
        reachable: true,
        driver: "esxi-bridge" as const,
        address: host.address,
        hypervisor_version: `${version} (${apiType}${licenseReadOnly ? ", Free Read-Only API" : ""})`,
        latency_ms: Math.max(1, Date.now() - t0),
        live_executed: true,
        detail: `Connected via vim25 SOAP (${apiType}); ${vms.refs.length} VM(s) visible.${licenseReadOnly ? " Free ESXi license detected: write APIs restricted (read-only mode)." : ""}`,
      };
    });
  } catch (err) {
    return {
      reachable: false,
      driver: "esxi-bridge",
      address: host.address,
      hypervisor_version: "unreachable",
      latency_ms: Math.max(1, Date.now() - t0),
      live_executed: true,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function listStandaloneEsxiVms(transport: VcenterTransport, host: HypervisorHost): Promise<RemoteVmSummary[]> {
  return transport.withSoap(host, async (soap) => {
    const view = await soap.createContainerView("VirtualMachine");
    try {
      if (view.refs.length === 0) return [];
      const rows = await soap.retrieveProps("VirtualMachine", view.refs, [
        "name",
        "runtime.powerState",
        "config.hardware.numCPU",
        "config.hardware.memoryMB",
        "config.guestFullName",
        "config.template",
        "config.hardware.device",
        "guest.ipAddress",
        "guest.toolsStatus",
      ]);
      return rows.map((row) => {
        // In the device list only disks carry capacityInKB and only network cards carry macAddress.
        const devices = row.props.get("config.hardware.device") ?? "";
        const diskKb = xmlAllBlocks(devices, "capacityInKB").reduce((sum, block) => sum + (Number(xmlTag(block, "capacityInKB")) || 0), 0);
        const ps = row.text("runtime.powerState")?.toLowerCase();
        const power_state: RemoteVmSummary["power_state"] = ps === "poweredon" ? "poweredOn" : ps === "suspended" ? "suspended"
          : ps === "poweredoff" ? "poweredOff" : "unknown";
        return {
          external_id: row.ref,
          name: row.text("name") || row.ref,
          power_state,
          vcpus: row.num("config.hardware.numCPU") ?? undefined,
          memory_mb: row.num("config.hardware.memoryMB") ?? undefined,
          disk_gb: Math.round(diskKb / 1024 ** 2) || undefined,
          mac_address: xmlTag(devices, "macAddress") || undefined,
          guest_os: row.text("config.guestFullName") ?? undefined,
          ip_address: row.text("guest.ipAddress") || null,
          tools_status: row.text("guest.toolsStatus") === "toolsOk" ? "toolsOk" : "toolsNotRunning",
          is_template: row.bool("config.template") === true,
        };
      });
    } finally {
      await view.destroy().catch(() => undefined);
    }
  });
}

/** Names of the host's datastores or networks. Empty when the host does not report them. */
export async function listHostResources(
  soap: VcenterSoapSession,
  property: "datastore" | "network",
): Promise<Array<{ ref: string; name: string }>> {
  const host = (await soap.retrieveProps("HostSystem", ["ha-host"], [property]))[0];
  const refsByType = new Map<string, string[]>();
  for (const block of xmlAllBlocks(host?.props.get(property) ?? "", "ManagedObjectReference")) {
    const type = xmlAttr(block, "ManagedObjectReference", "type");
    const ref = xmlUnescape(xmlTag(block, "ManagedObjectReference") ?? "").trim();
    if (type && ref) refsByType.set(type, [...(refsByType.get(type) ?? []), ref]);
  }
  const resources: Array<{ ref: string; name: string }> = [];
  for (const [type, refs] of refsByType) {
    for (const found of await soap.retrieveProps(type, refs, ["name"])) {
      const name = found.text("name");
      if (name) resources.push({ ref: found.ref, name });
    }
  }
  return resources;
}

/** The requested datastore or network, looked up by id and then by name, if the host has it; the usual default, else the host's first, if none was requested. */
async function resolveHostResource(
  soap: VcenterSoapSession,
  property: "datastore" | "network",
  requested: string | undefined,
  requestedRef: string | undefined,
  usual: string,
): Promise<string> {
  const resources = await listHostResources(soap, property);
  const byRef = requestedRef && resources.find((resource) => resource.ref === requestedRef);
  if (byRef) return byRef.name;
  const names = resources.map((resource) => resource.name);
  if (requested) {
    if (names.length > 0 && !names.includes(requested)) {
      throw new Error(`The host has no ${property} named "${requested}". It has: ${names.join(", ")}.`);
    }
    return requested;
  }
  return names.length === 0 || names.includes(usual) ? usual : names[0]!;
}

function datastoreName(path: string | undefined): string | undefined {
  return path?.trim().replace(/^\/vmfs\/volumes\//, "").replace(/^\[|\]$/g, "").replace(/\/+$/, "") || undefined;
}

export async function createStandaloneEsxiVm(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
  try {
    return await transport.withSoap(host, async (soap) => {
      const dsName = await resolveHostResource(soap, "datastore", datastoreName(vm.datastore_path), vm.datastore_ref, "datastore1");
      const netName = await resolveHostResource(soap, "network", vm.network_name?.trim() || undefined, vm.network_ref, "VM Network");
      const diskKb = Math.max(1, Math.round(vm.disk_gb || 20)) * 1024 * 1024;
      const macXml = vm.mac_address
        ? `<vim25:addressType>manual</vim25:addressType><vim25:macAddress>${xmlEscape(vm.mac_address)}</vim25:macAddress>`
        : `<vim25:addressType>generated</vim25:addressType>`;
      const deviceChanges =
        `<vim25:deviceChange>` +
        `<vim25:operation>add</vim25:operation>` +
        `<vim25:device xmlns="urn:vim25" xsi:type="vim25:ParaVirtualSCSIController">` +
        `<vim25:key>-101</vim25:key>` +
        `<vim25:busNumber>0</vim25:busNumber>` +
        `<vim25:sharedBus>noSharing</vim25:sharedBus>` +
        `</vim25:device>` +
        `</vim25:deviceChange>` +
        `<vim25:deviceChange>` +
        `<vim25:operation>add</vim25:operation>` +
        `<vim25:fileOperation>create</vim25:fileOperation>` +
        `<vim25:device xmlns="urn:vim25" xsi:type="vim25:VirtualDisk">` +
        `<vim25:key>-102</vim25:key>` +
        `<vim25:backing xsi:type="vim25:VirtualDiskFlatVer2BackingInfo">` +
        `<vim25:fileName>[${xmlEscape(dsName)}]</vim25:fileName>` +
        `<vim25:diskMode>persistent</vim25:diskMode>` +
        `<vim25:thinProvisioned>true</vim25:thinProvisioned>` +
        `</vim25:backing>` +
        `<vim25:controllerKey>-101</vim25:controllerKey>` +
        `<vim25:unitNumber>0</vim25:unitNumber>` +
        `<vim25:capacityInKB>${diskKb}</vim25:capacityInKB>` +
        `</vim25:device>` +
        `</vim25:deviceChange>` +
        `<vim25:deviceChange>` +
        `<vim25:operation>add</vim25:operation>` +
        `<vim25:device xmlns="urn:vim25" xsi:type="vim25:VirtualVmxnet3">` +
        `<vim25:key>-103</vim25:key>` +
        `<vim25:backing xsi:type="vim25:VirtualEthernetCardNetworkBackingInfo">` +
        `<vim25:deviceName>${xmlEscape(netName)}</vim25:deviceName>` +
        `</vim25:backing>` +
        `<vim25:connectable><vim25:startConnected>true</vim25:startConnected><vim25:allowGuestControl>true</vim25:allowGuestControl><vim25:connected>false</vim25:connected></vim25:connectable>` +
        macXml +
        `</vim25:device>` +
        `</vim25:deviceChange>`;
      const xml = await soap.call(
        `<vim25:CreateVM_Task>` +
          `<vim25:_this type="Folder">ha-folder-vm</vim25:_this>` +
          `<vim25:config>` +
          `<vim25:name>${xmlEscape(vm.name)}</vim25:name>` +
          `<vim25:guestId>${/win/i.test(vm.guest_os) ? "windows2019srvNext_64Guest" : "ubuntu64Guest"}</vim25:guestId>` +
          `<vim25:files><vim25:vmPathName>[${xmlEscape(dsName)}]</vim25:vmPathName></vim25:files>` +
          `<vim25:numCPUs>${Math.max(1, vm.vcpus)}</vim25:numCPUs>` +
          `<vim25:memoryMB>${Math.max(256, vm.memory_mb)}</vim25:memoryMB>` +
          deviceChanges +
          `</vim25:config>` +
          `<vim25:pool type="ResourcePool">ha-root-pool</vim25:pool>` +
          `</vim25:CreateVM_Task>`,
      );
      const taskId = xmlUnescape(xmlTag(xml, "returnval") ?? "").trim();
      const waited = taskId ? await soap.waitTask(taskId) : { taskId: "", resultXml: "" };
      const externalId = extractTaskResultRef(waited.resultXml);
      return transport.okResult(
        "createVm",
        [{ cmd: "SOAP", args: ["CreateVM_Task", vm.name] }],
        `Created standalone ESXi VM ${vm.name}${externalId ? ` (${externalId})` : ""}`,
        { external_id: externalId, standalone_esxi: true },
      );
    });
  } catch (err) {
    if (isRestrictedFreeEsxiFault(err)) {
      return transport.failResult("createVm", [{ cmd: "SOAP", args: ["CreateVM_Task", vm.name] }], "Free ESXi Hypervisor license prohibits write API operations (RestrictedVersionFault). Upgrade license or use read-only inventory/migration.");
    }
    return transport.failResult("createVm", [{ cmd: "SOAP", args: ["CreateVM_Task", vm.name] }], err);
  }
}

interface SourceDisk {
  key: string;
  controllerKey: string;
  unitNumber: string;
  capacityKb: string;
  diskMode: string;
  thin: boolean;
  file: string;
}

function deviceType(block: string): string {
  return (xmlAttr(block, "VirtualDevice", "xsi:type") ?? "").split(":").pop() ?? "";
}

/** The first free slot on a controller matching `kind`, in the order given. SCSI unit 7 is the controller's own. */
function freeSlot(devices: string[], kinds: { kind: RegExp; units: number }[], what: string): { controllerKey: number; unitNumber: number } {
  for (const { kind, units } of kinds) {
    for (const controller of devices.filter((block) => kind.test(deviceType(block)))) {
      const controllerKey = Number(xmlTag(controller, "key"));
      const used = new Set(
        devices.filter((block) => Number(xmlTag(block, "controllerKey") ?? NaN) === controllerKey).map((block) => Number(xmlTag(block, "unitNumber"))),
      );
      for (let unitNumber = 0; unitNumber < units; unitNumber++) {
        if (!used.has(unitNumber) && !(unitNumber === 7 && kind === SCSI.kind)) return { controllerKey, unitNumber };
      }
    }
  }
  throw new Error(`The VM has no free controller slot for a new ${what}.`);
}

const SCSI = { kind: /SCSI|LsiLogic|BusLogic/, units: 16 };
const SATA = { kind: /AHCI/, units: 30 };
const NVME = { kind: /NVME/, units: 15 };
const IDE = { kind: /IDE/, units: 2 };

/**
 * The disks of a VM. Only the file each disk uses now is read: with snapshots, its backing also lists the parent
 * files, and those are part of the same disk.
 */
function sourceDisks(devicesXml: string): SourceDisk[] {
  const text = (xml: string, tag: string): string => xmlUnescape(xmlTag(xml, tag) ?? "").trim();
  return xmlAllBlocks(devicesXml, "VirtualDevice")
    .filter((block) => deviceType(block) === "VirtualDisk")
    .map((block) => {
      const disk = {
        key: text(block, "key"),
        controllerKey: text(block, "controllerKey"),
        unitNumber: text(block, "unitNumber"),
        capacityKb: text(block, "capacityInKB"),
        diskMode: text(block, "diskMode") || "persistent",
        thin: text(block, "thinProvisioned") === "true",
        file: text(block, "fileName"),
      };
      if (!/\.vmdk$/i.test(disk.file) || ![disk.key, disk.controllerKey, disk.unitNumber, disk.capacityKb].every((n) => /^-?\d+$/.test(n))) {
        throw new Error(`Cannot clone: disk ${disk.key || "(unknown)"} has no file that can be copied.`);
      }
      return disk;
    });
}

/**
 * Standalone ESXi lacks `CloneVM_Task` (vCenter-only). Copies each disk and the `.vmx` into a new directory, registers
 * the copy, then points it at its own disks and gives it its own identity. The copied `.vmx` still names the source's
 * disk files and MAC addresses, so the clone is only reported once that last step succeeded.
 */
export async function cloneStandaloneEsxiVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  sourceVm: HypervisorVmSpec,
  targetVm: HypervisorVmSpec,
): Promise<DriverExecutionResult> {
  const commands: DriverExecutionResult["commands"] = [];
  try {
    return await transport.withSoap(host, async (soap) => {
      const ref = assertVcenterSafeId(sourceVm.external_id ?? sourceVm.id, "source VM ref");
      const source = (await soap.retrieveProps("VirtualMachine", [ref], ["config.files.vmPathName", "config.hardware.device", "runtime.powerState"]))[0];
      const srcVmx = source?.text("config.files.vmPathName");
      const devicesXml = source?.props.get("config.hardware.device");
      if (!srcVmx || !devicesXml) throw new Error(`The host did not return the configuration of ${sourceVm.name}.`);
      const powerState = source?.text("runtime.powerState");
      if (powerState === "poweredOn" || powerState === "suspended") {
        throw new Error(`Power off ${sourceVm.name} first: a standalone ESXi host cannot copy the disks of a VM that is running or suspended.`);
      }
      const disks = sourceDisks(devicesXml);
      const fileManager = xmlEscape(soap.serviceContent.fileManager);
      const diskManager = xmlEscape(soap.serviceContent.virtualDiskManager ?? "ha-vdiskmanager");
      const dsPrefix = /^\[[^\]]+\]/.exec(srcVmx)?.[0];
      if (!dsPrefix) throw new Error(`Unexpected configuration path: ${srcVmx}`);
      const dstDir = `${dsPrefix} ${targetVm.name}`;
      const dstVmx = `${dstDir}/${targetVm.name}.vmx`;
      const runTask = async (xml: string, ...args: string[]): Promise<string | undefined> => {
        const task = xmlUnescape(xmlTag(await soap.call(xml), "returnval") ?? "").trim();
        const done = task ? await soap.waitTask(task) : undefined;
        commands.push({ cmd: "SOAP", args });
        return done?.resultXml;
      };

      try {
        await soap.call(
          `<vim25:MakeDirectory>` +
            `<vim25:_this type="FileManager">${fileManager}</vim25:_this>` +
            `<vim25:name>${xmlEscape(dstDir)}</vim25:name>` +
            `</vim25:MakeDirectory>`,
        );
      } catch (err) {
        if (/FileAlreadyExists/i.test(err instanceof Error ? err.message : String(err))) {
          throw new Error(`${dstDir} already exists on the host (a deleted VM can leave its directory behind). Choose another name, or remove that directory first.`);
        }
        throw err;
      }
      commands.push({ cmd: "SOAP", args: ["MakeDirectory", dstDir] });

      let cloneRef: string | undefined;
      let registering = false;
      try {
        const copies: string[] = [];
        for (const [idx, disk] of disks.entries()) {
          const copy = idx === 0 ? `${dstDir}/${targetVm.name}.vmdk` : `${dstDir}/${targetVm.name}_${idx}.vmdk`;
          await runTask(
            `<vim25:CopyVirtualDisk_Task>` +
              `<vim25:_this type="VirtualDiskManager">${diskManager}</vim25:_this>` +
              `<vim25:sourceName>${xmlEscape(disk.file)}</vim25:sourceName>` +
              `<vim25:destName>${xmlEscape(copy)}</vim25:destName>` +
              (disk.thin
                ? `<vim25:destSpec><vim25:diskType>thin</vim25:diskType><vim25:adapterType>lsiLogic</vim25:adapterType></vim25:destSpec>`
                : "") +
              `<vim25:force>false</vim25:force>` +
              `</vim25:CopyVirtualDisk_Task>`,
            "CopyVirtualDisk_Task", disk.file, copy,
          );
          copies.push(copy);
        }

        await runTask(
          `<vim25:CopyDatastoreFile_Task>` +
            `<vim25:_this type="FileManager">${fileManager}</vim25:_this>` +
            `<vim25:sourceName>${xmlEscape(srcVmx)}</vim25:sourceName>` +
            `<vim25:destinationName>${xmlEscape(dstVmx)}</vim25:destinationName>` +
            `<vim25:force>false</vim25:force>` +
            `</vim25:CopyDatastoreFile_Task>`,
          "CopyDatastoreFile_Task", srcVmx, dstVmx,
        );

        registering = true;
        const registered = await runTask(
          `<vim25:RegisterVM_Task>` +
            `<vim25:_this type="Folder">ha-folder-vm</vim25:_this>` +
            `<vim25:path>${xmlEscape(dstVmx)}</vim25:path>` +
            `<vim25:name>${xmlEscape(targetVm.name)}</vim25:name>` +
            `<vim25:asTemplate>false</vim25:asTemplate>` +
            `<vim25:pool type="ResourcePool">ha-root-pool</vim25:pool>` +
            `</vim25:RegisterVM_Task>`,
          "RegisterVM_Task", dstVmx,
        );
        cloneRef = extractTaskResultRef(registered);
        if (!cloneRef) throw new Error("The host registered the copy but did not return its id.");
        registering = false;

        const removeDisks = disks.map(
          (disk) =>
            `<vim25:deviceChange><vim25:operation>remove</vim25:operation>` +
            `<vim25:device xsi:type="vim25:VirtualDisk"><vim25:key>${disk.key}</vim25:key>` +
            `<vim25:controllerKey>${disk.controllerKey}</vim25:controllerKey><vim25:unitNumber>${disk.unitNumber}</vim25:unitNumber>` +
            `<vim25:capacityInKB>${disk.capacityKb}</vim25:capacityInKB></vim25:device></vim25:deviceChange>`,
        );
        const addDisks = disks.map(
          (disk, idx) =>
            `<vim25:deviceChange><vim25:operation>add</vim25:operation>` +
            `<vim25:device xsi:type="vim25:VirtualDisk"><vim25:key>${-201 - idx}</vim25:key>` +
            `<vim25:backing xsi:type="vim25:VirtualDiskFlatVer2BackingInfo"><vim25:fileName>${xmlEscape(copies[idx]!)}</vim25:fileName>` +
            `<vim25:diskMode>${xmlEscape(disk.diskMode)}</vim25:diskMode></vim25:backing>` +
            `<vim25:controllerKey>${disk.controllerKey}</vim25:controllerKey><vim25:unitNumber>${disk.unitNumber}</vim25:unitNumber>` +
            `<vim25:capacityInKB>${disk.capacityKb}</vim25:capacityInKB></vim25:device></vim25:deviceChange>`,
        );
        const nics = xmlAllBlocks(devicesXml, "VirtualDevice").filter((block) => xmlTag(block, "macAddress") !== null);
        const newMacs = nics.map((block, idx) => {
          const mac = idx === 0 && targetVm.mac_address && targetVm.mac_address !== sourceVm.mac_address ? targetVm.mac_address : undefined;
          return (
            `<vim25:deviceChange><vim25:operation>edit</vim25:operation>` +
            `<vim25:device xsi:type="vim25:${xmlEscape(deviceType(block))}"><vim25:key>${xmlEscape(xmlUnescape(xmlTag(block, "key") ?? "").trim())}</vim25:key>` +
            `<vim25:addressType>${mac ? "manual" : "generated"}</vim25:addressType>` +
            `<vim25:macAddress>${mac ? xmlEscape(mac) : ""}</vim25:macAddress></vim25:device></vim25:deviceChange>`
          );
        });
        await runTask(
          `<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(assertVcenterSafeId(cloneRef, "cloned VM ref"))}</vim25:_this><vim25:spec>` +
            `<vim25:uuid>${randomUUID()}</vim25:uuid><vim25:instanceUuid>${randomUUID()}</vim25:instanceUuid>` +
            [...removeDisks, ...addDisks, ...newMacs].join("") +
            `<vim25:extraConfig><vim25:key>uuid.action</vim25:key><vim25:value xsi:type="xsd:string">keep</vim25:value></vim25:extraConfig>` +
            `</vim25:spec></vim25:ReconfigVM_Task>`,
          "ReconfigVM_Task", cloneRef,
        );

        return transport.okResult(
          "cloneVm",
          commands,
          `Cloned standalone ESXi VM ${sourceVm.name} -> ${targetVm.name} (${cloneRef})`,
          { external_id: cloneRef, standalone_esxi: true, destination_vmx: dstVmx, destination_vmdks: copies },
        );
      } catch (err) {
        // Unregister, never destroy: until the last step succeeds the copy can still name the source's disk files.
        // Its directory is only deleted once the host is known not to have the copy registered.
        const leftovers: string[] = [];
        if (cloneRef) {
          await soap
            .call(`<vim25:UnregisterVM><vim25:_this type="VirtualMachine">${xmlEscape(cloneRef)}</vim25:_this></vim25:UnregisterVM>`)
            .catch(() => leftovers.push(`VM ${cloneRef}`, dstDir));
        } else if (registering && !(err instanceof VcenterTaskError)) {
          leftovers.push(`${dstDir} (the host may have registered ${targetVm.name} from it)`);
        }
        if (leftovers.length === 0) {
          await runTask(
            `<vim25:DeleteDatastoreFile_Task><vim25:_this type="FileManager">${fileManager}</vim25:_this><vim25:name>${xmlEscape(dstDir)}</vim25:name></vim25:DeleteDatastoreFile_Task>`,
            "DeleteDatastoreFile_Task", dstDir,
          ).catch(() => leftovers.push(dstDir));
        }
        if (leftovers.length === 0) throw err;
        throw new Error(`${err instanceof Error ? err.message : String(err)} The unfinished copy could not be removed: ${leftovers.join(", ")}.`);
      }
    });
  } catch (err) {
    const attempted = commands.length ? commands : [{ cmd: "SOAP", args: ["CopyVirtualDisk_Task"] }];
    if (isRestrictedFreeEsxiFault(err)) {
      return transport.failResult("cloneVm", attempted, "Free ESXi license prohibits write API operations (RestrictedVersionFault).");
    }
    return transport.failResult("cloneVm", attempted, err);
  }
}

export async function powerStandaloneEsxiVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  action: HypervisorPowerAction,
): Promise<DriverExecutionResult> {
  const ref = assertVcenterSafeId(vm.external_id ?? vm.id, "VM ref");
  const opMap: Record<HypervisorPowerAction, { tag: string; isTask: boolean }> = {
    on: { tag: "PowerOnVM_Task", isTask: true },
    off: { tag: "PowerOffVM_Task", isTask: true },
    destroy: { tag: "PowerOffVM_Task", isTask: true },
    reset: { tag: "ResetVM_Task", isTask: true },
    reboot: { tag: "RebootGuest", isTask: false },
    suspend: { tag: "SuspendVM_Task", isTask: true },
    resume: { tag: "PowerOnVM_Task", isTask: true },
  };
  const op = opMap[action];
  try {
    return await transport.withSoap(host, async (soap) => {
      const xml = await soap.call(`<vim25:${op.tag}><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this></vim25:${op.tag}>`);
      if (op.isTask) {
        const taskId = xmlUnescape(xmlTag(xml, "returnval") ?? "").trim();
        if (taskId) await soap.waitTask(taskId);
      }
      return transport.okResult(`powerVm.${action}`, [{ cmd: "SOAP", args: [op.tag, ref] }], `Standalone ESXi ${op.tag} succeeded on ${ref}`, { standalone_esxi: true });
    });
  } catch (err) {
    return transport.failResult(`powerVm.${action}`, [{ cmd: "SOAP", args: [op.tag, ref] }], err);
  }
}

export async function deleteStandaloneEsxiVm(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
  const ref = assertVcenterSafeId(vm.external_id ?? vm.id, "VM ref");
  const commands: DriverExecutionResult["commands"] = [];
  try {
    return await transport.withSoap(host, async (soap) => {
      const props = await soap.retrieveProps("VirtualMachine", [ref], ["runtime.powerState"]).catch(() => []);
      const ps = (props[0]?.text("runtime.powerState") || vm.power_state || "").toLowerCase();
      if (ps === "poweredon" || ps === "suspended") {
        try {
          const offXml = await soap.call(`<vim25:PowerOffVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this></vim25:PowerOffVM_Task>`);
          const offTask = xmlUnescape(xmlTag(offXml, "returnval") ?? "").trim();
          if (offTask) await soap.waitTask(offTask);
          commands.push({ cmd: "SOAP", args: ["PowerOffVM_Task", ref] });
        } catch (offErr) {
          const msg = offErr instanceof Error ? offErr.message : String(offErr);
          if (!/InvalidPowerState/i.test(msg)) throw offErr;
        }
      }
      const xml = await soap.call(`<vim25:Destroy_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this></vim25:Destroy_Task>`);
      const taskId = xmlUnescape(xmlTag(xml, "returnval") ?? "").trim();
      if (taskId) await soap.waitTask(taskId);
      commands.push({ cmd: "SOAP", args: ["Destroy_Task", ref] });
      return transport.okResult("deleteVm", commands, `Destroyed standalone ESXi VM ${ref}`, { standalone_esxi: true });
    });
  } catch (err) {
    if (isRestrictedFreeEsxiFault(err)) {
      return transport.failResult("deleteVm", commands.length ? commands : [{ cmd: "SOAP", args: ["Destroy_Task", ref] }], "Free ESXi license prohibits write API operations (RestrictedVersionFault).");
    }
    return transport.failResult("deleteVm", commands.length ? commands : [{ cmd: "SOAP", args: ["Destroy_Task", ref] }], err);
  }
}

export async function reconfigureStandaloneEsxiVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  change: VmReconfigure,
): Promise<DriverExecutionResult> {
  const ref = assertVcenterSafeId(vm.external_id ?? vm.id, "VM ref");
  const commands: DriverExecutionResult["commands"] = [];
  try {
    return await transport.withSoap(host, async (soap) => {
      const done: string[] = [];
      if (change.name !== undefined) {
        const renameXml = await soap.call(
          `<vim25:Rename_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:newName>${xmlEscape(change.name)}</vim25:newName></vim25:Rename_Task>`,
        );
        const t = xmlUnescape(xmlTag(renameXml, "returnval") ?? "").trim();
        if (t) await soap.waitTask(t);
        commands.push({ cmd: "SOAP", args: ["Rename_Task", ref, change.name] });
        done.push("rename");
      }
      const specParts: string[] = [];
      if (change.notes !== undefined) {
        specParts.push(`<vim25:annotation>${xmlEscape(change.notes)}</vim25:annotation>`);
        done.push("notes");
      }
      if (change.vcpus !== undefined) {
        specParts.push(`<vim25:numCPUs>${Math.max(1, Math.floor(change.vcpus))}</vim25:numCPUs>`);
        done.push("cpu");
      }
      if (change.memory_mb !== undefined) {
        specParts.push(`<vim25:memoryMB>${Math.max(256, Math.floor(change.memory_mb))}</vim25:memoryMB>`);
        done.push("memory");
      }
      let devices: string[] = [];
      if (change.add_disk_gb !== undefined || change.cdrom_iso !== undefined) {
        const [current] = await soap.retrieveProps("VirtualMachine", [ref], ["config.hardware.device"]);
        devices = xmlAllBlocks(current?.props.get("config.hardware.device") ?? "", "VirtualDevice");
      }
      if (change.add_disk_gb !== undefined) {
        const slot = freeSlot(devices, [SCSI, SATA, NVME], "disk");
        devices.push(`<controllerKey>${slot.controllerKey}</controllerKey><unitNumber>${slot.unitNumber}</unitNumber>`);
        const dsName = await resolveHostResource(soap, "datastore", datastoreName(vm.datastore_path), vm.datastore_ref, "datastore1");
        const diskKb = Math.max(1, Math.round(change.add_disk_gb)) * 1024 * 1024;
        specParts.push(
          `<vim25:deviceChange>` +
            `<vim25:operation>add</vim25:operation>` +
            `<vim25:fileOperation>create</vim25:fileOperation>` +
            `<vim25:device xmlns="urn:vim25" xsi:type="vim25:VirtualDisk">` +
            `<vim25:key>-201</vim25:key>` +
            `<vim25:backing xsi:type="vim25:VirtualDiskFlatVer2BackingInfo"><vim25:fileName>[${xmlEscape(dsName)}]</vim25:fileName><vim25:diskMode>persistent</vim25:diskMode><vim25:thinProvisioned>true</vim25:thinProvisioned></vim25:backing>` +
            `<vim25:controllerKey>${slot.controllerKey}</vim25:controllerKey>` +
            `<vim25:unitNumber>${slot.unitNumber}</vim25:unitNumber>` +
            `<vim25:capacityInKB>${diskKb}</vim25:capacityInKB>` +
            `</vim25:device>` +
            `</vim25:deviceChange>`,
        );
        done.push("disk");
      }
      if (change.cdrom_iso !== undefined) {
        const iso = change.cdrom_iso;
        const drive = devices.find((block) => deviceType(block) === "VirtualCdrom");
        if (!drive && !iso) {
          done.push("cdrom (none to eject)");
        } else {
          const slot = drive
            ? { controllerKey: Number(xmlTag(drive, "controllerKey")), unitNumber: Number(xmlTag(drive, "unitNumber")) }
            : freeSlot(devices, [SATA, IDE], "CD/DVD drive");
          specParts.push(
            `<vim25:deviceChange><vim25:operation>${drive ? "edit" : "add"}</vim25:operation>` +
              `<vim25:device xsi:type="vim25:VirtualCdrom"><vim25:key>${drive ? Number(xmlTag(drive, "key")) : -301}</vim25:key>` +
              (iso
                ? `<vim25:backing xsi:type="vim25:VirtualCdromIsoBackingInfo"><vim25:fileName>${xmlEscape(iso)}</vim25:fileName></vim25:backing>`
                : `<vim25:backing xsi:type="vim25:VirtualCdromRemotePassthroughBackingInfo"><vim25:deviceName></vim25:deviceName><vim25:exclusive>false</vim25:exclusive></vim25:backing>`) +
              `<vim25:connectable><vim25:startConnected>${Boolean(iso)}</vim25:startConnected><vim25:allowGuestControl>true</vim25:allowGuestControl><vim25:connected>${Boolean(iso)}</vim25:connected></vim25:connectable>` +
              `<vim25:controllerKey>${slot.controllerKey}</vim25:controllerKey><vim25:unitNumber>${slot.unitNumber}</vim25:unitNumber>` +
              `</vim25:device></vim25:deviceChange>`,
          );
          done.push(iso ? "cdrom mount" : "cdrom eject");
        }
      }
      if (specParts.length > 0) {
        const reconfigXml = await soap.call(
          `<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:spec>${specParts.join("")}</vim25:spec></vim25:ReconfigVM_Task>`,
        );
        const t = xmlUnescape(xmlTag(reconfigXml, "returnval") ?? "").trim();
        if (t) await soap.waitTask(t);
        commands.push({ cmd: "SOAP", args: ["ReconfigVM_Task", ref] });
      }
      return transport.okResult("reconfigureVm", commands, `Standalone ESXi reconfigured ${ref}: ${done.join(", ")}`, { standalone_esxi: true });
    });
  } catch (err) {
    if (isRestrictedFreeEsxiFault(err)) {
      return transport.failResult("reconfigureVm", commands.length ? commands : [{ cmd: "SOAP", args: ["ReconfigVM_Task", ref] }], "Free ESXi license prohibits write API operations (RestrictedVersionFault).");
    }
    return transport.failResult("reconfigureVm", commands.length ? commands : [{ cmd: "SOAP", args: ["ReconfigVM_Task", ref] }], err);
  }
}

export async function guestPowerStandaloneEsxiVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  action: "shutdown" | "reboot",
): Promise<DriverExecutionResult> {
  const ref = assertVcenterSafeId(vm.external_id ?? vm.id, "VM ref");
  const opTag = action === "shutdown" ? "ShutdownGuest" : "RebootGuest";
  try {
    return await transport.withSoap(host, async (soap) => {
      await soap.call(`<vim25:${opTag}><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this></vim25:${opTag}>`);
      return transport.okResult(`guestPower.${action}`, [{ cmd: "SOAP", args: [opTag, ref] }], `Standalone ESXi ${opTag} succeeded on ${ref}`, { standalone_esxi: true });
    });
  } catch (err) {
    if (isRestrictedFreeEsxiFault(err)) {
      return transport.failResult(`guestPower.${action}`, [{ cmd: "SOAP", args: [opTag, ref] }], "Free ESXi license prohibits write API operations (RestrictedVersionFault).");
    }
    return transport.failResult(`guestPower.${action}`, [{ cmd: "SOAP", args: [opTag, ref] }], err);
  }
}

export async function acquireStandaloneWebMksTicket(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<ConsoleEndpointInfo> {
  const ref = assertVcenterSafeId(vm.external_id ?? vm.id, "VM ref");
  return transport.withSoap(host, async (soap) => {
    const xml = await soap.call(
      `<vim25:AcquireTicket><vim25:_this type="VirtualMachine">${xmlEscape(ref)}</vim25:_this><vim25:ticketType>webmks</vim25:ticketType></vim25:AcquireTicket>`,
    );
    const ticket = xmlUnescape(xmlTag(xml, "ticket") ?? "").trim();
    const ticketHost = xmlUnescape(xmlTag(xml, "host") ?? "").trim() || new URL(soap.baseUrl).hostname;
    const ticketPort = Number(xmlTag(xml, "port") ?? 443) || 443;
    if (!ticket) throw new Error(`Standalone ESXi AcquireTicket("webmks") returned no ticket for ${ref}`);
    return {
      protocol: "wss",
      host: ticketHost,
      port: ticketPort,
      uri: `wss://${ticketHost}:${ticketPort}/ticket/${encodeURIComponent(ticket)}`,
      live_executed: true,
      detail: `Standalone ESXi pure-SOAP WebMKS ticket for ${ref} on ${ticketHost}.`,
    };
  });
}
