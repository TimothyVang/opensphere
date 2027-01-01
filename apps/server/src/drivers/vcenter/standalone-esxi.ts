/**
 * Standalone ESXi (`HostAgent`) Pure-SOAP Operations (SPEC-10) — Clean-Room MIT.
 * Standalone ESXi hosts expose ONLY `/sdk` (vim25 SOAP) with `about.apiType === "HostAgent"`
 * and `ha-property-collector`, `ha-folder-vm`, `ha-root-pool`, `ha-host` — they have NO `/api/session` REST API
 * and NO `CloneVM_Task`. This module enables full OpenSphere management of standalone & free ESXi hosts.
 */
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
import { assertVcenterSafeId, VcenterTransport, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";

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
        "guest.ipAddress",
        "guest.toolsStatus",
      ]);
      return rows.map((row) => {
        const ps = row.text("runtime.powerState")?.toLowerCase();
        const power_state: RemoteVmSummary["power_state"] = ps === "poweredon" ? "poweredOn" : ps === "suspended" ? "suspended"
          : ps === "poweredoff" ? "poweredOff" : "unknown";
        return {
          external_id: row.ref,
          name: row.text("name") || row.ref,
          power_state,
          vcpus: row.num("config.hardware.numCPU") ?? undefined,
          memory_mb: row.num("config.hardware.memoryMB") ?? undefined,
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

export async function createStandaloneEsxiVm(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<DriverExecutionResult> {
  try {
    return await transport.withSoap(host, async (soap) => {
      const dsName = vm.datastore_path?.replace(/^\[|\]$/g, "") || "datastore1";
      const netName = vm.network_name?.trim() || "VM Network";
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

/**
 * Standalone ESXi lacks `CloneVM_Task` (vCenter-only). Emulate clone natively via `FileManager.MakeDirectory`,
 * `VirtualDiskManager.CopyVirtualDisk_Task` (copying all source/companion VMDKs), `FileManager.CopyDatastoreFile_Task`,
 * and `Folder.RegisterVM_Task` on `ha-folder-vm`.
 */
export async function cloneStandaloneEsxiVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  sourceVm: HypervisorVmSpec,
  targetVm: HypervisorVmSpec,
): Promise<DriverExecutionResult> {
  try {
    return await transport.withSoap(host, async (soap) => {
      const ref = assertVcenterSafeId(sourceVm.external_id ?? sourceVm.id, "source VM ref");
      const props = await soap.retrieveProps("VirtualMachine", [ref], ["config.files.vmPathName", "config.hardware.device"]);
      const srcVmx = props[0]?.text("config.files.vmPathName") || `[datastore1] ${sourceVm.name}/${sourceVm.name}.vmx`;
      const dsPrefix = /^\[[^\]]+\]/.exec(srcVmx)?.[0] || "[datastore1]";
      const dstDir = `${dsPrefix} ${targetVm.name}`;
      const dstVmx = `${dstDir}/${targetVm.name}.vmx`;

      const devXml = props[0]?.props.get("config.hardware.device") ?? "";
      const foundVmdks: string[] = [];
      const vmdkRe = /<(?:\w+:)?fileName>([^<]+\.vmdk)<\/(?:\w+:)?fileName>/gi;
      for (let m = vmdkRe.exec(devXml); m !== null; m = vmdkRe.exec(devXml)) {
        const p = xmlUnescape(m[1]!).trim();
        if (p && !foundVmdks.includes(p)) foundVmdks.push(p);
      }
      const sourceVmdks = foundVmdks.length > 0 ? foundVmdks : [srcVmx.replace(/\.vmx$/i, ".vmdk")];
      const commands: DriverExecutionResult["commands"] = [];

      await soap
        .call(
          `<vim25:MakeDirectory>` +
            `<vim25:_this type="FileManager">${xmlEscape(soap.serviceContent.fileManager)}</vim25:_this>` +
            `<vim25:name>${xmlEscape(dstDir)}</vim25:name>` +
            `<vim25:createParentDirectories>true</vim25:createParentDirectories>` +
            `</vim25:MakeDirectory>`,
        )
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          if (!/FileAlreadyExists/i.test(msg)) throw err;
        });
      commands.push({ cmd: "SOAP", args: ["MakeDirectory", dstDir] });

      const vdmRef = soap.serviceContent.virtualDiskManager ?? "ha-vdiskmanager";
      const copiedVmdks: string[] = [];
      for (let idx = 0; idx < sourceVmdks.length; idx++) {
        const srcDisk = sourceVmdks[idx]!;
        const dstDisk = idx === 0 ? `${dstDir}/${targetVm.name}.vmdk` : `${dstDir}/${targetVm.name}_${idx}.vmdk`;
        const diskXml = await soap.call(
          `<vim25:CopyVirtualDisk_Task>` +
            `<vim25:_this type="VirtualDiskManager">${xmlEscape(vdmRef)}</vim25:_this>` +
            `<vim25:sourceName>${xmlEscape(srcDisk)}</vim25:sourceName>` +
            `<vim25:destName>${xmlEscape(dstDisk)}</vim25:destName>` +
            `<vim25:force>true</vim25:force>` +
            `</vim25:CopyVirtualDisk_Task>`,
        );
        const diskTask = xmlUnescape(xmlTag(diskXml, "returnval") ?? "").trim();
        if (diskTask) await soap.waitTask(diskTask);
        copiedVmdks.push(dstDisk);
        commands.push({ cmd: "SOAP", args: ["CopyVirtualDisk_Task", srcDisk, dstDisk] });
      }

      const copyXml = await soap.call(
        `<vim25:CopyDatastoreFile_Task>` +
          `<vim25:_this type="FileManager">${xmlEscape(soap.serviceContent.fileManager)}</vim25:_this>` +
          `<vim25:sourceName>${xmlEscape(srcVmx)}</vim25:sourceName>` +
          `<vim25:destinationName>${xmlEscape(dstVmx)}</vim25:destinationName>` +
          `<vim25:force>true</vim25:force>` +
          `</vim25:CopyDatastoreFile_Task>`,
      );
      const copyTask = xmlUnescape(xmlTag(copyXml, "returnval") ?? "").trim();
      if (copyTask) await soap.waitTask(copyTask);
      commands.push({ cmd: "SOAP", args: ["CopyDatastoreFile_Task", srcVmx, dstVmx] });

      const regXml = await soap.call(
        `<vim25:RegisterVM_Task>` +
          `<vim25:_this type="Folder">ha-folder-vm</vim25:_this>` +
          `<vim25:path>${xmlEscape(dstVmx)}</vim25:path>` +
          `<vim25:name>${xmlEscape(targetVm.name)}</vim25:name>` +
          `<vim25:asTemplate>false</vim25:asTemplate>` +
          `<vim25:pool type="ResourcePool">ha-root-pool</vim25:pool>` +
          `</vim25:RegisterVM_Task>`,
      );
      const regTask = xmlUnescape(xmlTag(regXml, "returnval") ?? "").trim();
      const waited = regTask ? await soap.waitTask(regTask) : { taskId: "", resultXml: "" };
      const externalId = extractTaskResultRef(waited.resultXml);
      commands.push({ cmd: "SOAP", args: ["RegisterVM_Task", dstVmx] });
      return transport.okResult(
        "cloneVm",
        commands,
        `Cloned standalone ESXi VM ${sourceVm.name} -> ${targetVm.name}${externalId ? ` (${externalId})` : ""}`,
        { external_id: externalId, standalone_esxi: true, destination_vmx: dstVmx, destination_vmdks: copiedVmdks },
      );
    });
  } catch (err) {
    if (isRestrictedFreeEsxiFault(err)) {
      return transport.failResult("cloneVm", [{ cmd: "SOAP", args: ["CopyDatastoreFile_Task"] }], "Free ESXi license prohibits write API operations (RestrictedVersionFault).");
    }
    return transport.failResult("cloneVm", [{ cmd: "SOAP", args: ["CopyDatastoreFile_Task"] }], err);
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
      if (change.vcpus !== undefined) {
        specParts.push(`<vim25:numCPUs>${Math.max(1, Math.floor(change.vcpus))}</vim25:numCPUs>`);
        done.push("cpu");
      }
      if (change.memory_mb !== undefined) {
        specParts.push(`<vim25:memoryMB>${Math.max(256, Math.floor(change.memory_mb))}</vim25:memoryMB>`);
        done.push("memory");
      }
      if (change.notes !== undefined) {
        specParts.push(`<vim25:annotation>${xmlEscape(change.notes)}</vim25:annotation>`);
        done.push("notes");
      }
      if (change.add_disk_gb !== undefined) {
        const dsName = vm.datastore_path?.replace(/^\[|\]$/g, "") || "datastore1";
        const diskKb = Math.max(1, Math.round(change.add_disk_gb)) * 1024 * 1024;
        specParts.push(
          `<vim25:deviceChange>` +
            `<vim25:operation>add</vim25:operation>` +
            `<vim25:fileOperation>create</vim25:fileOperation>` +
            `<vim25:device xmlns="urn:vim25" xsi:type="vim25:VirtualDisk">` +
            `<vim25:key>-201</vim25:key>` +
            `<vim25:backing xsi:type="vim25:VirtualDiskFlatVer2BackingInfo"><vim25:fileName>[${xmlEscape(dsName)}]</vim25:fileName><vim25:diskMode>persistent</vim25:diskMode><vim25:thinProvisioned>true</vim25:thinProvisioned></vim25:backing>` +
            `<vim25:controllerKey>1000</vim25:controllerKey>` +
            `<vim25:capacityInKB>${diskKb}</vim25:capacityInKB>` +
            `</vim25:device>` +
            `</vim25:deviceChange>`,
        );
        done.push("disk");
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
