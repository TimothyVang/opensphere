import {
  assertVcenterSafeId,
  VcenterTransport,
  xmlEscape,
  xmlTag,
  xmlUnescape,
} from "./transport.js";
import type {
  DriverExecutionResult,
  HypervisorHost,
  HypervisorVmSpec,
  VcenterRelocateSpec,
  VcenterRestCall,
} from "./types.js";

export interface VcenterRelocateHostTarget {
  host: string;
  name: string;
  connection_state: string;
  power_state: string;
}

export interface VcenterRelocateDatastoreTarget {
  datastore: string;
  name: string;
  type: string;
  free_space: number;
  capacity: number;
  free_gb: number;
  capacity_gb: number;
}

export interface VcenterRelocateResourcePoolTarget {
  resource_pool: string;
  name: string;
}

export interface VcenterRelocateTargets {
  hosts: VcenterRelocateHostTarget[];
  datastores: VcenterRelocateDatastoreTarget[];
  resource_pools: VcenterRelocateResourcePoolTarget[];
}

interface VcenterRestHostItem {
  host?: unknown;
  name?: unknown;
  connection_state?: unknown;
  power_state?: unknown;
}

interface VcenterRestDatastoreItem {
  datastore?: unknown;
  name?: unknown;
  type?: unknown;
  free_space?: unknown;
  capacity?: unknown;
}

interface VcenterRestResourcePoolItem {
  resource_pool?: unknown;
  name?: unknown;
}

interface VcenterRestDiskEntry {
  key?: unknown;
  disk?: unknown;
}

interface VcenterRestVmPayload {
  disks?: unknown;
  value?: { disks?: unknown };
}

function unwrapRestList<T extends object>(raw: unknown): T[] {
  if (Array.isArray(raw)) {
    return raw.filter((entry): entry is T => entry !== null && typeof entry === "object" && !Array.isArray(entry));
  }
  if (raw !== null && typeof raw === "object" && "value" in raw) {
    const inner = raw.value;
    if (Array.isArray(inner)) {
      return inner.filter((entry): entry is T => entry !== null && typeof entry === "object" && !Array.isArray(entry));
    }
  }
  return [];
}

function extractVmDiskIds(raw: unknown): string[] {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return [];
  }
  const payload = raw as VcenterRestVmPayload;
  const disks =
    payload.value !== null && typeof payload.value === "object" && "disks" in payload.value
      ? payload.value.disks
      : payload.disks;
  if (disks === null || typeof disks !== "object") {
    return [];
  }
  const ids: string[] = [];
  if (Array.isArray(disks)) {
    for (const entry of disks) {
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
      const typed = entry as VcenterRestDiskEntry;
      const candidate =
        typeof typed.key === "string"
          ? typed.key
          : typeof typed.disk === "string"
            ? typed.disk
            : "";
      if (candidate) {
        ids.push(assertVcenterSafeId(candidate, "VM disk key"));
      }
    }
    return ids;
  }
  for (const key of Object.keys(disks)) {
    if (key) {
      ids.push(assertVcenterSafeId(key, "VM disk key"));
    }
  }
  return ids;
}

async function restListOptional<T extends object>(call: VcenterRestCall, path: string): Promise<T[]> {
  const res = await call("GET", path);
  if (res.status === 404 || res.status === 501) {
    return [];
  }
  if (!res.ok) {
    throw new Error(`vCenter GET ${path}: ${await VcenterTransport.errorText(res)}`);
  }
  const text = (await res.text()).trim();
  if (!text) {
    return [];
  }
  return unwrapRestList<T>(JSON.parse(text) as unknown);
}

export async function listVcenterRelocateTargets(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<VcenterRelocateTargets> {
  if (!transport.canExecuteLiveHttp()) {
    return { hosts: [], datastores: [], resource_pools: [] };
  }

  return transport.withRest(host, async (call) => {
    const [rawHosts, rawDatastores, rawPools] = await Promise.all([
      transport.restJson<unknown>(call, "GET", "/api/vcenter/host"),
      transport.restJson<unknown>(call, "GET", "/api/vcenter/datastore"),
      restListOptional<VcenterRestResourcePoolItem>(call, "/api/vcenter/resource-pool"),
    ]);

    const hosts: VcenterRelocateHostTarget[] = unwrapRestList<VcenterRestHostItem>(rawHosts)
      .map((item) => ({
        host: typeof item.host === "string" ? item.host.trim() : "",
        name: typeof item.name === "string" && item.name.trim() ? item.name.trim() : String(item.host ?? ""),
        connection_state: typeof item.connection_state === "string" ? item.connection_state : "CONNECTED",
        power_state: typeof item.power_state === "string" ? item.power_state : "POWERED_ON",
      }))
      .filter((item) => item.host.length > 0);

    const datastores: VcenterRelocateDatastoreTarget[] = unwrapRestList<VcenterRestDatastoreItem>(rawDatastores)
      .map((item) => {
        const freeSpace = Number(item.free_space ?? 0);
        const capacity = Number(item.capacity ?? freeSpace);
        return {
          datastore: typeof item.datastore === "string" ? item.datastore.trim() : "",
          name:
            typeof item.name === "string" && item.name.trim()
              ? item.name.trim()
              : String(item.datastore ?? ""),
          type: typeof item.type === "string" && item.type.trim() ? item.type.trim() : "VMFS",
          free_space: Number.isFinite(freeSpace) ? freeSpace : 0,
          capacity: Number.isFinite(capacity) ? capacity : 0,
          free_gb: Number.isFinite(freeSpace) ? Math.round(freeSpace / 1024 ** 3) : 0,
          capacity_gb: Number.isFinite(capacity) ? Math.round(capacity / 1024 ** 3) : 0,
        };
      })
      .filter((item) => item.datastore.length > 0);

    const resource_pools: VcenterRelocateResourcePoolTarget[] = rawPools
      .map((item) => ({
        resource_pool: typeof item.resource_pool === "string" ? item.resource_pool.trim() : "",
        name:
          typeof item.name === "string" && item.name.trim()
            ? item.name.trim()
            : String(item.resource_pool ?? ""),
      }))
      .filter((item) => item.resource_pool.length > 0);

    return { hosts, datastores, resource_pools };
  });
}

export async function relocateVcenterVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  spec: VcenterRelocateSpec,
): Promise<DriverExecutionResult> {
  const vmRef = transport.vmRef(vm);
  const base = transport.baseUrl(host);

  const targetHostRef = spec.target_host_external_id?.trim()
    ? assertVcenterSafeId(spec.target_host_external_id.trim(), "target host MoRef")
    : undefined;
  const targetDsRef = spec.target_datastore_external_id?.trim()
    ? assertVcenterSafeId(spec.target_datastore_external_id.trim(), "target datastore MoRef")
    : undefined;
  const targetPoolRef = spec.target_pool_external_id?.trim()
    ? assertVcenterSafeId(spec.target_pool_external_id.trim(), "target resource pool MoRef")
    : undefined;
  const targetFolderRef = spec.target_folder_external_id?.trim()
    ? assertVcenterSafeId(spec.target_folder_external_id.trim(), "target folder MoRef")
    : undefined;

  if (!targetHostRef && !targetDsRef && !targetPoolRef && !targetFolderRef) {
    return transport.failResult(
      "relocateVm",
      [],
      "relocateVm requires at least one of target_host_external_id, target_datastore_external_id, target_pool_external_id, or target_folder_external_id",
    );
  }

  const placement: Record<string, string> = {
    ...(targetHostRef ? { host: targetHostRef } : {}),
    ...(targetDsRef ? { datastore: targetDsRef } : {}),
    ...(targetPoolRef ? { resource_pool: targetPoolRef } : {}),
    ...(targetFolderRef ? { folder: targetFolderRef } : {}),
  };

  const restPath = `/api/vcenter/vm/${vmRef}?action=relocate`;
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "HTTPS POST", args: [`${base}${restPath}`] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("relocateVm", commands, `vCenter relocate ${vmRef} prepared`, {
      vm_ref: vmRef,
      placement,
    });
  }

  try {
    const restOutcome = await transport.withRest(host, async (call) => {
      let diskMap: Record<string, { datastore: string }> | undefined;
      if (targetDsRef) {
        const vmRes = await call("GET", `/api/vcenter/vm/${vmRef}`);
        if (vmRes.ok) {
          const text = (await vmRes.text()).trim();
          if (text) {
            const diskIds = extractVmDiskIds(JSON.parse(text) as unknown);
            if (diskIds.length > 0) {
              diskMap = Object.fromEntries(diskIds.map((diskId) => [diskId, { datastore: targetDsRef }]));
            }
          }
        }
      }

      const relocatePayload: Record<string, unknown> = {
        placement,
        ...(diskMap ? { disks: diskMap } : {}),
      };

      const res = await call("POST", restPath, { spec: relocatePayload });
      if (res.status === 404 || res.status === 501) {
        return { fallbackToSoap: true as const, diskMap };
      }
      if (!res.ok) {
        throw new Error(`vCenter relocate ${vmRef} refused: ${await VcenterTransport.errorText(res)}`);
      }
      return { fallbackToSoap: false as const, diskMap };
    });

    if (!restOutcome.fallbackToSoap) {
      return transport.okResult("relocateVm", commands, `Relocated VM ${vmRef} via vCenter REST`, {
        protocol: "rest",
        vm_ref: vmRef,
        placement,
        ...(restOutcome.diskMap ? { disks: restOutcome.diskMap } : {}),
      });
    }

    commands.push({ cmd: "SOAP RelocateVM_Task", args: [`${base}/sdk`, vmRef] });
    const soapResult = await transport.withSoap(host, async (soap) => {
      // vim25 VirtualMachineRelocateSpec XSD element sequence: folder, datastore, pool, host
      const folderTag = targetFolderRef
        ? `<vim25:folder type="Folder">${xmlEscape(targetFolderRef)}</vim25:folder>`
        : "";
      const dsTag = targetDsRef
        ? `<vim25:datastore type="Datastore">${xmlEscape(targetDsRef)}</vim25:datastore>`
        : "";
      const poolTag = targetPoolRef
        ? `<vim25:pool type="ResourcePool">${xmlEscape(targetPoolRef)}</vim25:pool>`
        : "";
      const hostTag = targetHostRef
        ? `<vim25:host type="HostSystem">${xmlEscape(targetHostRef)}</vim25:host>`
        : "";

      const taskXml = await soap.call(
        `<vim25:RelocateVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:spec>${folderTag}${dsTag}${poolTag}${hostTag}</vim25:spec></vim25:RelocateVM_Task>`,
      );
      const rawTask = xmlTag(taskXml, "returnval");
      const taskId = rawTask !== null ? xmlUnescape(rawTask).trim() : "";
      if (!taskId) {
        throw new Error(`vCenter RelocateVM_Task for ${vmRef} returned no task id`);
      }
      await soap.waitTask(taskId);
      return taskId;
    });

    return transport.okResult(
      "relocateVm",
      commands,
      `Relocated VM ${vmRef} via SOAP RelocateVM_Task (${soapResult})`,
      {
        protocol: "soap",
        task_id: soapResult,
        vm_ref: vmRef,
        placement,
      },
    );
  } catch (err: unknown) {
    return transport.failResult("relocateVm", commands, err);
  }
}
