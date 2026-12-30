import {
  VcenterTransport,
  assertVcenterSafeId,
  xmlEscape,
  xmlTag,
  xmlUnescape,
} from "./transport.js";
import type {
  DriverExecutionResult,
  HypervisorHost,
  HypervisorVmSpec,
  LibraryDeploySpec,
  RemoteLibraryInfo,
  RemoteLibraryItem,
  TemplateDeploySpec,
  VcenterRestCall,
} from "./types.js";

const FORBIDDEN_CTRL_RE = /[\r\n\t\0]/;

function assertSafeVmLabel(value: string, label: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128 || FORBIDDEN_CTRL_RE.test(trimmed)) {
    throw new Error(`Invalid ${label}: "${value}"`);
  }
  return trimmed;
}

function assertSafeGuestHostname(value: string): string {
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$/.test(trimmed)) {
    throw new Error(`Invalid guest hostname: "${value}"`);
  }
  return trimmed;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function extractStringList(raw: unknown): string[] {
  const arr = Array.isArray(raw)
    ? raw
    : isPlainRecord(raw) && Array.isArray(raw.value)
      ? raw.value
      : [];
  return arr
    .filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
    .map((entry) => entry.trim());
}

function extractRecordList(raw: unknown): Array<Record<string, unknown>> {
  const arr = Array.isArray(raw)
    ? raw
    : isPlainRecord(raw) && Array.isArray(raw.value)
      ? raw.value
      : [];
  return arr.filter(isPlainRecord);
}

function extractRecord(raw: unknown): Record<string, unknown> {
  if (!isPlainRecord(raw)) {
    return {};
  }
  if ("value" in raw && isPlainRecord(raw.value)) {
    return raw.value;
  }
  return raw;
}

function extractDeployedId(raw: unknown): string | null {
  if (typeof raw === "string" && raw.trim().length > 0) {
    return assertVcenterSafeId(raw.trim().replace(/^"|"$/g, ""), "VM id");
  }
  if (!isPlainRecord(raw)) {
    return null;
  }
  if (typeof raw.value === "string" && raw.value.trim().length > 0) {
    return assertVcenterSafeId(raw.value.trim(), "VM id");
  }
  const obj = isPlainRecord(raw.value) ? raw.value : raw;
  for (const key of ["vm", "id"]) {
    const candidate = obj[key];
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return assertVcenterSafeId(candidate.trim(), "VM id");
    }
  }
  if (isPlainRecord(obj.resource_id) && typeof obj.resource_id.id === "string" && obj.resource_id.id.trim().length > 0) {
    return assertVcenterSafeId(obj.resource_id.id.trim(), "VM id");
  }
  return null;
}

function extractOvfFailureMessage(record: Record<string, unknown>): string {
  const messages: string[] = [];
  const collectFromList = (list: unknown): void => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (!isPlainRecord(item)) continue;
      if (typeof item.default_message === "string" && item.default_message.trim()) {
        messages.push(item.default_message.trim());
      } else if (isPlainRecord(item.message) && typeof item.message.default_message === "string" && item.message.default_message.trim()) {
        messages.push(item.message.default_message.trim());
      } else if (typeof item.message === "string" && item.message.trim()) {
        messages.push(item.message.trim());
      }
    }
  };
  if (isPlainRecord(record.error)) {
    collectFromList(record.error.errors);
    collectFromList(record.error.messages);
    if (typeof record.error.message === "string" && record.error.message.trim()) {
      messages.push(record.error.message.trim());
    }
  }
  collectFromList(record.messages);
  if (typeof record.message === "string" && record.message.trim()) {
    messages.push(record.message.trim());
  }
  return messages.length > 0 ? messages.join("; ") : "OVF library deployment failed on vCenter";
}

function extractTaskMoRef(resultXml: string): string | null {
  const nested = xmlTag(resultXml, "ManagedObjectReference") ?? xmlTag(resultXml, "val") ?? xmlTag(resultXml, "returnval");
  const stripped = xmlUnescape((nested ?? resultXml).replace(/<[^>]+>/g, "")).trim();
  if (!stripped) {
    return null;
  }
  return assertVcenterSafeId(stripped, "VirtualMachine ref");
}

interface PlacementRefs {
  folder: string;
  pool: string;
  datastore: string;
  host?: string;
}

async function resolvePlacement(
  transport: VcenterTransport,
  call: VcenterRestCall,
  overrides: {
    folderRef?: string;
    poolRef?: string;
    datastoreRef?: string;
    hostRef?: string;
    includeHost?: boolean;
  },
): Promise<PlacementRefs> {
  let folder = overrides.folderRef ? assertVcenterSafeId(overrides.folderRef, "Folder ref") : "";
  if (!folder) {
    const folders = extractRecordList(await transport.restJson<unknown>(call, "GET", "/api/vcenter/folder?type=VIRTUAL_MACHINE"));
    const preferred = folders.find((f) => f.name === "vm") ?? folders[0];
    const folderVal = preferred?.folder;
    if (typeof folderVal !== "string" || !folderVal.trim()) {
      throw new Error("vCenter VM folder not found");
    }
    folder = assertVcenterSafeId(folderVal.trim(), "Folder ref");
  }

  let pool = overrides.poolRef ? assertVcenterSafeId(overrides.poolRef, "ResourcePool ref") : "";
  if (!pool) {
    const pools = extractRecordList(await transport.restJson<unknown>(call, "GET", "/api/vcenter/resource-pool"));
    const poolVal = pools[0]?.resource_pool;
    if (typeof poolVal !== "string" || !poolVal.trim()) {
      throw new Error("vCenter resource pool not found");
    }
    pool = assertVcenterSafeId(poolVal.trim(), "ResourcePool ref");
  }

  let datastore = overrides.datastoreRef ? assertVcenterSafeId(overrides.datastoreRef, "Datastore ref") : "";
  if (!datastore) {
    const stores = extractRecordList(await transport.restJson<unknown>(call, "GET", "/api/vcenter/datastore"));
    const wantedName = process.env.OPENSPHERE_VCENTER_DATASTORE;
    const chosen = wantedName
      ? stores.find((d) => d.name === wantedName) ?? stores[0]
      : [...stores].sort((a, b) => (Number(b.free_space) || 0) - (Number(a.free_space) || 0))[0];
    const dsVal = chosen?.datastore;
    if (typeof dsVal !== "string" || !dsVal.trim()) {
      throw new Error("vCenter datastore not found");
    }
    datastore = assertVcenterSafeId(dsVal.trim(), "Datastore ref");
  }

  let hostRef = overrides.hostRef ? assertVcenterSafeId(overrides.hostRef, "HostSystem ref") : undefined;
  if (!hostRef && overrides.includeHost) {
    const hostRes = await call("GET", "/api/vcenter/host");
    if (hostRes.ok) {
      const text = (await hostRes.text()).trim();
      if (text) {
        const hosts = extractRecordList(JSON.parse(text) as unknown);
        const firstHost = hosts[0]?.host;
        if (typeof firstHost === "string" && firstHost.trim()) {
          hostRef = assertVcenterSafeId(firstHost.trim(), "HostSystem ref");
        }
      }
    }
  }

  return {
    folder,
    pool,
    datastore,
    ...(hostRef ? { host: hostRef } : {}),
  };
}

async function fetchLibraryEntityWithFallback(
  call: VcenterRestCall,
  prefixPath: string,
  entityId: string,
): Promise<Record<string, unknown>> {
  const safeId = assertVcenterSafeId(entityId, "Content Library id");
  const primaryPath = `${prefixPath}/id:${encodeURIComponent(safeId)}`;
  const primaryRes = await call("GET", primaryPath);
  if (primaryRes.ok) {
    const text = (await primaryRes.text()).trim();
    return text ? extractRecord(JSON.parse(text) as unknown) : {};
  }
  if (primaryRes.status === 404 || primaryRes.status === 400) {
    const fallbackPath = `${prefixPath}/${encodeURIComponent(safeId)}`;
    const fallbackRes = await call("GET", fallbackPath);
    if (fallbackRes.ok) {
      const text = (await fallbackRes.text()).trim();
      return text ? extractRecord(JSON.parse(text) as unknown) : {};
    }
    throw new Error(`vCenter GET ${fallbackPath}: ${await VcenterTransport.errorText(fallbackRes)}`);
  }
  throw new Error(`vCenter GET ${primaryPath}: ${await VcenterTransport.errorText(primaryRes)}`);
}

function mapRemoteItemType(rawType: string): RemoteLibraryItem["item_type"] | null {
  const normalized = rawType.trim().toLowerCase();
  if (normalized === "vm-template" || normalized === "template") return "template";
  if (normalized === "ovf") return "ovf";
  if (normalized === "ova") return "ova";
  if (normalized === "iso") return "iso";
  return null;
}

export async function rebindClonedVmNics(
  call: VcenterRestCall,
  vmRef: string,
  networkExternalId: string,
): Promise<void> {
  const safeVmRef = assertVcenterSafeId(vmRef, "VirtualMachine ref");
  const safeNetId = assertVcenterSafeId(networkExternalId, "network external id");
  const listPath = `/api/vcenter/vm/${encodeURIComponent(safeVmRef)}/hardware/ethernet`;
  const listRes = await call("GET", listPath);
  if (!listRes.ok) {
    throw new Error(`vCenter GET ${listPath}: ${await VcenterTransport.errorText(listRes)}`);
  }
  const rawText = (await listRes.text()).trim();
  if (!rawText) {
    return;
  }
  const parsed: unknown = JSON.parse(rawText);
  const items = Array.isArray(parsed)
    ? parsed
    : isPlainRecord(parsed) && Array.isArray(parsed.value)
      ? parsed.value
      : [];

  const nicIds: string[] = [];
  for (const entry of items) {
    if (typeof entry === "string" && entry.trim().length > 0) {
      nicIds.push(assertVcenterSafeId(entry.trim(), "NIC id"));
    } else if (isPlainRecord(entry)) {
      const candidate = entry.nic ?? entry.id ?? entry.key;
      if (typeof candidate === "string" && candidate.trim().length > 0) {
        nicIds.push(assertVcenterSafeId(candidate.trim(), "NIC id"));
      }
    }
  }

  if (nicIds.length === 0) {
    return;
  }

  const backingType = safeNetId.startsWith("dvportgroup-") ? "DISTRIBUTED_PORTGROUP" : "STANDARD_PORTGROUP";
  for (const nicId of nicIds) {
    const patchPath = `/api/vcenter/vm/${encodeURIComponent(safeVmRef)}/hardware/ethernet/${encodeURIComponent(nicId)}`;
    const patchRes = await call("PATCH", patchPath, {
      backing: {
        type: backingType,
        network: safeNetId,
      },
    });
    if (!patchRes.ok) {
      throw new Error(`vCenter PATCH ${patchPath}: ${await VcenterTransport.errorText(patchRes)}`);
    }
  }
}

export async function markVmAsTemplate(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
): Promise<DriverExecutionResult> {
  const base = transport.baseUrl(host);
  const vmRef = transport.vmRef(vm);
  const commands = [{ cmd: "SOAP MarkAsTemplate", args: [`${base}/sdk`, vmRef] }];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("markVmAsTemplate", commands, `vCenter MarkAsTemplate prepared for ${vmRef}`);
  }
  try {
    await transport.withSoap(host, async (soap) => {
      await soap.call(
        `<vim25:MarkAsTemplate><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this></vim25:MarkAsTemplate>`,
      );
    });
    return transport.okResult("markVmAsTemplate", commands, `vCenter MarkAsTemplate ${vmRef}: OK`);
  } catch (err: unknown) {
    return transport.failResult("markVmAsTemplate", commands, err);
  }
}

export async function markTemplateAsVm(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  opts?: { resourcePoolRef?: string; hostRef?: string },
): Promise<DriverExecutionResult> {
  const base = transport.baseUrl(host);
  const vmRef = transport.vmRef(vm);
  const commands = [{ cmd: "SOAP MarkAsVirtualMachine", args: [`${base}/sdk`, vmRef] }];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("markTemplateAsVm", commands, `vCenter MarkAsVirtualMachine prepared for ${vmRef}`);
  }
  try {
    let poolRef = opts?.resourcePoolRef ? assertVcenterSafeId(opts.resourcePoolRef, "ResourcePool ref") : "";
    let hostRef = opts?.hostRef ? assertVcenterSafeId(opts.hostRef, "HostSystem ref") : undefined;

    if (!poolRef || !hostRef) {
      await transport.withRest(host, async (call) => {
        if (!poolRef) {
          const pools = extractRecordList(await transport.restJson<unknown>(call, "GET", "/api/vcenter/resource-pool"));
          const poolVal = pools[0]?.resource_pool;
          if (typeof poolVal !== "string" || !poolVal.trim()) {
            throw new Error("vCenter resource pool not found for MarkAsVirtualMachine");
          }
          poolRef = assertVcenterSafeId(poolVal.trim(), "ResourcePool ref");
        }
        if (!hostRef) {
          const hostRes = await call("GET", "/api/vcenter/host");
          if (hostRes.ok) {
            const text = (await hostRes.text()).trim();
            if (text) {
              const hosts = extractRecordList(JSON.parse(text) as unknown);
              const firstHost = hosts[0]?.host;
              if (typeof firstHost === "string" && firstHost.trim()) {
                hostRef = assertVcenterSafeId(firstHost.trim(), "HostSystem ref");
              }
            }
          }
        }
      });
    }

    const hostTag = hostRef ? `<vim25:host type="HostSystem">${xmlEscape(hostRef)}</vim25:host>` : "";
    await transport.withSoap(host, async (soap) => {
      await soap.call(
        `<vim25:MarkAsVirtualMachine><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:pool type="ResourcePool">${xmlEscape(poolRef)}</vim25:pool>${hostTag}</vim25:MarkAsVirtualMachine>`,
      );
    });
    return transport.okResult(
      "markTemplateAsVm",
      commands,
      `vCenter MarkAsVirtualMachine ${vmRef} (pool ${poolRef}): OK`,
      { resource_pool: poolRef, ...(hostRef ? { host: hostRef } : {}) },
    );
  } catch (err: unknown) {
    return transport.failResult("markTemplateAsVm", commands, err);
  }
}

export async function cloneVmToTemplate(
  transport: VcenterTransport,
  host: HypervisorHost,
  sourceVm: HypervisorVmSpec,
  templateName: string,
  opts?: { folderRef?: string; datastoreRef?: string; poolRef?: string },
): Promise<DriverExecutionResult> {
  const base = transport.baseUrl(host);
  const srcRef = transport.vmRef(sourceVm);
  const safeName = assertSafeVmLabel(templateName, "template name");
  const commands = [{ cmd: "SOAP CloneVM_Task", args: [`${base}/sdk`, srcRef, safeName] }];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("cloneVmToTemplate", commands, `vCenter CloneVM_Task (template=true) prepared for ${safeName}`);
  }
  try {
    const placement = await transport.withRest(host, (call) =>
      resolvePlacement(transport, call, {
        folderRef: opts?.folderRef,
        datastoreRef: opts?.datastoreRef,
        poolRef: opts?.poolRef,
      }),
    );

    const dsTag = `<vim25:datastore type="Datastore">${xmlEscape(placement.datastore)}</vim25:datastore>`;
    const poolTag = `<vim25:pool type="ResourcePool">${xmlEscape(placement.pool)}</vim25:pool>`;

    const externalId = await transport.withSoap(host, async (soap) => {
      const taskResp = await soap.call(
        `<vim25:CloneVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(srcRef)}</vim25:_this><vim25:folder type="Folder">${xmlEscape(placement.folder)}</vim25:folder><vim25:name>${xmlEscape(safeName)}</vim25:name><vim25:spec><vim25:location>${dsTag}${poolTag}</vim25:location><vim25:template>true</vim25:template><vim25:powerOn>false</vim25:powerOn></vim25:spec></vim25:CloneVM_Task>`,
      );
      const rawTask = xmlTag(taskResp, "returnval");
      const taskId = rawTask ? xmlUnescape(rawTask).trim() : "";
      if (!taskId) {
        throw new Error("vCenter CloneVM_Task did not return a Task reference");
      }
      const { resultXml } = await soap.waitTask(taskId);
      const createdRef = extractTaskMoRef(resultXml);
      if (!createdRef) {
        throw new Error("vCenter CloneVM_Task completed without returning a VirtualMachine reference");
      }
      return createdRef;
    });

    return transport.okResult(
      "cloneVmToTemplate",
      commands,
      `vCenter cloned ${srcRef} to template ${safeName} (${externalId})`,
      { external_id: externalId },
    );
  } catch (err: unknown) {
    return transport.failResult("cloneVmToTemplate", commands, err);
  }
}

export async function deployVmFromTemplate(
  transport: VcenterTransport,
  host: HypervisorHost,
  templateVm: HypervisorVmSpec,
  spec: TemplateDeploySpec,
): Promise<DriverExecutionResult> {
  const base = transport.baseUrl(host);
  const tplRef = transport.vmRef(templateVm);
  const safeName = assertSafeVmLabel(spec.name, "VM name");
  const commands = [{ cmd: "SOAP CloneVM_Task", args: [`${base}/sdk`, tplRef, safeName] }];
  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun("deployVmFromTemplate", commands, `vCenter DeployFromTemplate prepared for ${safeName}`);
  }
  try {
    const placement = await transport.withRest(host, (call) =>
      resolvePlacement(transport, call, {
        datastoreRef: spec.datastore_external_id,
        hostRef: spec.host_external_id,
      }),
    );

    const dsTag = `<vim25:datastore type="Datastore">${xmlEscape(placement.datastore)}</vim25:datastore>`;
    const poolTag = `<vim25:pool type="ResourcePool">${xmlEscape(placement.pool)}</vim25:pool>`;
    const hostTag = placement.host ? `<vim25:host type="HostSystem">${xmlEscape(placement.host)}</vim25:host>` : "";

    // vim25 VirtualMachineCloneSpec WSDL element sequence: location, template, config?, customization?, powerOn
    const configTag =
      spec.notes !== undefined && spec.notes.length > 0
        ? `<vim25:config><vim25:annotation>${xmlEscape(spec.notes)}</vim25:annotation></vim25:config>`
        : "";

    let customizationTag = "";
    if (spec.guest_hostname !== undefined && spec.guest_hostname.trim().length > 0) {
      const safeHostname = assertSafeGuestHostname(spec.guest_hostname);
      customizationTag = `<vim25:customization><vim25:identity xsi:type="CustomizationLinuxPrep"><vim25:hostName xsi:type="CustomizationFixedName"><vim25:name>${xmlEscape(safeHostname)}</vim25:name></vim25:hostName><vim25:domain>local</vim25:domain></vim25:identity><vim25:globalIPSettings/></vim25:customization>`;
    }

    const powerOn = Boolean(spec.power_on);
    const netExtId =
      spec.network_external_id !== undefined && spec.network_external_id.trim().length > 0
        ? assertVcenterSafeId(spec.network_external_id.trim(), "network external id")
        : undefined;
    const clonePowerOn = powerOn && !netExtId;

    const externalId = await transport.withSoap(host, async (soap) => {
      const taskResp = await soap.call(
        `<vim25:CloneVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(tplRef)}</vim25:_this><vim25:folder type="Folder">${xmlEscape(placement.folder)}</vim25:folder><vim25:name>${xmlEscape(safeName)}</vim25:name><vim25:spec><vim25:location>${dsTag}${poolTag}${hostTag}</vim25:location><vim25:template>false</vim25:template>${configTag}${customizationTag}<vim25:powerOn>${clonePowerOn ? "true" : "false"}</vim25:powerOn></vim25:spec></vim25:CloneVM_Task>`,
      );
      const rawTask = xmlTag(taskResp, "returnval");
      const taskId = rawTask ? xmlUnescape(rawTask).trim() : "";
      if (!taskId) {
        throw new Error("vCenter CloneVM_Task did not return a Task reference");
      }
      const { resultXml } = await soap.waitTask(taskId);
      const createdRef = extractTaskMoRef(resultXml);
      if (!createdRef) {
        throw new Error("vCenter CloneVM_Task completed without returning a VirtualMachine reference");
      }
      return createdRef;
    });

    if (netExtId) {
      await transport.withRest(host, async (call) => {
        await rebindClonedVmNics(call, externalId, netExtId);
        if (powerOn) {
          const powerRes = await call("POST", `/api/vcenter/vm/${encodeURIComponent(externalId)}/power?action=start`);
          if (!powerRes.ok) {
            throw new Error(
              `vCenter deployed ${externalId} from template ${tplRef}, but power-on failed: ${await VcenterTransport.errorText(powerRes)}`,
            );
          }
        }
      });
    }
    return transport.okResult(
      "deployVmFromTemplate",
      commands,
      `vCenter deployed ${safeName} (${externalId}) from template ${tplRef}`,
      { external_id: externalId },
    );
  } catch (err: unknown) {
    return transport.failResult("deployVmFromTemplate", commands, err);
  }
}

export async function listRemoteContentLibraries(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<{ libraries: RemoteLibraryInfo[]; items: RemoteLibraryItem[] }> {
  if (!transport.canExecuteLiveHttp()) {
    return { libraries: [], items: [] };
  }
  return transport.withRest(host, async (call) => {
    const rawLibs = await transport.restJson<unknown>(call, "GET", "/api/content/library");
    const libIds = extractStringList(rawLibs);
    const libraries: RemoteLibraryInfo[] = [];
    const items: RemoteLibraryItem[] = [];

    for (const rawLibId of libIds) {
      const libRecord = await fetchLibraryEntityWithFallback(call, "/api/content/library", rawLibId);
      const libId = typeof libRecord.id === "string" && libRecord.id.trim() ? libRecord.id.trim() : rawLibId;
      const libName = typeof libRecord.name === "string" && libRecord.name.trim() ? libRecord.name.trim() : libId;
      const libType = typeof libRecord.type === "string" && libRecord.type.trim() ? libRecord.type.trim() : "LOCAL";
      const libDesc = typeof libRecord.description === "string" ? libRecord.description : "";

      libraries.push({
        id: libId,
        name: libName,
        type: libType,
        description: libDesc,
      });

      const safeLibId = assertVcenterSafeId(libId, "Content Library id");
      const rawItems = await transport.restJson<unknown>(
        call,
        "GET",
        `/api/content/library/item?library_id=${encodeURIComponent(safeLibId)}`,
      );
      const itemIds = extractStringList(rawItems);

      for (const rawItemId of itemIds) {
        const itemRecord = await fetchLibraryEntityWithFallback(call, "/api/content/library/item", rawItemId);
        const rawType = typeof itemRecord.type === "string" ? itemRecord.type : "";
        const mappedType = mapRemoteItemType(rawType);
        if (!mappedType) {
          continue;
        }
        const itemExternalId =
          typeof itemRecord.id === "string" && itemRecord.id.trim() ? itemRecord.id.trim() : rawItemId;
        const itemName =
          typeof itemRecord.name === "string" && itemRecord.name.trim() ? itemRecord.name.trim() : itemExternalId;
        let sizeMb = 0;
        if (typeof itemRecord.size_mb === "number" && Number.isFinite(itemRecord.size_mb)) {
          sizeMb = Math.max(0, Math.round(itemRecord.size_mb));
        } else if (typeof itemRecord.size === "number" && Number.isFinite(itemRecord.size) && itemRecord.size > 0) {
          sizeMb = Math.max(1, Math.round(itemRecord.size / (1024 * 1024)));
        }
        const createdAt =
          typeof itemRecord.creation_time === "string" && itemRecord.creation_time.trim()
            ? itemRecord.creation_time.trim()
            : typeof itemRecord.created_at === "string" && itemRecord.created_at.trim()
              ? itemRecord.created_at.trim()
              : new Date().toISOString();

        items.push({
          external_id: itemExternalId,
          library_id: libId,
          library_name: libName,
          name: itemName,
          item_type: mappedType,
          size_mb: sizeMb,
          description: typeof itemRecord.description === "string" ? itemRecord.description : "",
          created_at: createdAt,
        });
      }
    }

    return { libraries, items };
  });
}

export async function deployContentLibraryItem(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: LibraryDeploySpec,
): Promise<DriverExecutionResult> {
  const base = transport.baseUrl(host);
  const safeItemId = assertVcenterSafeId(spec.item_external_id, "Content Library item id");
  const safeName = assertSafeVmLabel(spec.name, "VM name");
  const deployPath =
    spec.item_type === "template"
      ? `/api/vcenter/vm-template/library-items/${encodeURIComponent(safeItemId)}?action=deploy`
      : `/api/vcenter/ovf/library-item/${encodeURIComponent(safeItemId)}?action=deploy`;
  const commands = [{ cmd: "HTTPS POST", args: [`${base}${deployPath}`, safeName] }];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "deployContentLibraryItem",
      commands,
      `vCenter Content Library deploy prepared for ${safeName}`,
    );
  }

  try {
    const externalId = await transport.withRest(host, async (call) => {
      const placement = await resolvePlacement(transport, call, {
        folderRef: spec.folder_external_id,
        poolRef: spec.resource_pool_external_id,
        datastoreRef: spec.datastore_external_id,
        hostRef: spec.host_external_id,
        includeHost: true,
      });

      const netExtId =
        spec.network_external_id !== undefined && spec.network_external_id.trim().length > 0
          ? assertVcenterSafeId(spec.network_external_id.trim(), "network external id")
          : undefined;

      if (spec.item_type === "template") {
        const payload = {
          name: safeName,
          powered_on: Boolean(spec.power_on) && !netExtId,
          placement: {
            folder: placement.folder,
            resource_pool: placement.pool,
            ...(placement.host ? { host: placement.host } : {}),
          },
          vm_home_storage: { datastore: placement.datastore },
          disk_storage: { datastore: placement.datastore },
        };
        const raw = await transport.restJson<unknown>(call, "POST", deployPath, payload);
        const vmId = extractDeployedId(raw);
        if (!vmId) {
          throw new Error("vCenter vm-template library deployment returned no VM identifier");
        }
        if (netExtId) {
          await rebindClonedVmNics(call, vmId, netExtId);
          if (spec.power_on) {
            const powerRes = await call("POST", `/api/vcenter/vm/${encodeURIComponent(vmId)}/power?action=start`);
            if (!powerRes.ok) {
              throw new Error(
                `vCenter deployed ${vmId} from vm-template library item, but power-on failed: ${await VcenterTransport.errorText(powerRes)}`,
              );
            }
          }
        }
        return vmId;
      }

      const payload = {
        target: {
          resource_pool_id: placement.pool,
          folder_id: placement.folder,
          ...(placement.host ? { host_id: placement.host } : {}),
        },
        deployment_spec: {
          name: safeName,
          accept_all_EULA: true,
          default_datastore_id: placement.datastore,
        },
      };
      const raw = await transport.restJson<unknown>(call, "POST", deployPath, payload);
      const resultRecord = extractRecord(raw);
      if (resultRecord.succeeded === false) {
        throw new Error(`vCenter OVF library deployment failed: ${extractOvfFailureMessage(resultRecord)}`);
      }
      const vmId = extractDeployedId(raw);
      if (!vmId) {
        throw new Error("vCenter OVF library deployment returned no VM identifier");
      }

      if (netExtId) {
        await rebindClonedVmNics(call, vmId, netExtId);
      }

      if (spec.power_on) {
        const powerRes = await call("POST", `/api/vcenter/vm/${encodeURIComponent(vmId)}/power?action=start`);
        if (!powerRes.ok) {
          throw new Error(
            `vCenter deployed ${vmId} from OVF library item, but power-on failed: ${await VcenterTransport.errorText(powerRes)}`,
          );
        }
      }
      return vmId;
    });

    return transport.okResult(
      "deployContentLibraryItem",
      commands,
      `vCenter deployed ${safeName} (${externalId}) from Content Library item ${safeItemId}`,
      { external_id: externalId },
    );
  } catch (err: unknown) {
    return transport.failResult("deployContentLibraryItem", commands, err);
  }
}
