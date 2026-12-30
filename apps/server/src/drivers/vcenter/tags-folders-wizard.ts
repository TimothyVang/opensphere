import { resolveTargetEsxiHostRef } from "./host-system.js";
import { VcenterTransport, assertVcenterSafeId, xmlAllBlocks, xmlAttr, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { HypervisorHost, HypervisorVmSpec, VcenterSoapSession } from "./types.js";

export type MetadataAction = "create_category" | "delete_category" | "create_tag" | "delete_tag" | "define_custom_field" | "remove_custom_field" | "create_folder" | "delete_folder" | "attach_tag" | "detach_tag" | "set_custom_attribute" | "move_folder";
export interface WizardSpec { name: string; host_id: string; datastore_id: string; network_id: string; guest_os: string; vcpus: number; memory_mb: number; disk_gb: number; hardware_version?: string; iso_datastore_path?: string; storage_policy_id?: string; folder_ref?: string; power_on?: boolean }
const unwrap = (v: unknown): unknown => v !== null && typeof v === "object" && !Array.isArray(v) && "value" in v ? (v as Record<string, unknown>).value : v;
const val = (input: Record<string, unknown>, key: string): string => { const v = input[key]; if (typeof v !== "string" || !v.trim() || v.length > 1024) throw new Error(`Invalid ${key}`); return v; };
const ref = (input: Record<string, unknown>, key: string): string => assertVcenterSafeId(val(input, key), key);
const text = (xml: string, tag: string): string => xmlUnescape(xmlTag(xml, tag) ?? "");
async function task(soap: VcenterSoapSession, response: string): Promise<void> { const id = text(response, "returnval"); if (!id) throw new Error("vCenter returned no task reference"); await soap.waitTask(assertVcenterSafeId(id), 120_000); }
async function request(transport: VcenterTransport, host: HypervisorHost, method: string, path: string, body?: unknown): Promise<unknown> { return transport.withRest(host, async call => unwrap(await transport.restJson<unknown>(call, method, path, body))); }

export async function catalogAffectedVmRefs(transport: VcenterTransport, host: HypervisorHost, input: Record<string, unknown>): Promise<string[]> {
  const action = val(input, "action");
  if (action === "delete_tag" || action === "delete_category") {
    const tags = action === "delete_tag" ? [ref(input, "tag_id")] : await request(transport, host, "POST", "/api/cis/tagging/tag?action=list-tags-for-category", { category_id: ref(input, "category_id") });
    if (!Array.isArray(tags) || tags.some(tag => typeof tag !== "string")) throw new Error("Invalid vCenter tag list");
    const vms = new Set<string>();
    for (const tag of tags) {
      const objects = await request(transport, host, "POST", `/api/cis/tagging/tag-association/${encodeURIComponent(tag)}?action=list-attached-objects`);
      if (!Array.isArray(objects)) throw new Error("Invalid vCenter attached object list");
      for (const object of objects) {
        if (!object || typeof object !== "object" || Array.isArray(object)) throw new Error("Invalid vCenter attached object");
        const item = object as Record<string, unknown>;
        if (item.type === "VirtualMachine") { if (typeof item.id !== "string" || !item.id) throw new Error("Invalid VM reference"); vms.add(item.id); }
      }
    }
    return [...vms];
  }
  return transport.withSoap(host, async soap => {
    if (action === "remove_custom_field") {
      const view = await soap.createContainerView("VirtualMachine");
      try {
        const objects = view.refs.length ? await soap.retrieveProps("VirtualMachine", view.refs, ["customValue"]) : [];
        return objects.filter(o => {
          const xml = o.props.get("customValue") ?? "";
          return [...xmlAllBlocks(xml, "CustomFieldStringValue"), ...xmlAllBlocks(xml, "CustomFieldValue")].some(block => Number(text(block, "key")) === Number(input.key));
        }).map(o => o.ref);
      } finally { await view.destroy(); }
    }
    if (action !== "delete_folder") throw new Error("Invalid metadata action");
    const pending = [ref(input, "folder_ref")], seen = new Set<string>(), vms = new Set<string>();
    while (pending.length) {
      const folder = pending.pop()!;
      if (seen.has(folder)) continue;
      seen.add(folder);
      const object = (await soap.retrieveProps("Folder", [folder], ["childEntity"]))[0];
      if (!object) throw new Error("Folder not found");
      for (const block of xmlAllBlocks(object.props.get("childEntity") ?? "", "ManagedObjectReference")) {
        const type = xmlAttr(block, "ManagedObjectReference", "type"), id = text(block, "ManagedObjectReference");
        if (type === "VirtualMachine") vms.add(assertVcenterSafeId(id, "VM reference"));
        else if (type === "Folder") pending.push(assertVcenterSafeId(id, "folder reference"));
      }
    }
    return [...vms];
  });
}
async function mapBounded<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const idx = next++;
      out[idx] = await fn(items[idx]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return out;
}
export async function catalog(transport: VcenterTransport, host: HypervisorHost): Promise<unknown> {
  const [categories, tags, folders, custom_fields] = await Promise.all([
    request(transport, host, "GET", "/api/cis/tagging/category"), request(transport, host, "GET", "/api/cis/tagging/tag"), request(transport, host, "GET", "/api/vcenter/folder?type=VIRTUAL_MACHINE"),
    transport.withSoap(host, async soap => { const manager = soap.serviceContent.customFieldsManager; if (!manager) throw new Error("CustomFieldsManager unavailable"); const p = (await soap.retrieveProps("CustomFieldsManager", [manager], ["field"]))[0]; return xmlAllBlocks(p?.props.get("field") ?? "", "CustomFieldDef").map(b => ({ key: Number(text(b, "key")), name: text(b, "name") })); }),
  ]);
  const details = async (kind: string, values: unknown): Promise<unknown[]> =>
    Array.isArray(values)
      ? mapBounded(values, 8, async (id) => {
          if (typeof id !== "string") return id;
          const item = await request(transport, host, "GET", `/api/cis/tagging/${kind}/${encodeURIComponent(id)}`);
          return item && typeof item === "object" && !Array.isArray(item) ? { ...item, id } : { id };
        })
      : [];
  return { categories: await details("category", categories), tags: await details("tag", tags), custom_fields, folders: Array.isArray(folders) ? folders : [] };
}
export async function vmMetadata(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<unknown> {
  const id = transport.vmRef(vm);
  const [tags, props] = await Promise.all([request(transport, host, "POST", "/api/cis/tagging/tag-association?action=list-attached-tags", { object_id: { type: "VirtualMachine", id } }), transport.withSoap(host, async s => (await s.retrieveProps("VirtualMachine", [id], ["customValue", "availableField", "parent", "config.version"]))[0])]);
  if (!props) throw new Error("VM not found");
  const availXml = props.props.get("availableField") ?? "";
  const availBlocks = xmlAllBlocks(availXml, "CustomFieldDef");
  const fields = (availBlocks.length ? availBlocks : xmlAllBlocks(availXml, "availableField")).map(b => ({ key: Number(text(b, "key")), name: text(b, "name") }));
  const cvXml = props.props.get("customValue") ?? "";
  const cvBlocks = xmlAllBlocks(cvXml, "CustomFieldStringValue");
  const custom_attributes = (cvBlocks.length ? cvBlocks : xmlAllBlocks(cvXml, "CustomFieldValue")).map(b => ({ key: Number(text(b, "key")), name: fields.find(f => f.key === Number(text(b, "key")))?.name ?? "", value: text(b, "value") }));
  return { vm_id: vm.id, tags: Array.isArray(tags) ? tags : [], custom_attributes, folder_ref: props.text("parent"), hardware_version: props.text("config.version") };
}
export async function mutateMetadata(transport: VcenterTransport, host: HypervisorHost, input: Record<string, unknown>, vm?: HypervisorVmSpec): Promise<unknown> {
  const action = val(input, "action") as MetadataAction;
  const vmRef = vm ? transport.vmRef(vm) : "";
  if (action === "create_category") { const id = await request(transport, host, "POST", "/api/cis/tagging/category", { name: val(input, "name"), description: typeof input.description === "string" ? input.description : "", cardinality: input.cardinality === "SINGLE" ? "SINGLE" : "MULTIPLE", associable_types: ["VirtualMachine"] }); return typeof id === "string" ? { ok: true, id, category_id: id } : id; }
  if (action === "create_tag") { const id = await request(transport, host, "POST", "/api/cis/tagging/tag", { name: val(input, "name"), description: typeof input.description === "string" ? input.description : "", category_id: ref(input, "category_id") }); return typeof id === "string" ? { ok: true, id, tag_id: id } : id; }
  if (action === "delete_category" || action === "delete_tag") { const kind = action === "delete_category" ? "category" : "tag"; return request(transport, host, "DELETE", `/api/cis/tagging/${kind}/${encodeURIComponent(ref(input, `${kind}_id`))}`); }
  if (action === "attach_tag" || action === "detach_tag") { if (!vmRef) throw new Error("VM required"); return request(transport, host, "POST", `/api/cis/tagging/tag-association/${encodeURIComponent(ref(input, "tag_id"))}?action=${action === "attach_tag" ? "attach" : "detach"}`, { object_id: { type: "VirtualMachine", id: vmRef } }); }
  return transport.withSoap(host, async soap => {
    const manager = soap.serviceContent.customFieldsManager;
    let xml: string; let wait = false;
    if (action === "define_custom_field" || action === "remove_custom_field" || action === "set_custom_attribute") {
      if (!manager) throw new Error("CustomFieldsManager unavailable");
      const head = `<vim25:_this type="CustomFieldsManager">${xmlEscape(manager)}</vim25:_this>`;
      if (action === "define_custom_field") xml = `<vim25:AddCustomFieldDef>${head}<vim25:name>${xmlEscape(val(input, "name"))}</vim25:name><vim25:moType>VirtualMachine</vim25:moType></vim25:AddCustomFieldDef>`;
      else { const key = Number(input.key); if (!Number.isSafeInteger(key) || key < 0) throw new Error("Invalid key"); if (action === "remove_custom_field") xml = `<vim25:RemoveCustomFieldDef>${head}<vim25:key>${key}</vim25:key></vim25:RemoveCustomFieldDef>`; else { if (!vmRef || typeof input.value !== "string" || input.value.length > 4096) throw new Error("Invalid custom attribute"); xml = `<vim25:SetField>${head}<vim25:entity type="VirtualMachine">${xmlEscape(vmRef)}</vim25:entity><vim25:key>${key}</vim25:key><vim25:value>${xmlEscape(input.value)}</vim25:value></vim25:SetField>`; } }
    } else if (action === "create_folder") xml = `<vim25:CreateFolder><vim25:_this type="Folder">${xmlEscape(ref(input, "parent_ref"))}</vim25:_this><vim25:name>${xmlEscape(val(input, "name"))}</vim25:name></vim25:CreateFolder>`;
    else if (action === "delete_folder") { wait = true; xml = `<vim25:Destroy_Task><vim25:_this type="Folder">${xmlEscape(ref(input, "folder_ref"))}</vim25:_this></vim25:Destroy_Task>`; }
    else if (action === "move_folder") { if (!vmRef) throw new Error("VM required"); wait = true; xml = `<vim25:MoveIntoFolder_Task><vim25:_this type="Folder">${xmlEscape(ref(input, "folder_ref"))}</vim25:_this><vim25:list type="VirtualMachine">${xmlEscape(vmRef)}</vim25:list></vim25:MoveIntoFolder_Task>`; }
    else throw new Error("Invalid metadata action");
    const result = await soap.call(xml); if (wait) await task(soap, result); const rv = text(result, "returnval"); const cfKey = action === "define_custom_field" ? Number(text(result, "key")) : NaN; return { ok: true, ref: rv, ...(action === "create_folder" && rv ? { folder_ref: rv } : {}), ...(Number.isSafeInteger(cfKey) && text(result, "key") ? { key: cfKey } : {}) };
  });
}
export async function upgradeHardware(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec, version?: string): Promise<void> { const id = transport.vmRef(vm); await transport.withSoap(host, async soap => task(soap, await soap.call(`<vim25:UpgradeVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(id)}</vim25:_this>${version ? `<vim25:version>${xmlEscape(version)}</vim25:version>` : ""}</vim25:UpgradeVM_Task>`))); }
export async function createWizardVm(transport: VcenterTransport, host: HypervisorHost, spec: WizardSpec, datastore: string, network: string, networkType: string): Promise<string> {
  const esxiHost = await transport.withSoap(host, soap => resolveTargetEsxiHostRef(soap, transport, host));
  return transport.withRest(host, async call => {
    let folder = spec.folder_ref;
    if (!folder) {
      const rawFolders = unwrap(await transport.restJson<unknown>(call, "GET", "/api/vcenter/folder?type=VIRTUAL_MACHINE"));
      const folderRows = Array.isArray(rawFolders) ? rawFolders.filter((f): f is Record<string, unknown> => Boolean(f && typeof f === "object")) : [];
      const picked = (folderRows.find(f => f.name === "vm") ?? folderRows[0])?.folder;
      if (typeof picked === "string" && picked) folder = assertVcenterSafeId(picked, "folder");
    }
    const placement = { host: esxiHost, datastore, ...(folder ? { folder } : {}) };
    const body = { name: spec.name, guest_OS: spec.guest_os, placement, cpu: { count: spec.vcpus }, memory: { size_MiB: spec.memory_mb }, ...(spec.hardware_version ? { hardware_version: spec.hardware_version.toUpperCase().replace("-", "_") } : {}), disks: [{ new_vmdk: { capacity: spec.disk_gb * 1024 ** 3 } }], sata_adapters: [{}], cdroms: spec.iso_datastore_path ? [{ type: "SATA", backing: { type: "ISO_FILE", iso_file: spec.iso_datastore_path }, start_connected: true }] : [{ type: "SATA" }], nics: [{ type: "VMXNET3", backing: { type: networkType, network }, start_connected: true }] };
    const id = unwrap(await transport.restJson<unknown>(call, "POST", "/api/vcenter/vm", body)); if (typeof id !== "string" || !id) throw new Error("vCenter returned no VM reference"); assertVcenterSafeId(id);
    if (spec.storage_policy_id) await transport.restJson<unknown>(call, "PATCH", `/api/vcenter/vm/${encodeURIComponent(id)}/storage/policy`, { policy: spec.storage_policy_id });
    if (spec.power_on) await transport.restJson<unknown>(call, "POST", `/api/vcenter/vm/${encodeURIComponent(id)}/power?action=start`);
    return id;
  });
}
