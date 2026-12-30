import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import { catalog, catalogAffectedVmRefs, vmMetadata, mutateMetadata, createWizardVm, upgradeHardware, type WizardSpec } from "../drivers/vcenter/tags-folders-wizard.js";
import { sanitizeParityError, type ParityRestHandler, type ParityServerContext } from "./parity-context.js";

type Entry = Record<string, unknown>;
interface SimState { categories: Entry[]; tags: Entry[]; custom_fields: Entry[]; folders: Entry[]; vms: Map<string, { tags: string[]; custom_attributes: Entry[] }> }
const stores = new WeakMap<DatabaseSync, Map<string, SimState>>();
function state(db: DatabaseSync, host: string): SimState { let m = stores.get(db); if (!m) { m = new Map(); stores.set(db, m); } let s = m.get(host); if (!s) { s = { categories: [], tags: [], custom_fields: [], folders: [], vms: new Map() }; m.set(host, s); } return s; }
function supported(driver: string): void { if (driver !== "simulator" && driver !== "esxi-bridge") throw new Error(`Unsupported driver: ${driver}`); }
export function guardMetadataVm(ctx: ParityServerContext, id: string, destructive = false): void { const reason = ctx.fleet.vmGuardReason(id, destructive ? "delete" : "reconfigure"); if (reason) throw new Error(reason); }
const hostActions = ["create_category", "delete_category", "create_tag", "delete_tag", "define_custom_field", "remove_custom_field", "create_folder", "delete_folder"];
const vmActions = ["attach_tag", "detach_tag", "set_custom_attribute", "move_folder"];
export function validateMetadata(input: Entry, scope: "host" | "vm"): void {
  if (typeof input.action !== "string" || !(scope === "host" ? hostActions : vmActions).includes(input.action)) throw new Error("Invalid metadata action");
  const required: Record<string, string[]> = { create_category: ["name"], delete_category: ["category_id"], create_tag: ["name", "category_id"], delete_tag: ["tag_id"], define_custom_field: ["name"], create_folder: ["name", "parent_ref"], delete_folder: ["folder_ref"], attach_tag: ["tag_id"], detach_tag: ["tag_id"], move_folder: ["folder_ref"] };
  for (const key of required[input.action] ?? []) { const value = input[key]; if (typeof value !== "string" || !value.trim() || value.length > 255) throw new Error(`Invalid ${key}`); if (key.endsWith("_id") || key.endsWith("_ref")) assertVcenterSafeId(value, key); }
  if ((input.action === "remove_custom_field" || input.action === "set_custom_attribute") && (!Number.isSafeInteger(Number(input.key)) || Number(input.key) < 0 || input.key === undefined)) throw new Error("Invalid key");
  if (input.action === "set_custom_attribute" && (typeof input.value !== "string" || input.value.length > 4096)) throw new Error("Invalid value");
  if (input.cardinality !== undefined && input.cardinality !== "SINGLE" && input.cardinality !== "MULTIPLE") throw new Error("Invalid cardinality");
}
export function parseWizard(input: Entry): WizardSpec {
  for (const key of ["name", "host_id", "datastore_id", "network_id", "guest_os"]) if (typeof input[key] !== "string" || !(input[key] as string).trim() || (input[key] as string).length > 255) throw new Error(`Invalid ${key}`);
  for (const key of ["host_id", "datastore_id", "network_id", "folder_ref", "storage_policy_id"]) if (input[key] !== undefined) assertVcenterSafeId(String(input[key]), key);
  for (const key of ["vcpus", "memory_mb", "disk_gb"]) if (!Number.isSafeInteger(input[key]) || Number(input[key]) <= 0) throw new Error(`Invalid ${key}`);
  if (input.hardware_version !== undefined && !["vmx-19", "vmx-20", "vmx-21"].includes(String(input.hardware_version))) throw new Error("Invalid hardware version");
  if (input.iso_datastore_path !== undefined && (typeof input.iso_datastore_path !== "string" || !/^\[[^\]]+\] [^\r\n]+\.iso$/i.test(input.iso_datastore_path))) throw new Error("Invalid ISO datastore path");
  if (input.power_on !== undefined && typeof input.power_on !== "boolean") throw new Error("Invalid power_on");
  return input as unknown as WizardSpec;
}
export function wizardPlacement(ctx: ParityServerContext, input: WizardSpec): { datastore: string; network: string; networkType: string } {
  const ds = ctx.db.prepare("SELECT external_id, host_id FROM datastores WHERE id = ?").get(input.datastore_id) as { external_id: string | null; host_id: string | null } | undefined;
  const net = ctx.db.prepare("SELECT external_id, host_id, network_type FROM networks WHERE id = ?").get(input.network_id) as { external_id: string | null; host_id: string | null; network_type: string } | undefined;
  if (!ds || !net || (ds.host_id && ds.host_id !== input.host_id) || (net.host_id && net.host_id !== input.host_id)) throw new Error("Datastore or network not found on host");
  const host = ctx.getHost(input.host_id); supported(host.driver);
  if (host.driver === "esxi-bridge" && (!ds.external_id || !net.external_id)) throw new Error("Datastore and network require vCenter references");
  return { datastore: ds.external_id ?? input.datastore_id, network: net.external_id ?? input.network_id, networkType: net.network_type };
}
const catalogCache = new WeakMap<DatabaseSync, Map<string, { expires: number; value?: unknown; pending?: Promise<unknown> }>>();
function hostCatalogCache(db: DatabaseSync) {
  let m = catalogCache.get(db);
  if (!m) {
    m = new Map();
    catalogCache.set(db, m);
  }
  return m;
}
export async function inspectCatalog(ctx: ParityServerContext, id: string): Promise<unknown> {
  const host = ctx.getHost(id);
  supported(host.driver);
  if (host.driver === "esxi-bridge") {
    const cache = hostCatalogCache(ctx.db);
    const now = Date.now();
    const hit = cache.get(id);
    if (hit && hit.value !== undefined && hit.expires > now) return hit.value;
    if (hit?.pending) return hit.pending;
    const pending = catalog(ctx.vcenterFor(host), host)
      .then((val) => {
        cache.set(id, { expires: Date.now() + 60_000, value: val });
        return val;
      })
      .catch((err) => {
        cache.delete(id);
        throw err;
      });
    cache.set(id, { expires: now + 60_000, pending });
    return pending;
  }
  const s = state(ctx.db, id);
  return { categories: s.categories, tags: s.tags, custom_fields: s.custom_fields, folders: s.folders };
}
export async function inspectMetadata(ctx: ParityServerContext, id: string): Promise<unknown> { const { host, spec, vm } = ctx.getVmAndHost(id); supported(host.driver); if (host.driver === "esxi-bridge") return vmMetadata(ctx.vcenterFor(host), host, spec); const s = state(ctx.db, host.id).vms.get(id); return { vm_id: id, tags: s?.tags ?? [], custom_attributes: s?.custom_attributes ?? [], folder_ref: vm.folder_ref ?? null, hardware_version: vm.hardware_version }; }
export async function manageCatalog(ctx: ParityServerContext, id: string, input: Entry, actor: string, ip?: string): Promise<unknown> {
  validateMetadata(input, "host"); const host = ctx.getHost(id); supported(host.driver);
  if (["delete_folder", "delete_category", "delete_tag", "remove_custom_field"].includes(String(input.action))) {
    if (host.driver === "esxi-bridge" && ctx.vcenterFor(host).canExecuteLiveHttp()) {
      const refs = await catalogAffectedVmRefs(ctx.vcenterFor(host), host, input);
      const lookup = ctx.db.prepare("SELECT id FROM vms WHERE external_id = ?");
      for (const ref of refs) for (const row of lookup.all(ref) as Array<{ id: string }>) guardMetadataVm(ctx, row.id, true);
    } else {
      const rows = ctx.db.prepare("SELECT id FROM vms WHERE host_id = ?").all(id) as Array<{ id: string }>;
      for (const row of rows) guardMetadataVm(ctx, row.id, true);
    }
  }
  let result: unknown;
  if (host.driver === "esxi-bridge") { if (!ctx.vcenterFor(host).canExecuteLiveHttp()) throw new Error("Live vCenter execution is disabled"); result = await mutateMetadata(ctx.vcenterFor(host), host, input); }
  else { const s = state(ctx.db, id); const action = String(input.action); const list = action.includes("category") ? s.categories : action.includes("tag") ? s.tags : action.includes("custom_field") ? s.custom_fields : s.folders; if (action.startsWith("create_") || action === "define_custom_field") { const entry = { ...input, id: crypto.randomUUID(), key: s.custom_fields.length + 1 }; list.push(entry); result = entry; } else { const key = action === "remove_custom_field" ? "key" : action === "delete_folder" ? "folder_ref" : action === "delete_tag" ? "tag_id" : "category_id"; const index = list.findIndex(e => String(e[key === "key" ? "key" : "id"]) === String(input[key])); if (index < 0) throw new Error("Metadata item not found"); list.splice(index, 1); result = { ok: true }; } }
  hostCatalogCache(ctx.db).delete(id);
  ctx.sso.recordAudit(actor, "metadata.catalog.manage", id, "success", { action: input.action }, ip); return result;
}
export async function manageMetadata(ctx: ParityServerContext, id: string, input: Entry, actor: string, ip?: string): Promise<unknown> {
  validateMetadata(input, "vm"); const { host, spec } = ctx.getVmAndHost(id); supported(host.driver); guardMetadataVm(ctx, id);
  if (host.driver === "esxi-bridge") { if (!ctx.vcenterFor(host).canExecuteLiveHttp()) throw new Error("Live vCenter execution is disabled"); await mutateMetadata(ctx.vcenterFor(host), host, input, spec); }
  else { const s = state(ctx.db, host.id); let v = s.vms.get(id); if (!v) { v = { tags: [], custom_attributes: [] }; s.vms.set(id, v); } if (input.action === "attach_tag" && !v.tags.includes(String(input.tag_id))) v.tags.push(String(input.tag_id)); if (input.action === "detach_tag") v.tags = v.tags.filter(t => t !== input.tag_id); if (input.action === "set_custom_attribute") { v.custom_attributes = v.custom_attributes.filter(a => Number(a.key) !== Number(input.key)); v.custom_attributes.push({ key: Number(input.key), value: input.value }); } }
  if (input.action === "move_folder") ctx.db.prepare("UPDATE vms SET folder_ref = ? WHERE id = ?").run(String(input.folder_ref), id);
  ctx.sso.recordAudit(actor, "vm.metadata.manage", id, "success", { action: input.action }, ip); return { ok: true };
}
export async function wizardCreate(ctx: ParityServerContext, input: WizardSpec, actor: string, ip?: string): Promise<unknown> {
  const spec = parseWizard(input as unknown as Entry); const host = ctx.getHost(spec.host_id); const placement = wizardPlacement(ctx, spec);
  let external = `sim-${crypto.randomUUID()}`; if (host.driver === "esxi-bridge") { if (!ctx.vcenterFor(host).canExecuteLiveHttp()) throw new Error("Live vCenter execution is disabled"); external = await createWizardVm(ctx.vcenterFor(host), host, spec, placement.datastore, placement.network, placement.networkType); }
  const id = `vm-${crypto.randomUUID().slice(0, 8)}`;
  ctx.db.prepare("INSERT INTO vms (id,host_id,datastore_id,network_id,name,guest_os,vcpus,memory_mb,disk_gb,power_state,mac_address,tools_status,is_template,notes,external_id,created_at,hardware_version,folder_ref,storage_policy_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,'toolsNotRunning',0,'',?,?,?,?,?)").run(id,spec.host_id,spec.datastore_id,spec.network_id,spec.name,spec.guest_os,spec.vcpus,spec.memory_mb,spec.disk_gb,spec.power_on ? "poweredOn" : "poweredOff","00:00:00:00:00:00",external,new Date().toISOString(),spec.hardware_version ?? "vmx-21",spec.folder_ref ?? null,spec.storage_policy_id ?? null);
  ctx.sso.recordAudit(actor, "vm.wizard.create", id, "success", { host_id: spec.host_id }, ip); return { ok: true, vm_id: id, vm_external_id: external };
}
export async function upgradeVm(ctx: ParityServerContext, id: string, version: unknown, actor: string, ip?: string): Promise<unknown> { if (version !== undefined && !["vmx-19", "vmx-20", "vmx-21"].includes(String(version))) throw new Error("Invalid hardware version"); const { vm, host, spec } = ctx.getVmAndHost(id); supported(host.driver); guardMetadataVm(ctx, id); if (vm.power_state !== "poweredOff") throw new Error("VM must be powered off before upgrading hardware"); if (host.driver === "esxi-bridge") { if (!ctx.vcenterFor(host).canExecuteLiveHttp()) throw new Error("Live vCenter execution is disabled"); await upgradeHardware(ctx.vcenterFor(host), host, spec, version as string | undefined); const actual = await vmMetadata(ctx.vcenterFor(host), host, spec) as { hardware_version: string | null }; if (!actual.hardware_version) throw new Error("Upgraded hardware version unavailable"); version = actual.hardware_version; } ctx.db.prepare("UPDATE vms SET hardware_version = ? WHERE id = ?").run(String(version ?? "vmx-21"), id); ctx.sso.recordAudit(actor, "vm.hardware.upgrade", id, "success", { version }, ip); return { ok: true, hardware_version: version ?? "vmx-21" }; }
export const tagsFoldersWizardRestHandler: ParityRestHandler = async (ctx, http) => {
  const host = /^\/api\/v1\/hosts\/([^/]+)\/metadata-catalog$/.exec(http.pathname); const vm = /^\/api\/v1\/vms\/([^/]+)\/(metadata|upgrade-hardware)$/.exec(http.pathname); const wizard = http.pathname === "/api/v1/vms/wizard";
  if ((!host && !vm && !wizard) || (http.method !== "GET" && http.method !== "POST") || (wizard && http.method !== "POST") || (vm?.[2] === "upgrade-hardware" && http.method !== "POST")) return false;
  const principal = http.requireAuth(http.method === "GET" ? "ReadOnly" : "Operator"); if (!principal) return true;
  try { const id = decodeURIComponent((host ?? vm)?.[1] ?? ""); let result: unknown; if (wizard) result = await wizardCreate(ctx, parseWizard(await http.readJsonBody()), principal.username, http.clientIp); else if (host) result = http.method === "GET" ? await inspectCatalog(ctx, id) : await manageCatalog(ctx, id, await http.readJsonBody(), principal.username, http.clientIp); else if (vm?.[2] === "upgrade-hardware") result = await upgradeVm(ctx, id, (await http.readJsonBody()).version, principal.username, http.clientIp); else result = http.method === "GET" ? await inspectMetadata(ctx, id) : await manageMetadata(ctx, id, await http.readJsonBody(), principal.username, http.clientIp); if (http.method === "GET") http.sendJson(200, result); else http.replyIdem(wizard ? 201 : 200, result); } catch (err) { const raw = err instanceof Error ? err.message : String(err); http.sendProblem(raw.startsWith("ERR_PROTECTED_VM:") || raw.startsWith("ERR_MANAGED_VM:") ? 403 : /not found/i.test(raw) ? 404 : 400, "Metadata request failed", sanitizeParityError(err)); } return true;
};
