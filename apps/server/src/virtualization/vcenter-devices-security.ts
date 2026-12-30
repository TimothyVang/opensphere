import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { hasRole } from "../sso/oidc.js";
import {
  getVmDevicesAndSecurity, manageVmSpecializedDevice, listHostPassthroughDevices,
  listVcenterStoragePolicies, configureVmSecurityAndPolicy, unregisterVmKeepDisks,
  registerVmxOnHost, type SpecializedDeviceOperation,
} from "../drivers/vcenter/vm-devices-security.js";
import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";
import { sanitizeParityError } from "./parity-context.js";

export type DeviceKind = "vtpm" | "serial" | "watchdog" | "usb_xhci" | "usb_controller" | "usb_device" | "pci" | "vgpu";
export interface SecurityInput { extra_config?: Record<string, string>; storage_policy_id?: string }
export interface RegisterInput { vmx_datastore_path: string; name?: string; as_template?: boolean; esxi_host_ref?: string }
interface SimState { nextKey: number; devices: Array<Record<string, string>>; extraConfig: Record<string, string>; storagePolicy: string | null }
const stores = new WeakMap<DatabaseSync, Map<string, SimState>>();
function state(db: DatabaseSync, id: string): SimState {
  let map = stores.get(db);
  if (!map) { map = new Map(); stores.set(db, map); }
  let value = map.get(id);
  if (!value) { value = { nextKey: 5000, devices: [], extraConfig: {}, storagePolicy: null }; map.set(id, value); }
  return value;
}
function supported(driver: string): void {
  if (driver !== "simulator" && driver !== "esxi-bridge") throw new Error(`Devices and security are not supported on ${driver} hosts`);
}
export function guardVm(ctx: ParityServerContext, vmId: string, destructive = false): void {
  const reason = ctx.fleet.vmGuardReason(vmId, destructive ? "delete" : "reconfigure");
  if (reason) throw new Error(reason);
}
export function parseDevice(input: Record<string, unknown>): SpecializedDeviceOperation {
  const kinds: readonly string[] = ["vtpm", "serial", "watchdog", "usb_xhci", "usb_controller", "usb_device", "pci", "vgpu"];
  if (typeof input.kind !== "string" || !kinds.includes(input.kind)) throw new Error("Invalid device kind");
  if (input.action !== "add" && input.action !== "remove") throw new Error("Invalid device action");
  if (input.action === "add" && input.kind === "usb_controller") throw new Error("USB controllers can only be removed");
  if (input.action === "remove" && (typeof input.device_key !== "string" || !/^(0|[1-9]\d{0,9})$/.test(input.device_key))) throw new Error("A numeric device_key is required");
  if (input.action === "add" && input.kind === "pci" && (typeof input.bdf !== "string" || !/^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$/.test(input.bdf))) throw new Error("A PCI BDF is required");
  if (input.action === "add" && input.kind === "usb_device" && (typeof input.bdf !== "string" || !input.bdf.trim() || input.bdf.length > 255 || /[\x00-\x1f\x7f]/.test(input.bdf))) throw new Error("A host USB device name is required");
  if (input.action === "add" && input.kind === "vgpu" && (typeof input.profile !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(input.profile))) throw new Error("A vGPU profile is required");
  return { action: input.action, kind: input.kind as DeviceKind, ...(typeof input.device_key === "string" ? { device_key: input.device_key } : {}), ...(typeof input.bdf === "string" ? { bdf: input.bdf } : {}), ...(typeof input.profile === "string" ? { profile: input.profile } : {}) };
}
export function parseSecurity(input: Record<string, unknown>): SecurityInput {
  const result: SecurityInput = {};
  if (input.extra_config !== undefined) {
    if (!input.extra_config || typeof input.extra_config !== "object" || Array.isArray(input.extra_config)) throw new Error("extra_config must be an object");
    const entries = Object.entries(input.extra_config);
    if (entries.length > 256) throw new Error("Too many extra_config entries");
    result.extra_config = {};
    for (const [key, value] of entries) {
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(key) || typeof value !== "string" || value.length > 4096 || /[\x00-\x1f\x7f]/.test(value) || (/^isolation\.tools\..*disable$/i.test(key) && /^\s*(?:false|0)\s*$/i.test(value))) throw new Error(`Invalid extra_config entry: ${key}`);
      if (value !== "[REDACTED]") result.extra_config[key] = value;
    }
  }
  if (input.storage_policy_id !== undefined) {
    if (typeof input.storage_policy_id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.storage_policy_id)) throw new Error("Invalid storage_policy_id");
    result.storage_policy_id = input.storage_policy_id;
  }
  if (!result.extra_config && !result.storage_policy_id) throw new Error("No security configuration supplied");
  return result;
}
export function parseRegister(input: Record<string, unknown>): RegisterInput {
  const path = input.vmx_datastore_path;
  if (typeof path !== "string" || !/^\[[^\]\r\n]+\] [^\r\n]+\.(?:vmx|vmtx)$/i.test(path) || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(path) || /[\x00-\x1f\x7f\\]/.test(path)) throw new Error("Invalid datastore VMX path");
  if (input.name !== undefined && (typeof input.name !== "string" || !input.name.trim() || input.name.length > 128 || /[\x00-\x1f\x7f]/.test(input.name))) throw new Error("Invalid VM name");
  if (input.as_template !== undefined && typeof input.as_template !== "boolean") throw new Error("Invalid as_template");
  if (input.esxi_host_ref !== undefined && typeof input.esxi_host_ref !== "string") throw new Error("Invalid ESXi host reference");
  const esxiHostRef = input.esxi_host_ref === undefined ? undefined : assertVcenterSafeId(input.esxi_host_ref as string, "ESXi host reference");
  return { vmx_datastore_path: path, ...(typeof input.name === "string" ? { name: input.name } : {}), ...(typeof input.as_template === "boolean" ? { as_template: input.as_template } : {}), ...(esxiHostRef !== undefined ? { esxi_host_ref: esxiHostRef } : {}) };
}
export async function inspectDevices(ctx: ParityServerContext, id: string, includeExtraConfigValues = false): Promise<unknown> {
  const { host, spec } = ctx.getVmAndHost(id); supported(host.driver);
  if (host.driver !== "simulator") {
    const result = await getVmDevicesAndSecurity(ctx.vcenterFor(host), host, spec);
    if (!includeExtraConfigValues) for (const key of Object.keys(result.extra_config)) result.extra_config[key] = "[REDACTED]";
    return result;
  }
  const s = state(ctx.db, id);
  return { vm_id: id, devices: s.devices.map((d) => ({ ...d })), extra_config: Object.fromEntries(Object.entries(s.extraConfig).map(([k,v]) => [k, !includeExtraConfigValues || /password|passwd|secret|token|key|passphrase|credential|auth|private|nvram|userdata|vendordata|ovfenv|^guestinfo\./i.test(k) ? "[REDACTED]" : v])), encrypted: false, storage_policy: s.storagePolicy };
}
export async function manageDevice(ctx: ParityServerContext, id: string, op: SpecializedDeviceOperation, actor: string, ip?: string): Promise<unknown> {
  const { host, spec } = ctx.getVmAndHost(id); supported(host.driver); guardVm(ctx, id);
  let result: unknown;
  if (host.driver === "simulator") {
    const s = state(ctx.db, id);
    if (op.action === "add") { const d = { kind: op.kind, key: String(s.nextKey++), ...(op.bdf ? { bdf: op.bdf } : {}), ...(op.profile ? { profile: op.profile } : {}) }; s.devices.push(d); result = { ok: true, device: d }; }
    else { const index = s.devices.findIndex((d) => d.kind === op.kind && d.key === op.device_key); if (index < 0) throw new Error("Device not found"); s.devices.splice(index, 1); result = { ok: true }; }
  } else { const r = await manageVmSpecializedDevice(ctx.vcenterFor(host), host, spec, op); if (!r.ok) throw new Error(r.detail); result = r; }
  ctx.sso.recordAudit(actor, "vm.device.manage", id, "success", { action: op.action, kind: op.kind }, ip); return result;
}
export async function inspectHostPci(ctx: ParityServerContext, id: string): Promise<unknown> { const host = ctx.getHost(id); supported(host.driver); return host.driver === "simulator" ? [] : listHostPassthroughDevices(ctx.vcenterFor(host), host); }
export async function inspectPolicies(ctx: ParityServerContext, id: string): Promise<unknown> { const host = ctx.getHost(id); supported(host.driver); return host.driver === "simulator" ? [] : listVcenterStoragePolicies(ctx.vcenterFor(host), host); }
export async function configureSecurity(ctx: ParityServerContext, id: string, input: SecurityInput, actor: string, ip?: string): Promise<unknown> {
  const update = parseSecurity(input as Record<string, unknown>); const { host, spec } = ctx.getVmAndHost(id); supported(host.driver); guardVm(ctx, id);
  let result: unknown;
  if (host.driver === "simulator") { const s = state(ctx.db, id); Object.assign(s.extraConfig, update.extra_config); if (update.storage_policy_id) s.storagePolicy = update.storage_policy_id; result = { ok: true }; }
  else { const r = await configureVmSecurityAndPolicy(ctx.vcenterFor(host), host, spec, update); if (!r.ok) throw new Error(r.detail); result = r; }
  ctx.sso.recordAudit(actor, "vm.security.configure", id, "success", { keys: Object.keys(update.extra_config ?? {}), storage_policy_id: update.storage_policy_id }, ip); return result;
}
export async function unregisterVm(ctx: ParityServerContext, id: string, actor: string, ip?: string): Promise<unknown> {
  const { vm, host, spec } = ctx.getVmAndHost(id); supported(host.driver); guardVm(ctx, id, true);
  if (vm.power_state !== "poweredOff") throw new Error("VM must be powered off before unregistering");
  if (host.driver !== "simulator") { const r = await unregisterVmKeepDisks(ctx.vcenterFor(host), host, spec); if (!r.ok) throw new Error(r.detail); if (!r.live_executed) return r; }
  ctx.db.prepare("DELETE FROM vms WHERE id = ?").run(id); stores.get(ctx.db)?.delete(id);
  ctx.sso.recordAudit(actor, "vm.unregister", id, "success", {}, ip); return { ok: true, vm_id: id, disks_preserved: true };
}
export async function registerVmx(ctx: ParityServerContext, id: string, input: RegisterInput, actor: string, ip?: string): Promise<unknown> {
  const spec = parseRegister(input as unknown as Record<string, unknown>); const host = ctx.getHost(id); supported(host.driver);
  const dsName = /^\[([^\]]+)\]/.exec(spec.vmx_datastore_path)?.[1] ?? "";
  const ds = ctx.db.prepare("SELECT id FROM datastores WHERE name = ? OR id = ? LIMIT 1").get(dsName, dsName) as { id: string } | undefined;
  const net = ctx.db.prepare("SELECT id FROM networks LIMIT 1").get() as { id: string } | undefined;
  if (!ds || !net) throw new Error("The datastore and a network must exist in inventory before registration");
  let externalId = `sim-${crypto.randomUUID()}`;
  if (host.driver !== "simulator") { const r = await registerVmxOnHost(ctx.vcenterFor(host), host, spec); if (!r.ok) throw new Error(r.detail); if (!r.live_executed) return r; externalId = String(r.data?.vm_external_id ?? ""); if (!externalId) throw new Error("Registration returned no VM reference"); }
  const vmId = `vm-${crypto.randomUUID().slice(0,8)}`; const name = spec.name ?? spec.vmx_datastore_path.split("/").pop()?.replace(/\.vm(?:x|tx)$/i, "") ?? "Registered VM";
  ctx.db.prepare("INSERT INTO vms (id,host_id,datastore_id,network_id,name,guest_os,vcpus,memory_mb,disk_gb,power_state,mac_address,tools_status,is_template,notes,external_id,created_at) VALUES (?,?,?,?,?,'unknown',1,1024,0,'poweredOff','00:00:00:00:00:00','toolsNotRunning',?,'',?,?)").run(vmId,id,ds.id,net.id,name,spec.as_template ? 1 : 0,externalId,new Date().toISOString());
  ctx.sso.recordAudit(actor, "vm.register", vmId, "success", { host_id: id, vmx_datastore_path: spec.vmx_datastore_path }, ip); return { ok: true, vm_id: vmId, vm_external_id: externalId };
}
export const devicesSecurityRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;
  const vmMatch = /^\/api\/v1\/vms\/([^/]+)\/(devices|security-config|unregister)(?:\/([^/]+)\/([^/]+))?$/.exec(pathname);
  const hostMatch = /^\/api\/v1\/hosts\/([^/]+)\/(pci-devices|storage-policies|register-vmx)$/.exec(pathname);
  if (!vmMatch && !hostMatch) return false;
  const route = vmMatch?.[2] ?? hostMatch?.[2];
  const valid = route === "devices" ? (method === "GET" && !vmMatch?.[3]) || (method === "POST" && !vmMatch?.[3]) || (method === "DELETE" && !!vmMatch?.[3]) : route === "security-config" ? method === "PATCH" && !vmMatch?.[3] : route === "unregister" ? method === "POST" && !vmMatch?.[3] : route === "register-vmx" ? method === "POST" : method === "GET";
  if (!valid) return false;
  const principal = http.requireAuth(route === "security-config" ? "Administrator" : method === "GET" ? "ReadOnly" : "Operator"); if (!principal) return true;
  try {
    const id = decodeURIComponent((vmMatch ?? hostMatch)![1]!); let result: unknown;
    if (route === "devices" && method === "GET") result = await inspectDevices(ctx, id, hasRole(principal, "Administrator"));
    else if (route === "devices") { const input = method === "DELETE" ? { action: "remove", kind: decodeURIComponent(vmMatch![3]!), device_key: decodeURIComponent(vmMatch![4]!) } : { ...(await http.readJsonBody()), action: "add" }; result = await manageDevice(ctx, id, parseDevice(input), principal.username, http.clientIp); }
    else if (route === "security-config") result = await configureSecurity(ctx, id, parseSecurity(await http.readJsonBody()), principal.username, http.clientIp);
    else if (route === "unregister") result = await unregisterVm(ctx, id, principal.username, http.clientIp);
    else if (route === "pci-devices") result = await inspectHostPci(ctx, id);
    else if (route === "storage-policies") result = await inspectPolicies(ctx, id);
    else result = await registerVmx(ctx, id, parseRegister(await http.readJsonBody()), principal.username, http.clientIp);
    if (method === "POST" || method === "PATCH") http.replyIdem(route === "register-vmx" || route === "devices" ? 201 : 200, result); else http.sendJson(200, result);
  } catch (err) { const raw = err instanceof Error ? err.message : String(err); http.sendProblem(raw.startsWith("ERR_PROTECTED_VM:") || raw.startsWith("ERR_MANAGED_VM:") ? 403 : /not found/i.test(raw) ? 404 : 400, "Device or security request failed", sanitizeParityError(err)); }
  return true;
};
