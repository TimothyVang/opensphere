import { VcenterTransport, assertVcenterSafeId, xmlAllBlocks, xmlAttr, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { HypervisorHost } from "./types.js";

export interface Allocation { reservation: number; expandable: boolean; limit: number; shares: number }
export interface Pool { ref: string; name: string; parent_type: string; parent_ref: string; cpu: Allocation; memory: Allocation; vm_refs: string[] }
export interface Rule { cluster_ref: string; key: number; name: string; enabled: boolean; mandatory: boolean; rule_type: "affinity" | "anti-affinity"; vm_refs: string[] }
const value = (xml: string, tag: string) => xmlUnescape((xmlTag(xml, tag) ?? "").replace(/<[^>]*>/g, "")).trim();
const refs = (xml: string, tag: string) => xmlAllBlocks(xml, tag).map(x => value(x, tag)).filter(Boolean);
function allocation(xml: string): Allocation {
  const number = (key: string, fallback: number) => { const v = value(xml, key); return v && Number.isFinite(Number(v)) ? Number(v) : fallback; };
  const shares = xmlTag(xml, "shares") ?? "";
  return { reservation: number("reservation", 0), expandable: value(xml, "expandableReservation") !== "false", limit: number("limit", -1), shares: Number(value(shares, "shares")) || 0 };
}
function allocationXml(tag: string, a: Allocation): string {
  for (const [key, n] of Object.entries({ reservation: a.reservation, limit: a.limit, shares: a.shares })) if (!Number.isSafeInteger(n) || n < (key === "limit" ? -1 : 0)) throw new Error(`Invalid ${tag} ${key}`);
  return `<vim25:${tag}><vim25:reservation>${a.reservation}</vim25:reservation><vim25:expandableReservation>${a.expandable}</vim25:expandableReservation><vim25:limit>${a.limit}</vim25:limit><vim25:shares><vim25:shares>${a.shares}</vim25:shares><vim25:level>custom</vim25:level></vim25:shares></vim25:${tag}>`;
}
export function resourceConfigXml(cpu: Allocation, memory: Allocation): string { return allocationXml("cpuAllocation", cpu) + allocationXml("memoryAllocation", memory); }
export async function poolSubtreeVmRefs(transport: VcenterTransport, host: HypervisorHost, poolRef: string): Promise<string[]> {
  return transport.withSoap(host, async soap => {
    const pending = [assertVcenterSafeId(poolRef, "pool reference")], seen = new Set<string>(), vms = new Set<string>();
    while (pending.length) {
      const ref = pending.pop()!;
      if (seen.has(ref)) continue;
      seen.add(ref);
      const pool = (await soap.retrieveProps("ResourcePool", [ref], ["vm", "resourcePool"]))[0];
      if (!pool) throw new Error("Resource pool not found");
      for (const vm of refs(pool.props.get("vm") ?? "", "ManagedObjectReference")) vms.add(vm);
      for (const child of refs(pool.props.get("resourcePool") ?? "", "ManagedObjectReference")) pending.push(assertVcenterSafeId(child, "pool reference"));
    }
    return [...vms];
  });
}
export async function listVcenterPools(transport: VcenterTransport, host: HypervisorHost): Promise<Pool[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  return transport.withSoap(host, async soap => {
    const view = await soap.createContainerView("ResourcePool");
    try { const objects = view.refs.length ? await soap.retrieveProps("ResourcePool", view.refs, ["name", "parent", "config", "vm"]) : [];
      return objects.map(o => { const parent = o.props.get("parent") ?? "", config = o.props.get("config") ?? ""; return { ref: o.ref, name: o.text("name") ?? "", parent_type: xmlAttr(parent, "val", "type") ?? "", parent_ref: value(parent, "val") || xmlUnescape(parent).trim(), cpu: allocation(xmlTag(config, "cpuAllocation") ?? ""), memory: allocation(xmlTag(config, "memoryAllocation") ?? ""), vm_refs: refs(o.props.get("vm") ?? "", "ManagedObjectReference") }; });
    } finally { await view.destroy(); }
  });
}
export async function listVcenterRules(transport: VcenterTransport, host: HypervisorHost): Promise<Rule[]> {
  if (!transport.canExecuteLiveHttp()) return [];
  return transport.withSoap(host, async soap => { const view = await soap.createContainerView("ClusterComputeResource");
    try { const objects = view.refs.length ? await soap.retrieveProps("ClusterComputeResource", view.refs, ["configurationEx.rule"]) : [];
      return objects.flatMap(o => xmlAllBlocks(o.props.get("configurationEx.rule") ?? "", "ClusterRuleInfo").concat(xmlAllBlocks(o.props.get("configurationEx.rule") ?? "", "rule")).flatMap(block => {
        const type = xmlAttr(block, "ClusterRuleInfo", "type") ?? xmlAttr(block, "rule", "type") ?? "";
        if (!/Cluster(Anti)?AffinityRuleSpec$/.test(type)) return [];
        return [{ cluster_ref: o.ref, key: Number(value(block, "key")), name: value(block, "name"), enabled: value(block, "enabled") !== "false", mandatory: value(block, "mandatory") === "true", rule_type: type.includes("AntiAffinity") ? "anti-affinity" as const : "affinity" as const, vm_refs: refs(block, "vm") }];
      }));
    } finally { await view.destroy(); }
  });
}
export interface PoolMutation { action: "create" | "update" | "move_vm" | "delete"; pool_ref: string; name?: string; cpu?: Allocation; memory?: Allocation; vm_ref?: string }
export async function mutateVcenterPool(transport: VcenterTransport, host: HypervisorHost, input: PoolMutation) {
  const ref = assertVcenterSafeId(input.pool_ref, "pool reference"), escaped = xmlEscape(ref);
  let method: string, body: string;
  if (input.action === "create" || input.action === "update") {
    if (!input.cpu || !input.memory) throw new Error("CPU and memory allocations are required");
    if (input.action === "create" && !input.name?.trim()) throw new Error("Pool name is required");
    method = input.action === "create" ? "CreateResourcePool" : "UpdateConfig";
    const name = input.name === undefined ? "" : `<vim25:name>${xmlEscape(input.name)}</vim25:name>`;
    const tag = input.action === "create" ? "spec" : "config";
    body = `<vim25:_this type="ResourcePool">${escaped}</vim25:_this>${name}<vim25:${tag}>${resourceConfigXml(input.cpu, input.memory)}</vim25:${tag}>`;
  } else if (input.action === "move_vm") { method = "MoveIntoResourcePool"; body = `<vim25:_this type="ResourcePool">${escaped}</vim25:_this><vim25:list type="VirtualMachine">${xmlEscape(assertVcenterSafeId(input.vm_ref ?? "", "VM reference"))}</vim25:list>`; }
  else { method = "Destroy_Task"; body = `<vim25:_this type="ResourcePool">${escaped}</vim25:_this>`; }
  const commands = [{ cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, method, ref] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun(method, commands, `${method} prepared`);
  try { await transport.withSoap(host, async soap => {
    if (input.action === "delete") { const pool = (await soap.retrieveProps("ResourcePool", [ref], ["name", "parent"]))[0]; if (!pool) throw new Error("Resource pool not found"); const parent = pool.props.get("parent") ?? ""; if (pool.text("name") === "Resources" || /(?:ClusterComputeResource|ComputeResource)/.test(xmlAttr(parent, "val", "type") ?? "")) throw new Error("Cannot delete a root resource pool"); }
    const response = await soap.call(`<vim25:${method}>${body}</vim25:${method}>`);
    if (method === "Destroy_Task") { const task = value(response, "returnval"); if (!task) throw new Error("Destroy_Task returned no task"); await soap.waitTask(task); }
  }); return transport.okResult(method, commands, `${method} completed`); } catch (error: unknown) { return transport.failResult(method, commands, error); }
}
export interface RuleMutation { action: "create" | "update" | "delete"; cluster_ref: string; key?: number; name?: string; enabled?: boolean; mandatory?: boolean; rule_type?: "affinity" | "anti-affinity"; vm_refs?: string[] }
export async function mutateVcenterRule(transport: VcenterTransport, host: HypervisorHost, input: RuleMutation) {
  const cluster = assertVcenterSafeId(input.cluster_ref, "cluster reference");
  if (input.action !== "create" && (!Number.isSafeInteger(input.key) || (input.key ?? -1) < 0)) throw new Error("Rule key is required");
  let spec: string;
  if (input.action === "delete") spec = `<vim25:operation>remove</vim25:operation><vim25:removeKey>${input.key}</vim25:removeKey>`;
  else { if (!input.name?.trim() || !input.rule_type || !input.vm_refs || input.vm_refs.length < 2) throw new Error("Rule name, type and at least two VMs are required");
    const vms = input.vm_refs.map(ref => `<vim25:vm type="VirtualMachine">${xmlEscape(assertVcenterSafeId(ref, "VM reference"))}</vim25:vm>`).join("");
    spec = `<vim25:operation>${input.action === "create" ? "add" : "edit"}</vim25:operation><vim25:info xsi:type="vim25:Cluster${input.rule_type === "affinity" ? "Affinity" : "AntiAffinity"}RuleSpec">${input.action === "update" ? `<vim25:key>${input.key}</vim25:key>` : ""}<vim25:enabled>${input.enabled !== false}</vim25:enabled><vim25:name>${xmlEscape(input.name)}</vim25:name><vim25:mandatory>${input.mandatory === true}</vim25:mandatory><vim25:userCreated>true</vim25:userCreated>${vms}</vim25:info>`;
  }
  const method = "ReconfigureComputeResource_Task", commands = [{ cmd: "SOAP", args: [`${transport.baseUrl(host)}/sdk`, method, cluster] }];
  if (!transport.canExecuteLiveHttp()) return transport.dryRun(method, commands, `${method} prepared`);
  try { await transport.withSoap(host, async soap => { const response = await soap.call(`<vim25:${method}><vim25:_this type="ClusterComputeResource">${xmlEscape(cluster)}</vim25:_this><vim25:spec xsi:type="vim25:ClusterConfigSpecEx"><vim25:rulesSpec>${spec}</vim25:rulesSpec></vim25:spec><vim25:modify>true</vim25:modify></vim25:${method}>`); const task = value(response, "returnval"); if (!task) throw new Error(`${method} returned no task`); await soap.waitTask(task); }); return transport.okResult(method, commands, `${method} completed`); } catch (error: unknown) { return transport.failResult(method, commands, error); }
}
