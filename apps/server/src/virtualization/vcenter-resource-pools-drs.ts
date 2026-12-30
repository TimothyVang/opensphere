import crypto from "node:crypto";
import { listVcenterPools, listVcenterRules, mutateVcenterPool, mutateVcenterRule, poolSubtreeVmRefs, type Allocation, type PoolMutation, type RuleMutation } from "../drivers/vcenter/resource-pools-drs.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";

function required(value: unknown, label: string): string { if (typeof value !== "string" || !value.trim()) throw new Error(`${label} is required`); return value.trim(); }
function hostCluster(ctx: ParityServerContext, hostId: string): string { const row = ctx.db.prepare("SELECT cluster_id FROM hosts WHERE id = ?").get(hostId) as { cluster_id: string } | undefined; if (!row) throw new Error("Host not found"); return row.cluster_id; }
function guard(ctx: ParityServerContext, id: string): string { const reason = ctx.fleet.vmGuardReason(id, "reconfigure"); if (reason) throw new Error(reason); return ctx.getVmAndHost(id).spec.external_id ?? id; }
function allocation(input: Record<string, unknown>, prefix: "cpu" | "memory"): Allocation {
  const num = (key: string, fallback: number) => { const v = input[`${prefix}_${key}`]; if (v === undefined) return fallback; if (typeof v !== "number" || !Number.isSafeInteger(v) || v < (key.startsWith("limit") ? -1 : 0)) throw new Error(`Invalid ${prefix}_${key}`); return v; };
  const expandable = input[`${prefix}_expandable`]; if (expandable !== undefined && typeof expandable !== "boolean") throw new Error(`Invalid ${prefix}_expandable`);
  return { reservation: num(prefix === "cpu" ? "reservation_mhz" : "reservation_mb", 0), limit: num(prefix === "cpu" ? "limit_mhz" : "limit_mb", -1), shares: num("shares", prefix === "cpu" ? 4000 : 16384), expandable: expandable !== false };
}
export function preparePoolsDrsMutation(ctx: ParityServerContext, hostId: string, kind: "pool" | "rule", input: Record<string, unknown>): PoolMutation | RuleMutation {
  const host = ctx.getHost(hostId); const action = required(input.action, "action");
  if (!["create", "update", "delete", ...(kind === "pool" ? ["move_vm"] : [])].includes(action)) throw new Error("Invalid action");
  if (kind === "pool") {
    const pool_ref = required(input.pool_ref, "pool_ref");
    if (action === "move_vm") return { action, pool_ref, vm_ref: guard(ctx, required(input.vm_id, "vm_id")) };
    if (action === "delete" || action === "update") {
      if (host.driver === "esxi-bridge" && !ctx.db.prepare("SELECT 1 FROM resource_pools WHERE host_id = ? AND external_id = ?").get(hostId, pool_ref)) throw new Error("Resource pool not found; synchronize pools first");
      const members = ctx.db.prepare("SELECT id FROM vms WHERE resource_pool_id = ? OR resource_pool_id IN (SELECT id FROM resource_pools WHERE host_id = ? AND external_id = ?)").all(pool_ref, hostId, pool_ref) as Array<{ id: string }>;
      for (const vm of members) { const reason = ctx.fleet.vmGuardReason(vm.id, "delete"); if (reason) throw new Error(reason); }
      if (action === "update") { const current = ctx.db.prepare("SELECT * FROM resource_pools WHERE host_id = ? AND (external_id = ? OR id = ?)").get(hostId, pool_ref, pool_ref) as Record<string, unknown> | undefined; if (!current) throw new Error("Resource pool not found"); input = { ...current, cpu_expandable: Boolean(current.cpu_expandable), memory_expandable: Boolean(current.memory_expandable), ...input }; }
      if (action === "delete") return { action, pool_ref };
    }
    return { action: action as "create" | "update", pool_ref, name: action === "create" ? required(input.name, "name") : typeof input.name === "string" ? input.name : undefined, cpu: allocation(input, "cpu"), memory: allocation(input, "memory") };
  }
  const cluster_ref = required(input.cluster_ref, "cluster_ref");
  const key = input.key === undefined ? undefined : Number(input.key);
  if (action !== "create" && (!Number.isSafeInteger(key) || (key ?? -1) < 0)) throw new Error("Rule key is required");
  if (action !== "create") { const row = ctx.db.prepare("SELECT vm_ids FROM affinity_rules WHERE host_id = ? AND external_id = ?").get(hostId, `${cluster_ref}:${key}`) as { vm_ids: string } | undefined; if (!row) throw new Error("Rule not found; synchronize rules first"); const parsed: unknown = JSON.parse(row.vm_ids); for (const id of Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : []) guard(ctx, id); }
  if (action === "delete") return { action, cluster_ref, key };
  if (!Array.isArray(input.vm_ids) || input.vm_ids.length < 2 || input.vm_ids.some(id => typeof id !== "string")) throw new Error("At least two VM IDs are required");
  if (input.rule_type !== "affinity" && input.rule_type !== "anti-affinity") throw new Error("Invalid rule type");
  return { action: action as "create" | "update", cluster_ref, key, name: required(input.name, "name"), rule_type: input.rule_type, enabled: input.enabled !== false, mandatory: input.mandatory === true, vm_refs: input.vm_ids.map(id => guard(ctx, id as string)) };
}
export async function syncVcenterPools(ctx: ParityServerContext, hostId: string) {
  const host = ctx.getHost(hostId); const cluster = hostCluster(ctx, hostId);
  if (host.driver === "esxi-bridge" && ctx.vcenterFor(host).canExecuteLiveHttp()) {
    const pools = await listVcenterPools(ctx.vcenterFor(host), host); const refs = new Set(pools.map(p => p.ref)); const poolRows = pools.filter(p => refs.has(p.parent_ref));
    ctx.db.exec("BEGIN"); try { const insert = ctx.db.prepare("INSERT INTO resource_pools (id, cluster_id, name, cpu_shares, cpu_reservation_mhz, cpu_limit_mhz, cpu_expandable, memory_shares, memory_reservation_mb, memory_limit_mb, memory_expandable, external_id, host_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,cpu_shares=excluded.cpu_shares,cpu_reservation_mhz=excluded.cpu_reservation_mhz,cpu_limit_mhz=excluded.cpu_limit_mhz,cpu_expandable=excluded.cpu_expandable,memory_shares=excluded.memory_shares,memory_reservation_mb=excluded.memory_reservation_mb,memory_limit_mb=excluded.memory_limit_mb,memory_expandable=excluded.memory_expandable"); for (const p of poolRows) insert.run(`vc-pool-${hostId}-${p.ref}`, cluster, p.name, p.cpu.shares, p.cpu.reservation, p.cpu.limit, Number(p.cpu.expandable), p.memory.shares, p.memory.reservation, p.memory.limit, Number(p.memory.expandable), p.ref, hostId, new Date().toISOString()); const ids = new Set(poolRows.map(p => p.ref)); const old = ctx.db.prepare("SELECT id, external_id FROM resource_pools WHERE host_id = ? AND external_id IS NOT NULL").all(hostId) as Array<{ id: string; external_id: string }>; for (const p of old) if (!ids.has(p.external_id)) { ctx.db.prepare("UPDATE vms SET resource_pool_id = NULL WHERE resource_pool_id = ?").run(p.id); ctx.db.prepare("DELETE FROM resource_pools WHERE id = ?").run(p.id); } ctx.db.exec("COMMIT"); } catch (error) { ctx.db.exec("ROLLBACK"); throw error; }
    for (const p of poolRows) for (const vmRef of p.vm_refs) ctx.db.prepare("UPDATE vms SET resource_pool_id = ? WHERE host_id = ? AND external_id = ?").run(`vc-pool-${hostId}-${p.ref}`, hostId, vmRef);
  }
  return ctx.db.prepare("SELECT * FROM resource_pools WHERE host_id = ? OR (host_id IS NULL AND cluster_id = ?) ORDER BY name").all(hostId, cluster);
}
export async function syncVcenterRules(ctx: ParityServerContext, hostId: string) {
  const host = ctx.getHost(hostId); const cluster = hostCluster(ctx, hostId);
  if (host.driver === "esxi-bridge" && ctx.vcenterFor(host).canExecuteLiveHttp()) {
    const rules = await listVcenterRules(ctx.vcenterFor(host), host); ctx.db.exec("BEGIN"); try { ctx.db.prepare("DELETE FROM affinity_rules WHERE host_id = ? AND external_id IS NOT NULL").run(hostId); const insert = ctx.db.prepare("INSERT INTO affinity_rules (id, cluster_id, name, rule_type, vm_ids, enabled, mandatory, external_id, host_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"); for (const r of rules) { const ids = r.vm_refs.map(ref => { const row = ctx.db.prepare("SELECT id FROM vms WHERE host_id = ? AND external_id = ?").get(hostId, ref) as { id: string } | undefined; if (!row) throw new Error(`VM ${ref} is not synchronized`); return row.id; }); const external = `${r.cluster_ref}:${r.key}`; insert.run(`vc-rule-${hostId}-${external}`, cluster, r.name, r.rule_type, JSON.stringify(ids), Number(r.enabled), Number(r.mandatory), external, hostId, new Date().toISOString()); } ctx.db.exec("COMMIT"); } catch (error) { ctx.db.exec("ROLLBACK"); throw error; }
  }
  return (ctx.db.prepare("SELECT * FROM affinity_rules WHERE host_id = ? OR (host_id IS NULL AND cluster_id = ?) ORDER BY name").all(hostId, cluster) as Record<string, unknown>[]).map(r => ({ ...r, vm_ids: JSON.parse(String(r.vm_ids)), enabled: Boolean(r.enabled), mandatory: Boolean(r.mandatory) }));
}
export async function managePoolsDrs(ctx: ParityServerContext, hostId: string, kind: "pool" | "rule", input: Record<string, unknown>) {
  const prepared = preparePoolsDrsMutation(ctx, hostId, kind, input); const host = ctx.getHost(hostId);
  if (host.driver === "esxi-bridge" && kind === "pool" && (prepared.action === "update" || prepared.action === "delete") && ctx.vcenterFor(host).canExecuteLiveHttp()) {
    const refs = await poolSubtreeVmRefs(ctx.vcenterFor(host), host, (prepared as PoolMutation).pool_ref);
    const lookup = ctx.db.prepare("SELECT id FROM vms WHERE external_id = ?");
    for (const ref of refs) for (const row of lookup.all(ref) as Array<{ id: string }>) { const reason = ctx.fleet.vmGuardReason(row.id, "delete"); if (reason) throw new Error(reason); }
  }
  if (host.driver === "esxi-bridge") return kind === "pool" ? mutateVcenterPool(ctx.vcenterFor(host), host, prepared as PoolMutation) : mutateVcenterRule(ctx.vcenterFor(host), host, prepared as RuleMutation);
  const cluster = hostCluster(ctx, hostId), id = `${kind}-${crypto.randomUUID()}`;
  if (kind === "pool") { const p = prepared as PoolMutation; if (p.action === "create" && p.cpu && p.memory) ctx.db.prepare("INSERT INTO resource_pools (id,cluster_id,name,cpu_shares,cpu_reservation_mhz,cpu_limit_mhz,cpu_expandable,memory_shares,memory_reservation_mb,memory_limit_mb,memory_expandable,host_id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)").run(id, cluster, p.name ?? "", p.cpu.shares, p.cpu.reservation, p.cpu.limit, Number(p.cpu.expandable), p.memory.shares, p.memory.reservation, p.memory.limit, Number(p.memory.expandable), hostId, new Date().toISOString()); else if (p.action === "delete") ctx.db.prepare("DELETE FROM resource_pools WHERE id = ? AND host_id = ?").run(p.pool_ref, hostId); else if (p.action === "move_vm") ctx.db.prepare("UPDATE vms SET resource_pool_id = ? WHERE id = ?").run(p.pool_ref, String(input.vm_id)); else if (p.cpu && p.memory) ctx.db.prepare("UPDATE resource_pools SET name=COALESCE(?,name),cpu_shares=?,cpu_reservation_mhz=?,cpu_limit_mhz=?,cpu_expandable=?,memory_shares=?,memory_reservation_mb=?,memory_limit_mb=?,memory_expandable=? WHERE id=? AND host_id=?").run(p.name ?? null,p.cpu.shares,p.cpu.reservation,p.cpu.limit,Number(p.cpu.expandable),p.memory.shares,p.memory.reservation,p.memory.limit,Number(p.memory.expandable),p.pool_ref,hostId); }
  else { const r = prepared as RuleMutation; const external = `${r.cluster_ref}:${r.key}`; if (r.action === "create") ctx.db.prepare("INSERT INTO affinity_rules (id,cluster_id,name,rule_type,vm_ids,enabled,mandatory,external_id,host_id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").run(id,cluster,r.name ?? "",r.rule_type ?? "affinity",JSON.stringify(input.vm_ids),Number(r.enabled),Number(r.mandatory),`${r.cluster_ref}:${Date.now()}`,hostId,new Date().toISOString()); else if (r.action === "delete") ctx.db.prepare("DELETE FROM affinity_rules WHERE host_id=? AND external_id=?").run(hostId,external); else ctx.db.prepare("UPDATE affinity_rules SET name=?,rule_type=?,vm_ids=?,enabled=?,mandatory=? WHERE host_id=? AND external_id=?").run(r.name ?? "",r.rule_type ?? "affinity",JSON.stringify(input.vm_ids),Number(r.enabled),Number(r.mandatory),hostId,external); }
  return { id, simulated: true };
}
export const resourcePoolsDrsRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/hosts\/([^/]+)\/vcenter-(resource-pools|drs-rules)$/.exec(http.pathname); if (!match || !["GET", "POST"].includes(http.method)) return false;
  const kind = match[2] === "resource-pools" ? "pool" : "rule"; if (!http.requireAuth(http.method === "GET" ? "ReadOnly" : kind === "pool" ? "Operator" : "Administrator")) return true;
  const hostId = decodeURIComponent(match[1]); if (http.method === "GET") http.sendJson(200, kind === "pool" ? { pools: await syncVcenterPools(ctx, hostId) } : { rules: await syncVcenterRules(ctx, hostId) }); else http.sendJson(200, await managePoolsDrs(ctx, hostId, kind, await http.readJsonBody())); return true;
};
