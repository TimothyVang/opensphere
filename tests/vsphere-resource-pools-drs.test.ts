import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { mutateVcenterPool, mutateVcenterRule } from "../apps/server/src/drivers/vcenter/resource-pools-drs.js";
import type { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { HypervisorHost } from "../apps/server/src/drivers/index.js";
import type { ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import { managePoolsDrs, preparePoolsDrsMutation, syncVcenterPools } from "../apps/server/src/virtualization/vcenter-resource-pools-drs.js";
import { resourcePoolsDrsMcpModule } from "../apps/server/src/mcp/tools-resource-pools-drs.js";

const host: HypervisorHost = { id: "h1", name: "vc", address: "vc.example", driver: "esxi-bridge", cpu_cores: 4, memory_mb: 8192 };
const alloc = { reservation: 100, expandable: true, limit: -1, shares: 4000 };
test("pool and DRS mutations serialize the required SOAP sequences", async () => {
  const calls: string[] = [], waited: string[] = [];
  const soap = { call: async (xml: string) => { calls.push(xml); return "<returnval>task-1</returnval>"; }, waitTask: async (ref: string) => { waited.push(ref); }, retrieveProps: async () => [{ text: () => "child", props: new Map() }] };
  const transport = { canExecuteLiveHttp: () => true, baseUrl: () => "https://vc", withSoap: async (_host: unknown, fn: (s: typeof soap) => unknown) => fn(soap), okResult: () => ({ ok: true }), failResult: (_op: string, _cmd: unknown, e: unknown) => { throw e; } } as unknown as VcenterTransport;
  await mutateVcenterPool(transport, host, { action: "create", pool_ref: "resgroup-1", name: "child", cpu: alloc, memory: alloc });
  await mutateVcenterPool(transport, host, { action: "update", pool_ref: "resgroup-2", cpu: alloc, memory: alloc });
  await mutateVcenterPool(transport, host, { action: "move_vm", pool_ref: "resgroup-2", vm_ref: "vm-1" });
  await mutateVcenterPool(transport, host, { action: "delete", pool_ref: "resgroup-2" });
  for (const xml of calls.slice(0, 2)) { assert.match(xml, /<vim25:cpuAllocation>.*<vim25:reservation>100<\/vim25:reservation><vim25:expandableReservation>true<\/vim25:expandableReservation><vim25:limit>-1<\/vim25:limit><vim25:shares><vim25:shares>4000<\/vim25:shares><vim25:level>custom<\/vim25:level><\/vim25:shares><\/vim25:cpuAllocation><vim25:memoryAllocation>/); assert.doesNotMatch(xml, /overheadLimit/); }
  assert.match(calls[0], /CreateResourcePool/); assert.match(calls[1], /UpdateConfig/); assert.match(calls[2], /<vim25:list type="VirtualMachine">vm-1<\/vim25:list>/); assert.match(calls[3], /Destroy_Task/);
  for (const action of ["create", "update", "delete"] as const) await mutateVcenterRule(transport, host, { action, cluster_ref: "domain-c1", key: 4, name: "pair", rule_type: "anti-affinity", vm_refs: ["vm-1", "vm-2"] });
  assert.match(calls[4], /<vim25:operation>add<\/vim25:operation><vim25:info xsi:type="vim25:ClusterAntiAffinityRuleSpec"><vim25:enabled>true<\/vim25:enabled><vim25:name>pair<\/vim25:name><vim25:mandatory>false<\/vim25:mandatory><vim25:userCreated>true<\/vim25:userCreated><vim25:vm type="VirtualMachine">vm-1<\/vim25:vm>/);
  assert.match(calls[5], /<vim25:operation>edit<\/vim25:operation><vim25:info[^>]*><vim25:key>4<\/vim25:key><vim25:enabled>/);
  assert.match(calls[6], /<vim25:operation>remove<\/vim25:operation><vim25:removeKey>4<\/vim25:removeKey>/);
  assert.ok(calls.slice(4).every(xml => xml.includes("<vim25:modify>true</vim25:modify>"))); assert.equal(waited.length, 4);
});
test("protected VMs block pool and rule mutations and MCP dry runs", async () => {
  const ctx = { getHost: () => host, fleet: { vmGuardReason: () => "ERR_PROTECTED_VM" }, getVmAndHost: () => ({ spec: { external_id: "vm-1" } }), db: { prepare: () => ({ all: () => [], get: () => ({ vm_ids: '["v1"]' }) }) } } as unknown as ParityServerContext;
  const move = { action: "move_vm", pool_ref: "resgroup-1", vm_id: "v1" };
  assert.throws(() => preparePoolsDrsMutation(ctx, "h1", "pool", move), /ERR_PROTECTED_VM/);
  assert.throws(() => preparePoolsDrsMutation(ctx, "h1", "rule", { action: "create", cluster_ref: "domain-c1", name: "pair", rule_type: "affinity", vm_ids: ["v1", "v2"] }), /ERR_PROTECTED_VM/);
  const result = await resourcePoolsDrsMcpModule.planDryRun?.("opensphere_manage_vcenter_pools_and_rules", { host_id: "h1", kind: "pool", ...move }, ctx, {} as AuthPrincipal);
  assert.equal(result?.valid, false); assert.match(result?.errors[0] ?? "", /ERR_PROTECTED_VM/);
});
test("simulator stores resource pools without live SOAP", async () => {
  const db = new DatabaseSync(":memory:"); db.exec("CREATE TABLE hosts (id TEXT, cluster_id TEXT); INSERT INTO hosts VALUES ('h1','c1'); CREATE TABLE resource_pools (id TEXT PRIMARY KEY,cluster_id TEXT,name TEXT,cpu_shares INTEGER,cpu_reservation_mhz INTEGER,cpu_limit_mhz INTEGER,cpu_expandable INTEGER,memory_shares INTEGER,memory_reservation_mb INTEGER,memory_limit_mb INTEGER,memory_expandable INTEGER,external_id TEXT,host_id TEXT,created_at TEXT)");
  const ctx = { db, getHost: () => ({ ...host, driver: "simulator" }) } as unknown as ParityServerContext;
  try { await managePoolsDrs(ctx, "h1", "pool", { action: "create", pool_ref: "root", name: "test" }); assert.equal((await syncVcenterPools(ctx, "h1")).length, 1); } finally { db.close(); }
});

test("descendant pool VMs on other hosts block update and deletion", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE resource_pools (id TEXT, host_id TEXT, external_id TEXT, cpu_expandable INTEGER, memory_expandable INTEGER); INSERT INTO resource_pools VALUES ('p1','h1','resgroup-1',1,1); CREATE TABLE vms (id TEXT, host_id TEXT, external_id TEXT, resource_pool_id TEXT); INSERT INTO vms VALUES ('remote','h2','vm-2',NULL)");
  let mutations = 0;
  const soap = {
    retrieveProps: async (_type: string, ids: string[]) => [{
      props: new Map(ids[0] === "resgroup-1"
        ? [["resourcePool", "<ManagedObjectReference>resgroup-2</ManagedObjectReference>"]]
        : [["vm", "<ManagedObjectReference>vm-2</ManagedObjectReference>"]]),
    }],
    call: async () => { mutations++; return ""; },
  };
  const transport = { canExecuteLiveHttp: () => true, withSoap: async (_host: unknown, fn: (s: typeof soap) => unknown) => fn(soap) } as unknown as VcenterTransport;
  const ctx = { db, getHost: () => host, vcenterFor: () => transport, fleet: { vmGuardReason: (id: string, action: string) => id === "remote" && action === "delete" ? "ERR_PROTECTED_VM" : null } } as unknown as ParityServerContext;
  try {
    for (const action of ["update", "delete"]) await assert.rejects(managePoolsDrs(ctx, "h1", "pool", { action, pool_ref: "resgroup-1" }), /ERR_PROTECTED_VM/);
    assert.equal(mutations, 0);
  } finally { db.close(); }
});
