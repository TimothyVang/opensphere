import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { catalog, vmMetadata, mutateMetadata, upgradeHardware, createWizardVm } from "../apps/server/src/drivers/vcenter/tags-folders-wizard.js";
import type { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { HypervisorHost, HypervisorVmSpec, VcenterSoapSession } from "../apps/server/src/drivers/vcenter/types.js";
import type { ParityServerContext, ParityHttpHelpers } from "../apps/server/src/virtualization/parity-context.js";
import type { AuthPrincipal } from "../apps/server/src/sso/oidc.js";
import { tagsFoldersWizardMcpModule } from "../apps/server/src/mcp/tools-tags-folders-wizard.js";
import { manageCatalog, manageMetadata, upgradeVm, tagsFoldersWizardRestHandler, parseWizard } from "../apps/server/src/virtualization/vcenter-tags-folders-wizard.js";

const host: HypervisorHost = { id: "h1", name: "host", address: "host", driver: "esxi-bridge" };
const vm: HypervisorVmSpec = { id: "v1", external_id: "vm-1", name: "guest", guest_os: "OTHER_64", vcpus: 2, memory_mb: 1024, disk_gb: 10 };
function mockTransport() {
  const calls: Array<{ method: string; path: string; body?: unknown }> = []; const xml: string[] = []; const waited: string[] = [];
  const soap = { serviceContent: { customFieldsManager: "CustomFieldsManager" }, createContainerView: async () => ({ refs: ["host-1"], destroy: async () => undefined }), call: async (body: string) => { xml.push(body); return "<returnval>task-1</returnval>"; }, waitTask: async (id: string) => { waited.push(id); return { taskId: id, resultXml: "" }; }, retrieveProps: async (type: string) => type === "VirtualMachine" ? [{ props: new Map(), text: () => null }] : [{ props: new Map() }] } as unknown as VcenterSoapSession;
  const fake = { vmRef: () => "vm-1", withSoap: async (_host: HypervisorHost, cb: (s: VcenterSoapSession) => Promise<unknown>) => cb(soap), withRest: async (_host: HypervisorHost, cb: (call: unknown) => Promise<unknown>) => cb(null), restJson: async (_call: unknown, method: string, path: string, body?: unknown) => { calls.push({ method, path, body }); if (path.includes("list-attached-tags")) return { value: ["tag-1"] }; if (path.endsWith("/category")) return { value: [] }; if (path.endsWith("/tag")) return { value: [] }; if (path.includes("/folder?")) return { value: [] }; return { value: "ok" }; } } as unknown as VcenterTransport;
  return { fake, calls, xml, waited };
}
test("CIS envelopes, category, tag, attachment and list use canonical endpoints", async () => {
  const { fake, calls } = mockTransport(); await catalog(fake, host); await mutateMetadata(fake, host, { action: "create_category", name: "Environment" }); await mutateMetadata(fake, host, { action: "create_tag", name: "Production", category_id: "cat-1" }); await mutateMetadata(fake, host, { action: "attach_tag", tag_id: "tag-1" }, vm); await mutateMetadata(fake, host, { action: "detach_tag", tag_id: "tag-1" }, vm); const result = await vmMetadata(fake, host, vm) as { tags: string[] }; assert.deepEqual(result.tags, ["tag-1"]); assert.ok(calls.some(c => c.path === "/api/cis/tagging/tag-association?action=list-attached-tags")); assert.ok(calls.some(c => c.path === "/api/cis/tagging/tag-association/tag-1?action=attach" && JSON.stringify(c.body) === '{"object_id":{"type":"VirtualMachine","id":"vm-1"}}')); assert.ok(calls.some(c => c.path.endsWith("?action=detach"))); assert.ok(calls.some(c => c.method === "POST" && c.path === "/api/cis/tagging/category")); assert.ok(calls.some(c => c.method === "POST" && c.path === "/api/cis/tagging/tag"));
});
test("custom fields, folders and compatibility emit SOAP tasks", async () => {
  const { fake, xml, waited } = mockTransport(); await mutateMetadata(fake, host, { action: "define_custom_field", name: "Owner" }); await mutateMetadata(fake, host, { action: "remove_custom_field", key: 7 }); await mutateMetadata(fake, host, { action: "set_custom_attribute", key: 7, value: "A&B" }, vm); await mutateMetadata(fake, host, { action: "create_folder", parent_ref: "group-1", name: "Apps" }); await mutateMetadata(fake, host, { action: "move_folder", folder_ref: "group-2" }, vm); await mutateMetadata(fake, host, { action: "delete_folder", folder_ref: "group-2" }); await upgradeHardware(fake, host, vm, "vmx-21"); assert.ok(xml.some(x => x.includes("AddCustomFieldDef"))); assert.ok(xml.some(x => x.includes("RemoveCustomFieldDef"))); assert.ok(xml.some(x => x.includes('<vim25:entity type="VirtualMachine">vm-1</vim25:entity>') && x.includes("A&amp;B"))); assert.ok(xml.some(x => x.includes("CreateFolder"))); assert.ok(xml.some(x => x.includes('<vim25:list type="VirtualMachine">vm-1</vim25:list>'))); assert.ok(xml.some(x => x.includes("Destroy_Task"))); assert.ok(xml.some(x => x.includes("UpgradeVM_Task") && x.includes("vmx-21"))); assert.equal(waited.length, 3);
});
test("wizard sends compatibility, ISO and storage policy", async () => {
  const { fake, calls } = mockTransport();
  const spec = parseWizard({ name: "guest", host_id: "h1", datastore_id: "ds1", network_id: "net1", guest_os: "OTHER_64", vcpus: 2, memory_mb: 2048, disk_gb: 40, hardware_version: "vmx-20", iso_datastore_path: "[ds] install.iso", storage_policy_id: "policy-1" });
  await createWizardVm(fake, host, spec, "datastore-1", "network-1", "STANDARD_PORTGROUP");
  const create = calls.find(c => c.path === "/api/vcenter/vm")?.body as { hardware_version: string; cdroms: Array<{ backing: { iso_file: string } }> };
  assert.equal(create.hardware_version, "VMX_20"); assert.equal(create.cdroms[0]?.backing.iso_file, "[ds] install.iso");
  assert.ok(calls.some(c => c.method === "PATCH" && c.path === "/api/vcenter/vm/ok/storage/policy" && JSON.stringify(c.body) === '{"policy":"policy-1"}'));
});
test("protected and managed VMs are guarded in live mutations and MCP dry runs", async () => {
  const db = new DatabaseSync(":memory:"); let reason: string | null = "ERR_PROTECTED_VM: protected"; const local = { ...host, driver: "simulator" as const }; const ctx = { db, getVmAndHost: () => ({ host: local, spec: vm, vm: { power_state: "poweredOff" } }), fleet: { vmGuardReason: () => reason }, sso: { recordAudit: () => undefined } } as unknown as ParityServerContext; const principal = { username: "operator", role: "Operator" } as AuthPrincipal;
  try { await assert.rejects(manageMetadata(ctx, "v1", { action: "attach_tag", tag_id: "tag-1" }, "test"), /ERR_PROTECTED_VM/); let plan = await tagsFoldersWizardMcpModule.planDryRun!("opensphere_manage_vm_metadata", { vm_id: "v1", action: "move_folder", folder_ref: "group-1", dry_run: true }, ctx, principal); assert.equal(plan?.valid, false); reason = "ERR_MANAGED_VM: managed"; await assert.rejects(upgradeVm(ctx, "v1", "vmx-21", "test"), /ERR_MANAGED_VM/); plan = await tagsFoldersWizardMcpModule.planDryRun!("opensphere_manage_vm_metadata", { vm_id: "v1", action: "upgrade_hardware", dry_run: true }, ctx, principal); assert.equal(plan?.valid, false); } finally { db.close(); }
});
test("REST checks role before lookup and wizard validates compatibility and ISO", async () => {
  let lookedUp = false; const ctx = { getHost: () => { lookedUp = true; throw new Error("unexpected lookup"); } } as unknown as ParityServerContext; const http = { pathname: "/api/v1/hosts/h1/metadata-catalog", method: "POST", requireAuth: () => null } as unknown as ParityHttpHelpers; assert.equal(await tagsFoldersWizardRestHandler(ctx, http), true); assert.equal(lookedUp, false); const spec = parseWizard({ name: "guest", host_id: "h1", datastore_id: "ds1", network_id: "net1", guest_os: "OTHER_64", vcpus: 2, memory_mb: 2048, disk_gb: 40, hardware_version: "vmx-20", iso_datastore_path: "[ds] install.iso", storage_policy_id: "policy-1" }); assert.equal(spec.hardware_version, "vmx-20"); assert.equal(spec.iso_datastore_path, "[ds] install.iso"); assert.equal(spec.storage_policy_id, "policy-1");
});

test("catalog deletion guards live cross-host VM references", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE vms (id TEXT, host_id TEXT, external_id TEXT); INSERT INTO vms VALUES ('remote','h2','vm-2')");
  let mutations = 0;
  const soap = {
    createContainerView: async () => ({ refs: ["vm-2"], destroy: async () => undefined }),
    retrieveProps: async (type: string, ids: string[]) => type === "Folder"
      ? [{ props: new Map([["childEntity", ids[0] === "group-1" ? '<ManagedObjectReference type="Folder">group-2</ManagedObjectReference>' : '<ManagedObjectReference type="VirtualMachine">vm-2</ManagedObjectReference>']]) }]
      : [{ ref: "vm-2", props: new Map([["customValue", "<CustomFieldStringValue><key>7</key><value>x</value></CustomFieldStringValue>"]]) }],
    call: async () => { mutations++; return ""; },
  };
  const transport = {
    canExecuteLiveHttp: () => true,
    withSoap: async (_host: unknown, fn: (s: typeof soap) => unknown) => fn(soap),
    withRest: async (_host: unknown, fn: (call: unknown) => unknown) => fn(null),
    restJson: async (_call: unknown, method: string, path: string) => {
      if (method === "DELETE") mutations++;
      if (path.includes("list-tags-for-category")) return ["tag-1"];
      if (path.includes("list-attached-objects")) return [{ type: "VirtualMachine", id: "vm-2" }];
      return {};
    },
  } as unknown as VcenterTransport;
  const ctx = { db, getHost: () => host, vcenterFor: () => transport, fleet: { vmGuardReason: (id: string, action: string) => id === "remote" && action === "delete" ? "ERR_PROTECTED_VM" : null } } as unknown as ParityServerContext;
  try {
    for (const input of [{ action: "delete_tag", tag_id: "tag-1" }, { action: "delete_category", category_id: "cat-1" }, { action: "delete_folder", folder_ref: "group-1" }, { action: "remove_custom_field", key: 7 }]) {
      await assert.rejects(manageCatalog(ctx, "h1", input, "test"), /ERR_PROTECTED_VM/);
    }
    assert.equal(mutations, 0);
  } finally { db.close(); }
});
