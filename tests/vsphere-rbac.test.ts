import assert from "node:assert/strict";
import test from "node:test";
import {
  assertMutableRoleId,
  checkEntityPrivileges,
  createVcenterRole,
  deleteVcenterRole,
  inspectVcenterRbac,
  parseRbacOperation,
  removeEntityPermission,
  setEntityPermission,
  updateVcenterRole,
} from "../apps/server/src/drivers/vcenter/rbac.js";
import type { HypervisorHost, ParsedSoapObject, VcenterSoapSession } from "../apps/server/src/drivers/vcenter/types.js";
import type { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import {
  listHostRbac,
  manageHostRbac,
  rbacRestHandler,
} from "../apps/server/src/virtualization/vcenter-rbac.js";
import { rbacMcpModule } from "../apps/server/src/mcp/tools-rbac.js";
import type { ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

const SIM_HOST: HypervisorHost = {
  id: "host-sim-1",
  name: "sim-vc.lab",
  address: "https://sim-vc.lab",
  driver: "simulator",
  cpu_cores: 16,
  memory_mb: 32768,
  hypervisor_version: "8.0.3",
};

const LIVE_HOST: HypervisorHost = {
  id: "host-vc-1",
  name: "vcenter.lab",
  address: "https://vcenter.lab",
  driver: "esxi-bridge",
  cpu_cores: 32,
  memory_mb: 65536,
  hypervisor_version: "8.0.3",
};

function makeContext(host: HypervisorHost = SIM_HOST): {
  ctx: ParityServerContext;
  audits: Array<{ actor: string; action: string; target: string; outcome: string }>;
} {
  const dbToken = {} as ParityServerContext["db"];
  const audits: Array<{ actor: string; action: string; target: string; outcome: string }> = [];
  const ctx: ParityServerContext = {
    db: dbToken,
    sso: {
      recordAudit(actor: string, action: string, target: string, outcome: string) {
        audits.push({ actor, action, target, outcome });
      },
    } as unknown as ParityServerContext["sso"],
    fleet: {} as ParityServerContext["fleet"],
    sdn: {} as ParityServerContext["sdn"],
    drivers: {} as ParityServerContext["drivers"],
    dataDir: "",
    vcenterFor: () => ({ canExecuteLiveHttp: () => false }) as unknown as VcenterTransport,
    getHost(hostId: string) {
      if (hostId !== host.id) throw new Error(`Host ${hostId} not found`);
      return host;
    },
    getVmAndHost: () => ({ vm: {}, host, spec: {} as never }),
  };
  return { ctx, audits };
}

function makeParsedObject(type: string, ref: string, props: Record<string, string>): ParsedSoapObject {
  return {
    type,
    ref,
    props: new Map(Object.entries(props)),
    text: (key) => props[key] ?? null,
    num: () => null,
    bool: () => null,
  };
}

function makeMockSoapTransport(handlers: {
  retrieveProps?: (type: string, refs: string[], paths: string[]) => Promise<ParsedSoapObject[]>;
  call?: (bodyXml: string) => Promise<string>;
}): { transport: VcenterTransport; calls: string[] } {
  const calls: string[] = [];
  const soap: VcenterSoapSession = {
    host: LIVE_HOST,
    baseUrl: LIVE_HOST.address,
    cookie: "vmware_soap_session=abc",
    serviceContent: {
      sessionManager: "SessionManager",
      propertyCollector: "propertyCollector",
      rootFolder: "group-d1",
      viewManager: "ViewManager",
      taskManager: "TaskManager",
      eventManager: "EventManager",
      perfManager: "PerfMgr",
      fileManager: "FileManager",
      ovfManager: "OvfManager",
      customizationSpecManager: "CustomizationSpecManager",
      authorizationManager: "AuthorizationManager",
    },
    async call(bodyXml: string) {
      calls.push(bodyXml);
      return handlers.call ? handlers.call(bodyXml) : "<returnval/>";
    },
    async waitTask() {
      return { taskId: "task-1", resultXml: "" };
    },
    async retrieveProps(type: string, refs: string[], paths: string[]) {
      return handlers.retrieveProps ? handlers.retrieveProps(type, refs, paths) : [];
    },
    async createContainerView() {
      return { viewRef: "view-1", refs: [], destroy: async () => undefined };
    },
    async fetchWithCookie() {
      return new Response("");
    },
    resolveNfcUrl: (raw: string) => raw,
  };

  const transport = {
    canExecuteLiveHttp: () => true,
    withSoap: async <T>(_host: HypervisorHost, fn: (session: VcenterSoapSession) => Promise<T>): Promise<T> => fn(soap),
  } as unknown as VcenterTransport;

  return { transport, calls };
}

test("simulator RBAC lists seeded system roles, permissions, and default OpenSphere role mappings", async () => {
  const { ctx } = makeContext();
  const listed = await listHostRbac(ctx, SIM_HOST.id);
  assert.equal(listed.live, false);
  assert.deepEqual(
    listed.roles.map((r) => [r.role_id, r.name, r.system]),
    [
      [-1, "Admin", true],
      [-2, "ReadOnly", true],
      [-5, "NoAccess", true],
    ],
  );
  assert.equal(listed.permissions.length, 1);
  assert.equal(listed.permissions[0]?.entity_ref, "group-d1");
  assert.deepEqual(listed.role_mappings, [
    { opensphere_role: "Administrator", vcenter_role_id: -1, vcenter_role_name: "Admin" },
    { opensphere_role: "Operator", vcenter_role_id: -1, vcenter_role_name: "Admin" },
    { opensphere_role: "ReadOnly", vcenter_role_id: -2, vcenter_role_name: "ReadOnly" },
  ]);
});

test("simulator RBAC supports custom role CRUD, system role protection, permissions, privilege checks, and role mappings", async () => {
  const { ctx, audits } = makeContext();

  const created = await manageHostRbac(
    ctx,
    SIM_HOST.id,
    { action: "create_role", name: "BackupOperator", privileges: ["System.View", "Datastore.Browse"] },
    "alice",
  );
  const createdRole = created.role as { role_id: number; name: string; system: boolean; privileges: string[] };
  assert.ok(createdRole.role_id >= 1001);
  assert.equal(createdRole.name, "BackupOperator");
  assert.equal(createdRole.system, false);

  const updated = await manageHostRbac(
    ctx,
    SIM_HOST.id,
    {
      action: "update_role",
      role_id: createdRole.role_id,
      new_name: "BackupAdmin",
      privileges: ["System.View", "Datastore.Browse", "VirtualMachine.Interact.PowerOn"],
    },
    "alice",
  );
  const updatedRole = updated.role as { name: string };
  assert.equal(updatedRole.name, "BackupAdmin");

  await assert.rejects(
    manageHostRbac(ctx, SIM_HOST.id, { action: "update_role", role_id: -1, new_name: "Hacked", privileges: [] }),
    /Refusing to modify or delete system role -1/,
  );
  await assert.rejects(
    manageHostRbac(ctx, SIM_HOST.id, { action: "delete_role", role_id: -1, fail_if_used: false }),
    /Refusing to modify or delete system role -1/,
  );

  await manageHostRbac(
    ctx,
    SIM_HOST.id,
    {
      action: "set_permission",
      entity_ref: "vm-42",
      entity_type: "VirtualMachine",
      principal: "LAB\\svc-backup",
      is_group: false,
      role_id: createdRole.role_id,
      propagate: false,
    },
    "alice",
  );

  await assert.rejects(
    manageHostRbac(ctx, SIM_HOST.id, { action: "delete_role", role_id: createdRole.role_id, fail_if_used: true }),
    /currently in use/,
  );

  const privCheck = await manageHostRbac(ctx, SIM_HOST.id, {
    action: "check_privileges",
    entity_ref: "vm-42",
    entity_type: "VirtualMachine",
    privileges: ["Datastore.Browse", "NonExistent.Priv"],
  });
  assert.deepEqual(privCheck.results, [
    { privilege: "Datastore.Browse", allowed: true },
    { privilege: "NonExistent.Priv", allowed: false },
  ]);

  await manageHostRbac(ctx, SIM_HOST.id, {
    action: "set_role_mapping",
    opensphere_role: "Operator",
    vcenter_role_id: createdRole.role_id,
  });

  const afterMapping = await listHostRbac(ctx, SIM_HOST.id);
  const opMap = afterMapping.role_mappings.find((m) => m.opensphere_role === "Operator");
  assert.deepEqual(opMap, {
    opensphere_role: "Operator",
    vcenter_role_id: createdRole.role_id,
    vcenter_role_name: "BackupAdmin",
  });

  await manageHostRbac(ctx, SIM_HOST.id, {
    action: "remove_permission",
    entity_ref: "vm-42",
    entity_type: "VirtualMachine",
    principal: "LAB\\svc-backup",
    is_group: false,
  });

  await manageHostRbac(ctx, SIM_HOST.id, {
    action: "delete_role",
    role_id: createdRole.role_id,
    fail_if_used: true,
  });

  const finalListed = await listHostRbac(ctx, SIM_HOST.id);
  assert.equal(finalListed.roles.some((r) => r.role_id === createdRole.role_id), false);
  assert.ok(audits.length >= 6);
});

test("REST handler enforces ReadOnly for GET, Administrator for POST, and returns 400 on system role guard", async () => {
  const { ctx } = makeContext();
  let requiredRole = "";
  let status = 0;
  let payload: unknown = null;

  const getHttp = {
    pathname: `/api/v1/hosts/${SIM_HOST.id}/vcenter-rbac`,
    method: "GET",
    url: new URL("http://localhost/api"),
    clientIp: "127.0.0.1",
    req: {},
    res: {},
    requireAuth(role: string) {
      requiredRole = role;
      return { username: "viewer", role: "ReadOnly" };
    },
    readJsonBody: async () => ({}),
    readRawBuffer: async () => Buffer.alloc(0),
    sendJson(code: number, data: unknown) {
      status = code;
      payload = data;
    },
    sendProblem(code: number, _title: string, detail: string) {
      status = code;
      payload = { detail };
    },
    replyIdem: () => undefined,
  } as unknown as Parameters<typeof rbacRestHandler>[1];

  assert.equal(await rbacRestHandler(ctx, getHttp), true);
  assert.equal(requiredRole, "ReadOnly");
  assert.equal(status, 200);
  const listPayload = payload as { roles: unknown[] };
  assert.ok(Array.isArray(listPayload.roles));

  const postBadHttp = {
    ...getHttp,
    method: "POST",
    requireAuth(role: string) {
      requiredRole = role;
      return { username: "admin", role: "Administrator" };
    },
    readJsonBody: async () => ({ action: "delete_role", role_id: -1 }),
  } as unknown as Parameters<typeof rbacRestHandler>[1];

  assert.equal(await rbacRestHandler(ctx, postBadHttp), true);
  assert.equal(requiredRole, "Administrator");
  assert.equal(status, 400);
  const errPayload = payload as { detail: string };
  assert.match(String(errPayload.detail), /Refusing to modify or delete system role -1/);
});

test("MCP RBAC module enforces schema, dry_run validation, and executes list/manage tools", async () => {
  const listTool = rbacMcpModule.tools.find((t) => t.name === "opensphere_list_vcenter_rbac");
  const manageTool = rbacMcpModule.tools.find((t) => t.name === "opensphere_manage_vcenter_rbac");
  assert.equal(listTool?.minRole, "ReadOnly");
  assert.equal(manageTool?.minRole, "Administrator");
  assert.equal(manageTool?.mutating, true);
  assert.equal(manageTool?.destructive, true);
  assert.equal(manageTool?.inputSchema.additionalProperties, false);

  const { ctx } = makeContext();
  const principal = { username: "admin", role: "Administrator" } as never;

  const validPlan = await rbacMcpModule.planDryRun?.(
    "opensphere_manage_vcenter_rbac",
    { host_id: SIM_HOST.id, action: "create_role", name: "NetOps", privileges: ["Host.Config.Network"] },
    ctx,
    principal,
  );
  assert.equal(validPlan?.valid, true);

  const sysRolePlan = await rbacMcpModule.planDryRun?.(
    "opensphere_manage_vcenter_rbac",
    { host_id: SIM_HOST.id, action: "update_role", role_id: -2, new_name: "Bad", privileges: [] },
    ctx,
    principal,
  );
  assert.equal(sysRolePlan?.valid, false);
  assert.match(sysRolePlan?.errors.join(" ") ?? "", /Refusing to modify or delete system role -2/);

  const badEntityPlan = await rbacMcpModule.planDryRun?.(
    "opensphere_manage_vcenter_rbac",
    {
      host_id: SIM_HOST.id,
      action: "set_permission",
      entity_ref: "vm-1;rm -rf /",
      entity_type: "VirtualMachine",
      principal: "LAB\\user",
      role_id: -2,
    },
    ctx,
    principal,
  );
  assert.equal(badEntityPlan?.valid, false);

  const badRoleMapPlan = await rbacMcpModule.planDryRun?.(
    "opensphere_manage_vcenter_rbac",
    { host_id: SIM_HOST.id, action: "set_role_mapping", opensphere_role: "SuperRoot", vcenter_role_id: -1 },
    ctx,
    principal,
  );
  assert.equal(badRoleMapPlan?.valid, false);
  assert.match(badRoleMapPlan?.errors.join(" ") ?? "", /Invalid opensphere_role/);

  const executed = (await rbacMcpModule.execute(
    "opensphere_list_vcenter_rbac",
    { host_id: SIM_HOST.id },
    ctx,
    principal,
  )) as { roles: unknown[] };
  assert.equal(executed.roles.length, 3);
});

test("live SOAP driver serializes AuthorizationManager requests and parses responses accurately", async () => {
  const { transport, calls } = makeMockSoapTransport({
    async retrieveProps(type) {
      if (type === "AuthorizationManager") {
        return [
          makeParsedObject("AuthorizationManager", "AuthorizationManager", {
            roleList: `<AuthorizationRole><roleId>-1</roleId><system>true</system><name>Admin</name><info><label>Administrator</label><summary>Full access</summary></info><privilege>System.Read</privilege><privilege>Global.Settings</privilege></AuthorizationRole><AuthorizationRole><roleId>1005</roleId><system>false</system><name>AppOps</name><info><label>App Ops</label><summary>App team</summary></info><privilege>VirtualMachine.Interact.PowerOn</privilege></AuthorizationRole>`,
            privilegeList: `<AuthorizationPrivilege><privId>System.Read</privId></AuthorizationPrivilege><AuthorizationPrivilege><privId>Global.Settings</privId></AuthorizationPrivilege>`,
          }),
        ];
      }
      if (type === "SessionManager") {
        return [
          makeParsedObject("SessionManager", "SessionManager", {
            currentSession: `<key>52a1b2c3-session-key</key><userName>administrator@vsphere.local</userName>`,
          }),
        ];
      }
      return [];
    },
    async call(bodyXml) {
      if (bodyXml.includes("<vim25:RetrieveAllPermissions>")) {
        return `<RetrieveAllPermissionsResponse><returnval><entity type="Folder">group-d1</entity><principal>VSPHERE.LOCAL\\Administrators</principal><group>true</group><roleId>-1</roleId><propagate>true</propagate></returnval><returnval><entity type="VirtualMachine">vm-101</entity><principal>LAB\\appops</principal><group>false</group><roleId>1005</roleId><propagate>false</propagate></returnval></RetrieveAllPermissionsResponse>`;
      }
      if (bodyXml.includes("<vim25:AddAuthorizationRole>")) {
        return `<AddAuthorizationRoleResponse><returnval>1009</returnval></AddAuthorizationRoleResponse>`;
      }
      if (bodyXml.includes("<vim25:HasPrivilegeOnEntity>")) {
        return `<HasPrivilegeOnEntityResponse><returnval>true</returnval><returnval>false</returnval></HasPrivilegeOnEntityResponse>`;
      }
      return "<Response/>";
    },
  });

  const inspected = await inspectVcenterRbac(transport, LIVE_HOST);
  assert.equal(inspected.roles.length, 2);
  assert.equal(inspected.roles[0]?.role_id, -1);
  assert.equal(inspected.roles[1]?.name, "AppOps");
  assert.equal(inspected.privilege_count, 2);
  assert.equal(inspected.permissions.length, 2);
  assert.equal(inspected.permissions[0]?.role_name, "Admin");
  assert.equal(inspected.permissions[1]?.entity_type, "VirtualMachine");
  assert.equal(inspected.permissions[1]?.role_name, "AppOps");

  const newRoleId = await createVcenterRole(transport, LIVE_HOST, "DevOps", ["System.View", "VirtualMachine.Interact.PowerOn"]);
  assert.equal(newRoleId, 1009);
  assert.ok(
    calls.some(
      (xml) =>
        xml.includes('<vim25:AddAuthorizationRole><vim25:_this type="AuthorizationManager">AuthorizationManager</vim25:_this>') &&
        xml.includes("<vim25:name>DevOps</vim25:name>") &&
        xml.includes("<vim25:privIds>VirtualMachine.Interact.PowerOn</vim25:privIds>"),
    ),
  );

  await updateVcenterRole(transport, LIVE_HOST, 1009, "DevOpsV2", ["System.View"]);
  assert.ok(
    calls.some(
      (xml) =>
        xml.includes("<vim25:UpdateAuthorizationRole>") &&
        xml.includes("<vim25:roleId>1009</vim25:roleId>") &&
        xml.includes("<vim25:newName>DevOpsV2</vim25:newName>"),
    ),
  );

  await deleteVcenterRole(transport, LIVE_HOST, 1009, true);
  assert.ok(
    calls.some(
      (xml) =>
        xml.includes("<vim25:RemoveAuthorizationRole>") &&
        xml.includes("<vim25:roleId>1009</vim25:roleId>") &&
        xml.includes("<vim25:failIfUsed>true</vim25:failIfUsed>"),
    ),
  );

  await setEntityPermission(transport, LIVE_HOST, {
    entity_ref: "vm-101",
    entity_type: "VirtualMachine",
    principal: "LAB\\alice",
    is_group: false,
    role_id: 1005,
    propagate: true,
  });
  assert.ok(
    calls.some(
      (xml) =>
        xml.includes("<vim25:SetEntityPermissions>") &&
        xml.includes('<vim25:entity type="VirtualMachine">vm-101</vim25:entity>') &&
        xml.includes("<vim25:principal>LAB\\alice</vim25:principal>") &&
        xml.includes("<vim25:group>false</vim25:group>") &&
        xml.includes("<vim25:roleId>1005</vim25:roleId>") &&
        xml.includes("<vim25:propagate>true</vim25:propagate>"),
    ),
  );

  await removeEntityPermission(transport, LIVE_HOST, "vm-101", "VirtualMachine", "LAB\\alice", false);
  assert.ok(
    calls.some(
      (xml) =>
        xml.includes("<vim25:RemoveEntityPermission>") &&
        xml.includes('<vim25:entity type="VirtualMachine">vm-101</vim25:entity>') &&
        xml.includes("<vim25:user>LAB\\alice</vim25:user>") &&
        xml.includes("<vim25:isGroup>false</vim25:isGroup>"),
    ),
  );

  const checks = await checkEntityPrivileges(transport, LIVE_HOST, "vm-101", "VirtualMachine", [
    "System.Read",
    "Global.Settings",
  ]);
  assert.deepEqual(checks, [
    { privilege: "System.Read", allowed: true },
    { privilege: "Global.Settings", allowed: false },
  ]);
  assert.ok(
    calls.some(
      (xml) =>
        xml.includes("<vim25:HasPrivilegeOnEntity>") &&
        xml.includes("<vim25:sessionId>52a1b2c3-session-key</vim25:sessionId>") &&
        xml.includes("<vim25:privId>Global.Settings</vim25:privId>"),
    ),
  );

  assert.throws(() => assertMutableRoleId(-1), /Refusing to modify or delete system role -1/);
  assert.throws(() => parseRbacOperation({ action: "unknown" }), /Invalid action/);
});
