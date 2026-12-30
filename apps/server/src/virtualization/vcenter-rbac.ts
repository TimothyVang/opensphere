import type { DatabaseSync } from "node:sqlite";
import type { HypervisorHost } from "../drivers/index.js";
import {
  OPENSPHERE_ROLES,
  assertMutableRoleId,
  checkEntityPrivileges,
  createVcenterRole,
  deleteVcenterRole,
  inspectVcenterRbac,
  parseRbacOperation,
  removeEntityPermission,
  setEntityPermission,
  updateVcenterRole,
  type OpenSphereRole,
  type OpenSphereRoleMapping,
  type PrivilegeCheckResult,
  type VcenterPermission,
  type VcenterRole,
} from "../drivers/vcenter/rbac.js";
import {
  sanitizeParityError,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

interface SimulatorRbacState {
  roles: VcenterRole[];
  permissions: VcenterPermission[];
  roleMappings: Map<OpenSphereRole, number>;
  nextRoleId: number;
}

const SIMULATOR_PRIVILEGES = [
  "System.Anonymous",
  "System.View",
  "System.Read",
  "Global.Settings",
  "Authorization.ModifyRoles",
  "Authorization.ModifyPermissions",
  "VirtualMachine.Inventory.Create",
  "VirtualMachine.Inventory.Delete",
  "VirtualMachine.Interact.PowerOn",
  "VirtualMachine.Interact.PowerOff",
  "VirtualMachine.Config.Settings",
  "Host.Config.Network",
  "Host.Config.Storage",
  "Datastore.Browse",
  "Network.Assign",
];

const DEFAULT_ROLE_MAPPINGS: ReadonlyArray<[OpenSphereRole, number]> = [
  ["Administrator", -1],
  ["Operator", -1],
  ["ReadOnly", -2],
];

const SIMULATOR_STORE = new WeakMap<DatabaseSync, Map<string, SimulatorRbacState>>();

function seedSimulatorState(): SimulatorRbacState {
  return {
    roles: [
      {
        role_id: -1,
        name: "Admin",
        system: true,
        label: "Administrator",
        summary: "Full administrative privileges",
        privileges: [...SIMULATOR_PRIVILEGES],
      },
      {
        role_id: -2,
        name: "ReadOnly",
        system: true,
        label: "Read-only",
        summary: "Read-only access to inventory objects",
        privileges: ["System.Anonymous", "System.View", "System.Read"],
      },
      {
        role_id: -5,
        name: "NoAccess",
        system: true,
        label: "No access",
        summary: "Denies all access to inventory objects",
        privileges: [],
      },
    ],
    permissions: [
      {
        entity_ref: "group-d1",
        entity_type: "Folder",
        principal: "VSPHERE.LOCAL\\Administrators",
        is_group: true,
        role_id: -1,
        role_name: "Admin",
        propagate: true,
      },
    ],
    roleMappings: new Map<OpenSphereRole, number>(DEFAULT_ROLE_MAPPINGS),
    nextRoleId: 1001,
  };
}

function stateFor(db: DatabaseSync, hostId: string): SimulatorRbacState {
  let byHost = SIMULATOR_STORE.get(db);
  if (!byHost) {
    byHost = new Map<string, SimulatorRbacState>();
    SIMULATOR_STORE.set(db, byHost);
  }
  let state = byHost.get(hostId);
  if (!state) {
    state = seedSimulatorState();
    byHost.set(hostId, state);
  }
  return state;
}

function buildRoleMappings(
  mappings: Map<OpenSphereRole, number>,
  roles: VcenterRole[],
): OpenSphereRoleMapping[] {
  const byId = new Map(roles.map((r) => [r.role_id, r.name]));
  return OPENSPHERE_ROLES.map((opensphereRole) => {
    const vcenterRoleId = mappings.get(opensphereRole) ?? (opensphereRole === "ReadOnly" ? -2 : -1);
    return {
      opensphere_role: opensphereRole,
      vcenter_role_id: vcenterRoleId,
      vcenter_role_name: byId.get(vcenterRoleId) ?? (vcenterRoleId === -1 ? "Admin" : vcenterRoleId === -2 ? "ReadOnly" : `Role ${vcenterRoleId}`),
    };
  });
}

function isLiveBridge(ctx: ParityServerContext, host: HypervisorHost): boolean {
  return host.driver === "esxi-bridge" && ctx.vcenterFor(host).canExecuteLiveHttp();
}

export interface HostRbacListing {
  host_id: string;
  host_name: string;
  driver: string;
  live: boolean;
  roles: VcenterRole[];
  permissions: VcenterPermission[];
  role_mappings: OpenSphereRoleMapping[];
  privilege_count: number;
  privilege_sample: string[];
}

export async function listHostRbac(
  ctx: ParityServerContext,
  hostId: string,
): Promise<HostRbacListing> {
  const host = ctx.getHost(hostId);
  const state = stateFor(ctx.db, host.id);

  if (isLiveBridge(ctx, host)) {
    const inspected = await inspectVcenterRbac(ctx.vcenterFor(host), host);
    return {
      host_id: host.id,
      host_name: host.name,
      driver: host.driver,
      live: true,
      roles: inspected.roles,
      permissions: inspected.permissions,
      role_mappings: buildRoleMappings(state.roleMappings, inspected.roles),
      privilege_count: inspected.privilege_count,
      privilege_sample: inspected.privilege_sample,
    };
  }

  return {
    host_id: host.id,
    host_name: host.name,
    driver: host.driver,
    live: false,
    roles: state.roles.map((r) => ({ ...r, privileges: [...r.privileges] })),
    permissions: state.permissions.map((p) => ({ ...p })),
    role_mappings: buildRoleMappings(state.roleMappings, state.roles),
    privilege_count: SIMULATOR_PRIVILEGES.length,
    privilege_sample: [...SIMULATOR_PRIVILEGES],
  };
}

export async function manageHostRbac(
  ctx: ParityServerContext,
  hostId: string,
  rawInput: Record<string, unknown>,
  actor = "system",
  clientIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const op = parseRbacOperation(rawInput);
  const host = ctx.getHost(hostId);
  const state = stateFor(ctx.db, host.id);

  if (op.action === "set_role_mapping") {
    state.roleMappings.set(op.opensphere_role, op.vcenter_role_id);
    const roles = isLiveBridge(ctx, host)
      ? (await inspectVcenterRbac(ctx.vcenterFor(host), host)).roles
      : state.roles;
    const roleMappings = buildRoleMappings(state.roleMappings, roles);
    ctx.sso.recordAudit(
      actor,
      "vcenter.rbac.set_role_mapping",
      host.id,
      "success",
      { opensphere_role: op.opensphere_role, vcenter_role_id: op.vcenter_role_id },
      clientIp,
    );
    return {
      ok: true,
      action: op.action,
      host_id: host.id,
      live: false,
      role_mappings: roleMappings,
    };
  }

  if (isLiveBridge(ctx, host)) {
    const transport = ctx.vcenterFor(host);
    let result: Record<string, unknown>;
    switch (op.action) {
      case "create_role": {
        const roleId = await createVcenterRole(transport, host, op.name, op.privileges);
        result = { ok: true, action: op.action, host_id: host.id, live: true, role_id: roleId, name: op.name };
        break;
      }
      case "update_role": {
        assertMutableRoleId(op.role_id);
        await updateVcenterRole(transport, host, op.role_id, op.new_name, op.privileges);
        result = { ok: true, action: op.action, host_id: host.id, live: true, role_id: op.role_id, name: op.new_name };
        break;
      }
      case "delete_role": {
        assertMutableRoleId(op.role_id);
        await deleteVcenterRole(transport, host, op.role_id, op.fail_if_used);
        result = { ok: true, action: op.action, host_id: host.id, live: true, deleted_role_id: op.role_id };
        break;
      }
      case "set_permission": {
        await setEntityPermission(transport, host, op);
        result = {
          ok: true,
          action: op.action,
          host_id: host.id,
          live: true,
          permission: {
            entity_ref: op.entity_ref,
            entity_type: op.entity_type,
            principal: op.principal,
            is_group: op.is_group,
            role_id: op.role_id,
            propagate: op.propagate,
          },
        };
        break;
      }
      case "remove_permission": {
        await removeEntityPermission(transport, host, op.entity_ref, op.entity_type, op.principal, op.is_group);
        result = {
          ok: true,
          action: op.action,
          host_id: host.id,
          live: true,
          entity_ref: op.entity_ref,
          principal: op.principal,
          is_group: op.is_group,
        };
        break;
      }
      case "check_privileges": {
        const checks = await checkEntityPrivileges(transport, host, op.entity_ref, op.entity_type, op.privileges);
        result = {
          ok: true,
          action: op.action,
          host_id: host.id,
          live: true,
          entity_ref: op.entity_ref,
          entity_type: op.entity_type,
          results: checks,
        };
        break;
      }
    }
    ctx.sso.recordAudit(actor, `vcenter.rbac.${op.action}`, host.id, "success", result, clientIp);
    return result;
  }

  let simResult: Record<string, unknown>;
  switch (op.action) {
    case "create_role": {
      if (state.roles.some((r) => r.name.toLowerCase() === op.name.toLowerCase())) {
        throw new Error(`Role "${op.name}" already exists`);
      }
      const role: VcenterRole = {
        role_id: state.nextRoleId++,
        name: op.name,
        system: false,
        label: op.name,
        summary: `Custom role ${op.name}`,
        privileges: [...op.privileges],
      };
      state.roles.push(role);
      simResult = { ok: true, action: op.action, host_id: host.id, live: false, role };
      break;
    }
    case "update_role": {
      assertMutableRoleId(op.role_id);
      const role = state.roles.find((r) => r.role_id === op.role_id);
      if (!role) throw new Error(`Role ${op.role_id} not found`);
      if (role.system) throw new Error(`Refusing to modify system role ${role.role_id}`);
      if (state.roles.some((r) => r.role_id !== role.role_id && r.name.toLowerCase() === op.new_name.toLowerCase())) {
        throw new Error(`Role "${op.new_name}" already exists`);
      }
      role.name = op.new_name;
      role.label = op.new_name;
      role.privileges = [...op.privileges];
      for (const perm of state.permissions) {
        if (perm.role_id === role.role_id) perm.role_name = role.name;
      }
      simResult = { ok: true, action: op.action, host_id: host.id, live: false, role: { ...role, privileges: [...role.privileges] } };
      break;
    }
    case "delete_role": {
      assertMutableRoleId(op.role_id);
      const index = state.roles.findIndex((r) => r.role_id === op.role_id);
      if (index === -1) throw new Error(`Role ${op.role_id} not found`);
      const role = state.roles[index]!;
      if (role.system) throw new Error(`Refusing to delete system role ${role.role_id}`);
      const inUse = state.permissions.some((p) => p.role_id === op.role_id);
      if (op.fail_if_used && inUse) {
        throw new Error(`Role ${op.role_id} is currently in use by one or more permissions`);
      }
      state.roles.splice(index, 1);
      state.permissions = state.permissions.filter((p) => p.role_id !== op.role_id);
      simResult = { ok: true, action: op.action, host_id: host.id, live: false, deleted_role_id: op.role_id };
      break;
    }
    case "set_permission": {
      const role = state.roles.find((r) => r.role_id === op.role_id);
      if (!role) throw new Error(`Role ${op.role_id} not found`);
      const perm: VcenterPermission = {
        entity_ref: op.entity_ref,
        entity_type: op.entity_type,
        principal: op.principal,
        is_group: op.is_group,
        role_id: op.role_id,
        role_name: role.name,
        propagate: op.propagate,
      };
      const existingIndex = state.permissions.findIndex(
        (p) => p.entity_ref === op.entity_ref && p.principal === op.principal && p.is_group === op.is_group,
      );
      if (existingIndex >= 0) {
        state.permissions[existingIndex] = perm;
      } else {
        state.permissions.push(perm);
      }
      simResult = { ok: true, action: op.action, host_id: host.id, live: false, permission: { ...perm } };
      break;
    }
    case "remove_permission": {
      const before = state.permissions.length;
      state.permissions = state.permissions.filter(
        (p) => !(p.entity_ref === op.entity_ref && p.principal === op.principal && p.is_group === op.is_group),
      );
      simResult = {
        ok: true,
        action: op.action,
        host_id: host.id,
        live: false,
        entity_ref: op.entity_ref,
        principal: op.principal,
        is_group: op.is_group,
        removed: state.permissions.length < before,
      };
      break;
    }
    case "check_privileges": {
      const effectiveRoleIds = new Set<number>();
      for (const perm of state.permissions) {
        if (perm.entity_ref === op.entity_ref || (perm.entity_ref === "group-d1" && perm.propagate)) {
          effectiveRoleIds.add(perm.role_id);
        }
      }
      const allowedPrivs = new Set<string>();
      for (const roleId of effectiveRoleIds) {
        const role = state.roles.find((r) => r.role_id === roleId);
        if (role) {
          for (const priv of role.privileges) allowedPrivs.add(priv);
        }
      }
      const results: PrivilegeCheckResult[] = op.privileges.map((privilege) => ({
        privilege,
        allowed: allowedPrivs.has(privilege),
      }));
      simResult = {
        ok: true,
        action: op.action,
        host_id: host.id,
        live: false,
        entity_ref: op.entity_ref,
        entity_type: op.entity_type,
        results,
      };
      break;
    }
  }

  ctx.sso.recordAudit(actor, `vcenter.rbac.${op.action}`, host.id, "success", simResult, clientIp);
  return simResult;
}

function statusCodeForError(message: string): number {
  if (/not found/i.test(message)) return 404;
  if (/Invalid|required|must be|Refusing|already exists|in use|exceeds|unsafe|contains/i.test(message)) return 400;
  return 502;
}

export const rbacRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/hosts\/([^/]+)\/vcenter-rbac$/.exec(http.pathname);
  if (!match || (http.method !== "GET" && http.method !== "POST")) return false;

  const principal = http.requireAuth(http.method === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;

  try {
    const hostId = decodeURIComponent(match[1]!);
    if (http.method === "GET") {
      const result = await listHostRbac(ctx, hostId);
      http.sendJson(200, result);
      return true;
    }
    const body = await http.readJsonBody();
    const result = await manageHostRbac(ctx, hostId, body, principal.username, http.clientIp);
    http.sendJson(200, result);
    return true;
  } catch (err: unknown) {
    const message = sanitizeParityError(err);
    http.sendProblem(statusCodeForError(message), "vCenter RBAC request failed", message);
    return true;
  }
};
