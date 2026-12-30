import type { HypervisorHost, VcenterSoapSession } from "./types.js";
import {
  assertVcenterSafeId,
  xmlAllBlocks,
  xmlAttr,
  xmlEscape,
  xmlTag,
  xmlUnescape,
  type VcenterTransport,
} from "./transport.js";

export const OPENSPHERE_ROLES = ["Administrator", "Operator", "ReadOnly"] as const;
export type OpenSphereRole = (typeof OPENSPHERE_ROLES)[number];

export const RBAC_ACTIONS = [
  "create_role",
  "update_role",
  "delete_role",
  "set_permission",
  "remove_permission",
  "check_privileges",
  "set_role_mapping",
] as const;
export type RbacAction = (typeof RBAC_ACTIONS)[number];

export interface VcenterRole {
  role_id: number;
  name: string;
  system: boolean;
  label: string;
  summary: string;
  privileges: string[];
}

export interface VcenterPermission {
  entity_ref: string;
  entity_type: string;
  principal: string;
  is_group: boolean;
  role_id: number;
  role_name: string | null;
  propagate: boolean;
}

export interface OpenSphereRoleMapping {
  opensphere_role: OpenSphereRole;
  vcenter_role_id: number;
  vcenter_role_name: string;
}

export interface VcenterRbacInspection {
  roles: VcenterRole[];
  permissions: VcenterPermission[];
  privilege_count: number;
  privilege_sample: string[];
}

export interface SetPermissionInput {
  entity_ref: string;
  entity_type: string;
  principal: string;
  is_group: boolean;
  role_id: number;
  propagate: boolean;
}

export interface PrivilegeCheckResult {
  privilege: string;
  allowed: boolean;
}

export type RbacOperation =
  | { action: "create_role"; name: string; privileges: string[] }
  | { action: "update_role"; role_id: number; new_name: string; privileges: string[] }
  | { action: "delete_role"; role_id: number; fail_if_used: boolean }
  | ({ action: "set_permission" } & SetPermissionInput)
  | { action: "remove_permission"; entity_ref: string; entity_type: string; principal: string; is_group: boolean }
  | { action: "check_privileges"; entity_ref: string; entity_type: string; privileges: string[] }
  | { action: "set_role_mapping"; opensphere_role: OpenSphereRole; vcenter_role_id: number };

const RBAC_ACTION_SET = new Set<string>(RBAC_ACTIONS);
const OPENSPHERE_ROLE_SET = new Set<string>(OPENSPHERE_ROLES);
const SAFE_PRIV_ID_RE = /^[A-Za-z][A-Za-z0-9._-]{0,127}$/;

function text(xml: string, tag: string): string | null {
  const raw = xmlTag(xml, tag);
  return raw === null ? null : xmlUnescape(raw).trim();
}

function requireNonEmptyString(value: unknown, label: string, maxLength = 128): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${label} is required`);
  }
  const trimmed = value.trim();
  if (trimmed.length > maxLength) {
    throw new Error(`${label} exceeds maximum length of ${maxLength}`);
  }
  return trimmed;
}

function requireInteger(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new Error(`${label} must be an integer`);
  }
  return value;
}

function parsePrivileges(value: unknown, required: boolean): string[] {
  if (value === undefined) {
    if (required) throw new Error("privileges is required");
    return [];
  }
  if (!Array.isArray(value)) {
    throw new Error("privileges must be an array of privilege IDs");
  }
  if (required && value.length === 0) {
    throw new Error("privileges must contain at least one privilege ID");
  }
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || !SAFE_PRIV_ID_RE.test(item.trim())) {
      throw new Error(`Invalid privilege ID: ${String(item)}`);
    }
    const trimmed = item.trim();
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}

export function assertMutableRoleId(roleId: number): void {
  if (!Number.isInteger(roleId)) {
    throw new Error("role_id must be an integer");
  }
  if (roleId < 0) {
    throw new Error(`Refusing to modify or delete system role ${roleId}`);
  }
}

export function parseRbacOperation(input: Record<string, unknown>): RbacOperation {
  const rawAction = input.action;
  if (typeof rawAction !== "string" || !RBAC_ACTION_SET.has(rawAction)) {
    throw new Error(`Invalid action: expected one of ${RBAC_ACTIONS.join(", ")}`);
  }
  const action = rawAction as RbacAction;

  switch (action) {
    case "create_role":
      return {
        action,
        name: requireNonEmptyString(input.name, "name"),
        privileges: parsePrivileges(input.privileges, false),
      };
    case "update_role": {
      const roleId = requireInteger(input.role_id, "role_id");
      assertMutableRoleId(roleId);
      return {
        action,
        role_id: roleId,
        new_name: requireNonEmptyString(input.new_name ?? input.name, "new_name"),
        privileges: parsePrivileges(input.privileges, false),
      };
    }
    case "delete_role": {
      const roleId = requireInteger(input.role_id, "role_id");
      assertMutableRoleId(roleId);
      return {
        action,
        role_id: roleId,
        fail_if_used: input.fail_if_used !== false,
      };
    }
    case "set_permission":
      return {
        action,
        entity_ref: assertVcenterSafeId(requireNonEmptyString(input.entity_ref, "entity_ref", 192), "entity_ref"),
        entity_type: assertVcenterSafeId(
          typeof input.entity_type === "string" && input.entity_type.trim().length > 0 ? input.entity_type.trim() : "Folder",
          "entity_type",
        ),
        principal: requireNonEmptyString(input.principal, "principal", 256),
        is_group: input.is_group === true,
        role_id: requireInteger(input.role_id, "role_id"),
        propagate: input.propagate !== false,
      };
    case "remove_permission":
      return {
        action,
        entity_ref: assertVcenterSafeId(requireNonEmptyString(input.entity_ref, "entity_ref", 192), "entity_ref"),
        entity_type: assertVcenterSafeId(
          typeof input.entity_type === "string" && input.entity_type.trim().length > 0 ? input.entity_type.trim() : "Folder",
          "entity_type",
        ),
        principal: requireNonEmptyString(input.principal, "principal", 256),
        is_group: input.is_group === true,
      };
    case "check_privileges":
      return {
        action,
        entity_ref: assertVcenterSafeId(requireNonEmptyString(input.entity_ref, "entity_ref", 192), "entity_ref"),
        entity_type: assertVcenterSafeId(
          typeof input.entity_type === "string" && input.entity_type.trim().length > 0 ? input.entity_type.trim() : "Folder",
          "entity_type",
        ),
        privileges: parsePrivileges(input.privileges, true),
      };
    case "set_role_mapping": {
      const role = input.opensphere_role;
      if (typeof role !== "string" || !OPENSPHERE_ROLE_SET.has(role)) {
        throw new Error(`Invalid opensphere_role: expected one of ${OPENSPHERE_ROLES.join(", ")}`);
      }
      return {
        action,
        opensphere_role: role as OpenSphereRole,
        vcenter_role_id: requireInteger(input.vcenter_role_id, "vcenter_role_id"),
      };
    }
  }
}

function authManagerThisXml(soap: VcenterSoapSession): string {
  const ref = assertVcenterSafeId(soap.serviceContent.authorizationManager ?? "AuthorizationManager", "AuthorizationManager");
  return `<vim25:_this type="AuthorizationManager">${xmlEscape(ref)}</vim25:_this>`;
}

export function parseAuthorizationRolesXml(xml: string): VcenterRole[] {
  const blocks = xmlAllBlocks(xml, "AuthorizationRole");
  const roles: VcenterRole[] = [];
  for (const block of blocks) {
    const roleIdRaw = text(block, "roleId");
    const roleId = roleIdRaw !== null ? Number(roleIdRaw) : Number.NaN;
    if (!Number.isInteger(roleId)) continue;
    const name = text(block, "name") ?? `role-${roleId}`;
    const infoBlock = xmlTag(block, "info") ?? "";
    const label = text(infoBlock, "label") ?? name;
    const summary = text(infoBlock, "summary") ?? "";
    const privileges = xmlAllBlocks(block, "privilege")
      .map((privBlock) => text(privBlock, "privilege") ?? "")
      .filter((priv) => priv.length > 0);
    roles.push({
      role_id: roleId,
      name,
      system: text(block, "system") === "true" || roleId < 0,
      label,
      summary,
      privileges,
    });
  }
  return roles;
}

export function parsePermissionsXml(xml: string, rolesById: Map<number, VcenterRole>): VcenterPermission[] {
  const returnvals = xmlAllBlocks(xml, "returnval");
  const blocks = returnvals.length > 0 ? returnvals : xmlAllBlocks(xml, "Permission");
  const permissions: VcenterPermission[] = [];
  for (const block of blocks) {
    const entityRef = text(block, "entity");
    const principal = text(block, "principal");
    const roleIdRaw = text(block, "roleId");
    const roleId = roleIdRaw !== null ? Number(roleIdRaw) : Number.NaN;
    if (!entityRef || !principal || !Number.isInteger(roleId)) continue;
    const entityType = xmlAttr(block, "entity", "type") ?? "ManagedEntity";
    permissions.push({
      entity_ref: entityRef,
      entity_type: entityType,
      principal,
      is_group: text(block, "group") === "true",
      role_id: roleId,
      role_name: rolesById.get(roleId)?.name ?? null,
      propagate: text(block, "propagate") === "true",
    });
  }
  return permissions;
}

export async function inspectVcenterRbac(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<VcenterRbacInspection> {
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  return transport.withSoap(host, async (soap) => {
    const ref = assertVcenterSafeId(soap.serviceContent.authorizationManager ?? "AuthorizationManager", "AuthorizationManager");
    const props = await soap.retrieveProps("AuthorizationManager", [ref], ["roleList", "privilegeList"]);
    const roleListXml = props[0]?.props.get("roleList") ?? "";
    const privilegeListXml = props[0]?.props.get("privilegeList") ?? "";

    const roles = parseAuthorizationRolesXml(roleListXml);
    const rolesById = new Map(roles.map((r) => [r.role_id, r]));

    const allPrivIds = xmlAllBlocks(privilegeListXml, "AuthorizationPrivilege")
      .map((block) => text(block, "privId") ?? "")
      .filter((id) => id.length > 0);

    const permXml = await soap.call(
      `<vim25:RetrieveAllPermissions>${authManagerThisXml(soap)}</vim25:RetrieveAllPermissions>`,
    );
    const permissions = parsePermissionsXml(permXml, rolesById);

    return {
      roles,
      permissions,
      privilege_count: allPrivIds.length,
      privilege_sample: allPrivIds.slice(0, 50),
    };
  });
}

export async function createVcenterRole(
  transport: VcenterTransport,
  host: HypervisorHost,
  name: string,
  privIds: string[],
): Promise<number> {
  const safeName = requireNonEmptyString(name, "name");
  const safePrivs = parsePrivileges(privIds, false);
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  return transport.withSoap(host, async (soap) => {
    const privXml = safePrivs.map((id) => `<vim25:privIds>${xmlEscape(id)}</vim25:privIds>`).join("");
    const xml = await soap.call(
      `<vim25:AddAuthorizationRole>${authManagerThisXml(soap)}<vim25:name>${xmlEscape(safeName)}</vim25:name>${privXml}</vim25:AddAuthorizationRole>`,
    );
    const rawId = text(xml, "returnval");
    const roleId = rawId !== null ? Number(rawId) : Number.NaN;
    if (!Number.isInteger(roleId)) {
      throw new Error("vCenter AddAuthorizationRole returned no valid roleId");
    }
    return roleId;
  });
}

export async function updateVcenterRole(
  transport: VcenterTransport,
  host: HypervisorHost,
  roleId: number,
  newName: string,
  privIds: string[],
): Promise<void> {
  assertMutableRoleId(roleId);
  const safeName = requireNonEmptyString(newName, "new_name");
  const safePrivs = parsePrivileges(privIds, false);
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  await transport.withSoap(host, async (soap) => {
    const privXml = safePrivs.map((id) => `<vim25:privIds>${xmlEscape(id)}</vim25:privIds>`).join("");
    await soap.call(
      `<vim25:UpdateAuthorizationRole>${authManagerThisXml(soap)}<vim25:roleId>${roleId}</vim25:roleId><vim25:newName>${xmlEscape(safeName)}</vim25:newName>${privXml}</vim25:UpdateAuthorizationRole>`,
    );
  });
}

export async function deleteVcenterRole(
  transport: VcenterTransport,
  host: HypervisorHost,
  roleId: number,
  failIfUsed: boolean,
): Promise<void> {
  assertMutableRoleId(roleId);
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  await transport.withSoap(host, async (soap) => {
    await soap.call(
      `<vim25:RemoveAuthorizationRole>${authManagerThisXml(soap)}<vim25:roleId>${roleId}</vim25:roleId><vim25:failIfUsed>${failIfUsed ? "true" : "false"}</vim25:failIfUsed></vim25:RemoveAuthorizationRole>`,
    );
  });
}

export async function setEntityPermission(
  transport: VcenterTransport,
  host: HypervisorHost,
  input: SetPermissionInput,
): Promise<void> {
  const safeRef = assertVcenterSafeId(requireNonEmptyString(input.entity_ref, "entity_ref", 192), "entity_ref");
  const safeType = assertVcenterSafeId(requireNonEmptyString(input.entity_type, "entity_type", 128), "entity_type");
  const safePrincipal = requireNonEmptyString(input.principal, "principal", 256);
  const roleId = requireInteger(input.role_id, "role_id");
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  await transport.withSoap(host, async (soap) => {
    await soap.call(
      `<vim25:SetEntityPermissions>${authManagerThisXml(soap)}<vim25:entity type="${xmlEscape(safeType)}">${xmlEscape(safeRef)}</vim25:entity><vim25:permission><vim25:principal>${xmlEscape(safePrincipal)}</vim25:principal><vim25:group>${input.is_group ? "true" : "false"}</vim25:group><vim25:roleId>${roleId}</vim25:roleId><vim25:propagate>${input.propagate ? "true" : "false"}</vim25:propagate></vim25:permission></vim25:SetEntityPermissions>`,
    );
  });
}

export async function removeEntityPermission(
  transport: VcenterTransport,
  host: HypervisorHost,
  entityRef: string,
  entityType: string,
  principal: string,
  isGroup: boolean,
): Promise<void> {
  const safeRef = assertVcenterSafeId(requireNonEmptyString(entityRef, "entity_ref", 192), "entity_ref");
  const safeType = assertVcenterSafeId(requireNonEmptyString(entityType, "entity_type", 128), "entity_type");
  const safePrincipal = requireNonEmptyString(principal, "principal", 256);
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  await transport.withSoap(host, async (soap) => {
    await soap.call(
      `<vim25:RemoveEntityPermission>${authManagerThisXml(soap)}<vim25:entity type="${xmlEscape(safeType)}">${xmlEscape(safeRef)}</vim25:entity><vim25:user>${xmlEscape(safePrincipal)}</vim25:user><vim25:isGroup>${isGroup ? "true" : "false"}</vim25:isGroup></vim25:RemoveEntityPermission>`,
    );
  });
}

export async function checkEntityPrivileges(
  transport: VcenterTransport,
  host: HypervisorHost,
  entityRef: string,
  entityType: string,
  privIds: string[],
): Promise<PrivilegeCheckResult[]> {
  const safeRef = assertVcenterSafeId(requireNonEmptyString(entityRef, "entity_ref", 192), "entity_ref");
  const safeType = assertVcenterSafeId(requireNonEmptyString(entityType, "entity_type", 128), "entity_type");
  const safePrivs = parsePrivileges(privIds, true);
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live vCenter operations are disabled");
  }
  return transport.withSoap(host, async (soap) => {
    const sessionRows = await soap.retrieveProps(
      "SessionManager",
      [soap.serviceContent.sessionManager],
      ["currentSession"],
    );
    const sessionBlock = sessionRows[0]?.props.get("currentSession") ?? "";
    const sessionId = text(sessionBlock, "key");
    if (!sessionId) {
      throw new Error("Unable to resolve currentSession.key from vCenter SessionManager");
    }
    const privXml = safePrivs.map((id) => `<vim25:privId>${xmlEscape(id)}</vim25:privId>`).join("");
    const xml = await soap.call(
      `<vim25:HasPrivilegeOnEntity>${authManagerThisXml(soap)}<vim25:entity type="${xmlEscape(safeType)}">${xmlEscape(safeRef)}</vim25:entity><vim25:sessionId>${xmlEscape(sessionId)}</vim25:sessionId>${privXml}</vim25:HasPrivilegeOnEntity>`,
    );
    const flags = xmlAllBlocks(xml, "returnval").map((block) => text(block, "returnval") === "true");
    return safePrivs.map((privilege, index) => ({
      privilege,
      allowed: flags[index] === true,
    }));
  });
}
