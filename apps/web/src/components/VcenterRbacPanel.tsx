import React, { useCallback, useEffect, useState } from "react";
import { Key, Plus, RefreshCw, Shield, Trash2, Users } from "lucide-react";

type JsonRecord = Record<string, unknown>;
type OpenSphereRole = "Administrator" | "Operator" | "ReadOnly";

interface VcenterRoleRow {
  role_id: number;
  name: string;
  system: boolean;
  label: string;
  summary: string;
  privileges: string[];
}

interface VcenterPermissionRow {
  entity_ref: string;
  entity_type: string;
  principal: string;
  is_group: boolean;
  role_id: number;
  role_name: string | null;
  propagate: boolean;
}

interface RoleMappingRow {
  opensphere_role: OpenSphereRole;
  vcenter_role_id: number;
  vcenter_role_name: string;
}

function parseRbacList(raw: JsonRecord) {
  const roles: VcenterRoleRow[] = (Array.isArray(raw.roles) ? raw.roles : [])
    .filter((r): r is JsonRecord => Boolean(r && typeof r === "object" && !Array.isArray(r)))
    .map((r) => ({
      role_id: Number(r.role_id ?? 0),
      name: String(r.name ?? ""),
      system: Boolean(r.system),
      label: String(r.label ?? ""),
      summary: String(r.summary ?? ""),
      privileges: Array.isArray(r.privileges) ? r.privileges.map(String) : [],
    }));
  const permissions: VcenterPermissionRow[] = (Array.isArray(raw.permissions) ? raw.permissions : [])
    .filter((p): p is JsonRecord => Boolean(p && typeof p === "object" && !Array.isArray(p)))
    .map((p) => ({
      entity_ref: String(p.entity_ref ?? ""),
      entity_type: String(p.entity_type ?? "ManagedEntity"),
      principal: String(p.principal ?? ""),
      is_group: Boolean(p.is_group),
      role_id: Number(p.role_id ?? 0),
      role_name: typeof p.role_name === "string" ? p.role_name : null,
      propagate: Boolean(p.propagate),
    }));
  const role_mappings: RoleMappingRow[] = (Array.isArray(raw.role_mappings) ? raw.role_mappings : [])
    .filter((m): m is JsonRecord => Boolean(m && typeof m === "object" && !Array.isArray(m)))
    .map((m) => ({
      opensphere_role: (m.opensphere_role === "Administrator" || m.opensphere_role === "Operator" ? m.opensphere_role : "ReadOnly") as OpenSphereRole,
      vcenter_role_id: Number(m.vcenter_role_id ?? 0),
      vcenter_role_name: String(m.vcenter_role_name ?? ""),
    }));
  return {
    roles,
    permissions,
    role_mappings,
    privilege_count: Number(raw.privilege_count ?? 0),
  };
}
export interface VcenterRbacPanelProps {
  token: string;
  hosts: JsonRecord[];
  currentRole?: string;
  notify?: (message: string) => void;
}

export function VcenterRbacPanel({ token, hosts, currentRole = "Administrator", notify }: VcenterRbacPanelProps) {
  const [hostId, setHostId] = useState(() => String(hosts[0]?.id ?? ""));
  const [roles, setRoles] = useState<VcenterRoleRow[]>([]);
  const [permissions, setPermissions] = useState<VcenterPermissionRow[]>([]);
  const [mappings, setMappings] = useState<RoleMappingRow[]>([]);
  const [privilegeCount, setPrivilegeCount] = useState(0);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [newRoleName, setNewRoleName] = useState("");
  const [newRolePrivs, setNewRolePrivs] = useState("System.View, System.Read");

  const [permEntityRef, setPermEntityRef] = useState("group-d1");
  const [permEntityType, setPermEntityType] = useState("Folder");
  const [permPrincipal, setPermPrincipal] = useState("");
  const [permIsGroup, setPermIsGroup] = useState(false);
  const [permRoleId, setPermRoleId] = useState("-2");
  const [permPropagate, setPermPropagate] = useState(true);

  const [mapOsRole, setMapOsRole] = useState<OpenSphereRole>("Operator");
  const [mapVcRoleId, setMapVcRoleId] = useState("-1");

  const canManage = currentRole === "Administrator";

  useEffect(() => {
    if (!hostId && hosts.length > 0) {
      setHostId(String(hosts[0]?.id ?? ""));
    }
  }, [hostId, hosts]);

  const request = useCallback(
    async (method: "GET" | "POST", body?: JsonRecord): Promise<JsonRecord> => {
      const response = await fetch(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-rbac`, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const raw: unknown = await response.json().catch(() => ({}));
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Invalid server response");
      const rec = raw as JsonRecord;
      if (!response.ok) throw new Error(String(rec.detail ?? rec.error ?? `HTTP ${response.status}`));
      return rec;
    },
    [hostId, token],
  );

  const load = useCallback(async () => {
    if (!hostId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const raw = await request("GET");
      const data = parseRbacList(raw);
      setRoles(data.roles);
      setPermissions(data.permissions);
      setMappings(data.role_mappings);
      setPrivilegeCount(data.privilege_count);
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [hostId, request]);

  useEffect(() => {
    void load();
  }, [load]);

  async function mutate(body: JsonRecord, successMessage: string) {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      await request("POST", body);
      setStatusMsg(successMessage);
      notify?.(successMessage);
      await load();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setErrorMsg(message);
      notify?.(`Error: ${message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card" aria-label="vCenter AuthorizationManager RBAC" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <header className="between">
        <div className="row">
          <Shield size={16} />
          <strong>vCenter RBAC &amp; Role Mapping</strong>
          <span className="badge neutral">{privilegeCount} privileges</span>
        </div>
        <div className="row">
          <select
            className="select"
            aria-label="Target host"
            value={hostId}
            onChange={(e) => setHostId(e.target.value)}
          >
            <option value="">Select host</option>
            {hosts.map((h) => (
              <option key={String(h.id)} value={String(h.id)}>
                {String(h.name ?? h.id)}
              </option>
            ))}
          </select>
          <button className="btn" type="button" onClick={() => void load()} disabled={busy || !hostId}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
      </header>

      {errorMsg && <div role="alert" className="badge err">{errorMsg}</div>}
      {statusMsg && <div className="badge ok">{statusMsg}</div>}

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div className="row">
          <Key size={14} />
          <h4 style={{ margin: 0 }}>OpenSphere &harr; vCenter Role Mappings</h4>
        </div>
        <table className="table">
          <thead>
            <tr>
              <th>OpenSphere Role</th>
              <th>vCenter Role ID</th>
              <th>vCenter Role Name</th>
            </tr>
          </thead>
          <tbody>
            {mappings.map((m) => (
              <tr key={m.opensphere_role}>
                <td><strong>{m.opensphere_role}</strong></td>
                <td className="mono">{m.vcenter_role_id}</td>
                <td>{m.vcenter_role_name}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {canManage && (
          <div className="row" style={{ flexWrap: "wrap" }}>
            <select
              className="select"
              aria-label="OpenSphere role"
              value={mapOsRole}
              onChange={(e) => setMapOsRole(e.target.value as OpenSphereRole)}
            >
              <option value="Administrator">Administrator</option>
              <option value="Operator">Operator</option>
              <option value="ReadOnly">ReadOnly</option>
            </select>
            <select
              className="select"
              aria-label="Mapped vCenter role"
              value={mapVcRoleId}
              onChange={(e) => setMapVcRoleId(e.target.value)}
            >
              {roles.map((r) => (
                <option key={r.role_id} value={String(r.role_id)}>
                  {r.name} ({r.role_id})
                </option>
              ))}
            </select>
            <button
              className="btn primary"
              type="button"
              disabled={busy || !hostId}
              onClick={() =>
                void mutate(
                  { action: "set_role_mapping", opensphere_role: mapOsRole, vcenter_role_id: Number(mapVcRoleId) },
                  `Mapped ${mapOsRole} to vCenter role ${mapVcRoleId}`,
                )
              }
            >
              Update Mapping
            </button>
          </div>
        )}
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div className="row">
          <Shield size={14} />
          <h4 style={{ margin: 0 }}>vCenter Roles</h4>
        </div>
        {canManage && (
          <div className="row" style={{ flexWrap: "wrap" }}>
            <input
              className="input"
              aria-label="Custom role name"
              placeholder="Custom role name"
              value={newRoleName}
              onChange={(e) => setNewRoleName(e.target.value)}
            />
            <input
              className="input mono"
              aria-label="Role privileges"
              placeholder="Comma-separated privilege IDs"
              value={newRolePrivs}
              onChange={(e) => setNewRolePrivs(e.target.value)}
              style={{ minWidth: 260 }}
            />
            <button
              className="btn primary"
              type="button"
              disabled={busy || !hostId || !newRoleName.trim()}
              onClick={() => {
                const privileges = newRolePrivs
                  .split(",")
                  .map((p) => p.trim())
                  .filter(Boolean);
                void mutate(
                  { action: "create_role", name: newRoleName.trim(), privileges },
                  `Created role ${newRoleName.trim()}`,
                ).then(() => setNewRoleName(""));
              }}
            >
              <Plus size={13} /> Create Role
            </button>
          </div>
        )}
        <table className="table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Name</th>
              <th>Type</th>
              <th>Privileges</th>
              {canManage && <th>Action</th>}
            </tr>
          </thead>
          <tbody>
            {roles.map((r) => (
              <tr key={r.role_id}>
                <td className="mono">{r.role_id}</td>
                <td>{r.name}</td>
                <td>
                  <span className={`badge ${r.system ? "neutral" : "ok"}`}>
                    {r.system ? "System" : "Custom"}
                  </span>
                </td>
                <td className="mono">{r.privileges.length}</td>
                {canManage && (
                  <td>
                    {!r.system && (
                      <button
                        className="btn danger"
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void mutate(
                            { action: "delete_role", role_id: r.role_id, fail_if_used: false },
                            `Deleted role ${r.name}`,
                          )
                        }
                      >
                        <Trash2 size={13} /> Delete
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div className="row">
          <Users size={14} />
          <h4 style={{ margin: 0 }}>Entity Permissions</h4>
        </div>
        {canManage && (
          <div className="row" style={{ flexWrap: "wrap" }}>
            <input
              className="input mono"
              aria-label="Entity ref"
              placeholder="Entity ref (e.g. group-d1)"
              value={permEntityRef}
              onChange={(e) => setPermEntityRef(e.target.value)}
            />
            <input
              className="input mono"
              aria-label="Entity type"
              placeholder="Entity type (e.g. Folder)"
              value={permEntityType}
              onChange={(e) => setPermEntityType(e.target.value)}
            />
            <input
              className="input"
              aria-label="Principal"
              placeholder="DOMAIN\\user or group"
              value={permPrincipal}
              onChange={(e) => setPermPrincipal(e.target.value)}
            />
            <select
              className="select"
              aria-label="Permission role"
              value={permRoleId}
              onChange={(e) => setPermRoleId(e.target.value)}
            >
              {roles.map((r) => (
                <option key={r.role_id} value={String(r.role_id)}>
                  {r.name} ({r.role_id})
                </option>
              ))}
            </select>
            <label>
              <input type="checkbox" checked={permIsGroup} onChange={(e) => setPermIsGroup(e.target.checked)} /> Group
            </label>
            <label>
              <input type="checkbox" checked={permPropagate} onChange={(e) => setPermPropagate(e.target.checked)} /> Propagate
            </label>
            <button
              className="btn primary"
              type="button"
              disabled={busy || !hostId || !permEntityRef.trim() || !permPrincipal.trim()}
              onClick={() =>
                void mutate(
                  {
                    action: "set_permission",
                    entity_ref: permEntityRef.trim(),
                    entity_type: permEntityType.trim() || "Folder",
                    principal: permPrincipal.trim(),
                    is_group: permIsGroup,
                    role_id: Number(permRoleId),
                    propagate: permPropagate,
                  },
                  `Assigned permission for ${permPrincipal.trim()} on ${permEntityRef.trim()}`,
                ).then(() => setPermPrincipal(""))
              }
            >
              <Plus size={13} /> Assign Permission
            </button>
          </div>
        )}
        <table className="table">
          <thead>
            <tr>
              <th>Entity</th>
              <th>Principal</th>
              <th>Kind</th>
              <th>Role</th>
              <th>Propagate</th>
              {canManage && <th>Action</th>}
            </tr>
          </thead>
          <tbody>
            {permissions.map((p) => (
              <tr key={`${p.entity_ref}:${p.principal}:${p.is_group}`}>
                <td className="mono">{p.entity_type}:{p.entity_ref}</td>
                <td className="mono">{p.principal}</td>
                <td><span className="badge neutral">{p.is_group ? "Group" : "User"}</span></td>
                <td>{p.role_name ?? p.role_id}</td>
                <td>{p.propagate ? "Yes" : "No"}</td>
                {canManage && (
                  <td>
                    <button
                      className="btn danger"
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void mutate(
                          {
                            action: "remove_permission",
                            entity_ref: p.entity_ref,
                            entity_type: p.entity_type,
                            principal: p.principal,
                            is_group: p.is_group,
                          },
                          `Removed permission for ${p.principal}`,
                        )
                      }
                    >
                      <Trash2 size={13} /> Remove
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
