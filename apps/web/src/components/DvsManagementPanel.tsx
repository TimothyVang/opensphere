import React, { useCallback, useEffect, useState } from "react";
import { Network, Plus, RefreshCw, Trash2 } from "lucide-react";

type Json = Record<string, unknown>;

interface Props {
  token: string;
  hosts: Array<Record<string, unknown>>;
  role?: string;
  onRefresh?: () => void;
}

interface VlanTrunkRange {
  start: number;
  end: number;
}

interface DvPortgroupItem {
  ref: string;
  key: string;
  name: string;
  dvs_ref: string;
  type: "earlyBinding" | "ephemeral";
  num_ports: number;
  vlan_id: number | null;
  vlan_trunk_ranges: VlanTrunkRange[];
  config_version: string;
}

interface DvsItem {
  ref: string;
  uuid: string;
  name: string;
  version: string;
  max_mtu: number;
  num_ports: number;
  config_version: string;
  uplink_portgroup_refs: string[];
  host_member_refs: string[];
  portgroups: DvPortgroupItem[];
  used_vlan_ids: number[];
}

function formatVlan(pg: DvPortgroupItem): string {
  if (pg.vlan_trunk_ranges.length > 0) {
    return `Trunk ${pg.vlan_trunk_ranges.map((r) => `${r.start}-${r.end}`).join(", ")}`;
  }
  return pg.vlan_id === null ? "None" : `VLAN ${pg.vlan_id}`;
}

export function DvsManagementPanel({ token, hosts, role = "Administrator", onRefresh }: Props) {
  const [selectedHostId, setSelectedHostId] = useState<string>(() => String(hosts[0]?.id ?? ""));
  const [switches, setSwitches] = useState<DvsItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const [newDvsName, setNewDvsName] = useState("");
  const [newDvsMtu, setNewDvsMtu] = useState("1500");
  const [newDvsUplinks, setNewDvsUplinks] = useState("dvUplink1, dvUplink2");

  const [pgDvsRef, setPgDvsRef] = useState("");
  const [pgName, setPgName] = useState("");
  const [pgType, setPgType] = useState<"earlyBinding" | "ephemeral">("earlyBinding");
  const [pgNumPorts, setPgNumPorts] = useState("128");
  const [pgVlanId, setPgVlanId] = useState("100");

  const canManage = role === "Administrator";

  useEffect(() => {
    if (!selectedHostId && hosts.length > 0) {
      setSelectedHostId(String(hosts[0]?.id ?? ""));
    }
  }, [hosts, selectedHostId]);

  const request = useCallback(
    async (method: string, body?: Json): Promise<Json> => {
      const path = `/api/v1/hosts/${encodeURIComponent(selectedHostId)}/vcenter-dvs`;
      const response = await fetch(path, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const raw: unknown = await response.json().catch(() => ({}));
      if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
        throw new Error("Invalid server response");
      }
      const json = raw as Json;
      if (!response.ok) throw new Error(String(json.detail ?? json.error ?? `HTTP ${response.status}`));
      return json;
    },
    [selectedHostId, token],
  );

  const load = useCallback(async () => {
    if (!selectedHostId) {
      setSwitches([]);
      return;
    }
    setBusy(true);
    try {
      const json = await request("GET");
      const list = Array.isArray(json.switches) ? (json.switches as DvsItem[]) : [];
      setSwitches(list);
      setPgDvsRef((prev) => (prev && list.some((s) => s.ref === prev) ? prev : (list[0]?.ref ?? "")));
      setNotice(null);
    } catch (err: unknown) {
      setNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [selectedHostId, request]);

  useEffect(() => {
    void load();
  }, [load]);

  async function mutate(action: string, payload: Json) {
    setBusy(true);
    try {
      await request("POST", { action, ...payload });
      setNotice(`${action.replaceAll("_", " ")} completed`);
      await load();
      onRefresh?.();
    } catch (err: unknown) {
      setNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function handleCreateDvs(e: React.FormEvent) {
    e.preventDefault();
    const uplinks = newDvsUplinks
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    void mutate("create_dvs", {
      name: newDvsName.trim(),
      max_mtu: Number(newDvsMtu),
      ...(uplinks.length > 0 ? { uplink_names: uplinks } : {}),
    });
    setNewDvsName("");
  }

  function handleAddPortgroup(e: React.FormEvent) {
    e.preventDefault();
    const parsedVlan = pgVlanId.trim() === "" ? null : Number(pgVlanId);
    void mutate("add_portgroup", {
      dvs_ref: pgDvsRef,
      name: pgName.trim(),
      type: pgType,
      num_ports: Number(pgNumPorts),
      ...(parsedVlan !== null ? { vlan_id: parsedVlan } : {}),
    });
    setPgName("");
  }

  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <header className="between">
        <div className="row">
          <Network size={16} />
          <strong>Distributed Virtual Switches (vDS)</strong>
          <span className="badge neutral">{switches.length} switches</span>
        </div>
        <div className="row">
          <select
            className="input"
            aria-label="Target host"
            value={selectedHostId}
            onChange={(e) => setSelectedHostId(e.target.value)}
            disabled={busy || hosts.length === 0}
          >
            {hosts.map((h) => {
              const id = String(h.id ?? "");
              return (
                <option key={id} value={id}>
                  {String(h.name ?? id)} ({String(h.driver ?? "host")})
                </option>
              );
            })}
          </select>
          <button className="btn" onClick={() => void load()} disabled={busy || !selectedHostId}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
      </header>

      {notice && <div className="badge neutral">{notice}</div>}

      {canManage && (
        <form className="row" style={{ flexWrap: "wrap" }} onSubmit={handleCreateDvs}>
          <input
            className="input mono"
            aria-label="New DVS name"
            placeholder="New DVS name"
            value={newDvsName}
            onChange={(e) => setNewDvsName(e.target.value)}
          />
          <input
            className="input"
            aria-label="DVS Max MTU"
            type="number"
            min="1500"
            max="9000"
            value={newDvsMtu}
            onChange={(e) => setNewDvsMtu(e.target.value)}
          />
          <input
            className="input mono"
            aria-label="Uplink names"
            placeholder="dvUplink1, dvUplink2"
            value={newDvsUplinks}
            onChange={(e) => setNewDvsUplinks(e.target.value)}
          />
          <button className="btn primary" type="submit" disabled={busy || !selectedHostId || !newDvsName.trim()}>
            <Plus size={13} /> Create DVS
          </button>
        </form>
      )}

      {canManage && switches.length > 0 && (
        <form className="row" style={{ flexWrap: "wrap" }} onSubmit={handleAddPortgroup}>
          <select
            className="input mono"
            aria-label="Portgroup DVS"
            value={pgDvsRef}
            onChange={(e) => setPgDvsRef(e.target.value)}
          >
            {switches.map((dvs) => (
              <option key={dvs.ref} value={dvs.ref}>
                {dvs.name} ({dvs.ref})
              </option>
            ))}
          </select>
          <input
            className="input mono"
            aria-label="New DVPortgroup name"
            placeholder="DVPortgroup name"
            value={pgName}
            onChange={(e) => setPgName(e.target.value)}
          />
          <select
            className="input"
            aria-label="Portgroup binding type"
            value={pgType}
            onChange={(e) => setPgType(e.target.value as "earlyBinding" | "ephemeral")}
          >
            <option value="earlyBinding">earlyBinding</option>
            <option value="ephemeral">ephemeral</option>
          </select>
          <input
            className="input"
            aria-label="DVPortgroup num ports"
            type="number"
            min="1"
            max="60000"
            value={pgNumPorts}
            onChange={(e) => setPgNumPorts(e.target.value)}
          />
          <input
            className="input"
            aria-label="DVPortgroup VLAN ID"
            type="number"
            min="0"
            max="4094"
            placeholder="VLAN"
            value={pgVlanId}
            onChange={(e) => setPgVlanId(e.target.value)}
          />
          <button className="btn primary" type="submit" disabled={busy || !pgDvsRef || !pgName.trim()}>
            <Plus size={13} /> Add DVPortgroup
          </button>
        </form>
      )}

      {switches.length === 0 ? (
        <div className="mono">No distributed switches found on this host.</div>
      ) : (
        switches.map((dvs) => (
          <div key={dvs.ref} className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="between">
              <div className="row" style={{ flexWrap: "wrap" }}>
                <strong className="mono">{dvs.name}</strong>
                <span className="badge neutral mono">{dvs.ref}</span>
                <span>v{dvs.version || "-"}</span>
                <span>MTU {dvs.max_mtu}</span>
                <span>{dvs.num_ports} ports</span>
                <span className="mono">cfg v{dvs.config_version}</span>
              </div>
              {canManage && (
                <button
                  className="btn danger"
                  disabled={busy}
                  onClick={() => {
                    const hasHosts = dvs.host_member_refs.length > 0;
                    if (
                      hasHosts &&
                      !window.confirm(
                        `${dvs.name} has ${dvs.host_member_refs.length} attached host(s). Force delete?`,
                      )
                    ) {
                      return;
                    }
                    void mutate("delete_dvs", { dvs_ref: dvs.ref, ...(hasHosts ? { force: true } : {}) });
                  }}
                >
                  <Trash2 size={13} /> Delete DVS
                </button>
              )}
            </div>

            <div className="row" style={{ flexWrap: "wrap" }}>
              <span className="mono">
                Hosts ({dvs.host_member_refs.length}):{" "}
                {dvs.host_member_refs.length > 0 ? dvs.host_member_refs.join(", ") : "none"}
              </span>
              <span className="mono">
                Used VLANs: {dvs.used_vlan_ids.length > 0 ? dvs.used_vlan_ids.join(", ") : "none"}
              </span>
            </div>

            {dvs.portgroups.length > 0 ? (
              <table className="table stack">
                <thead>
                  <tr>
                    <th>Portgroup</th>
                    <th>Ref</th>
                    <th>Binding</th>
                    <th>Ports</th>
                    <th>VLAN</th>
                    {canManage && <th />}
                  </tr>
                </thead>
                <tbody>
                  {dvs.portgroups.map((pg) => (
                    <tr key={pg.ref}>
                      <td className="mono">{pg.name}</td>
                      <td data-label="Ref" className="mono">{pg.ref}</td>
                      <td data-label="Binding">{pg.type}</td>
                      <td data-label="Ports">{pg.num_ports}</td>
                      <td data-label="VLAN" className="mono">{formatVlan(pg)}</td>
                      {canManage && (
                        <td>
                          <button
                            className="btn danger"
                            disabled={busy}
                            onClick={() => void mutate("delete_portgroup", { portgroup_ref: pg.ref })}
                          >
                            <Trash2 size={13} /> Delete
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="mono">No DVPortgroups configured.</div>
            )}
          </div>
        ))
      )}
    </section>
  );
}
