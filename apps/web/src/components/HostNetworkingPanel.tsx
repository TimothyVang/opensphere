import React, { useCallback, useEffect, useState } from "react";
import { Network, Plus, RefreshCw, Trash2 } from "lucide-react";

type Json = Record<string, unknown>;
interface Props { hostId: string; esxiHostRef?: string; token: string; role: string; notify: (message: string) => void; }

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function HostNetworkingPanel({ hostId, esxiHostRef, token, role, notify }: Props) {
  const [data, setData] = useState<Json>({});
  const [busy, setBusy] = useState(false);
  const [switchName, setSwitchName] = useState("");
  const [switchMtu, setSwitchMtu] = useState("1500");
  const [groupName, setGroupName] = useState("");
  const [groupSwitch, setGroupSwitch] = useState("vSwitch0");
  const [vlan, setVlan] = useState("0");
  const [nicGroup, setNicGroup] = useState("");
  const [dhcp, setDhcp] = useState(true);
  const [ipAddress, setIpAddress] = useState("");
  const [subnetMask, setSubnetMask] = useState("");
  const canManage = role === "Administrator";
  const path = `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/networking`;

  const request = useCallback(async (method: string, body?: Json): Promise<Json> => {
    const url = new URL(path, window.location.origin);
    if (esxiHostRef) url.searchParams.set("esxi_host_ref", esxiHostRef);
    const response = await fetch(`${url.pathname}${url.search}`, { method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    const json: unknown = await response.json().catch(() => ({}));
    if (!isRecord(json)) throw new Error("Invalid server response");
    if (!response.ok) throw new Error(String(json.detail ?? json.error ?? `HTTP ${response.status}`));
    return json;
  }, [path, esxiHostRef, token]);

  const load = useCallback(async () => {
    if (!hostId) return;
    try { setData(await request("GET")); }
    catch (error: unknown) { notify(`Error: ${error instanceof Error ? error.message : String(error)}`); }
  }, [hostId, request, notify]);

  useEffect(() => { void load(); }, [load]);

  async function mutate(action: string, body: Json) {
    setBusy(true);
    try {
      await request("POST", { action, ...body, ...(esxiHostRef ? { esxi_host_ref: esxiHostRef } : {}) });
      notify(`${action.replaceAll("_", " ")} completed`);
      await load();
    } catch (error: unknown) { notify(`Error: ${error instanceof Error ? error.message : String(error)}`); }
    finally { setBusy(false); }
  }

  const pnics = Array.isArray(data.pnics) ? data.pnics.filter(isRecord) : [];
  const switches = Array.isArray(data.vswitches) ? data.vswitches.filter(isRecord) : [];
  const groups = Array.isArray(data.portgroups) ? data.portgroups.filter(isRecord) : [];
  const vnics = Array.isArray(data.vnics) ? data.vnics.filter(isRecord) : [];
  const ref = esxiHostRef ? `?esxi_host_ref=${encodeURIComponent(esxiHostRef)}` : "";

  return <section className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
    <header className="between"><div className="row"><Network size={16} /><strong>ESXi Networking</strong><span className="badge neutral">Host Services</span></div><button className="btn" onClick={() => void load()} disabled={busy}><RefreshCw size={13} /> Refresh</button></header>
    <div>
      <h4>Physical NICs</h4>
      {pnics.length ? <table className="table"><thead><tr><th>Device</th><th>Link</th><th>Speed</th><th>MAC</th></tr></thead><tbody>{pnics.map((nic, index) => <tr key={String(nic.device ?? index)}><td className="mono">{String(nic.device ?? "-")}</td><td>{nic.link_up ? "Up" : "Down"}</td><td>{String(nic.link_speed_mbps ?? "-")} Mbps</td><td className="mono">{String(nic.mac ?? "-")}</td></tr>)}</tbody></table> : <div className="mono">No physical NICs returned. <a href={ref}>Refresh</a></div>}
    </div>
    <div>
      <h4>Standard switches</h4>
      {canManage && <div className="row" style={{ flexWrap: "wrap" }}><input className="input mono" aria-label="New switch name" placeholder="vSwitch name" value={switchName} onChange={(e) => setSwitchName(e.target.value)} /><input className="input" aria-label="Switch MTU" type="number" min="576" max="9000" value={switchMtu} onChange={(e) => setSwitchMtu(e.target.value)} /><button className="btn primary" disabled={busy || !switchName.trim()} onClick={() => mutate("add_vswitch", { name: switchName.trim(), mtu: Number(switchMtu) })}><Plus size={13} /> Add switch</button></div>}
      {switches.map((item, index) => { const name = String(item.name ?? "-"); const locked = name === "vSwitch0"; return <div className="row" key={name === "-" ? index : name}><span className="mono">{name}</span><span>MTU {String(item.mtu ?? "-")}</span><span>{String(item.num_ports ?? "-")} ports</span>{locked && <span className="badge warn">Management switch</span>}{canManage && <button className="btn danger" disabled={busy} onClick={() => { if (locked && !window.confirm("Removing vSwitch0 can disconnect ESXi management and VMs. Continue?")) return; void mutate("remove_vswitch", { name, ...(locked ? { allow_management_disruption: true } : {}) }); }}><Trash2 size={13} /> Delete</button>}</div>; })}
    </div>
    <div>
      <h4>Port groups</h4>
      {canManage && <div className="row" style={{ flexWrap: "wrap" }}><input className="input mono" aria-label="New port group name" placeholder="Port group name" value={groupName} onChange={(e) => setGroupName(e.target.value)} /><input className="input mono" aria-label="Port group switch" value={groupSwitch} onChange={(e) => setGroupSwitch(e.target.value)} /><input className="input" aria-label="VLAN ID" type="number" min="0" max="4095" value={vlan} onChange={(e) => setVlan(e.target.value)} /><button className="btn primary" disabled={busy || !groupName.trim()} onClick={() => mutate("add_portgroup", { name: groupName.trim(), vswitch_name: groupSwitch.trim(), vlan_id: Number(vlan) })}><Plus size={13} /> Add group</button></div>}
      {groups.map((item, index) => <div className="row" key={String(item.name ?? index)}><span className="mono">{String(item.name ?? "-")}</span><label>VLAN <input className="input" type="number" min="0" max="4095" aria-label={`VLAN for ${String(item.name ?? "group")}`} defaultValue={String(item.vlan_id ?? 0)} onBlur={(event) => { const value = Number(event.currentTarget.value); if (Number.isInteger(value) && value >= 0 && value <= 4095 && value !== Number(item.vlan_id)) void mutate("update_portgroup", { name: String(item.name), vswitch_name: String(item.vswitch_name ?? ""), vlan_id: value }); }} /></label><span className="mono">{String(item.vswitch_name ?? "-")}</span>{canManage && <button className="btn danger" disabled={busy} onClick={() => mutate("remove_portgroup", { name: String(item.name) })}><Trash2 size={13} /> Delete</button>}</div>)}
    </div>
    <div>
      <h4>VMkernel NICs</h4>
      {canManage && <div className="row" style={{ flexWrap: "wrap" }}><input className="input mono" aria-label="VMkernel port group" placeholder="Port group" value={nicGroup} onChange={(e) => setNicGroup(e.target.value)} /><label><input type="checkbox" checked={dhcp} onChange={(e) => setDhcp(e.target.checked)} /> DHCP</label>{!dhcp && <><input className="input mono" aria-label="VMkernel IP address" placeholder="IP address" value={ipAddress} onChange={(e) => setIpAddress(e.target.value)} /><input className="input mono" aria-label="VMkernel subnet mask" placeholder="Subnet mask" value={subnetMask} onChange={(e) => setSubnetMask(e.target.value)} /></>}<button className="btn primary" disabled={busy || !nicGroup.trim() || (!dhcp && (!ipAddress.trim() || !subnetMask.trim()))} onClick={() => mutate("add_vnic", { portgroup: nicGroup.trim(), dhcp, ...(!dhcp ? { ip_address: ipAddress.trim(), subnet_mask: subnetMask.trim() } : {}) })}><Plus size={13} /> Add VMkernel NIC</button></div>}
      {vnics.map((item, index) => { const device = String(item.device ?? "-"); const locked = device === "vmk0"; return <div className="row" key={device === "-" ? index : device}><span className="mono">{device}</span><span>{String(item.portgroup ?? "-")}</span><span className="mono">{String(item.ip_address ?? "DHCP")}</span>{locked && <span className="badge warn">Management locked</span>}{canManage && <button className="btn danger" disabled={busy} title={locked ? "vmk0 is protected; explicit confirmation is required" : "Remove VMkernel NIC"} onClick={() => { if (locked && !window.confirm("Removing vmk0 can disconnect ESXi management. Continue?")) return; void mutate("remove_vnic", { device, ...(locked ? { allow_management_disruption: true } : {}) }); }}><Trash2 size={13} /> Delete</button>}</div>; })}
    </div>
  </section>;
}
