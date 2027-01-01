import React, { useEffect, useState } from "react";
type Row = Record<string, unknown>;
function toRow(v: unknown): Row {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Row) : {};
}
function toRowList(v: unknown): Row[] {
  return Array.isArray(v) ? v.filter((x): x is Row => x !== null && typeof x === "object" && !Array.isArray(x)) : [];
}
interface Props { token: string; hosts: Row[]; vms: Row[]; onRefresh: () => void; notify: (message: string) => void }
export function ResourcePoolsDrsPanel({ token, hosts, vms, onRefresh, notify }: Props) {
  const [host, setHost] = useState(String(hosts[0]?.id ?? ""));
  const [pools, setPools] = useState<Row[]>([]), [rules, setRules] = useState<Row[]>([]);
  const [name, setName] = useState(""), [poolRef, setPoolRef] = useState(""), [clusterRef, setClusterRef] = useState("");
  const [vmIds, setVmIds] = useState<string[]>([]), [ruleType, setRuleType] = useState("affinity"), [busy, setBusy] = useState(false), [error, setError] = useState("");
  async function request(resource: string, body?: Row): Promise<Row> {
    const response = await fetch(`/api/v1/hosts/${encodeURIComponent(host)}/vcenter-${resource}`, { method: body ? "POST" : "GET", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const raw: unknown = await response.json().catch(() => ({}));
    const data = toRow(raw);
    if (!response.ok) throw new Error(String(data.detail ?? data.error ?? `Request failed (${response.status})`));
    return data;
  }
  async function load() {
    if (!host) return;
    setBusy(true); setError("");
    try {
      const [p, r] = await Promise.all([request("resource-pools"), request("drs-rules")]);
      setPools(toRowList(p.pools));
      setRules(toRowList(r.rules));
    } catch (e: unknown) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  }
  useEffect(() => { void load(); }, [host, token]);
  async function change(resource: string, body: Row) { setBusy(true); try { const result = await request(resource, body); if (result.ok === false) throw new Error(String(result.detail ?? "Operation failed")); notify(result.dry_run ? "Operation prepared without live changes" : "Resource configuration updated"); await load(); onRefresh(); } catch (e: unknown) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); } }
  return <section aria-label="vCenter resource pools and DRS rules">
    <h3>vCenter resource pools and DRS rules</h3>
    <label>Host <select className="select" value={host} onChange={e => setHost(e.target.value)}><option value="">Select host</option>{hosts.map(h => <option key={String(h.id)} value={String(h.id)}>{String(h.name)}</option>)}</select></label>
    <button className="btn" type="button" disabled={!host || busy} onClick={() => void load()}>Refresh</button>
    {error && <p role="alert">{error}</p>}
    <h4>Resource pools</h4>
    {pools.length === 0 ? <p>No resource pools found.</p> : <ul>{pools.map(p => <li key={String(p.id)}>{String(p.name)} ({String(p.external_id ?? p.id)}) <button className="btn" disabled={busy} onClick={() => { setPoolRef(String(p.external_id ?? p.id)); setName(String(p.name)); }}>Select pool</button> <button className="btn" disabled={busy} onClick={() => { if (window.confirm(`Delete pool ${String(p.name)}?`)) void change("resource-pools", { action: "delete", pool_ref: p.external_id ?? p.id }); }}>Delete pool</button></li>)}</ul>}
    <label>Parent pool reference <input className="input" value={poolRef} onChange={e => setPoolRef(e.target.value)} /></label>
    <label>Pool or rule name <input className="input" value={name} onChange={e => setName(e.target.value)} /></label>
    <button className="btn" disabled={busy || !poolRef || !name} onClick={() => void change("resource-pools", { action: "create", pool_ref: poolRef, name })}>Create pool</button>
    <button className="btn" disabled={busy || !poolRef || !name} onClick={() => void change("resource-pools", { action: "update", pool_ref: poolRef, name })}>Rename pool</button>
    <button className="btn" disabled={busy || !poolRef || vmIds.length !== 1} onClick={() => void change("resource-pools", { action: "move_vm", pool_ref: poolRef, vm_id: vmIds[0] })}>Move selected VM to pool</button>
    <h4>DRS rules</h4>
    {rules.length === 0 ? <p>No affinity rules found.</p> : <ul>{rules.map(r => { const ref = String(r.external_id ?? ""); const split = ref.lastIndexOf(":"); const cluster = ref.slice(0, split), key = Number(ref.slice(split + 1)); return <li key={String(r.id)}>{String(r.name)} ({String(r.rule_type)}) <button className="btn" disabled={busy || split < 0 || !Number.isSafeInteger(key)} onClick={() => { if (window.confirm(`Delete rule ${String(r.name)}?`)) void change("drs-rules", { action: "delete", cluster_ref: cluster, key }); }}>Delete rule</button></li>; })}</ul>}
    <label>Cluster reference <input className="input" value={clusterRef} onChange={e => setClusterRef(e.target.value)} /></label>
    <label>Rule type <select className="select" value={ruleType} onChange={e => setRuleType(e.target.value)}><option value="affinity">Affinity</option><option value="anti-affinity">Anti-affinity</option></select></label>
    <fieldset><legend>Virtual machines</legend>{vms.map(vm => <label key={String(vm.id)}><input type="checkbox" checked={vmIds.includes(String(vm.id))} onChange={e => setVmIds(e.target.checked ? [...vmIds, String(vm.id)] : vmIds.filter(id => id !== String(vm.id)))} />{String(vm.name)}</label>)}</fieldset>
    <button className="btn" disabled={busy || !clusterRef || !name || vmIds.length < 2} onClick={() => void change("drs-rules", { action: "create", cluster_ref: clusterRef, name, rule_type: ruleType, vm_ids: vmIds })}>Create rule</button>
  </section>;
}
