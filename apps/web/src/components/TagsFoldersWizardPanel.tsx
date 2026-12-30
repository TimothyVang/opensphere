import React, { useEffect, useState } from "react";

type Item = Record<string, unknown>;
type Notify = (message: string) => void;
const isRecord = (value: unknown): value is Item => value !== null && typeof value === "object" && !Array.isArray(value);
const asItems = (value: unknown): Item[] => Array.isArray(value) ? value.filter(isRecord) : [];
async function request(token: string, path: string, body?: Item): Promise<Item> {
  const response = await fetch(path, { method: body ? "POST" : "GET", headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  const data: unknown = await response.json();
  if (!response.ok) throw new Error(String(isRecord(data) ? data.detail ?? `HTTP ${response.status}` : `HTTP ${response.status}`));
  if (!isRecord(data)) throw new Error("Invalid server response");
  return data;
}
const clientCatalogCache = new Map<string, { expires: number; data: Item }>();
async function fetchHostCatalogCached(token: string, host: string): Promise<Item> {
  const hit = clientCatalogCache.get(host);
  if (hit && hit.expires > Date.now()) return hit.data;
  const data = await request(token, `/api/v1/hosts/${encodeURIComponent(host)}/metadata-catalog`);
  clientCatalogCache.set(host, { expires: Date.now() + 60_000, data });
  return data;
}
export function VmMetadataPanel({ vm, token, onRefresh, notify }: { vm: Item; token: string; onRefresh: () => void; notify?: Notify }) {
  const [expanded, setExpanded] = useState(false);
  const [metadata, setMetadata] = useState<Item>({});
  const [catalog, setCatalog] = useState<Item>({});
  const [tag, setTag] = useState("");
  const [folder, setFolder] = useState("");
  const [key, setKey] = useState("");
  const [value, setValue] = useState("");
  const [version, setVersion] = useState("vmx-21");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const id = String(vm.id);
  const host = String(vm.host_id);
  async function load() {
    const [m, c] = await Promise.all([request(token, `/api/v1/vms/${encodeURIComponent(id)}/metadata`), fetchHostCatalogCached(token, host)]);
    setMetadata(m);
    setCatalog(c);
    if (typeof m.folder_ref === "string") setFolder(m.folder_ref);
  }
  useEffect(() => {
    if (!expanded) return;
    void load().catch((e) => setError(e instanceof Error ? e.message : String(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [expanded, id, host, token]);
  async function change(body: Item, upgrade = false) {
    setBusy(true);
    setError("");
    try {
      await request(token, `/api/v1/vms/${encodeURIComponent(id)}/${upgrade ? "upgrade-hardware" : "metadata"}`, body);
      await load();
      onRefresh();
      notify?.("VM metadata updated");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const tags = asItems(catalog.tags);
  const attached = Array.isArray(metadata.tags) ? metadata.tags.filter((item): item is string => typeof item === "string") : [];
  const fields = asItems(catalog.custom_fields);
  const folders = asItems(catalog.folders);
  return (
    <section className="card" aria-label="VM metadata">
      <div className="between">
        <strong>Tags and folders</strong>
        <button type="button" className="btn" onClick={() => setExpanded((v) => !v)}>
          {expanded ? "Hide metadata" : "Inspect tags & folders"}
        </button>
      </div>
      {expanded && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 8 }}>
          {error && <div role="alert" className="badge err">{error}</div>}
          <div className="row">
            <label>Tag <select className="select" value={tag} onChange={(e) => setTag(e.target.value)}><option value="">Select tag</option>{tags.map((t) => <option key={String(t.id ?? t.tag)} value={String(t.id ?? t.tag)}>{String(t.name ?? t.id ?? t.tag)}</option>)}</select></label>
            <button className="btn" disabled={busy || !tag} onClick={() => void change({ action: "attach_tag", tag_id: tag })}>Attach tag</button>
          </div>
          {attached.length > 0 && <ul>{attached.map((t) => <li key={t}>{String(tags.find((x) => String(x.id ?? x.tag) === t)?.name ?? t)} <button className="btn" disabled={busy} onClick={() => void change({ action: "detach_tag", tag_id: t })}>Detach</button></li>)}</ul>}
          <div className="row">
            <label>Custom attribute <select className="select" value={key} onChange={(e) => setKey(e.target.value)}><option value="">Select attribute</option>{fields.map((f) => <option key={String(f.key)} value={String(f.key)}>{String(f.name)}</option>)}</select></label>
            <label>Value <input className="input" value={value} onChange={(e) => setValue(e.target.value)} /></label>
            <button className="btn" disabled={busy || !key} onClick={() => void change({ action: "set_custom_attribute", key: Number(key), value })}>Set value</button>
          </div>
          {asItems(metadata.custom_attributes).length > 0 && <ul>{asItems(metadata.custom_attributes).map((a) => <li key={String(a.key)}>{String(a.name || a.key)}: {String(a.value)}</li>)}</ul>}
          <div className="row">
            <label>Folder <select className="select" value={folder} onChange={(e) => setFolder(e.target.value)}><option value="">Select folder</option>{folders.map((f) => <option key={String(f.folder ?? f.id)} value={String(f.folder ?? f.id)}>{String(f.name ?? f.folder ?? f.id)}</option>)}</select></label>
            <button className="btn" disabled={busy || !folder} onClick={() => void change({ action: "move_folder", folder_ref: folder })}>Move VM</button>
          </div>
          <div className="row">
            <span>Compatibility: {String(metadata.hardware_version ?? "Unknown")}</span>
            <label>Upgrade to <select className="select" value={version} onChange={(e) => setVersion(e.target.value)}>{["vmx-19", "vmx-20", "vmx-21"].map((v) => <option key={v}>{v}</option>)}</select></label>
            <button className="btn" disabled={busy || vm.power_state !== "poweredOff"} onClick={() => void change({ version }, true)}>Upgrade compatibility</button>
          </div>
        </div>
      )}
    </section>
  );
}
export function NewVmWizardModal({ open, onClose, token, hosts, datastores, networks, onCreated, notify }: { open: boolean; onClose: () => void; token: string; hosts: Item[]; datastores: Item[]; networks: Item[]; onCreated: () => void; notify?: Notify }) {
  const [form, setForm] = useState<Item>({ name: "", host_id: "", datastore_id: "", network_id: "", guest_os: "OTHER_64", vcpus: 2, memory_mb: 4096, disk_gb: 40, hardware_version: "vmx-21", iso_datastore_path: "", storage_policy_id: "", folder_ref: "", power_on: false }); const [busy, setBusy] = useState(false); const [error, setError] = useState("");
  if (!open) return null;
  function update(key: string, value: unknown) { setForm(prev => ({ ...prev, [key]: value })); }
  async function create() { setBusy(true); setError(""); try { const body = Object.fromEntries(Object.entries(form).filter(([, v]) => v !== "")); await request(token, "/api/v1/vms/wizard", body); notify?.("VM created"); onCreated(); onClose(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); } }
  const select = (label: string, key: string, items: Item[]) => <label>{label} <select className="select" value={String(form[key])} onChange={e => update(key, e.target.value)}><option value="">Select {label.toLowerCase()}</option>{items.map(item => <option key={String(item.id)} value={String(item.id)}>{String(item.name ?? item.id)}</option>)}</select></label>;
  return <div style={{ position: "fixed", inset: 0, zIndex: 60, background: "color-mix(in oklch, var(--bg-canvas) 78%, transparent)", display: "flex", alignItems: "center", justifyContent: "center", padding: 16 }}><div className="card" role="dialog" aria-modal="true" aria-labelledby="new-vm-title" style={{ width: "100%", maxWidth: 640, maxHeight: "90vh", overflowY: "auto", background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 12 }}><div className="between"><strong id="new-vm-title">New virtual machine</strong><button className="btn" onClick={onClose} disabled={busy} aria-label="Close">Close</button></div>{error && <div role="alert" className="badge err">{error}</div>}<label>Name <input className="input" value={String(form.name)} onChange={e => update("name", e.target.value)} /></label>{select("Host", "host_id", hosts)}{select("Datastore", "datastore_id", datastores)}{select("Network", "network_id", networks)}<label>Guest OS identifier <input className="input" value={String(form.guest_os)} onChange={e => update("guest_os", e.target.value)} /></label>{[["vcpus", "vCPUs"], ["memory_mb", "Memory MiB"], ["disk_gb", "Disk GiB"]].map(([key, label]) => <label key={key}>{label} <input className="input" type="number" min="1" value={String(form[key])} onChange={e => update(key, Number(e.target.value))} /></label>)}<label>Compatibility <select className="select" value={String(form.hardware_version)} onChange={e => update("hardware_version", e.target.value)}>{["vmx-19", "vmx-20", "vmx-21"].map(v => <option key={v}>{v}</option>)}</select></label>{[["iso_datastore_path", "ISO datastore path"], ["storage_policy_id", "Storage policy ID"], ["folder_ref", "Folder reference"]].map(([key, label]) => <label key={key}>{label} <input className="input" value={String(form[key])} onChange={e => update(key, e.target.value)} /></label>)}<label><input type="checkbox" checked={Boolean(form.power_on)} onChange={e => update("power_on", e.target.checked)} /> Power on after creation</label><div className="row"><button className="btn primary" disabled={busy} onClick={() => void create()}>{busy ? "Creating..." : "Create VM"}</button><button className="btn" disabled={busy} onClick={onClose}>Cancel</button></div></div></div>;
}
