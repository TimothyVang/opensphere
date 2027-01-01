import React, { useMemo, useState } from "react";
import { ArrowRightLeft, Box, Copy, Disc, HardDrive, Layers, Play, RefreshCw, X } from "lucide-react";
import { freeSpaceText } from "../format";

export interface TemplatesLibraryViewProps {
  token: string;
  hosts: Array<Record<string, unknown>>;
  datastores: Array<Record<string, unknown>>;
  networks: Array<Record<string, unknown>>;
  vms: Array<Record<string, unknown>>;
  contentItems: Array<Record<string, unknown>>;
  onRefresh: () => void;
  onDeployedVm: (vmId: string) => void;
  notify: (msg: string) => void;
}

function makeIdempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function baseStem(name: string): string {
  const stem = name.replace(/\.(ovf|ova|iso)$/i, "").replace(/[^A-Za-z0-9._-]/g, "-");
  return stem || "vm";
}

export function TemplatesLibraryView({
  token,
  hosts,
  datastores,
  networks,
  vms,
  contentItems,
  onRefresh,
  onDeployedVm,
  notify,
}: TemplatesLibraryViewProps) {
  const bridgeHosts = useMemo(() => hosts.filter((h) => String(h.driver) === "esxi-bridge"), [hosts]);
  const templateVms = useMemo(() => vms.filter((v) => Boolean(v.is_template)), [vms]);
  const regularVms = useMemo(
    () =>
      vms.filter(
        (v) => !Boolean(v.is_template) && (String(v.host_id) === "" || hosts.some((h) => h.id === v.host_id && (h.driver === "simulator" || h.driver === "esxi-bridge"))),
      ),
    [vms, hosts],
  );

  const [syncHostId, setSyncHostId] = useState<string>("");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [sourceVmId, setSourceVmId] = useState<string>("");
  const [cloneTplName, setCloneTplName] = useState<string>("");

  const [activeTemplateDeployId, setActiveTemplateDeployId] = useState<string | null>(null);
  const [tplDeployName, setTplDeployName] = useState<string>("");
  const [tplDeployDatastoreId, setTplDeployDatastoreId] = useState<string>("");
  const [tplDeployNetworkId, setTplDeployNetworkId] = useState<string>("");
  const [tplDeployHostname, setTplDeployHostname] = useState<string>("");
  const [tplDeployNotes, setTplDeployNotes] = useState<string>("");
  const [tplDeployPowerOn, setTplDeployPowerOn] = useState<boolean>(true);

  const [activeItemDeployId, setActiveItemDeployId] = useState<string | null>(null);
  const [itemDeployName, setItemDeployName] = useState<string>("");
  const [itemDeployHostId, setItemDeployHostId] = useState<string>("");
  const [itemDeployDatastoreId, setItemDeployDatastoreId] = useState<string>("");
  const [itemDeployNetworkId, setItemDeployNetworkId] = useState<string>("");
  const [itemDeployPowerOn, setItemDeployPowerOn] = useState<boolean>(true);

  const selectedSourceVm = useMemo(
    () => regularVms.find((v) => String(v.id) === sourceVmId) ?? regularVms[0] ?? null,
    [regularVms, sourceVmId],
  );

  async function postJson(path: string, body: Record<string, unknown>, opKey: string): Promise<Record<string, unknown> | null> {
    setBusyKey(opKey);
    setErrorBanner(null);
    try {
      const res = await fetch(path, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Idempotency-Key": makeIdempotencyKey(),
        },
        body: JSON.stringify(body),
      });
      const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        const detail =
          typeof payload.detail === "string" && payload.detail
            ? payload.detail
            : typeof payload.title === "string" && payload.title
              ? payload.title
              : `HTTP ${res.status}`;
        setErrorBanner(detail);
        return null;
      }
      return payload;
    } catch (err: unknown) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
      return null;
    } finally {
      setBusyKey(null);
    }
  }

  function eligibleHostsForItem(item: Record<string, unknown>): Array<Record<string, unknown>> {
    const canDeployVcenter =
      (typeof item.external_id === "string" && item.external_id.trim().length > 0) ||
      (typeof item.ovf_xml === "string" && item.ovf_xml.trim().length > 0);
    return hosts.filter((h) => {
      if (Number(h.maintenance_mode) === 1) return false;
      const driver = String(h.driver);
      if (driver === "simulator") return true;
      if (driver === "esxi-bridge" && canDeployVcenter) {
        if (typeof item.host_id === "string" && item.host_id.trim().length > 0) {
          return String(h.id) === item.host_id;
        }
        return true;
      }
      return false;
    });
  }

  function datastoresForHost(hostId: string): Array<Record<string, unknown>> {
    const scoped = datastores.filter((d) => !d.host_id || String(d.host_id) === hostId);
    return scoped.length > 0 ? scoped : datastores;
  }

  function networksForHost(hostId: string): Array<Record<string, unknown>> {
    const scoped = networks.filter((n) => !n.host_id || String(n.host_id) === hostId);
    return scoped.length > 0 ? scoped : networks;
  }

  function openTemplateDeploy(tpl: Record<string, unknown>): void {
    const id = String(tpl.id);
    if (activeTemplateDeployId === id) {
      setActiveTemplateDeployId(null);
      return;
    }
    const hostId = String(tpl.host_id ?? "");
    const dsList = datastoresForHost(hostId);
    const netList = networksForHost(hostId);
    setActiveTemplateDeployId(id);
    setTplDeployName(`${baseStem(String(tpl.name))}-${Date.now().toString().slice(-3)}`);
    setTplDeployDatastoreId(String(tpl.datastore_id || dsList[0]?.id || ""));
    setTplDeployNetworkId(String(tpl.network_id || netList[0]?.id || ""));
    setTplDeployHostname("");
    setTplDeployNotes("");
    setTplDeployPowerOn(true);
  }

  function openItemDeploy(item: Record<string, unknown>): void {
    const id = String(item.id);
    if (activeItemDeployId === id) {
      setActiveItemDeployId(null);
      return;
    }
    const eligible = eligibleHostsForItem(item);
    const defaultHost =
      eligible.find((h) => String(h.id) === String(item.host_id ?? "")) ??
      eligible.find((h) => String(h.driver) === "esxi-bridge") ??
      eligible[0];
    const chosenHostId = String(defaultHost?.id ?? "");
    const dsList = datastoresForHost(chosenHostId);
    const netList = networksForHost(chosenHostId);

    setActiveItemDeployId(id);
    setItemDeployName(`${baseStem(String(item.name))}-${Date.now().toString().slice(-3)}`);
    setItemDeployHostId(chosenHostId);
    setItemDeployDatastoreId(String(dsList[0]?.id ?? ""));
    setItemDeployNetworkId(String(netList[0]?.id ?? ""));
    setItemDeployPowerOn(true);
  }

  function handleChangeItemHost(nextHostId: string): void {
    setItemDeployHostId(nextHostId);
    const dsList = datastoresForHost(nextHostId);
    const netList = networksForHost(nextHostId);
    setItemDeployDatastoreId(String(dsList[0]?.id ?? ""));
    setItemDeployNetworkId(String(netList[0]?.id ?? ""));
  }

  async function handleSyncLibraries(): Promise<void> {
    const body = syncHostId ? { host_id: syncHostId } : {};
    const res = await postJson("/api/v1/content-library/sync", body, "sync-cl");
    if (res) {
      const imported = Number(res.imported ?? 0);
      const updated = Number(res.updated ?? 0);
      const removed = Number(res.removed ?? 0);
      onRefresh();
      notify(`Content Library synced (${imported} imported, ${updated} updated, ${removed} removed)`);
    }
  }

  async function handleConvertVmToTemplate(): Promise<void> {
    if (!selectedSourceVm) return;
    const vmId = String(selectedSourceVm.id);
    const res = await postJson(`/api/v1/vms/${encodeURIComponent(vmId)}/mark-template`, {}, `mark-tpl-${vmId}`);
    if (res) {
      onRefresh();
      notify(`Converted ${String(selectedSourceVm.name)} to VM template`);
    }
  }

  async function handleCloneVmToTemplate(): Promise<void> {
    if (!selectedSourceVm) return;
    const vmId = String(selectedSourceVm.id);
    const targetName = cloneTplName.trim() || `${String(selectedSourceVm.name)}-template`;
    const res = await postJson(
      `/api/v1/vms/${encodeURIComponent(vmId)}/clone-template`,
      { name: targetName },
      `clone-tpl-${vmId}`,
    );
    if (res) {
      setCloneTplName("");
      onRefresh();
      notify(`Cloned ${String(selectedSourceVm.name)} to template ${String(res.name ?? targetName)}`);
    }
  }

  async function handleConvertTemplateToVm(tpl: Record<string, unknown>): Promise<void> {
    const vmId = String(tpl.id);
    const res = await postJson(`/api/v1/vms/${encodeURIComponent(vmId)}/mark-vm`, {}, `mark-vm-${vmId}`);
    if (res) {
      onRefresh();
      notify(`Converted template ${String(tpl.name)} to regular VM`);
    }
  }

  async function handleSubmitTemplateDeploy(tpl: Record<string, unknown>): Promise<void> {
    const tplId = String(tpl.id);
    const body: Record<string, unknown> = {
      name: tplDeployName.trim(),
      datastore_id: tplDeployDatastoreId || undefined,
      network_id: tplDeployNetworkId || undefined,
      power_on: tplDeployPowerOn,
      ...(tplDeployHostname.trim() ? { guest_hostname: tplDeployHostname.trim() } : {}),
      ...(tplDeployNotes.trim() ? { notes: tplDeployNotes.trim() } : {}),
    };
    const res = await postJson(`/api/v1/vms/${encodeURIComponent(tplId)}/deploy-template`, body, `deploy-tpl-${tplId}`);
    if (res && typeof res.id === "string") {
      setActiveTemplateDeployId(null);
      onRefresh();
      notify(`Deployed VM ${String(res.name ?? tplDeployName)} from template`);
      onDeployedVm(res.id);
    }
  }

  async function handleSubmitItemDeploy(item: Record<string, unknown>): Promise<void> {
    const itemId = String(item.id);
    const res = await postJson(
      "/api/v1/content-library/deploy",
      {
        item_id: itemId,
        name: itemDeployName.trim(),
        host_id: itemDeployHostId,
        datastore_id: itemDeployDatastoreId || undefined,
        network_id: itemDeployNetworkId || undefined,
        power_on: itemDeployPowerOn,
      },
      `deploy-item-${itemId}`,
    );
    if (res && typeof res.id === "string") {
      setActiveItemDeployId(null);
      onRefresh();
      notify(`Deployed ${String(res.name ?? itemDeployName)}`);
      onDeployedVm(res.id);
    }
  }

  const hostNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const h of hosts) {
      map.set(String(h.id), `${String(h.name)} (${String(h.driver)})`);
    }
    return map;
  }, [hosts]);

  const sourceCanMarkInPlace =
    selectedSourceVm !== null &&
    String(selectedSourceVm.power_state) === "poweredOff" &&
    !Boolean(selectedSourceVm.protected) &&
    !(typeof selectedSourceVm.managed_by === "string" && selectedSourceVm.managed_by.length > 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }} data-testid="templates-library-view">
      <div className="kpi-grid">
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>VM Templates</div>
          <div className="kpi-val">{templateVms.length}</div>
          <div style={{ fontSize: 12, color: "var(--fg-muted)", marginTop: 4 }}>
            CloneVM_Task &amp; MarkAsTemplate
          </div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>Content Library Items</div>
          <div className="kpi-val">{contentItems.length}</div>
          <div style={{ fontSize: 12, color: "var(--fg-muted)", marginTop: 4 }}>
            OVF, OVA, VM-Template &amp; ISO catalog
          </div>
        </div>
        <div className="card">
          <div className="between">
            <div>
              <div className="section-label" style={{ padding: 0 }}>vCenter Library Sync</div>
              <div className="kpi-val">{bridgeHosts.length}</div>
            </div>
            {bridgeHosts.length > 0 ? (
              <div className="row">
                {bridgeHosts.length > 1 ? (
                  <select
                    className="select"
                    aria-label="Select vCenter host to sync"
                    value={syncHostId}
                    onChange={(e) => setSyncHostId(e.target.value)}
                  >
                    <option value="">All vCenter Hosts</option>
                    {bridgeHosts.map((h) => (
                      <option key={String(h.id)} value={String(h.id)}>
                        {String(h.name)}
                      </option>
                    ))}
                  </select>
                ) : null}
                <button
                  className="btn primary"
                  disabled={busyKey !== null}
                  onClick={() => void handleSyncLibraries()}
                >
                  <RefreshCw size={13} /> {busyKey === "sync-cl" ? "Syncing..." : "Sync from vCenter"}
                </button>
              </div>
            ) : (
              <span className="badge neutral">No vCenter hosts</span>
            )}
          </div>
          <div style={{ fontSize: 12, color: "var(--fg-muted)", marginTop: 4 }}>
            Connected esxi-bridge endpoints
          </div>
        </div>
      </div>

      {errorBanner ? (
        <div
          className="card between"
          style={{
            borderColor: "var(--status-err)",
            color: "var(--status-err)",
            background: "var(--bg-elevated)",
          }}
        >
          <span>{errorBanner}</span>
          <button className="btn" onClick={() => setErrorBanner(null)} aria-label="Dismiss error">
            <X size={13} />
          </button>
        </div>
      ) : null}

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div className="between">
          <div className="row">
            <Layers size={15} />
            <strong>VM Templates</strong>
            <span className="badge neutral">{templateVms.length} templates</span>
          </div>
        </div>

        {regularVms.length > 0 ? (
          <div
            className="card"
            style={{
              background: "var(--bg-canvas)",
              display: "flex",
              flexWrap: "wrap",
              alignItems: "flex-end",
              gap: 10,
              padding: 12,
            }}
          >
            <div className="field" style={{ minWidth: 210, flex: 1 }}>
              <label htmlFor="templates-library-view-source-virtual-machine">Source Virtual Machine</label>
              <select id="templates-library-view-source-virtual-machine"
                className="select"
                value={selectedSourceVm ? String(selectedSourceVm.id) : ""}
                onChange={(e) => setSourceVmId(e.target.value)}
              >
                {regularVms.map((v) => (
                  <option key={String(v.id)} value={String(v.id)}>
                    {String(v.name)} ({String(v.power_state)})
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ minWidth: 190, flex: 1 }}>
              <label htmlFor="templates-library-view-cloned-template-name">Cloned Template Name</label>
              <input id="templates-library-view-cloned-template-name"
                className="input"
                placeholder={
                  selectedSourceVm ? `${String(selectedSourceVm.name)}-template` : "golden-template"
                }
                value={cloneTplName}
                onChange={(e) => setCloneTplName(e.target.value)}
              />
            </div>
            <div className="row">
              <button
                className="btn"
                disabled={busyKey !== null || !sourceCanMarkInPlace}
                title={
                  sourceCanMarkInPlace
                    ? "Mark powered-off VM as a template in place"
                    : "Requires a powered-off, unprotected VM"
                }
                onClick={() => void handleConvertVmToTemplate()}
              >
                <ArrowRightLeft size={13} /> Convert to Template
              </button>
              <button
                className="btn primary"
                disabled={busyKey !== null || !selectedSourceVm}
                onClick={() => void handleCloneVmToTemplate()}
              >
                <Copy size={13} /> Clone to Template
              </button>
            </div>
          </div>
        ) : null}

        {templateVms.length === 0 ? (
          <div style={{ color: "var(--fg-muted)", padding: "12px 0" }}>
            No VM templates yet. Convert a powered-off VM or clone any VM into a reusable golden template above.
          </div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Template</th>
                <th>Host</th>
                <th>Guest OS</th>
                <th>Sizing</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {templateVms.map((tpl) => {
                const tplId = String(tpl.id);
                const isOpen = activeTemplateDeployId === tplId;
                const dsOptions = datastoresForHost(String(tpl.host_id ?? ""));
                const netOptions = networksForHost(String(tpl.host_id ?? ""));

                return (
                  <React.Fragment key={tplId}>
                    <tr>
                      <td>
                        <strong>{String(tpl.name)}</strong>
                        {tpl.notes ? (
                          <div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{String(tpl.notes)}</div>
                        ) : null}
                      </td>
                      <td>{hostNameById.get(String(tpl.host_id)) ?? String(tpl.host_id)}</td>
                      <td>{String(tpl.guest_os)}</td>
                      <td className="mono">
                        {String(tpl.vcpus)}c / {Math.round(Number(tpl.memory_mb) / 1024)}G / {String(tpl.disk_gb)}G
                      </td>
                      <td>
                        <div className="row">
                          <button
                            className="btn primary"
                            disabled={busyKey !== null}
                            onClick={() => openTemplateDeploy(tpl)}
                          >
                            <Play size={13} /> Deploy VM
                          </button>
                          <button
                            className="btn"
                            disabled={busyKey !== null}
                            onClick={() => void handleConvertTemplateToVm(tpl)}
                          >
                            <ArrowRightLeft size={13} /> Convert to VM
                          </button>
                        </div>
                      </td>
                    </tr>
                    {isOpen ? (
                      <tr>
                        <td colSpan={5} style={{ background: "var(--bg-canvas)", padding: 14 }}>
                          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                            <div className="between">
                              <strong>Deploy VM from Template · {String(tpl.name)}</strong>
                              <button
                                className="btn"
                                onClick={() => setActiveTemplateDeployId(null)}
                                aria-label="Close deploy template drawer"
                              >
                                <X size={13} />
                              </button>
                            </div>
                            <div
                              style={{
                                display: "grid",
                                gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                                gap: 10,
                              }}
                            >
                              <div className="field">
                                <label htmlFor="templates-library-view-vm-name">VM Name</label>
                                <input id="templates-library-view-vm-name"
                                  className="input"
                                  value={tplDeployName}
                                  onChange={(e) => setTplDeployName(e.target.value)}
                                />
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-target-datastore">Target Datastore</label>
                                <select id="templates-library-view-target-datastore"
                                  className="select"
                                  value={tplDeployDatastoreId}
                                  onChange={(e) => setTplDeployDatastoreId(e.target.value)}
                                >
                                  {dsOptions.map((d) => (
                                    <option key={String(d.id)} value={String(d.id)}>
                                      {String(d.name)} ({freeSpaceText(d)})
                                    </option>
                                  ))}
                                </select>
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-target-network">Target Network</label>
                                <select id="templates-library-view-target-network"
                                  className="select"
                                  value={tplDeployNetworkId}
                                  onChange={(e) => setTplDeployNetworkId(e.target.value)}
                                >
                                  {netOptions.map((n) => (
                                    <option key={String(n.id)} value={String(n.id)}>
                                      {String(n.name)}
                                    </option>
                                  ))}
                                </select>
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-guest-hostname">Guest Hostname (Customization)</label>
                                <input id="templates-library-view-guest-hostname"
                                  className="input mono"
                                  placeholder="optional, e.g. web-node-01"
                                  value={tplDeployHostname}
                                  onChange={(e) => setTplDeployHostname(e.target.value)}
                                />
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-notes">Notes</label>
                                <input id="templates-library-view-notes"
                                  className="input"
                                  placeholder="Optional VM annotation"
                                  value={tplDeployNotes}
                                  onChange={(e) => setTplDeployNotes(e.target.value)}
                                />
                              </div>
                            </div>
                            <div className="between">
                              <label className="row" style={{ cursor: "pointer", color: "var(--fg-secondary)" }}>
                                <input
                                  type="checkbox"
                                  checked={tplDeployPowerOn}
                                  onChange={(e) => setTplDeployPowerOn(e.target.checked)}
                                />
                                Power on VM after deployment
                              </label>
                              <div className="row">
                                <button className="btn" onClick={() => setActiveTemplateDeployId(null)}>
                                  Cancel
                                </button>
                                <button
                                  className="btn primary"
                                  disabled={busyKey !== null || !tplDeployName.trim()}
                                  onClick={() => void handleSubmitTemplateDeploy(tpl)}
                                >
                                  <HardDrive size={13} />{" "}
                                  {busyKey === `deploy-tpl-${tplId}` ? "Deploying..." : "Confirm Deploy"}
                                </button>
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <Box size={15} />
            <strong>Content Library Items (OVF / OVA / VM-Template / ISO)</strong>
          </div>
          <span className="badge neutral">{contentItems.length} items</span>
        </div>

        {contentItems.length === 0 ? (
          <div style={{ color: "var(--fg-muted)", padding: "18px 0" }}>
            No Content Library items yet. Import an OVF descriptor or click Sync from vCenter to import remote Content Libraries.
          </div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Item</th>
                <th>Library</th>
                <th>Type</th>
                <th>Guest OS</th>
                <th>vCPU / RAM / Disk</th>
                <th>Size</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {contentItems.map((item) => {
                const itemId = String(item.id);
                const itemType = String(item.item_type ?? "ovf").toLowerCase();
                const isIso = itemType === "iso";
                const eligibleHosts = eligibleHostsForItem(item);
                const isOpen = activeItemDeployId === itemId;
                const dsOptions = datastoresForHost(itemDeployHostId);
                const netOptions = networksForHost(itemDeployHostId);

                return (
                  <React.Fragment key={itemId}>
                    <tr>
                      <td>
                        <strong>{String(item.name)}</strong>
                        {item.description ? (
                          <div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{String(item.description)}</div>
                        ) : null}
                      </td>
                      <td>
                        <span className="badge neutral">
                          {typeof item.library_name === "string" && item.library_name
                            ? item.library_name
                            : "Local OVF Store"}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${itemType === "template" ? "ok" : "neutral"} mono`}>
                          {itemType.toUpperCase()}
                        </span>
                      </td>
                      <td>{String(item.guest_os)}</td>
                      <td className="mono">
                        {isIso
                          ? "—"
                          : `${String(item.default_vcpus)}c / ${Math.round(Number(item.default_memory_mb) / 1024)}G / ${String(item.default_disk_gb)}G`}
                      </td>
                      <td className="mono">{String(item.size_mb)} MB</td>
                      <td>
                        {isIso ? (
                          <span className="badge neutral" title="Mount ISOs on a VM's CD/DVD drive in Edit Settings">
                            <Disc size={12} /> ISO Media
                          </span>
                        ) : (
                          <button
                            className="btn primary"
                            disabled={busyKey !== null || eligibleHosts.length === 0}
                            title={
                              eligibleHosts.length > 0
                                ? undefined
                                : "No eligible target hosts available for this library item"
                            }
                            onClick={() => openItemDeploy(item)}
                          >
                            <HardDrive size={13} /> Deploy VM
                          </button>
                        )}
                      </td>
                    </tr>
                    {isOpen ? (
                      <tr>
                        <td colSpan={7} style={{ background: "var(--bg-canvas)", padding: 14 }}>
                          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                            <div className="between">
                              <strong>Deploy Content Library Item · {String(item.name)}</strong>
                              <button
                                className="btn"
                                onClick={() => setActiveItemDeployId(null)}
                                aria-label="Close deploy library item drawer"
                              >
                                <X size={13} />
                              </button>
                            </div>
                            <div
                              style={{
                                display: "grid",
                                gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                                gap: 10,
                              }}
                            >
                              <div className="field">
                                <label htmlFor="templates-library-view-item-vm-name">VM Name</label>
                                <input id="templates-library-view-item-vm-name"
                                  className="input"
                                  value={itemDeployName}
                                  onChange={(e) => setItemDeployName(e.target.value)}
                                />
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-item-target-host">Target Host</label>
                                <select id="templates-library-view-item-target-host"
                                  className="select"
                                  value={itemDeployHostId}
                                  onChange={(e) => handleChangeItemHost(e.target.value)}
                                >
                                  {eligibleHosts.map((h) => (
                                    <option key={String(h.id)} value={String(h.id)}>
                                      {String(h.name)} ({String(h.driver)})
                                    </option>
                                  ))}
                                </select>
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-item-target-datastore">Target Datastore</label>
                                <select id="templates-library-view-item-target-datastore"
                                  className="select"
                                  value={itemDeployDatastoreId}
                                  onChange={(e) => setItemDeployDatastoreId(e.target.value)}
                                >
                                  {dsOptions.map((d) => (
                                    <option key={String(d.id)} value={String(d.id)}>
                                      {String(d.name)} ({freeSpaceText(d)})
                                    </option>
                                  ))}
                                </select>
                              </div>
                              <div className="field">
                                <label htmlFor="templates-library-view-item-target-network">Target Network</label>
                                <select id="templates-library-view-item-target-network"
                                  className="select"
                                  value={itemDeployNetworkId}
                                  onChange={(e) => setItemDeployNetworkId(e.target.value)}
                                >
                                  {netOptions.map((n) => (
                                    <option key={String(n.id)} value={String(n.id)}>
                                      {String(n.name)}
                                    </option>
                                  ))}
                                </select>
                              </div>
                            </div>
                            <div className="between">
                              <label className="row" style={{ cursor: "pointer", color: "var(--fg-secondary)" }}>
                                <input
                                  type="checkbox"
                                  checked={itemDeployPowerOn}
                                  onChange={(e) => setItemDeployPowerOn(e.target.checked)}
                                />
                                Power on VM after deployment
                              </label>
                              <div className="row">
                                <button className="btn" onClick={() => setActiveItemDeployId(null)}>
                                  Cancel
                                </button>
                                <button
                                  className="btn primary"
                                  disabled={busyKey !== null || !itemDeployName.trim() || !itemDeployHostId}
                                  onClick={() => void handleSubmitItemDeploy(item)}
                                >
                                  <HardDrive size={13} />{" "}
                                  {busyKey === `deploy-item-${itemId}` ? "Deploying..." : "Confirm Deploy"}
                                </button>
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
