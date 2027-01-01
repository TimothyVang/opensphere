import React, { useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Cpu,
  Disc,
  Network,
  Plug,
  Plus,
  RefreshCw,
  Save,
  Server,
  ShieldCheck,
  Trash2,
  Unplug,
  X,
} from "lucide-react";

interface UiNicDetail {
  nic_id: string;
  label: string;
  type: string;
  mac_type: string;
  mac_address: string;
  network_id: string;
  network_name: string;
  start_connected: boolean;
  connected: boolean;
}

interface UiControllerDetail {
  controller_id: string;
  category: "scsi" | "sata" | "nvme";
  label: string;
  type: string;
  bus_number: number;
  sharing?: string;
}

interface UiDiskDetail {
  disk_id: string;
  label: string;
  capacity_gb: number;
  vmdk_file: string | null;
  controller_type: string | null;
  bus: number | null;
  unit: number | null;
}

interface UiBootOptions {
  firmware: "bios" | "efi";
  efi_legacy_boot: boolean;
  secure_boot: boolean;
  delay_ms: number;
  retry: boolean;
  retry_delay_ms: number;
  enter_setup_mode: boolean;
  boot_order: string[];
}

interface UiToolsOptions {
  tools_status: string;
  tools_version: string | null;
  upgrade_policy: "manual" | "upgradeAtPowerCycle";
  sync_time_with_host: boolean;
}

interface UiHardwarePayload {
  nics: UiNicDetail[];
  controllers: UiControllerDetail[];
  disks: UiDiskDetail[];
  boot: UiBootOptions;
  tools: UiToolsOptions;
}

export interface EditSettingsPanelProps {
  vm: Record<string, unknown>;
  onSave: (change: Record<string, unknown>) => Promise<unknown>;
  onClose: () => void;
  token?: string;
  networks?: Array<Record<string, unknown>>;
  onRefresh?: () => void;
  notify?: (msg: string) => void;
}

const BOOT_DEVICE_CATALOG: readonly string[] = ["DISK", "CDROM", "ETHERNET"];

/**
 * vSphere "Edit Settings" / Rename / Edit Notes / Virtual Hardware & VM Options editor.
 * Preserves immediate General/Basic settings on the default Virtual Hardware tab while
 * exposing NICs, Storage Controllers, Virtual Disks, and Boot/Tools options when authenticated.
 */
export function EditSettingsPanel({
  vm,
  onSave,
  onClose,
  token,
  networks,
  onRefresh,
  notify,
}: EditSettingsPanelProps) {
  const [activeTab, setActiveTab] = useState<"hardware" | "options" | "devices">("hardware");
  const [name, setName] = useState(String(vm.name ?? ""));
  const [vcpus, setVcpus] = useState(String(vm.vcpus ?? ""));
  const [memory, setMemory] = useState(String(vm.memory_mb ?? ""));
  const [addDisk, setAddDisk] = useState("");
  const [iso, setIso] = useState("");
  const [notes, setNotes] = useState(String(vm.notes ?? ""));
  const [busy, setBusy] = useState(false);

  const [hw, setHw] = useState<UiHardwarePayload | null>(null);
  const [hwLoading, setHwLoading] = useState(false);
  const [fetchedNetworks, setFetchedNetworks] = useState<Array<Record<string, unknown>>>([]);
  const [statusBanner, setStatusBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const [newNicNet, setNewNicNet] = useState("");
  const [newNicType, setNewNicType] = useState<"VMXNET3" | "E1000E">("VMXNET3");
  const [newNicStartConnected, setNewNicStartConnected] = useState(true);

  const [newCtrlCategory, setNewCtrlCategory] = useState<"scsi" | "sata" | "nvme">("scsi");
  const [newCtrlType, setNewCtrlType] = useState("PVSCSI");
  const [newCtrlSharing, setNewCtrlSharing] = useState<"NONE" | "VIRTUAL" | "PHYSICAL">("NONE");

  const [diskGrowTargets, setDiskGrowTargets] = useState<Record<string, string>>({});
  const [confirmRemoveDiskId, setConfirmRemoveDiskId] = useState<string | null>(null);

  const [firmware, setFirmware] = useState<"bios" | "efi">("bios");
  const [secureBoot, setSecureBoot] = useState(false);
  const [bootDelayMs, setBootDelayMs] = useState("0");
  const [enterSetupMode, setEnterSetupMode] = useState(false);
  const [bootOrder, setBootOrder] = useState<string[]>(["DISK", "CDROM", "ETHERNET"]);
  const [toolsUpgradeAtPowerCycle, setToolsUpgradeAtPowerCycle] = useState(false);
  const [toolsSyncTime, setToolsSyncTime] = useState(false);

  const effectiveToken =
    token ?? (typeof window !== "undefined" ? sessionStorage.getItem("opensphere_token") : null);
  const vmId = String(vm.id ?? "");
  const availableNetworks = networks && networks.length > 0 ? networks : fetchedNetworks;

  const applyHardwareState = (data: UiHardwarePayload) => {
    setHw(data);
    const nextGrow: Record<string, string> = {};
    for (const d of data.disks) {
      nextGrow[d.disk_id] = String(Math.ceil(d.capacity_gb) + 10);
    }
    setDiskGrowTargets(nextGrow);
    setFirmware(data.boot.firmware);
    setSecureBoot(data.boot.secure_boot);
    setBootDelayMs(String(data.boot.delay_ms ?? 0));
    setEnterSetupMode(Boolean(data.boot.enter_setup_mode));
    setBootOrder(
      data.boot.boot_order && data.boot.boot_order.length > 0
        ? [...data.boot.boot_order]
        : ["DISK", "CDROM", "ETHERNET"],
    );
    setToolsUpgradeAtPowerCycle(data.tools.upgrade_policy === "upgradeAtPowerCycle");
    setToolsSyncTime(Boolean(data.tools.sync_time_with_host));
  };

  const loadHardware = async () => {
    if (!effectiveToken || !vmId) return;
    setHwLoading(true);
    try {
      const headers = { Authorization: `Bearer ${effectiveToken}`, Accept: "application/json" };
      const res = await fetch(`/api/v1/vms/${encodeURIComponent(vmId)}/hardware`, { headers });
      if (res.ok) {
        const payload = (await res.json()) as UiHardwarePayload;
        applyHardwareState(payload);
      }
      if (!networks) {
        const invRes = await fetch("/api/v1/inventory", { headers });
        if (invRes.ok) {
          const inv = (await invRes.json()) as { networks?: Array<Record<string, unknown>> };
          if (Array.isArray(inv.networks)) {
            setFetchedNetworks(inv.networks);
          }
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Unable to load VM hardware details";
      setStatusBanner({ kind: "err", text: msg });
    } finally {
      setHwLoading(false);
    }
  };

  useEffect(() => {
    setName(String(vm.name ?? ""));
    setVcpus(String(vm.vcpus ?? ""));
    setMemory(String(vm.memory_mb ?? ""));
    setNotes(String(vm.notes ?? ""));
    setAddDisk("");
    setIso("");
    setConfirmRemoveDiskId(null);
    setStatusBanner(null);
    void loadHardware();
  }, [vm.id, effectiveToken]);

  useEffect(() => {
    if (!newNicNet && availableNetworks.length > 0) {
      const first = availableNetworks[0];
      const candidate = String(first?.external_id || first?.id || "");
      if (candidate) setNewNicNet(candidate);
    }
  }, [availableNetworks, newNicNet]);

  const change: Record<string, unknown> = {};
  if (name.trim() && name.trim() !== String(vm.name)) change.name = name.trim();
  if (vcpus && Number(vcpus) !== Number(vm.vcpus)) change.vcpus = Number(vcpus);
  if (memory && Number(memory) !== Number(vm.memory_mb)) change.memory_mb = Number(memory);
  if (addDisk && Number(addDisk) > 0) change.add_disk_gb = Number(addDisk);
  if (iso.trim()) change.cdrom_iso = iso.trim();
  if (notes !== String(vm.notes ?? "")) change.notes = notes;
  const running = vm.power_state === "poweredOn";

  const submit = async (c: Record<string, unknown>) => {
    setBusy(true);
    try {
      await onSave(c);
      await loadHardware();
      onRefresh?.();
    } finally {
      setBusy(false);
    }
  };

  const callHardwareApi = async (
    path: string,
    method: "POST" | "PATCH" | "DELETE",
    body?: Record<string, unknown>,
    successMsg?: string,
  ) => {
    if (!effectiveToken) return;
    setBusy(true);
    setStatusBanner(null);
    try {
      const res = await fetch(path, {
        method,
        headers: {
          Authorization: `Bearer ${effectiveToken}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: method === "DELETE" ? undefined : JSON.stringify(body ?? {}),
      });
      const data = (await res.json()) as { detail?: string };
      if (!res.ok) {
        const errText = data.detail || `HTTP ${res.status}`;
        setStatusBanner({ kind: "err", text: errText });
        notify?.(`Error: ${errText}`);
        return;
      }
      if (successMsg) {
        setStatusBanner({ kind: "ok", text: successMsg });
        notify?.(successMsg);
      }
      await loadHardware();
      onRefresh?.();
    } catch (err) {
      const errText = err instanceof Error ? err.message : "Hardware request failed";
      setStatusBanner({ kind: "err", text: errText });
      notify?.(`Error: ${errText}`);
    } finally {
      setBusy(false);
    }
  };

  const moveBootDevice = (idx: number, delta: -1 | 1) => {
    const targetIdx = idx + delta;
    if (targetIdx < 0 || targetIdx >= bootOrder.length) return;
    const copy = [...bootOrder];
    const [moved] = copy.splice(idx, 1);
    if (moved) {
      copy.splice(targetIdx, 0, moved);
      setBootOrder(copy);
    }
  };

  const toggleBootDevice = (dev: string) => {
    if (bootOrder.includes(dev)) {
      if (bootOrder.length <= 1) return;
      setBootOrder(bootOrder.filter((d) => d !== dev));
    } else {
      setBootOrder([...bootOrder, dev]);
    }
  };

  const saveVmOptions = () => {
    const delayNum = Math.max(0, Math.min(10_000, Math.round(Number(bootDelayMs) || 0)));
    return callHardwareApi(
      `/api/v1/vms/${encodeURIComponent(vmId)}/options`,
      "PATCH",
      {
        boot: {
          firmware,
          secure_boot: firmware === "efi" ? secureBoot : false,
          delay_ms: delayNum,
          enter_setup_mode: enterSetupMode,
          boot_order: bootOrder,
        },
        tools: {
          upgrade_policy: toolsUpgradeAtPowerCycle ? "upgradeAtPowerCycle" : "manual",
          sync_time_with_host: toolsSyncTime,
        },
      },
      "VM Boot & VMware Tools options saved",
    );
  };

  const field = (label: string, el: React.ReactNode, hint?: string) => (
    <label style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
      <span className="section-label" style={{ padding: 0 }}>{label}</span>
      {el}
      {hint ? <span style={{ color: "var(--fg-muted)", fontSize: 11.5 }}>{hint}</span> : null}
    </label>
  );

  return (
    <div
      className="card"
      data-testid="edit-settings"
      style={{ background: "var(--bg-canvas)", display: "flex", flexDirection: "column", gap: 12 }}
    >
      <div className="between">
        <div className="row">
          <strong>Edit Settings · {String(vm.name)}</strong>
          <div className="nav-tabs">
            <button
              type="button"
              className={`nav-tab ${activeTab === "hardware" ? "active" : ""}`}
              data-testid="edit-tab-hardware"
              onClick={() => setActiveTab("hardware")}
            >
              <Cpu size={13} /> Virtual Hardware
            </button>
            <button
              type="button"
              className={`nav-tab ${activeTab === "options" ? "active" : ""}`}
              data-testid="edit-tab-options"
              onClick={() => setActiveTab("options")}
            >
              <ShieldCheck size={13} /> VM Options
            </button>
            <button
              type="button"
              className={`nav-tab ${activeTab === "devices" ? "active" : ""}`}
              data-testid="edit-tab-devices"
              onClick={() => setActiveTab("devices")}
            >
              <ShieldCheck size={13} /> Devices &amp; Security
            </button>
          </div>
        </div>
        <div className="row">
          {effectiveToken ? (
            <button
              type="button"
              className="btn"
              disabled={busy || hwLoading}
              onClick={() => void loadHardware()}
              title="Refresh hardware from hypervisor"
            >
              <RefreshCw size={13} />
            </button>
          ) : null}
          <button type="button" className="btn" onClick={onClose} aria-label="Close edit settings">
            <X size={13} />
          </button>
        </div>
      </div>

      {statusBanner ? (
        <div className="row">
          <span className={`badge ${statusBanner.kind === "ok" ? "ok" : "err"}`}>{statusBanner.text}</span>
        </div>
      ) : null}

      {activeTab === "hardware" ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12 }}>
            {field("Name", <input className="input" value={name} onChange={(e) => setName(e.target.value)} />)}
            {field(
              "vCPUs",
              <input
                className="input mono"
                type="number"
                min={1}
                max={768}
                value={vcpus}
                onChange={(e) => setVcpus(e.target.value)}
              />,
              running ? "Needs CPU hot add while running" : undefined,
            )}
            {field(
              "Memory (MiB)",
              <input
                className="input mono"
                type="number"
                min={4}
                step={256}
                value={memory}
                onChange={(e) => setMemory(e.target.value)}
              />,
              running ? "Needs memory hot add while running" : undefined,
            )}
            {field(
              "Add disk (GB)",
              <input
                className="input mono"
                type="number"
                min={1}
                placeholder="0"
                value={addDisk}
                onChange={(e) => setAddDisk(e.target.value)}
              />,
              "Thin provisioned",
            )}
            {field(
              "CD/DVD ISO",
              <input
                className="input mono"
                placeholder="[datastore1] isos/ubuntu.iso"
                value={iso}
                onChange={(e) => setIso(e.target.value)}
              />,
              "Checked on the datastore before mounting",
            )}
          </div>
          {field("Notes", <textarea className="input" rows={2} value={notes} onChange={(e) => setNotes(e.target.value)} />)}
          <div className="row">
            <button
              type="button"
              className="btn primary"
              disabled={busy || Object.keys(change).length === 0}
              onClick={() => void submit(change)}
            >
              <Save size={13} /> Save {Object.keys(change).length ? `(${Object.keys(change).length})` : ""}
            </button>
            <button type="button" className="btn" disabled={busy} onClick={() => void submit({ cdrom_iso: null })}>
              <Disc size={13} /> Eject CD/DVD
            </button>
          </div>

          {hw ? (
            <>
              <div
                className="card"
                data-testid="edit-hardware-nics"
                style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}
              >
                <div className="between">
                  <span className="section-label" style={{ padding: 0 }}>
                    <Network size={12} style={{ verticalAlign: "middle", marginRight: 5 }} />
                    Network Adapters ({hw.nics.length})
                  </span>
                </div>
                {hw.nics.length > 0 ? (
                  <table className="table stack">
                    <thead>
                      <tr>
                        <th>Adapter</th>
                        <th>MAC</th>
                        <th>Portgroup</th>
                        <th>Link</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hw.nics.map((nic) => {
                        const netInList = availableNetworks.some(
                          (n) => String(n.external_id || n.id) === nic.network_id,
                        );
                        return (
                          <tr key={nic.nic_id}>
                            <td>
                              <div>{nic.label}</div>
                              <span className="badge neutral">{nic.type}</span>
                            </td>
                            <td data-label="MAC" className="mono">{nic.mac_address || "auto"}</td>
                            <td data-label="Portgroup">
                              <select aria-label={`Network for ${nic.mac_address || nic.type}`}
                                className="select"
                                disabled={busy}
                                value={nic.network_id}
                                onChange={(e) =>
                                  void callHardwareApi(
                                    `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics/${encodeURIComponent(nic.nic_id)}`,
                                    "PATCH",
                                    { network_external_id: e.target.value },
                                    `Switched ${nic.label} portgroup`,
                                  )
                                }
                              >
                                {!netInList && nic.network_id ? (
                                  <option value={nic.network_id}>{nic.network_name || nic.network_id}</option>
                                ) : null}
                                {availableNetworks.map((net) => {
                                  const val = String(net.external_id || net.id);
                                  return (
                                    <option key={String(net.id)} value={val}>
                                      {String(net.name)} ({val})
                                    </option>
                                  );
                                })}
                              </select>
                            </td>
                            <td data-label="Link">
                              <div className="row">
                                <span className={`badge ${nic.connected ? "ok" : "neutral"}`}>
                                  {nic.connected ? "Connected" : "Disconnected"}
                                </span>
                                <label className="row" style={{ fontSize: 12, color: "var(--fg-secondary)" }}>
                                  <input
                                    type="checkbox"
                                    checked={nic.start_connected}
                                    disabled={busy}
                                    onChange={(e) =>
                                      void callHardwareApi(
                                        `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics/${encodeURIComponent(nic.nic_id)}`,
                                        "PATCH",
                                        { start_connected: e.target.checked },
                                        `Updated ${nic.label} start_connected`,
                                      )
                                    }
                                  />
                                  Connect at power on
                                </label>
                              </div>
                            </td>
                            <td>
                              <div className="row">
                                <button
                                  type="button"
                                  className="btn"
                                  disabled={busy}
                                  onClick={() =>
                                    void callHardwareApi(
                                      `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics/${encodeURIComponent(nic.nic_id)}`,
                                      "PATCH",
                                      { connected: !nic.connected },
                                      `${nic.connected ? "Disconnected" : "Connected"} ${nic.label}`,
                                    )
                                  }
                                >
                                  {nic.connected ? <Unplug size={12} /> : <Plug size={12} />}
                                  {nic.connected ? "Disconnect" : "Connect"}
                                </button>
                                <button
                                  type="button"
                                  className="btn danger"
                                  disabled={busy}
                                  onClick={() =>
                                    void callHardwareApi(
                                      `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics/${encodeURIComponent(nic.nic_id)}`,
                                      "DELETE",
                                      undefined,
                                      `Removed ${nic.label}`,
                                    )
                                  }
                                >
                                  <Trash2 size={12} /> Remove
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                ) : (
                  <div style={{ color: "var(--fg-muted)", fontSize: 12.5 }}>No Ethernet adapters attached.</div>
                )}
                <div className="row">
                  {availableNetworks.length > 0 ? (
                    <select
                      className="select"
                      value={newNicNet}
                      onChange={(e) => setNewNicNet(e.target.value)}
                      aria-label="New NIC portgroup"
                    >
                      {availableNetworks.map((net) => {
                        const val = String(net.external_id || net.id);
                        return (
                          <option key={String(net.id)} value={val}>
                            {String(net.name)} ({val})
                          </option>
                        );
                      })}
                    </select>
                  ) : (
                    <input aria-label="Network for the new adapter"
                      className="input mono"
                      placeholder="network-15 or dvportgroup-20"
                      value={newNicNet}
                      onChange={(e) => setNewNicNet(e.target.value)}
                    />
                  )}
                  <select aria-label="Type of the new adapter"
                    className="select"
                    value={newNicType}
                    onChange={(e) => setNewNicType(e.target.value === "E1000E" ? "E1000E" : "VMXNET3")}
                  >
                    <option value="VMXNET3">VMXNET3</option>
                    <option value="E1000E">E1000E</option>
                  </select>
                  <label className="row" style={{ fontSize: 12, color: "var(--fg-secondary)" }}>
                    <input
                      type="checkbox"
                      checked={newNicStartConnected}
                      onChange={(e) => setNewNicStartConnected(e.target.checked)}
                    />
                    Start connected
                  </label>
                  <button
                    type="button"
                    className="btn"
                    disabled={busy || !newNicNet.trim()}
                    onClick={() =>
                      void callHardwareApi(
                        `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics`,
                        "POST",
                        {
                          network_external_id: newNicNet.trim(),
                          type: newNicType,
                          start_connected: newNicStartConnected,
                        },
                        `Added ${newNicType} NIC`,
                      )
                    }
                  >
                    <Plus size={13} /> Add NIC
                  </button>
                </div>
              </div>

              <div
                className="card"
                data-testid="edit-hardware-controllers"
                style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}
              >
                <span className="section-label" style={{ padding: 0 }}>
                  <Server size={12} style={{ verticalAlign: "middle", marginRight: 5 }} />
                  Storage Controllers ({hw.controllers.length})
                </span>
                {hw.controllers.length > 0 ? (
                  <table className="table stack">
                    <thead>
                      <tr>
                        <th>Controller</th>
                        <th>Category</th>
                        <th>Type</th>
                        <th>Bus</th>
                        <th>Sharing</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hw.controllers.map((ctrl) => (
                        <tr key={`${ctrl.category}-${ctrl.controller_id}`}>
                          <td>{ctrl.label}</td>
                          <td data-label="Category" className="mono">{ctrl.category.toUpperCase()}</td>
                          <td data-label="Type">
                            <span className="badge neutral">{ctrl.type}</span>
                          </td>
                          <td data-label="Bus" className="mono">{ctrl.bus_number}</td>
                          <td data-label="Sharing" className="mono">{ctrl.sharing ?? "—"}</td>
                          <td>
                            <button
                              type="button"
                              className="btn danger"
                              disabled={busy}
                              onClick={() =>
                                void callHardwareApi(
                                  `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/controllers/${encodeURIComponent(ctrl.category)}/${encodeURIComponent(ctrl.controller_id)}`,
                                  "DELETE",
                                  undefined,
                                  `Removed ${ctrl.label}`,
                                )
                              }
                            >
                              <Trash2 size={12} /> Remove
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : null}
                <div className="row">
                  <select aria-label="Controller category"
                    className="select"
                    value={newCtrlCategory}
                    onChange={(e) => {
                      const cat =
                        e.target.value === "sata" ? "sata" : e.target.value === "nvme" ? "nvme" : "scsi";
                      setNewCtrlCategory(cat);
                      setNewCtrlType(cat === "scsi" ? "PVSCSI" : cat === "sata" ? "AHCI" : "NVME");
                    }}
                  >
                    <option value="scsi">SCSI</option>
                    <option value="sata">SATA</option>
                    <option value="nvme">NVMe</option>
                  </select>
                  {newCtrlCategory === "scsi" ? (
                    <>
                      <select aria-label="SCSI controller type"
                        className="select"
                        value={newCtrlType}
                        onChange={(e) => setNewCtrlType(e.target.value)}
                      >
                        <option value="PVSCSI">VMware Paravirtual (PVSCSI)</option>
                        <option value="LSILOGIC_SAS">LSI Logic SAS</option>
                        <option value="LSILOGIC">LSI Logic Parallel</option>
                      </select>
                      <select aria-label="SCSI bus sharing"
                        className="select"
                        value={newCtrlSharing}
                        onChange={(e) =>
                          setNewCtrlSharing(
                            e.target.value === "VIRTUAL"
                              ? "VIRTUAL"
                              : e.target.value === "PHYSICAL"
                                ? "PHYSICAL"
                                : "NONE",
                          )
                        }
                      >
                        <option value="NONE">Sharing: None</option>
                        <option value="VIRTUAL">Sharing: Virtual</option>
                        <option value="PHYSICAL">Sharing: Physical</option>
                      </select>
                    </>
                  ) : null}
                  <button
                    type="button"
                    className="btn"
                    disabled={busy}
                    onClick={() =>
                      void callHardwareApi(
                        `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/controllers`,
                        "POST",
                        {
                          category: newCtrlCategory,
                          type: newCtrlType,
                          ...(newCtrlCategory === "scsi" ? { sharing: newCtrlSharing } : {}),
                        },
                        `Added ${newCtrlCategory.toUpperCase()} controller`,
                      )
                    }
                  >
                    <Plus size={13} /> Add Controller
                  </button>
                </div>
              </div>

              <div
                className="card"
                data-testid="edit-hardware-disks"
                style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}
              >
                <span className="section-label" style={{ padding: 0 }}>
                  Existing Virtual Disks ({hw.disks.length})
                </span>
                {hw.disks.length > 0 ? (
                  <table className="table stack">
                    <thead>
                      <tr>
                        <th>Disk</th>
                        <th>Backing VMDK</th>
                        <th>Current Size</th>
                        <th>Grow Capacity (GB)</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hw.disks.map((d) => {
                        const targetVal = diskGrowTargets[d.disk_id] ?? String(d.capacity_gb);
                        const targetNum = Number(targetVal);
                        const canGrow = Number.isFinite(targetNum) && targetNum > d.capacity_gb;
                        return (
                          <tr key={d.disk_id}>
                            <td>
                              <div>{d.label}</div>
                              <span style={{ color: "var(--fg-muted)", fontSize: 11.5 }} className="mono">
                                {d.controller_type ?? "DISK"}
                                {d.bus !== null && d.unit !== null ? ` (${d.bus}:${d.unit})` : ""}
                              </span>
                            </td>
                            <td data-label="Backing VMDK" className="mono" style={{ fontSize: 12 }}>
                              {d.vmdk_file ?? "—"}
                            </td>
                            <td data-label="Current Size" className="mono">{d.capacity_gb} GB</td>
                            <td data-label="Grow Capacity (GB)">
                              <div className="row">
                                <input aria-label="New disk size in GB"
                                  className="input mono"
                                  type="number"
                                  min={Math.ceil(d.capacity_gb) + 1}
                                  style={{ width: 96 }}
                                  value={targetVal}
                                  onChange={(e) =>
                                    setDiskGrowTargets((prev) => ({ ...prev, [d.disk_id]: e.target.value }))
                                  }
                                />
                                <button
                                  type="button"
                                  className="btn"
                                  disabled={busy || !canGrow}
                                  onClick={() =>
                                    void callHardwareApi(
                                      `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/disks/${encodeURIComponent(d.disk_id)}`,
                                      "PATCH",
                                      { capacity_gb: targetNum },
                                      `Grew ${d.label} to ${targetNum} GB`,
                                    )
                                  }
                                >
                                  Grow Disk
                                </button>
                              </div>
                            </td>
                            <td>
                              {confirmRemoveDiskId === d.disk_id ? (
                                <div className="row">
                                  <button
                                    type="button"
                                    className="btn danger"
                                    disabled={busy}
                                    onClick={() => {
                                      setConfirmRemoveDiskId(null);
                                      void callHardwareApi(
                                        `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/disks/${encodeURIComponent(d.disk_id)}`,
                                        "DELETE",
                                        undefined,
                                        `Removed ${d.label}`,
                                      );
                                    }}
                                  >
                                    Confirm Remove
                                  </button>
                                  <button
                                    type="button"
                                    className="btn"
                                    disabled={busy}
                                    onClick={() => setConfirmRemoveDiskId(null)}
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  className="btn danger"
                                  disabled={busy}
                                  onClick={() => setConfirmRemoveDiskId(d.disk_id)}
                                >
                                  <Trash2 size={12} /> Remove
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                ) : (
                  <div style={{ color: "var(--fg-muted)", fontSize: 12.5 }}>No virtual disks attached.</div>
                )}
              </div>
            </>
          ) : null}
        </div>
      ) : activeTab === "options" ? (
        <div
          data-testid="edit-vm-options-pane"
          style={{ display: "flex", flexDirection: "column", gap: 14 }}
        >
          <div
            className="card"
            style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 12 }}
          >
            <span className="section-label" style={{ padding: 0 }}>
              Boot Options
            </span>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12 }}>
              {field(
                "Firmware",
                <select
                  className="select"
                  value={firmware}
                  onChange={(e) => {
                    const nextFw = e.target.value === "efi" ? "efi" : "bios";
                    setFirmware(nextFw);
                    if (nextFw === "bios") setSecureBoot(false);
                  }}
                >
                  <option value="bios">BIOS</option>
                  <option value="efi">UEFI (EFI)</option>
                </select>,
              )}
              {field(
                "Boot Delay (ms)",
                <input
                  className="input mono"
                  type="number"
                  min={0}
                  max={10000}
                  step={500}
                  value={bootDelayMs}
                  onChange={(e) => setBootDelayMs(e.target.value)}
                />,
                "0 – 10,000 ms before firmware boot",
              )}
            </div>
            <div className="row" style={{ gap: 18 }}>
              <label className="row" style={{ cursor: firmware === "efi" ? "pointer" : "not-allowed" }}>
                <input
                  type="checkbox"
                  checked={firmware === "efi" && secureBoot}
                  disabled={firmware !== "efi"}
                  onChange={(e) => setSecureBoot(e.target.checked)}
                />
                <span>EFI Secure Boot</span>
              </label>
              <label className="row" style={{ cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={enterSetupMode}
                  onChange={(e) => setEnterSetupMode(e.target.checked)}
                />
                <span>Force BIOS/EFI Setup on next boot</span>
              </label>
            </div>

            <div>
              <span className="section-label" style={{ padding: 0 }}>
                Boot Device Order
              </span>
              <div className="row" style={{ marginTop: 6 }}>
                {bootOrder.map((dev, idx) => (
                  <div
                    key={dev}
                    className="card row"
                    style={{ padding: "6px 10px", background: "var(--bg-elevated)", gap: 6 }}
                  >
                    <span className="mono" style={{ fontSize: 12 }}>
                      {idx + 1}. {dev}
                    </span>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: "2px 6px" }}
                      disabled={idx === 0}
                      onClick={() => moveBootDevice(idx, -1)}
                      title="Move earlier"
                    >
                      <ChevronRight size={11} style={{ transform: "rotate(-90deg)" }} />
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: "2px 6px" }}
                      disabled={idx === bootOrder.length - 1}
                      onClick={() => moveBootDevice(idx, 1)}
                      title="Move later"
                    >
                      <ChevronDown size={11} />
                    </button>
                  </div>
                ))}
              </div>
              <div className="row" style={{ marginTop: 8 }}>
                {BOOT_DEVICE_CATALOG.map((dev) => {
                  const active = bootOrder.includes(dev);
                  return (
                    <button
                      key={dev}
                      type="button"
                      className={`btn ${active ? "primary" : ""}`}
                      onClick={() => toggleBootDevice(dev)}
                    >
                      {active ? `✓ ${dev}` : `+ ${dev}`}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div
            className="card"
            style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}
          >
            <div className="between">
              <span className="section-label" style={{ padding: 0 }}>
                VMware Tools
              </span>
              {hw?.tools ? (
                <span className={`badge ${hw.tools.tools_status === "toolsOk" ? "ok" : "warn"}`}>
                  {hw.tools.tools_status}
                  {hw.tools.tools_version ? ` · v${hw.tools.tools_version}` : ""}
                </span>
              ) : null}
            </div>
            <div className="row" style={{ gap: 18 }}>
              <label className="row" style={{ cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={toolsUpgradeAtPowerCycle}
                  onChange={(e) => setToolsUpgradeAtPowerCycle(e.target.checked)}
                />
                <span>Check and upgrade VMware Tools before each power on</span>
              </label>
              <label className="row" style={{ cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={toolsSyncTime}
                  onChange={(e) => setToolsSyncTime(e.target.checked)}
                />
                <span>Synchronize guest time with host</span>
              </label>
            </div>
          </div>

          <div className="row">
            <button
              type="button"
              className="btn primary"
              disabled={busy || !effectiveToken}
              onClick={() => void saveVmOptions()}
            >
              <Save size={13} /> Save VM Options
            </button>
          </div>
        </div>
      ) : (
        <DevicesSecurityPanel vmId={vmId} hostId={String(vm.host_id ?? "")} token={effectiveToken} onRefresh={onRefresh} onClose={onClose} notify={notify} />
      )}
    </div>
  );
}

type DeviceKind = "vtpm" | "watchdog" | "usb_xhci" | "usb_controller" | "usb_device" | "serial" | "pci" | "vgpu";
type Device = { kind: string; key: string | number; [key: string]: unknown };
interface DeviceInventory {
  devices: Device[];
  extra_config: Record<string, string>;
  encrypted: boolean;
  storage_policy: unknown;
}

const DEVICE_KINDS: Array<{ value: DeviceKind; label: string }> = [
  { value: "vtpm", label: "vTPM" },
  { value: "watchdog", label: "Watchdog" },
  { value: "usb_xhci", label: "USB xHCI controller" },
  { value: "usb_device", label: "USB device" },
  { value: "serial", label: "Serial port" },
  { value: "pci", label: "PCI passthrough" },
  { value: "vgpu", label: "vGPU" },
];

async function deviceRequest(token: string, path: string, method = "GET", body?: Record<string, unknown>): Promise<unknown> {
  const response = await fetch(path, {
    method,
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const text = await response.text();
  let data: unknown;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!response.ok) {
    const detail = data && typeof data === "object" && "detail" in data ? data.detail : data;
    throw new Error(typeof detail === "string" && detail ? detail : `HTTP ${response.status}`);
  }
  return data;
}

function listFromResponse(value: unknown, key: string): Array<Record<string, unknown>> {
  const list = Array.isArray(value) ? value : value && typeof value === "object" && key in value ? Reflect.get(value, key) : null;
  return Array.isArray(list) ? list.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object") : [];
}

function storagePolicyLabel(value: unknown): string {
  if (typeof value === "string") return value.trim() || "Default datastore policy";
  if (value && typeof value === "object") {
    for (const key of ["name", "policy", "id", "policy_id"]) {
      const field: unknown = Reflect.get(value, key);
      if (typeof field === "string" && field.trim()) return field;
    }
  }
  return "Default datastore policy";
}

function DevicesSecurityPanel({ vmId, hostId, token, onRefresh, onClose, notify }: {
  vmId: string;
  hostId: string;
  token: string | null;
  onRefresh?: () => void;
  onClose: () => void;
  notify?: (message: string) => void;
}) {
  const [inventory, setInventory] = useState<DeviceInventory | null>(null);
  const [pciDevices, setPciDevices] = useState<Array<Record<string, unknown>>>([]);
  const [policies, setPolicies] = useState<Array<Record<string, unknown>>>([]);
  const [kind, setKind] = useState<DeviceKind>("vtpm");
  const [bdf, setBdf] = useState("");
  const [profile, setProfile] = useState("");
  const [policyId, setPolicyId] = useState("");
  const [extraConfig, setExtraConfig] = useState("{}");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<{ error: boolean; text: string } | null>(null);
  const [confirmUnregister, setConfirmUnregister] = useState(false);
  const base = `/api/v1/vms/${encodeURIComponent(vmId)}`;

  const load = async () => {
    if (!token || !vmId) return;
    setLoading(true);
    try {
      const data = await deviceRequest(token, `${base}/devices`) as DeviceInventory;
      setInventory(data);
      setExtraConfig(JSON.stringify(data.extra_config ?? {}, null, 2));
    } catch (err) {
      setInventory(null);
      setMessage({ error: true, text: err instanceof Error ? err.message : "Unable to load devices" });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setInventory(null);
    setMessage(null);
    setConfirmUnregister(false);
    void load();
    if (!token || !hostId) {
      setPciDevices([]);
      setPolicies([]);
      return;
    }
    const hostBase = `/api/v1/hosts/${encodeURIComponent(hostId)}`;
    void Promise.allSettled([
      deviceRequest(token, `${hostBase}/pci-devices`),
      deviceRequest(token, `${hostBase}/storage-policies`),
    ]).then(([pci, storage]) => {
      setPciDevices(pci.status === "fulfilled" ? listFromResponse(pci.value, "devices") : []);
      setPolicies(storage.status === "fulfilled" ? listFromResponse(storage.value, "policies") : []);
      const failures = [pci, storage].filter((result) => result.status === "rejected");
      if (failures.length) setMessage({ error: true, text: "Could not load host PCI devices or storage policies. You can enter IDs manually." });
    });
  }, [vmId, hostId, token]);

  const mutate = async (path: string, method: string, body: Record<string, unknown> | undefined, success: string, unregister = false) => {
    if (!token) return;
    setBusy(true);
    setMessage(null);
    try {
      await deviceRequest(token, path, method, body);
      setMessage({ error: false, text: success });
      notify?.(success);
      if (unregister) {
        onRefresh?.();
        onClose();
      } else {
        await load();
        onRefresh?.();
      }
    } catch (err) {
      const text = err instanceof Error ? err.message : "Request failed";
      setMessage({ error: true, text });
      notify?.(`Error: ${text}`);
    } finally {
      setBusy(false);
    }
  };

  const saveExtraConfig = () => {
    try {
      const parsed: unknown = JSON.parse(extraConfig);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || Object.values(parsed).some((value) => typeof value !== "string")) {
        throw new Error("Extra configuration must be a JSON object with string values.");
      }
      const changes = Object.fromEntries(Object.entries(parsed).filter(([, value]) => value !== "[REDACTED]"));
      void mutate(`${base}/security-config`, "PATCH", { extra_config: changes }, "Extra configuration saved");
    } catch (err) {
      setMessage({ error: true, text: err instanceof Error ? err.message : "Invalid JSON" });
    }
  };

  return (
    <div data-testid="edit-devices-security-pane" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {message && <div role="status" className={`badge ${message.error ? "err" : "ok"}`}>{message.text}</div>}
      {!token ? <div>Sign in to manage devices and security.</div> : null}
      {loading ? <div>Loading devices…</div> : null}
      {inventory ? <>
        <div className="card" style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="between"><span className="section-label">Devices</span><span className={`badge ${inventory.encrypted ? "ok" : "neutral"}`}>{inventory.encrypted ? "Encrypted" : "Not encrypted"}</span></div>
          {inventory.devices.length ? inventory.devices.map((device) => (
            <div className="between" key={`${device.kind}-${device.key}`}>
              <span>{device.kind === "usb_controller" ? "USB controller" : DEVICE_KINDS.find((item) => item.value === device.kind)?.label ?? device.kind} <span className="mono" style={{ color: "var(--fg-muted)" }}>({String(device.key)})</span>{device.label ? ` · ${String(device.label)}` : ""}</span>
              <button type="button" className="btn danger" disabled={busy} aria-label={`Remove ${device.kind} ${device.key}`} onClick={() => void mutate(`${base}/devices/${encodeURIComponent(device.kind)}/${encodeURIComponent(String(device.key))}`, "DELETE", undefined, "Device removed")}><Trash2 size={12} /> Remove</button>
            </div>
          )) : <div style={{ color: "var(--fg-muted)" }}>No supported devices attached.</div>}
          <div className="row" style={{ flexWrap: "wrap" }}>
            <label>Device <select className="select" value={kind} onChange={(event) => setKind(event.target.value as DeviceKind)}>{DEVICE_KINDS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select></label>
            {kind === "pci" && <label>PCI address <input className="input mono" list="device-pci-addresses" value={bdf} onChange={(event) => setBdf(event.target.value)} placeholder="0000:00:00.0" /></label>}
            {kind === "usb_device" && <label>Host USB device name <input className="input mono" value={bdf} onChange={(event) => setBdf(event.target.value)} /></label>}
            <datalist id="device-pci-addresses">{pciDevices.map((device, index) => <option key={index} value={String(device.id ?? "")}>{`${String(device.vendor_name ?? "")} ${String(device.device_name ?? "")}`}</option>)}</datalist>
            {kind === "vgpu" && <label>vGPU profile <input className="input" value={profile} onChange={(event) => setProfile(event.target.value)} /></label>}
            <button type="button" className="btn" disabled={busy || ((kind === "pci" || kind === "usb_device") && !bdf.trim()) || (kind === "vgpu" && !profile.trim())} onClick={() => void mutate(`${base}/devices`, "POST", { action: "add", kind, ...((kind === "pci" || kind === "usb_device") ? { bdf: bdf.trim() } : {}), ...(kind === "vgpu" ? { profile: profile.trim() } : {}) }, "Device added")}><Plus size={13} /> Add device</button>
          </div>
        </div>
        <div className="card" style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}>
          <span className="section-label">Storage policy</span>
          <div>Current: <span className="mono">{storagePolicyLabel(inventory.storage_policy)}</span></div>
          <div className="row" style={{ flexWrap: "wrap" }}>
            <label>Policy ID <input className="input mono" list="device-storage-policies" value={policyId} onChange={(event) => setPolicyId(event.target.value)} /></label>
            <datalist id="device-storage-policies">{policies.map((policy, index) => <option key={index} value={String(policy.policy ?? policy.id ?? policy.policy_id ?? "")}>{String(policy.name ?? "")}</option>)}</datalist>
            <button type="button" className="btn" disabled={busy || !policyId.trim()} onClick={() => void mutate(`${base}/security-config`, "PATCH", { storage_policy_id: policyId.trim() }, "Storage policy updated")}>Apply policy</button>
          </div>
        </div>
        <div className="card" style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}>
          <label className="section-label" htmlFor="device-extra-config">Extra configuration (JSON string values)</label>
          <textarea id="device-extra-config" className="input mono" rows={6} value={extraConfig} onChange={(event) => setExtraConfig(event.target.value)} spellCheck={false} />
          <div><button type="button" className="btn" disabled={busy} onClick={saveExtraConfig}><Save size={13} /> Save extra configuration</button></div>
        </div>
        <div className="card" style={{ background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 10 }}>
          <span className="section-label">Unregister VM</span>
          <span>Remove this VM from inventory while keeping its disks and files on the datastore.</span>
          <div className="row">{confirmUnregister ? <>
            <button type="button" className="btn danger" disabled={busy} onClick={() => void mutate(`${base}/unregister`, "POST", {}, "VM unregistered; disks retained", true)}>Confirm unregister</button>
            <button type="button" className="btn" disabled={busy} onClick={() => setConfirmUnregister(false)}>Cancel</button>
          </> : <button type="button" className="btn danger" disabled={busy} onClick={() => setConfirmUnregister(true)}>Unregister VM</button>}</div>
        </div>
      </> : null}
      {token && !loading && !inventory ? <button type="button" className="btn" onClick={() => void load()}>Retry loading devices</button> : null}
    </div>
  );
}

export interface RegisterVmxModalProps {
  open: boolean;
  onClose: () => void;
  token: string;
  hosts: Array<Record<string, unknown>>;
  onRegistered: () => void;
  notify?: (message: string) => void;
}

export function RegisterVmxModal({ open, onClose, token, hosts, onRegistered, notify }: RegisterVmxModalProps) {
  const [hostId, setHostId] = useState("");
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [asTemplate, setAsTemplate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (open) {
      setHostId(String(hosts[0]?.id ?? ""));
      setPath("");
      setName("");
      setAsTemplate(false);
      setError("");
    }
  }, [open]);

  if (!open) return null;
  const register = async () => {
    if (!hostId || !path.trim()) {
      setError("Select a host and enter the datastore VMX path.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await deviceRequest(token, `/api/v1/hosts/${encodeURIComponent(hostId)}/register-vmx`, "POST", {
        vmx_datastore_path: path.trim(),
        ...(name.trim() ? { name: name.trim() } : {}),
        as_template: asTemplate,
      });
      notify?.("VM registered");
      onRegistered();
      onClose();
    } catch (err) {
      const text = err instanceof Error ? err.message : "Unable to register VM";
      setError(text);
      notify?.(`Error: ${text}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ position: "fixed", inset: 0, zIndex: 60, background: "color-mix(in oklch, var(--bg-canvas) 78%, transparent)", display: "flex", alignItems: "center", justifyContent: "center", padding: 16 }}>
      <div className="card" role="dialog" aria-modal="true" aria-labelledby="register-vmx-title" style={{ width: "100%", maxWidth: 640, maxHeight: "90vh", overflowY: "auto", background: "var(--bg-surface)", display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between"><strong id="register-vmx-title">Register VM from datastore</strong><button type="button" className="btn" onClick={onClose} disabled={busy} aria-label="Close"><X size={13} /></button></div>
        {error ? <div role="alert" className="badge err">{error}</div> : null}
        <label>Host <select className="select" value={hostId} onChange={(event) => setHostId(event.target.value)}><option value="">Select host</option>{hosts.map((host) => <option key={String(host.id)} value={String(host.id)}>{String(host.name ?? host.id)}</option>)}</select></label>
        <label>VMX datastore path <input className="input mono" value={path} onChange={(event) => setPath(event.target.value)} placeholder="[datastore] folder/vm.vmx" /></label>
        <label>Name (optional) <input className="input" value={name} onChange={(event) => setName(event.target.value)} /></label>
        <label className="row"><input type="checkbox" checked={asTemplate} onChange={(event) => setAsTemplate(event.target.checked)} /> Register as template</label>
        <div className="row"><button type="button" className="btn primary" disabled={busy} onClick={() => void register()}>{busy ? "Registering…" : "Register VM"}</button><button type="button" className="btn" disabled={busy} onClick={onClose}>Cancel</button></div>
      </div>
    </div>
  );
}
