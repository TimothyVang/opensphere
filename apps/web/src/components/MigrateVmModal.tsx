import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRightLeft,
  CheckCircle2,
  HardDrive,
  Layers,
  RefreshCw,
  Server,
  X,
} from "lucide-react";

export interface MigrateVmModalProps {
  open: boolean;
  onClose: () => void;
  vm: Record<string, unknown>;
  hosts: Array<Record<string, unknown>>;
  datastores: Array<Record<string, unknown>>;
  token: string;
  onMigrated: () => void;
  notify: (msg: string) => void;
}

type MigrationMode = "compute" | "storage" | "both" | "cross_vcenter";
type ComputeScope = "vcenter_esxi" | "opensphere_host";

interface RelocateEsxiHostOption {
  host: string;
  name: string;
  connection_state: string;
  power_state: string;
  local_host_id: string | null;
}

interface RelocateDatastoreOption {
  key: string;
  localId: string | null;
  datastoreRef: string | null;
  name: string;
  type: string;
  freeGb: number;
  capacityGb: number;
}

interface RelocatePoolOption {
  resource_pool: string;
  name: string;
}

interface RelocateTargetsPayload {
  vcenter?: boolean;
  single_esxi_host?: boolean;
  esxi_hosts?: RelocateEsxiHostOption[];
  datastores?: Array<{
    datastore?: string;
    name?: string;
    type?: string;
    free_gb?: number;
    capacity_gb?: number;
    local_datastore_id?: string | null;
  }>;
  resource_pools?: RelocatePoolOption[];
}

interface ApiErrorPayload {
  detail?: string;
  title?: string;
}

export function MigrateVmModal({
  open,
  onClose,
  vm,
  hosts,
  datastores,
  token,
  onMigrated,
  notify,
}: MigrateVmModalProps) {
  const vmId = String(vm.id ?? "");
  const vmName = String(vm.name ?? vmId);
  const vmHostId = String(vm.host_id ?? "");
  const vmDatastoreId = String(vm.datastore_id ?? "");
  const vmDiskGb = Number(vm.disk_gb ?? 0);
  const vmPowerState = String(vm.power_state ?? "poweredOff");

  const currentHost = useMemo(
    () => hosts.find((h) => String(h.id) === vmHostId) ?? null,
    [hosts, vmHostId],
  );
  const isEsxiBridge = String(currentHost?.driver ?? "") === "esxi-bridge";

  const [mode, setMode] = useState<MigrationMode>("compute");
  const [computeScope, setComputeScope] = useState<ComputeScope>(
    isEsxiBridge ? "vcenter_esxi" : "opensphere_host",
  );
  const [selectedHostId, setSelectedHostId] = useState("");
  const [selectedEsxiRef, setSelectedEsxiRef] = useState("");
  const [selectedPoolRef, setSelectedPoolRef] = useState("");
  const [selectedDatastoreKey, setSelectedDatastoreKey] = useState("");
  const [crossDatastoreRef, setCrossDatastoreRef] = useState("");
  const [crossHostRef, setCrossHostRef] = useState("");
  const [crossPoolRef, setCrossPoolRef] = useState("");
  const [crossFolderRef, setCrossFolderRef] = useState("");
  const [crossUsername, setCrossUsername] = useState("");
  const [crossPassword, setCrossPassword] = useState("");

  const [loadingTargets, setLoadingTargets] = useState(false);
  const [esxiHosts, setEsxiHosts] = useState<RelocateEsxiHostOption[]>([]);
  const [remoteDatastores, setRemoteDatastores] = useState<RelocateDatastoreOption[]>([]);
  const [resourcePools, setResourcePools] = useState<RelocatePoolOption[]>([]);
  const [singleEsxiCluster, setSingleEsxiCluster] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const candidateOpenSphereHosts = useMemo(
    () =>
      hosts.filter(
        (h) =>
          String(h.id) !== vmHostId &&
          String(h.status ?? "connected") === "connected" &&
          Number(h.maintenance_mode ?? 0) === 0,
      ),
    [hosts, vmHostId],
  );
  const crossVcenterHosts = candidateOpenSphereHosts.filter((host) => host.driver === "esxi-bridge");

  const mergedDatastores = useMemo<RelocateDatastoreOption[]>(() => {
    if (isEsxiBridge && remoteDatastores.length > 0) {
      return remoteDatastores;
    }
    return datastores
      .filter((d) => Number(d.accessible ?? 1) !== 0)
      .map((d) => {
        const id = String(d.id ?? "");
        const ext = typeof d.external_id === "string" && d.external_id ? d.external_id : null;
        return {
          key: id || ext || String(d.name ?? ""),
          localId: id || null,
          datastoreRef: ext,
          name: String(d.name ?? id),
          type: String(d.ds_type ?? "VMFS"),
          freeGb: Number(d.free_gb ?? 0),
          capacityGb: Number(d.capacity_gb ?? 0),
        };
      });
  }, [datastores, isEsxiBridge, remoteDatastores]);

  const selectableDatastores = useMemo(
    () => mergedDatastores.filter((d) => d.localId !== vmDatastoreId),
    [mergedDatastores, vmDatastoreId],
  );

  const selectedDatastore = useMemo(
    () =>
      selectableDatastores.find((d) => d.key === selectedDatastoreKey) ??
      selectableDatastores[0] ??
      null,
    [selectableDatastores, selectedDatastoreKey],
  );

  const fetchRelocateTargets = async (hostId: string) => {
    if (!token || !hostId) return;
    setLoadingTargets(true);
    try {
      const res = await fetch(`/api/v1/hosts/${encodeURIComponent(hostId)}/relocate-targets`, {
        headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      });
      if (!res.ok) {
        return;
      }
      const data = (await res.json()) as RelocateTargetsPayload;
      const fetchedHosts = Array.isArray(data.esxi_hosts) ? data.esxi_hosts : [];
      const fetchedPools = Array.isArray(data.resource_pools) ? data.resource_pools : [];
      const fetchedDs: RelocateDatastoreOption[] = Array.isArray(data.datastores)
        ? data.datastores.map((d) => {
            const ref = typeof d.datastore === "string" && d.datastore ? d.datastore : null;
            const localId =
              typeof d.local_datastore_id === "string" && d.local_datastore_id
                ? d.local_datastore_id
                : null;
            return {
              key: localId ?? ref ?? String(d.name ?? ""),
              localId,
              datastoreRef: ref,
              name: String(d.name ?? ref ?? ""),
              type: String(d.type ?? "VMFS"),
              freeGb: Number(d.free_gb ?? 0),
              capacityGb: Number(d.capacity_gb ?? 0),
            };
          })
        : [];

      setEsxiHosts(fetchedHosts);
      setResourcePools(fetchedPools);
      setRemoteDatastores(fetchedDs);
      setSingleEsxiCluster(Boolean(data.single_esxi_host) || fetchedHosts.length <= 1);
      if (fetchedHosts.length > 0) {
        setSelectedEsxiRef((prev) =>
          prev && fetchedHosts.some((h) => h.host === prev) ? prev : fetchedHosts[0].host,
        );
      }
    } finally {
      setLoadingTargets(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setComputeScope(isEsxiBridge ? "vcenter_esxi" : "opensphere_host");
    setSelectedPoolRef("");
    const firstHost = candidateOpenSphereHosts[0];
    setSelectedHostId(firstHost ? String(firstHost.id) : "");
    if (isEsxiBridge && vmHostId) {
      void fetchRelocateTargets(vmHostId);
    } else {
      setEsxiHosts([]);
      setRemoteDatastores([]);
      setResourcePools([]);
      setSingleEsxiCluster(false);
    }
  }, [open, vmId, vmHostId, isEsxiBridge]);

  useEffect(() => {
    if (!open) return;
    if (selectableDatastores.length > 0 && !selectableDatastores.some((d) => d.key === selectedDatastoreKey)) {
      setSelectedDatastoreKey(selectableDatastores[0].key);
    }
  }, [open, selectableDatastores, selectedDatastoreKey]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !submitting) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, submitting, onClose]);

  if (!open) {
    return null;
  }

  const insufficientSpace =
    (mode === "storage" || mode === "both") &&
    selectedDatastore !== null &&
    selectedDatastore.capacityGb > 0 &&
    selectedDatastore.freeGb < vmDiskGb;

  const missingComputeTarget =
    (mode === "compute" || mode === "both") &&
    (computeScope === "vcenter_esxi" ? !selectedEsxiRef : !selectedHostId);

  const missingStorageTarget = (mode === "storage" || mode === "both") && !selectedDatastore;

  const disableSubmit =
    submitting ||
    loadingTargets ||
    insufficientSpace ||
    missingComputeTarget ||
    missingStorageTarget ||
    (mode === "cross_vcenter" && (!selectedHostId || !crossVcenterHosts.some((h) => String(h.id) === selectedHostId) || !crossDatastoreRef.trim())) ||
    (mode === "compute" &&
      computeScope === "vcenter_esxi" &&
      singleEsxiCluster &&
      !selectedPoolRef);

  const handleSubmit = async () => {
    setSubmitting(true);
    setErrorMsg(null);
    try {
      let endpoint = "";
      let payload: Record<string, unknown> = {};
      let summaryLabel = "";

      if (mode === "cross_vcenter") {
        endpoint = `/api/v1/vms/${encodeURIComponent(vmId)}/cross-vcenter-relocate`;
        payload = { target_host_id: selectedHostId, target_datastore_ref: crossDatastoreRef.trim(), ...(crossHostRef.trim() ? { target_esxi_host_ref: crossHostRef.trim() } : {}), ...(crossPoolRef.trim() ? { target_pool_ref: crossPoolRef.trim() } : {}), ...(crossFolderRef.trim() ? { target_folder_ref: crossFolderRef.trim() } : {}), ...(crossUsername.trim() ? { target_username: crossUsername.trim() } : {}), ...(crossPassword ? { target_password: crossPassword } : {}) };
        summaryLabel = `Cross-vCenter vMotion ${vmName}`;
      } else if (mode === "storage" && selectedDatastore) {
        endpoint = `/api/v1/vms/${encodeURIComponent(vmId)}/storage-migrate`;
        payload = {
          datastore_id: selectedDatastore.localId ?? selectedDatastore.datastoreRef ?? selectedDatastore.name,
          ...(selectedDatastore.datastoreRef
            ? { target_datastore_external_id: selectedDatastore.datastoreRef }
            : {}),
        };
        summaryLabel = `Storage vMotion ${vmName} -> ${selectedDatastore.name}`;
      } else if (mode === "compute") {
        if (computeScope === "vcenter_esxi") {
          endpoint = `/api/v1/vms/${encodeURIComponent(vmId)}/relocate`;
          payload = {
            target_esxi_host_ref: selectedEsxiRef,
            ...(selectedPoolRef ? { target_pool_ref: selectedPoolRef } : {}),
          };
          const hostObj = esxiHosts.find((h) => h.host === selectedEsxiRef);
          summaryLabel = `vMotion ${vmName} -> ${hostObj?.name ?? selectedEsxiRef}`;
        } else {
          endpoint = `/api/v1/vms/${encodeURIComponent(vmId)}/migrate`;
          payload = { host_id: selectedHostId };
          const hostObj = candidateOpenSphereHosts.find((h) => String(h.id) === selectedHostId);
          summaryLabel = `vMotion ${vmName} -> ${String(hostObj?.name ?? selectedHostId)}`;
        }
      } else if (mode === "both" && selectedDatastore) {
        const dsId = selectedDatastore.localId ?? selectedDatastore.datastoreRef ?? selectedDatastore.name;
        if (computeScope === "vcenter_esxi") {
          endpoint = `/api/v1/vms/${encodeURIComponent(vmId)}/relocate`;
          payload = {
            target_esxi_host_ref: selectedEsxiRef,
            datastore_id: dsId,
            ...(selectedDatastore.datastoreRef
              ? { target_datastore_external_id: selectedDatastore.datastoreRef }
              : {}),
            ...(selectedPoolRef ? { target_pool_ref: selectedPoolRef } : {}),
          };
          const hostObj = esxiHosts.find((h) => h.host === selectedEsxiRef);
          summaryLabel = `XvMotion ${vmName} -> ${hostObj?.name ?? selectedEsxiRef} / ${selectedDatastore.name}`;
        } else {
          endpoint = `/api/v1/vms/${encodeURIComponent(vmId)}/migrate`;
          payload = {
            host_id: selectedHostId,
            datastore_id: dsId,
            ...(selectedDatastore.datastoreRef
              ? { target_datastore_external_id: selectedDatastore.datastoreRef }
              : {}),
            ...(selectedPoolRef ? { target_pool_ref: selectedPoolRef } : {}),
          };
          const hostObj = candidateOpenSphereHosts.find((h) => String(h.id) === selectedHostId);
          summaryLabel = `XvMotion ${vmName} -> ${String(hostObj?.name ?? selectedHostId)} / ${selectedDatastore.name}`;
        }
      }

      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Idempotency-Key": crypto.randomUUID(),
        },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errBody = (await res.json().catch(() => ({}))) as ApiErrorPayload;
        setErrorMsg(errBody.detail ?? errBody.title ?? `Migration failed with HTTP ${res.status}`);
        return;
      }

      onMigrated();
      notify(summaryLabel);
      onClose();
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setCrossPassword("");
      setSubmitting(false);
    }
  };

  const currentDsName = String(
    datastores.find((d) => String(d.id) === vmDatastoreId)?.name ?? vmDatastoreId,
  );

  const modeOption = (
    id: MigrationMode,
    title: string,
    subtitle: string,
    icon: React.ReactNode,
  ) => {
    const active = mode === id;
    return (
      <button
        type="button"
        onClick={() => {
          setMode(id);
          setErrorMsg(null);
        }}
        data-testid={`migrate-mode-${id}`}
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: 10,
          textAlign: "left",
          padding: "10px 12px",
          borderRadius: "var(--radius-md)",
          border: `1px solid ${active ? "var(--accent-solid)" : "var(--border-subtle)"}`,
          background: active ? "var(--accent-tint)" : "var(--bg-elevated)",
          color: "var(--fg-primary)",
          cursor: "pointer",
          width: "100%",
        }}
      >
        <span style={{ marginTop: 2, color: active ? "var(--accent-solid)" : "var(--fg-muted)" }}>
          {icon}
        </span>
        <span style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          <strong style={{ fontSize: 13 }}>{title}</strong>
          <span style={{ fontSize: 11.5, color: "var(--fg-secondary)" }}>{subtitle}</span>
        </span>
      </button>
    );
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Migrate ${vmName}`}
      data-testid="migrate-vm-modal"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) onClose();
      }}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 60,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 16,
        background: "color-mix(in oklch, var(--bg-canvas) 78%, transparent)",
      }}
    >
      <div
        className="card"
        style={{
          width: "100%",
          maxWidth: 640,
          maxHeight: "90vh",
          overflowY: "auto",
          background: "var(--bg-surface)",
          border: "1px solid var(--border-strong)",
          display: "flex",
          flexDirection: "column",
          gap: 14,
        }}
      >
        <div className="between">
          <div className="row">
            <ArrowRightLeft size={16} style={{ color: "var(--accent-solid)" }} />
            <strong>Migrate Virtual Machine · {vmName}</strong>
            <span className={`badge ${vmPowerState === "poweredOn" ? "ok" : "neutral"}`}>
              {vmPowerState === "poweredOn" ? "Live vMotion" : "Cold Relocate"}
            </span>
          </div>
          <button
            type="button"
            className="btn"
            onClick={onClose}
            disabled={submitting}
            aria-label="Close migrate dialog"
          >
            <X size={14} />
          </button>
        </div>

        <div
          style={{
            padding: "8px 12px",
            borderRadius: "var(--radius-sm)",
            background: "var(--bg-canvas)",
            border: "1px solid var(--border-subtle)",
            fontSize: 12,
            color: "var(--fg-secondary)",
          }}
          className="between"
        >
          <span>
            Host: <strong className="mono" style={{ color: "var(--fg-primary)" }}>{String(currentHost?.name ?? vmHostId)}</strong>
          </span>
          <span>
            Datastore: <strong className="mono" style={{ color: "var(--fg-primary)" }}>{currentDsName}</strong>
          </span>
          <span>
            Disk: <strong className="mono" style={{ color: "var(--fg-primary)" }}>{vmDiskGb} GB</strong>
          </span>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <span className="section-label" style={{ padding: 0 }}>1. Select Migration Type</span>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {modeOption(
              "compute",
              "Change compute resource only (vMotion)",
              "Migrate the VM to another ESXi host in the vCenter cluster or another OpenSphere host.",
              <Server size={15} />,
            )}
            {modeOption(
              "storage",
              "Change storage only (Storage vMotion)",
              "Migrate virtual disks and configuration to a different datastore online — works even on single-host vCenter.",
              <HardDrive size={15} />,
            )}
            {modeOption(
              "both",
              "Change both compute resource and storage (XvMotion)",
              "Relocate compute execution and virtual disks together in a single atomic operation.",
              <Layers size={15} />,
            )}
            {isEsxiBridge && crossVcenterHosts.length > 0 && modeOption("cross_vcenter", "Cross-vCenter vMotion", "Relocate to another enrolled vCenter.", <ArrowRightLeft size={15} />)}
          </div>
        </div>
        {mode === "cross_vcenter" && (
          <div style={{ display: "grid", gap: 8 }}>
            <label>Target vCenter
              <select value={selectedHostId} onChange={(event) => setSelectedHostId(event.target.value)}>
                <option value="">Select a vCenter</option>
                {crossVcenterHosts.map((host) => <option key={String(host.id)} value={String(host.id)}>{String(host.name)}</option>)}
              </select>
            </label>
            <label>Target datastore reference <input value={crossDatastoreRef} onChange={(event) => setCrossDatastoreRef(event.target.value)} /></label>
            <label>Target ESXi host reference (optional) <input value={crossHostRef} onChange={(event) => setCrossHostRef(event.target.value)} /></label>
            <label>Target resource pool reference (optional) <input value={crossPoolRef} onChange={(event) => setCrossPoolRef(event.target.value)} /></label>
            <label>Target folder reference (optional) <input value={crossFolderRef} onChange={(event) => setCrossFolderRef(event.target.value)} /></label>
            <label>Target vCenter username (optional) <input value={crossUsername} onChange={(event) => setCrossUsername(event.target.value)} /></label>
            <label>Target vCenter password (optional) <input type="password" autoComplete="off" value={crossPassword} onChange={(event) => setCrossPassword(event.target.value)} /></label>
          </div>
        )}

        {(mode === "compute" || mode === "both") && (
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 10,
              padding: 12,
              borderRadius: "var(--radius-md)",
              background: "var(--bg-canvas)",
              border: "1px solid var(--border-subtle)",
            }}
          >
            <div className="between">
              <span className="section-label" style={{ padding: 0 }}>2. Select Compute Resource</span>
              {isEsxiBridge && (
                <div className="row">
                  <button
                    type="button"
                    className={`btn ${computeScope === "vcenter_esxi" ? "primary" : ""}`}
                    onClick={() => setComputeScope("vcenter_esxi")}
                  >
                    vCenter Cluster ESXi Host
                  </button>
                  <button
                    type="button"
                    className={`btn ${computeScope === "opensphere_host" ? "primary" : ""}`}
                    onClick={() => setComputeScope("opensphere_host")}
                  >
                    OpenSphere Host
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={loadingTargets}
                    onClick={() => void fetchRelocateTargets(vmHostId)}
                    title="Refresh vCenter cluster targets"
                  >
                    <RefreshCw size={12} />
                  </button>
                </div>
              )}
            </div>

            {computeScope === "vcenter_esxi" && isEsxiBridge ? (
              <>
                {singleEsxiCluster && (
                  <div
                    data-testid="single-host-warning"
                    style={{
                      display: "flex",
                      alignItems: "flex-start",
                      gap: 8,
                      padding: "8px 10px",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--status-warn-bg)",
                      color: "var(--status-warn)",
                      fontSize: 12,
                    }}
                  >
                    <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
                    <span>
                      Only {esxiHosts.length || 1} ESXi host is registered in this vCenter cluster
                      {esxiHosts[0] ? ` (${esxiHosts[0].name})` : ""}. Compute vMotion requires a second ESXi
                      HostSystem in the cluster — use <strong>Change storage only (Storage vMotion)</strong> to
                      move disks between datastores on this host.
                    </span>
                  </div>
                )}

                <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <span style={{ fontSize: 12, color: "var(--fg-secondary)" }}>Target ESXi HostSystem</span>
                  <select
                    className="select mono"
                    value={selectedEsxiRef}
                    onChange={(e) => setSelectedEsxiRef(e.target.value)}
                    disabled={loadingTargets || esxiHosts.length === 0}
                    data-testid="select-esxi-host"
                  >
                    {esxiHosts.length === 0 ? (
                      <option value="">
                        {loadingTargets ? "Loading vCenter hosts..." : "No ESXi hosts reported by vCenter"}
                      </option>
                    ) : (
                      esxiHosts.map((h) => (
                        <option key={h.host} value={h.host}>
                          {h.name} ({h.host}) · {h.connection_state}
                        </option>
                      ))
                    )}
                  </select>
                </label>

                {resourcePools.length > 0 && (
                  <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <span style={{ fontSize: 12, color: "var(--fg-secondary)" }}>
                      Target Resource Pool (optional)
                    </span>
                    <select
                      className="select mono"
                      value={selectedPoolRef}
                      onChange={(e) => setSelectedPoolRef(e.target.value)}
                    >
                      <option value="">Keep current resource pool</option>
                      {resourcePools.map((rp) => (
                        <option key={rp.resource_pool} value={rp.resource_pool}>
                          {rp.name} ({rp.resource_pool})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </>
            ) : (
              <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span style={{ fontSize: 12, color: "var(--fg-secondary)" }}>Target OpenSphere Host</span>
                <select
                  className="select mono"
                  value={selectedHostId}
                  onChange={(e) => setSelectedHostId(e.target.value)}
                  disabled={candidateOpenSphereHosts.length === 0}
                  data-testid="select-opensphere-host"
                >
                  {candidateOpenSphereHosts.length === 0 ? (
                    <option value="">No other connected OpenSphere hosts available</option>
                  ) : (
                    candidateOpenSphereHosts.map((h) => (
                      <option key={String(h.id)} value={String(h.id)}>
                        {String(h.name)} ({String(h.driver)}) · {String(h.address)}
                      </option>
                    ))
                  )}
                </select>
              </label>
            )}
          </div>
        )}

        {(mode === "storage" || mode === "both") && (
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 10,
              padding: 12,
              borderRadius: "var(--radius-md)",
              background: "var(--bg-canvas)",
              border: "1px solid var(--border-subtle)",
            }}
          >
            <span className="section-label" style={{ padding: 0 }}>
              {mode === "both" ? "3. Select Storage Datastore" : "2. Select Storage Datastore"}
            </span>

            <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span style={{ fontSize: 12, color: "var(--fg-secondary)" }}>Target Datastore</span>
              <select
                className="select mono"
                value={selectedDatastore?.key ?? ""}
                onChange={(e) => setSelectedDatastoreKey(e.target.value)}
                disabled={selectableDatastores.length === 0}
                data-testid="select-target-datastore"
              >
                {selectableDatastores.length === 0 ? (
                  <option value="">No alternate datastores available</option>
                ) : (
                  selectableDatastores.map((ds) => (
                    <option key={ds.key} value={ds.key}>
                      {ds.name} ({ds.type}) — {ds.capacityGb > 0 ? `${ds.freeGb} GiB free / ${ds.capacityGb} GiB` : "size not measured"}
                    </option>
                  ))
                )}
              </select>
            </label>

            {selectedDatastore && (
              <div className="between" style={{ fontSize: 12 }}>
                <span style={{ color: "var(--fg-secondary)" }}>
                  Required disk capacity: <strong className="mono">{vmDiskGb} GiB</strong> · Available:{" "}
                  <strong className="mono">{selectedDatastore.capacityGb > 0 ? `${selectedDatastore.freeGb} GiB` : "not measured"}</strong>
                </span>
                {insufficientSpace ? (
                  <span className="badge err">
                    <AlertTriangle size={12} /> Insufficient free space
                  </span>
                ) : selectedDatastore.capacityGb > 0 && (
                  <span className="badge ok">
                    <CheckCircle2 size={12} /> Space verified
                  </span>
                )}
              </div>
            )}
          </div>
        )}

        {errorMsg && (
          <div
            role="alert"
            data-testid="migrate-error-banner"
            style={{
              display: "flex",
              alignItems: "flex-start",
              gap: 8,
              padding: "9px 12px",
              borderRadius: "var(--radius-sm)",
              background: "var(--status-err-bg)",
              color: "var(--status-err)",
              fontSize: 12.5,
            }}
          >
            <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{errorMsg}</span>
          </div>
        )}

        <div className="between" style={{ marginTop: 2 }}>
          <span style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
            {isEsxiBridge
              ? "Executes vCenter relocate and rolls back database state automatically if vCenter refuses."
              : "Executes live migration across control-plane hypervisor adapters."}
          </span>
          <div className="row">
            <button type="button" className="btn" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button
              type="button"
              className="btn primary"
              onClick={() => void handleSubmit()}
              disabled={disableSubmit}
              data-testid="migrate-submit-btn"
            >
              <ArrowRightLeft size={13} /> {submitting ? "Migrating..." : "Migrate"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default MigrateVmModal;
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}


export function FaultTolerancePanel({ vmId, token, notify }: { vmId: string; token: string; notify: (msg: string) => void }) {
  const [expanded, setExpanded] = useState(false);
  const [status, setStatus] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const url = `/api/v1/vms/${encodeURIComponent(vmId)}/fault-tolerance`;
  const load = async () => {
    const response = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    if (!response.ok) throw new Error("Unable to load fault tolerance status");
    const payload: unknown = await response.json();
    if (!isRecord(payload)) throw new Error("Invalid fault tolerance status response");
    setStatus(payload);
  };
  useEffect(() => {
    setStatus(null);
    setError("");
    if (!expanded) return;
    void load().catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load fault tolerance status"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [expanded, vmId, token]);
  const change = async (action: "enable" | "turn_off") => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({ action }) });
      if (!response.ok) throw new Error("Unable to change fault tolerance");
      const payload: unknown = await response.json();
      if (!isRecord(payload)) throw new Error("Invalid fault tolerance change response");
      await load();
      notify("Fault tolerance updated");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to change fault tolerance");
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="card" aria-label="Fault tolerance">
      <div className="between">
        <strong>Fault tolerance</strong>
        <button type="button" className="btn" onClick={() => setExpanded((v) => !v)}>
          {expanded ? "Hide FT" : "Inspect fault tolerance"}
        </button>
      </div>
      {expanded && (
        <div style={{ marginTop: 8 }}>
          {error && <p role="alert">{error}</p>}
          {status && (
            <>
              <p>State: {String(status.state)}. Role: {String(status.role ?? "none")}.</p>
              {status.compatible === false && (
                <p>
                  {Array.isArray(status.compatibility_reasons) && status.compatibility_reasons.every((reason: unknown) => typeof reason === "string")
                    ? status.compatibility_reasons.join(". ")
                    : "Fault tolerance requires at least two HA-enabled ESXi hosts and an FT-logging VMkernel adapter."}
                </p>
              )}
              <div className="row">
                <button type="button" className="btn" disabled={busy || status.cluster_compatible !== true} onClick={() => void change("enable")}>Enable</button>
                <button type="button" className="btn" disabled={busy || status.state === "notConfigured"} onClick={() => void change("turn_off")}>Turn off</button>
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}
