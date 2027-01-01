import React, { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, FileArchive, FileCode2, Play, Upload, X } from "lucide-react";
import { freeSpaceText } from "../format";

export interface OvfBackupModalProps {
  open: boolean;
  onClose: () => void;
  token: string;
  hosts: Array<Record<string, unknown>>;
  datastores: Array<Record<string, unknown>>;
  networks: Array<Record<string, unknown>>;
  onImported: (vmId: string) => void;
  notify: (msg: string) => void;
}

type SourceMode = "file" | "xml";

function extractOvfName(xml: string): string {
  const m = /<(?:[A-Za-z0-9_.-]+:)?Name>\s*([^<]+?)\s*<\/(?:[A-Za-z0-9_.-]+:)?Name>/.exec(xml);
  return m?.[1]?.trim() ?? "";
}

function formatByteSize(bytes: number): string {
  if (bytes >= 1_073_741_824) return `${(bytes / 1_073_741_824).toFixed(2)} GiB`;
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

export function OvfBackupModal({
  open,
  onClose,
  token,
  hosts,
  datastores,
  networks,
  onImported,
  notify,
}: OvfBackupModalProps) {
  const [sourceMode, setSourceMode] = useState<SourceMode>("file");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [ovfXml, setOvfXml] = useState("");
  const [vmName, setVmName] = useState("");
  const [hostId, setHostId] = useState("");
  const [datastoreId, setDatastoreId] = useState("");
  const [networkId, setNetworkId] = useState("");
  const [powerOn, setPowerOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusText, setStatusText] = useState<string | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const eligibleHosts = useMemo(
    () => hosts.filter((h) => Number(h.maintenance_mode ?? 0) === 0),
    [hosts],
  );

  const hostDatastores = useMemo(
    () =>
      datastores.filter((ds) => {
        const dsHost = ds.host_id ? String(ds.host_id) : "";
        return (!dsHost || dsHost === hostId) && Number(ds.accessible ?? 1) !== 0;
      }),
    [datastores, hostId],
  );

  const hostNetworks = useMemo(
    () =>
      networks.filter((net) => {
        const netHost = net.host_id ? String(net.host_id) : "";
        return !netHost || netHost === hostId;
      }),
    [networks, hostId],
  );

  useEffect(() => {
    if (!open) return;
    setErrorText(null);
    setStatusText(null);
    if (!hostId && eligibleHosts.length > 0) {
      const preferred =
        eligibleHosts.find((h) => String(h.driver) === "esxi-bridge") ?? eligibleHosts[0];
      if (preferred?.id) setHostId(String(preferred.id));
    }
  }, [open, eligibleHosts, hostId]);

  useEffect(() => {
    if (!open) return;
    if (hostDatastores.length > 0 && !hostDatastores.some((d) => String(d.id) === datastoreId)) {
      setDatastoreId(String(hostDatastores[0]?.id ?? ""));
    }
    if (hostNetworks.length > 0 && !hostNetworks.some((n) => String(n.id) === networkId)) {
      setNetworkId(String(hostNetworks[0]?.id ?? ""));
    }
  }, [open, hostId, hostDatastores, hostNetworks, datastoreId, networkId]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, onClose]);

  if (!open) return null;

  const isOvaFile = Boolean(selectedFile && selectedFile.name.toLowerCase().endsWith(".ova"));

  const handleFilePicked = async (file: File | null) => {
    setSelectedFile(file);
    setErrorText(null);
    if (!file) return;

    const stem = file.name.replace(/\.(ova|ovf|xml)$/i, "").trim();
    if (!vmName.trim() && stem) {
      setVmName(stem);
    }

    if (file.name.toLowerCase().endsWith(".ovf") || file.name.toLowerCase().endsWith(".xml")) {
      const text = await file.text();
      setOvfXml(text);
      const parsedName = extractOvfName(text);
      if (!vmName.trim() && parsedName) {
        setVmName(parsedName);
      }
    }
  };

  const handleOvfPaste = (nextXml: string) => {
    setOvfXml(nextXml);
    setErrorText(null);
    if (!vmName.trim()) {
      const parsedName = extractOvfName(nextXml);
      if (parsedName) setVmName(parsedName);
    }
  };

  const canSubmit =
    !busy &&
    Boolean(hostId) &&
    Boolean(vmName.trim()) &&
    (sourceMode === "file" ? Boolean(selectedFile) : Boolean(ovfXml.trim()));

  const handleDeploy = async (ev: React.FormEvent) => {
    ev.preventDefault();
    if (!canSubmit) return;

    setBusy(true);
    setErrorText(null);

    try {
      let res: Response;
      if (sourceMode === "file" && selectedFile && isOvaFile) {
        setStatusText(`Uploading ${selectedFile.name} (${formatByteSize(selectedFile.size)}) and streaming VMDK via HttpNfcLease…`);
        const params = new URLSearchParams();
        params.set("name", vmName.trim());
        params.set("host_id", hostId);
        if (datastoreId) params.set("datastore_id", datastoreId);
        if (networkId) params.set("network_id", networkId);
        if (powerOn) params.set("power_on", "1");

        const buf = await selectedFile.arrayBuffer();
        res = await fetch(`/api/v1/ova/deploy?${params.toString()}`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/x-tar",
          },
          body: buf,
        });
      } else {
        setStatusText("Validating OVF descriptor and provisioning target VM…");
        res = await fetch("/api/v1/ova/deploy", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            name: vmName.trim(),
            host_id: hostId,
            ...(datastoreId ? { datastore_id: datastoreId } : {}),
            ...(networkId ? { network_id: networkId } : {}),
            power_on: powerOn,
            ovf_xml: ovfXml.trim(),
          }),
        });
      }

      const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        const detail =
          (typeof payload.detail === "string" && payload.detail) ||
          (typeof payload.title === "string" && payload.title) ||
          `HTTP ${res.status}`;
        throw new Error(detail);
      }

      const createdId = String(payload.id ?? "");
      const createdName = String(payload.name ?? vmName.trim());
      setStatusText(`Deployed ${createdName}`);
      notify(`Deployed OVF/OVA VM "${createdName}"`);
      if (createdId) onImported(createdId);
      onClose();
    } catch (err: unknown) {
      setStatusText(null);
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const selectedHost = eligibleHosts.find((h) => String(h.id) === hostId);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="ovf-deploy-modal-title"
      data-testid="ovf-backup-modal"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget && !busy) onClose();
      }}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 60,
        background: "color-mix(in oklch, var(--bg-canvas) 78%, transparent)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 16,
      }}
    >
      <form
        onSubmit={handleDeploy}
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
            <FileArchive size={16} style={{ color: "var(--accent-solid)" }} />
            <strong id="ovf-deploy-modal-title">Import / Deploy OVF or OVA</strong>
            {selectedHost ? (
              <span className="badge neutral mono">{String(selectedHost.driver ?? "")}</span>
            ) : null}
          </div>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={onClose}
            aria-label="Close OVF/OVA deployment modal"
          >
            <X size={14} />
          </button>
        </div>

        <div className="row">
          <button
            type="button"
            className={sourceMode === "file" ? "btn primary" : "btn"}
            disabled={busy}
            onClick={() => setSourceMode("file")}
          >
            <Upload size={13} /> Upload .ova / .ovf File
          </button>
          <button
            type="button"
            className={sourceMode === "xml" ? "btn primary" : "btn"}
            disabled={busy}
            onClick={() => setSourceMode("xml")}
          >
            <FileCode2 size={13} /> Paste OVF XML
          </button>
        </div>

        {sourceMode === "file" ? (
          <div
            className="card"
            style={{
              background: "var(--bg-elevated)",
              borderStyle: "dashed",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <span className="section-label" style={{ padding: 0 }}>
              Package Archive (.ova USTAR or .ovf XML)
            </span>
            <input aria-label="Package archive"
              ref={fileInputRef}
              type="file"
              accept=".ova,.ovf,.xml,application/x-tar,application/xml,text/xml"
              disabled={busy}
              className="input"
              onChange={(e) => {
                void handleFilePicked(e.target.files?.[0] ?? null);
              }}
            />
            {selectedFile ? (
              <div className="between" style={{ fontSize: 12.5, color: "var(--fg-secondary)" }}>
                <span className="mono">{selectedFile.name}</span>
                <span className="badge ok mono">{formatByteSize(selectedFile.size)}</span>
              </div>
            ) : (
              <span style={{ fontSize: 12, color: "var(--fg-muted)" }}>
                Select a POSIX USTAR .ova archive (with SHA-256 .mf manifest and streamOptimized .vmdk) or a standalone .ovf descriptor.
              </span>
            )}
          </div>
        ) : (
          <label className="field">
            <span className="section-label" style={{ padding: 0 }}>
              DMTF OVF Descriptor XML
            </span>
            <textarea
              className="input mono"
              rows={7}
              disabled={busy}
              placeholder='<?xml version="1.0" encoding="UTF-8"?><Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/2">...</Envelope>'
              value={ovfXml}
              onChange={(e) => handleOvfPaste(e.target.value)}
            />
          </label>
        )}

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
          <label className="field">
            <span className="section-label" style={{ padding: 0 }}>
              Virtual Machine Name
            </span>
            <input
              className="input"
              required
              maxLength={128}
              disabled={busy}
              placeholder="prod-appliance-01"
              value={vmName}
              onChange={(e) => setVmName(e.target.value)}
            />
          </label>

          <label className="field">
            <span className="section-label" style={{ padding: 0 }}>
              Target Compute Host
            </span>
            <select
              className="select"
              required
              disabled={busy}
              value={hostId}
              onChange={(e) => setHostId(e.target.value)}
            >
              {eligibleHosts.map((h) => (
                <option key={String(h.id)} value={String(h.id)}>
                  {String(h.name)} ({String(h.driver)})
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            <span className="section-label" style={{ padding: 0 }}>
              Target Datastore
            </span>
            <select
              className="select"
              disabled={busy}
              value={datastoreId}
              onChange={(e) => setDatastoreId(e.target.value)}
            >
              <option value="">Automatic (most free capacity)</option>
              {hostDatastores.map((ds) => (
                <option key={String(ds.id)} value={String(ds.id)}>
                  {String(ds.name)} ({freeSpaceText(ds)})
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            <span className="section-label" style={{ padding: 0 }}>
              Target Network
            </span>
            <select
              className="select"
              disabled={busy}
              value={networkId}
              onChange={(e) => setNetworkId(e.target.value)}
            >
              <option value="">Automatic (default portgroup)</option>
              {hostNetworks.map((net) => (
                <option key={String(net.id)} value={String(net.id)}>
                  {String(net.name)}
                </option>
              ))}
            </select>
          </label>
        </div>

        <label className="row" style={{ cursor: busy ? "not-allowed" : "pointer", userSelect: "none" }}>
          <input
            type="checkbox"
            disabled={busy}
            checked={powerOn}
            onChange={(e) => setPowerOn(e.target.checked)}
          />
          <Play size={13} style={{ color: "var(--status-ok)" }} />
          <span style={{ color: "var(--fg-secondary)", fontSize: 13 }}>
            Power on virtual machine immediately after HttpNfcLease import completes
          </span>
        </label>

        {statusText ? (
          <div
            className="row"
            style={{
              padding: "8px 10px",
              borderRadius: 6,
              background: "var(--bg-subtle)",
              color: "var(--fg-primary)",
              fontSize: 12.5,
            }}
          >
            <CheckCircle2 size={14} style={{ color: "var(--status-ok)" }} />
            <span>{statusText}</span>
          </div>
        ) : null}

        {errorText ? (
          <div
            role="alert"
            className="row"
            style={{
              padding: "8px 10px",
              borderRadius: 6,
              border: "1px solid var(--status-err)",
              background: "var(--bg-elevated)",
              color: "var(--status-err)",
              fontSize: 12.5,
            }}
          >
            <AlertTriangle size={14} />
            <span>{errorText}</span>
          </div>
        ) : null}

        <div className="between" style={{ paddingTop: 4, borderTop: "1px solid var(--border-subtle)" }}>
          <span style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
            Verifies USTAR checksums and .mf SHA-256 digests before streaming disks.
          </span>
          <div className="row">
            <button type="button" className="btn" disabled={busy} onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={!canSubmit}>
              <Upload size={13} /> {busy ? "Deploying…" : "Deploy Appliance"}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}

export default OvfBackupModal;
