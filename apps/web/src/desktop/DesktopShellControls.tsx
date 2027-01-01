import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Copy, Disc, FolderOpen, KeyRound, Lock, Minus, Pin, Plus, Server, ShieldCheck, Square, Trash2, X } from "lucide-react";
import {
  addClusterProfile,
  deleteClusterProfile,
  fetchDesktopState,
  isNativeDesktop,
  pickLocalIso,
  selectClusterProfile,
  sendWindowAction,
  shareLocalIso,
  subscribeDesktopEvents,
  unshareLocalIso,
  type DesktopRuntimeState,
} from "./desktopBridge";

function formatBytesGiB(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

export function useDesktopState(): [DesktopRuntimeState | null, React.Dispatch<React.SetStateAction<DesktopRuntimeState | null>>] {
  const [state, setState] = useState<DesktopRuntimeState | null>(null);

  useEffect(() => {
    if (!isNativeDesktop()) return;
    let active = true;
    void fetchDesktopState()
      .then((s) => {
        if (active) setState(s);
      })
      .catch(() => undefined);

    const unsub = subscribeDesktopEvents((msg) => {
      if (msg.type === "state") {
        setState(msg.state);
      } else if (msg.type === "keygrab") {
        setState((prev) => (prev ? { ...prev, keyGrabActive: msg.enabled } : prev));
      }
    });
    return () => {
      active = false;
      unsub();
    };
  }, []);

  return [state, setState];
}

interface ClusterManagerProps {
  state: DesktopRuntimeState | null;
  onStateChange: (next: DesktopRuntimeState) => void;
  onClusterSwitched?: (savedSession: { access_token: string; user: Record<string, unknown> } | null) => void;
  notify?: (msg: string) => void;
}

export function DesktopClusterPill({ state, onStateChange, onClusterSwitched, notify }: ClusterManagerProps) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("https://");
  const [caPem, setCaPem] = useState("");
  const [tofu, setTofu] = useState(true);
  const [isoPath, setIsoPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  if (!isNativeDesktop()) return null;

  const activeCluster = state?.clusters.find((c) => c.id === state.activeClusterId) ?? null;
  const isoCount = state?.isos.length ?? 0;

  async function handleAddCluster(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim()) return;
    setBusy(true);
    setErr(null);
    try {
      const res = await addClusterProfile({
        name: name.trim(),
        url: url.trim(),
        caPem: caPem.trim() || undefined,
        trustOnFirstUse: tofu,
        activate: true,
      });
      onStateChange(res.state);
      setName("");
      setUrl("https://");
      setCaPem("");
      if (onClusterSwitched) onClusterSwitched(res.savedSession);
      notify?.(`Connected to Linux cluster ${res.activeCluster?.name ?? name.trim()}`);
      setOpen(false);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Unable to connect to cluster");
    } finally {
      setBusy(false);
    }
  }

  async function handleSelect(id: string) {
    setBusy(true);
    setErr(null);
    try {
      const res = await selectClusterProfile(id);
      onStateChange(res.state);
      onClusterSwitched?.(res.savedSession);
      notify?.(`Switched cluster to ${res.activeCluster?.name ?? id}`);
      setOpen(false);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Cluster switch failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(id: string) {
    setBusy(true);
    setErr(null);
    try {
      const res = await deleteClusterProfile(id);
      onStateChange(res.state);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Delete failed");
    } finally {
      setBusy(false);
    }
  }

  async function handlePickIso() {
    setBusy(true);
    setErr(null);
    try {
      const res = await pickLocalIso();
      onStateChange(res.state);
      if (res.shared) notify?.(`Streaming ${res.shared.name} over HTTP 206 byte ranges`);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Could not open file picker");
    } finally {
      setBusy(false);
    }
  }

  async function handleShareIsoPath(e: React.FormEvent) {
    e.preventDefault();
    if (!isoPath.trim()) return;
    setBusy(true);
    setErr(null);
    try {
      const res = await shareLocalIso(isoPath.trim());
      onStateChange(res.state);
      setIsoPath("");
      notify?.(`Streaming ${res.shared.name} over HTTP 206 byte ranges`);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Could not share ISO file");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        className="btn os-desktop-cluster-pill"
        onClick={() => setOpen(true)}
        data-testid="desktop-cluster-pill"
        aria-label="Manage Linux OpenSphere servers and local ISO media"
        title={activeCluster ? `${activeCluster.name} (${activeCluster.url})` : "Connect a Linux OpenSphere server"}
      >
        <span className={activeCluster ? "dot ok" : "dot warn"} />
        <span className="mono" style={{ fontSize: 11.5, maxWidth: 165, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {activeCluster ? activeCluster.name : "Connect Server"}
        </span>
        {activeCluster?.hasPinnedCa && <Lock size={11} aria-hidden="true" style={{ color: "var(--brand-accent)" }} />}
        {isoCount > 0 && (
          <span className="badge ok mono" style={{ padding: "1px 5px", fontSize: 10 }}>
            {isoCount} ISO
          </span>
        )}
      </button>

      {open && typeof document !== "undefined" && createPortal(
        <div
          className="os-desktop-modal-backdrop"
          onClick={() => setOpen(false)}
        >
          <div
            role="dialog"
            aria-label="Linux OpenSphere Servers and Virtual Media"
            className="card os-desktop-modal"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="between">
              <div className="row" style={{ gap: 8 }}>
                <Server size={15} aria-hidden="true" style={{ color: "var(--brand-accent)" }} />
                <strong>Linux OpenSphere Servers &amp; Virtual Media</strong>
                <span className="badge neutral mono">{state?.platform ?? "native"} · {state?.arch ?? "x64"}</span>
              </div>
              <button type="button" className="btn" style={{ padding: 4 }} aria-label="Close server manager" onClick={() => setOpen(false)}>
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            {err && <div className="badge err" style={{ padding: "6px 10px" }}>{err}</div>}

            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div className="section-label" style={{ padding: 0 }}>Enrolled Linux Clusters ({state?.clusters.length ?? 0})</div>
              {(state?.clusters ?? []).length === 0 && (
                <div style={{ fontSize: 12.5, color: "var(--fg-muted)", padding: "8px 0" }}>
                  No remote Linux OpenSphere servers enrolled yet. Add a server URL below to connect.
                </div>
              )}
              {(state?.clusters ?? []).map((c) => {
                const isActive = c.id === state?.activeClusterId;
                return (
                  <div
                    key={c.id}
                    className="between"
                    style={{
                      padding: "8px 10px",
                      border: `1px solid ${isActive ? "var(--brand-accent)" : "var(--border-subtle)"}`,
                      borderRadius: "var(--r-md)",
                      background: isActive ? "var(--accent-soft)" : "var(--bg-raised)",
                      gap: 10,
                    }}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="row" style={{ gap: 6 }}>
                        <span className={isActive ? "dot ok" : "dot off"} />
                        <strong style={{ fontSize: 13 }}>{c.name}</strong>
                        <span className="mono" style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{c.url}</span>
                        {c.hasPinnedCa && (
                          <span className="badge ok" title={c.caFingerprintSha256 ?? "Pinned OpenCA certificate"}>
                            <ShieldCheck size={11} aria-hidden="true" /> OpenCA Pinned
                          </span>
                        )}
                        {c.hasSavedSession && (
                          <span className="badge neutral" title="Session stored in OS Keyring">
                            <KeyRound size={11} aria-hidden="true" /> Keyring
                          </span>
                        )}
                      </div>
                      {c.caFingerprintSha256 && (
                        <div className="mono" style={{ fontSize: 10.5, color: "var(--fg-muted)", marginTop: 3, overflow: "hidden", textOverflow: "ellipsis" }}>
                          SHA-256 {c.caFingerprintSha256}
                        </div>
                      )}
                    </div>
                    <div className="row" style={{ gap: 6 }}>
                      {!isActive && (
                        <button type="button" className="btn primary" disabled={busy} onClick={() => void handleSelect(c.id)}>
                          Connect
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn"
                        aria-label={`Remove ${c.name}`}
                        disabled={busy}
                        onClick={() => void handleDelete(c.id)}
                      >
                        <Trash2 size={13} aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            <form onSubmit={handleAddCluster} style={{ display: "flex", flexDirection: "column", gap: 8, borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
              <div className="section-label" style={{ padding: 0 }}>Add Linux OpenSphere Control Plane</div>
              <div className="row" style={{ gap: 8 }}>
                <div className="field" style={{ flex: 1 }}>
                  <label htmlFor="os-cluster-name">Cluster label</label>
                  <input
                    id="os-cluster-name"
                    className="input mono"
                    placeholder="prod-kvm-dc1"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                  />
                </div>
                <div className="field" style={{ flex: 1.6 }}>
                  <label htmlFor="os-cluster-url">Linux server URL</label>
                  <input
                    id="os-cluster-url"
                    className="input mono"
                    placeholder="https://10.20.0.10:8443"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    required
                  />
                </div>
              </div>
              <label className="row" style={{ fontSize: 12, cursor: "pointer", color: "var(--fg-secondary)" }}>
                <input type="checkbox" checked={tofu} onChange={(e) => setTofu(e.target.checked)} />
                <span>Pin server OpenCA X.509v3 Root CA (`/api/v1/pki/ca.pem`) on enrollment</span>
              </label>
              {!tofu && (
                <textarea aria-label="CA certificate (PEM)"
                  className="input mono"
                  rows={3}
                  placeholder="-----BEGIN CERTIFICATE----- ..."
                  value={caPem}
                  onChange={(e) => setCaPem(e.target.value)}
                />
              )}
              <div className="row" style={{ justifyContent: "flex-end" }}>
                <button type="submit" className="btn primary" disabled={busy}>
                  <Plus size={13} aria-hidden="true" /> {busy ? "Connecting…" : "Enroll & Switch"}
                </button>
              </div>
            </form>

            <div style={{ display: "flex", flexDirection: "column", gap: 8, borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
              <div className="between">
                <div className="row" style={{ gap: 6 }}>
                  <Disc size={14} aria-hidden="true" style={{ color: "var(--brand-accent)" }} />
                  <span className="section-label" style={{ padding: 0 }}>Local .ISO Virtual Media Streamer (Zero-Upload HTTP 206)</span>
                </div>
                <button type="button" className="btn" disabled={busy} onClick={() => void handlePickIso()}>
                  <FolderOpen size={13} aria-hidden="true" /> Browse Local .ISO…
                </button>
              </div>
              <form className="row" style={{ gap: 6 }} onSubmit={handleShareIsoPath}>
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  placeholder="Or paste local .iso / .img path (e.g. C:\ISOs\ubuntu-24.04-live-server-amd64.iso)"
                  value={isoPath}
                  onChange={(e) => setIsoPath(e.target.value)}
                  aria-label="Local ISO file path"
                />
                <button type="submit" className="btn" disabled={busy || !isoPath.trim()}>
                  Mount Stream
                </button>
              </form>
              {(state?.isos ?? []).map((iso) => (
                <div
                  key={iso.id}
                  className="between"
                  style={{ padding: "6px 10px", background: "var(--bg-raised)", border: "1px solid var(--border-subtle)", borderRadius: "var(--r-md)", gap: 8 }}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="row" style={{ gap: 6 }}>
                      <strong className="mono" style={{ fontSize: 12 }}>{iso.name}</strong>
                      <span className="mono" style={{ fontSize: 11, color: "var(--fg-muted)", fontVariantNumeric: "tabular-nums" }}>
                        {formatBytesGiB(iso.sizeBytes)} · {iso.rangeRequests} ranges ({formatBytesGiB(iso.bytesServed)} read)
                      </span>
                    </div>
                    <div className="mono" style={{ fontSize: 10.5, color: "var(--fg-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {iso.streamUrl}
                    </div>
                  </div>
                  <div className="row" style={{ gap: 4 }}>
                    <button
                      type="button"
                      className="btn"
                      aria-label={`Copy stream URL for ${iso.name}`}
                      onClick={() => {
                        void navigator.clipboard?.writeText(iso.streamUrl);
                        notify?.(`Copied ISO stream URL for ${iso.name}`);
                      }}
                    >
                      <Copy size={12} aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      className="btn"
                      aria-label={`Unmount ${iso.name}`}
                      onClick={() => void unshareLocalIso(iso.id).then((r) => onStateChange(r.state))}
                    >
                      <X size={12} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>,
        document.body,
      )}
    </>
  );
}

export function DesktopWindowCaption({
  state,
  onStateChange,
}: {
  state: DesktopRuntimeState | null;
  onStateChange: (next: DesktopRuntimeState) => void;
}) {
  if (!isNativeDesktop()) return null;

  async function act(action: "minimize" | "toggleMaximize" | "close" | "toggleAlwaysOnTop") {
    const next = await sendWindowAction(action);
    if (next) onStateChange(next);
  }

  return (
    <div className="os-win-controls" role="group" aria-label="Window controls">
      <button
        type="button"
        className={state?.alwaysOnTop ? "os-win-btn os-win-btn--pinned" : "os-win-btn"}
        aria-label={state?.alwaysOnTop ? "Unpin window from top" : "Pin window always on top"}
        title={state?.alwaysOnTop ? "Always on top (active)" : "Pin window on top"}
        onClick={() => void act("toggleAlwaysOnTop")}
      >
        <Pin size={12} aria-hidden="true" />
      </button>
      <button
        type="button"
        className="os-win-btn"
        aria-label="Minimize window"
        onClick={() => void act("minimize")}
      >
        <Minus size={13} aria-hidden="true" />
      </button>
      <button
        type="button"
        className="os-win-btn"
        aria-label={state?.maximized ? "Restore window" : "Maximize window"}
        onClick={() => void act("toggleMaximize")}
      >
        <Square size={11} aria-hidden="true" />
      </button>
      <button
        type="button"
        className="os-win-btn os-win-btn--close"
        aria-label="Close OpenSphere"
        onClick={() => void act("close")}
      >
        <X size={14} aria-hidden="true" />
      </button>
    </div>
  );
}
