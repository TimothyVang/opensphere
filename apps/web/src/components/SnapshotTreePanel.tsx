import {
  Camera,
  FolderTree,
  HardDrive,
  Layers,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";

export interface SnapshotTreePanelProps {
  vm: Record<string, unknown>;
  snapshots: Array<Record<string, unknown>>;
  token: string;
  onRefresh: () => void;
  notify: (msg: string) => void;
}

interface UiSnapshotNode {
  id: string;
  parent_id: string | null;
  name: string;
  description: string;
  power_state: string;
  created_at: string;
  is_current: boolean;
  include_memory: boolean;
  quiesced: boolean;
  external_id: string | null;
  depth: number;
  has_children: boolean;
}

function normalizeFlatSnapshots(rows: Array<Record<string, unknown>>): UiSnapshotNode[] {
  const byId = new Map<string, Record<string, unknown>>();
  const childrenMap = new Map<string, Array<Record<string, unknown>>>();
  for (const row of rows) {
    const id = String(row.id ?? "");
    if (!id) continue;
    byId.set(id, row);
  }

  const roots: Array<Record<string, unknown>> = [];
  for (const row of rows) {
    const id = String(row.id ?? "");
    if (!id) continue;
    const parentId = typeof row.parent_id === "string" && row.parent_id ? row.parent_id : null;
    if (parentId && parentId !== id && byId.has(parentId)) {
      const list = childrenMap.get(parentId) ?? [];
      list.push(row);
      childrenMap.set(parentId, list);
    } else {
      roots.push(row);
    }
  }

  const ordered: UiSnapshotNode[] = [];
  const visited = new Set<string>();
  const walk = (list: Array<Record<string, unknown>>, depth: number): void => {
    for (const row of list) {
      const id = String(row.id ?? "");
      if (!id || visited.has(id)) continue;
      visited.add(id);
      const children = childrenMap.get(id) ?? [];
      ordered.push({
        id,
        parent_id: typeof row.parent_id === "string" && row.parent_id ? row.parent_id : null,
        name: String(row.name ?? id),
        description: String(row.description ?? ""),
        power_state: String(row.power_state ?? "poweredOff"),
        created_at: String(row.created_at ?? ""),
        is_current: Boolean(row.is_current),
        include_memory: Boolean(row.include_memory),
        quiesced: Boolean(row.quiesced),
        external_id: typeof row.external_id === "string" && row.external_id ? row.external_id : null,
        depth,
        has_children: children.length > 0,
      });
      walk(children, depth + 1);
    }
  };
  walk(roots, 0);
  return ordered;
}

export function SnapshotTreePanel(props: SnapshotTreePanelProps) {
  const { vm, snapshots, token, onRefresh, notify } = props;
  const vmId = String(vm.id ?? "");

  const [snapName, setSnapName] = useState("");
  const [snapDescription, setSnapDescription] = useState("");
  const [includeMemory, setIncludeMemory] = useState(false);
  const [quiesceGuest, setQuiesceGuest] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [syncedItems, setSyncedItems] = useState<Array<Record<string, unknown>> | null>(null);
  const [syncedConsolidation, setSyncedConsolidation] = useState<boolean | null>(null);

  useEffect(() => {
    setSyncedItems(null);
    setSyncedConsolidation(null);
  }, [vmId, snapshots, vm.consolidation_needed]);

  const effectiveSnapshots = syncedItems ?? snapshots;
  const consolidationNeeded =
    syncedConsolidation !== null ? syncedConsolidation : Boolean(vm.consolidation_needed);
  const isVcenterBacked =
    vm.driver === "esxi-bridge" ||
    (typeof vm.external_id === "string" && vm.external_id.length > 0);

  const treeRows = useMemo(
    () => normalizeFlatSnapshots(effectiveSnapshots),
    [effectiveSnapshots],
  );

  const callSnapshotApi = async (
    method: string,
    path: string,
    body?: Record<string, unknown>,
  ): Promise<Record<string, unknown> | null> => {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      ...(method !== "GET" ? { "Idempotency-Key": crypto.randomUUID() } : {}),
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    };
    try {
      const res = await fetch(path, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      const parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
      if (!res.ok) {
        notify(`Error: ${String(parsed.detail || parsed.title || `request failed (${res.status})`)}`);
        return null;
      }
      return parsed;
    } catch (err: unknown) {
      notify(`Error: ${err instanceof Error ? err.message : "snapshot request failed"}`);
      return null;
    }
  };

  const handleSyncFromVcenter = async (): Promise<void> => {
    setBusyAction("sync");
    try {
      const data = await callSnapshotApi("GET", `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots?sync=1`);
      if (data) {
        if (Array.isArray(data.items)) {
          setSyncedItems(data.items as Array<Record<string, unknown>>);
        }
        if (typeof data.consolidation_needed === "boolean") {
          setSyncedConsolidation(data.consolidation_needed);
        }
        notify("Synced snapshot tree from vCenter");
        onRefresh();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleTakeSnapshot = async (): Promise<void> => {
    const trimmed = snapName.trim();
    if (!trimmed) return;
    setBusyAction("create");
    try {
      const data = await callSnapshotApi(
        "POST",
        `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots`,
        {
          name: trimmed,
          description: snapDescription.trim(),
          memory: includeMemory,
          quiesce: quiesceGuest,
        },
      );
      if (data) {
        setSnapName("");
        setSnapDescription("");
        setSyncedItems(null);
        notify(`Captured snapshot "${trimmed}"`);
        onRefresh();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleRevert = async (node: UiSnapshotNode): Promise<void> => {
    if (!window.confirm(`Revert "${String(vm.name)}" to snapshot "${node.name}"? Unsaved state since this snapshot will be discarded.`)) {
      return;
    }
    setBusyAction(`revert:${node.id}`);
    try {
      const data = await callSnapshotApi(
        "POST",
        `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots/${encodeURIComponent(node.id)}/revert`,
      );
      if (data) {
        setSyncedItems(null);
        notify(`Reverted to snapshot "${node.name}"`);
        onRefresh();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteNode = async (node: UiSnapshotNode, removeChildren: boolean): Promise<void> => {
    const promptText = removeChildren
      ? `Delete snapshot "${node.name}" and its entire descendant subtree?`
      : `Delete snapshot "${node.name}" and consolidate into child disks?`;
    if (!window.confirm(promptText)) return;
    setBusyAction(`delete:${node.id}:${removeChildren ? "tree" : "one"}`);
    try {
      const data = await callSnapshotApi(
        "DELETE",
        `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots/${encodeURIComponent(node.id)}?remove_children=${removeChildren ? "1" : "0"}`,
        { remove_children: removeChildren },
      );
      if (data) {
        setSyncedItems(null);
        notify(removeChildren ? `Deleted subtree "${node.name}"` : `Deleted snapshot "${node.name}"`);
        onRefresh();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteAll = async (): Promise<void> => {
    if (!window.confirm(`Delete all ${treeRows.length} snapshot(s) on "${String(vm.name)}" and consolidate disks?`)) {
      return;
    }
    setBusyAction("delete-all");
    try {
      const data = await callSnapshotApi(
        "DELETE",
        `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots?consolidate=1`,
        { consolidate: true },
      );
      if (data) {
        setSyncedItems([]);
        setSyncedConsolidation(false);
        notify("Deleted all snapshots");
        onRefresh();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleConsolidateDisks = async (): Promise<void> => {
    setBusyAction("consolidate");
    try {
      const data = await callSnapshotApi(
        "POST",
        `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots/consolidate`,
      );
      if (data) {
        setSyncedConsolidation(false);
        notify("Virtual disks consolidated");
        onRefresh();
      }
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {consolidationNeeded && (
        <div
          className="between"
          style={{
            padding: "10px 12px",
            borderRadius: "var(--radius-sm)",
            background: "var(--status-warn-bg)",
            border: "1px solid var(--status-warn)",
            color: "var(--status-warn)",
          }}
        >
          <div className="row" style={{ gap: 8 }}>
            <HardDrive size={15} />
            <span>
              <strong>Virtual disk consolidation needed.</strong> Redundant delta redo logs remain on this VM.
            </span>
          </div>
          <button
            className="btn primary"
            disabled={busyAction !== null}
            onClick={() => void handleConsolidateDisks()}
          >
            <Layers size={13} /> Consolidate Disks
          </button>
        </div>
      )}

      <div className="between">
        <div className="row" style={{ gap: 8 }}>
          <FolderTree size={15} />
          <strong>Snapshot Tree ({treeRows.length})</strong>
        </div>
        <div className="row">
          <button
            className="btn"
            disabled={busyAction !== null}
            onClick={() => void handleSyncFromVcenter()}
            title="Read the snapshot tree from the host again"
          >
            <RefreshCw size={12} /> Sync from host
          </button>
          {isVcenterBacked && !consolidationNeeded && (
            <button
              className="btn"
              disabled={busyAction !== null}
              onClick={() => void handleConsolidateDisks()}
              title="Run ConsolidateVMDisks_Task on hypervisor"
            >
              <Layers size={12} /> Consolidate Disks
            </button>
          )}
          <button
            className="btn"
            disabled={busyAction !== null || treeRows.length === 0}
            onClick={() => void handleDeleteAll()}
          >
            <Trash2 size={12} aria-hidden="true" /> Delete All
          </button>
        </div>
      </div>

      <div
        className="card"
        style={{
          background: "var(--bg-canvas)",
          padding: 12,
          display: "flex",
          flexDirection: "column",
          gap: 10,
        }}
      >
        <div className="row" style={{ gap: 8 }}>
          <input aria-label="Snapshot name"
            className="input"
            placeholder="Snapshot name…"
            value={snapName}
            onChange={(e) => setSnapName(e.target.value)}
            style={{ flex: "1 1 180px" }}
          />
          <input aria-label="Snapshot description"
            className="input"
            placeholder="Description (optional)…"
            value={snapDescription}
            onChange={(e) => setSnapDescription(e.target.value)}
            style={{ flex: "2 1 240px" }}
          />
          <button
            className="btn primary"
            disabled={busyAction !== null || !snapName.trim()}
            onClick={() => void handleTakeSnapshot()}
          >
            <Camera size={13} /> Take Snapshot
          </button>
        </div>
        <div className="row" style={{ gap: 16, fontSize: 12.5, color: "var(--fg-secondary)" }}>
          <label className="row" style={{ gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={includeMemory}
              onChange={(e) => setIncludeMemory(e.target.checked)}
            />
            Include VM memory
          </label>
          <label className="row" style={{ gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={quiesceGuest}
              onChange={(e) => setQuiesceGuest(e.target.checked)}
            />
            Quiesce guest file system
          </label>
        </div>
      </div>

      {treeRows.length === 0 ? (
        <div style={{ color: "var(--fg-muted)", fontSize: 13, padding: "6px 2px" }}>
          No snapshots recorded for this virtual machine.
        </div>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Snapshot Branch</th>
              <th>Badges</th>
              <th>State</th>
              <th>Created</th>
              <th style={{ textAlign: "right" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {treeRows.map((node) => (
              <tr key={node.id}>
                <td>
                  <div
                    style={{
                      paddingLeft: node.depth * 20,
                      display: "flex",
                      flexDirection: "column",
                      gap: 2,
                    }}
                  >
                    <div className="row" style={{ gap: 6 }}>
                      {node.depth > 0 && (
                        <span
                          className="mono"
                          style={{ color: "var(--fg-muted)", fontSize: 12 }}
                          aria-hidden="true"
                        >
                          └─
                        </span>
                      )}
                      <strong>{node.name}</strong>
                      {node.external_id && (
                        <span className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>
                          ({node.external_id})
                        </span>
                      )}
                    </div>
                    {node.description && (
                      <span style={{ fontSize: 12, color: "var(--fg-secondary)" }}>
                        {node.description}
                      </span>
                    )}
                  </div>
                </td>
                <td>
                  <div className="row" style={{ gap: 5 }}>
                    {node.is_current && <span className="badge ok">Current</span>}
                    {node.include_memory && <span className="badge neutral">Memory</span>}
                    {node.quiesced && (
                      <span className="badge neutral">
                        <ShieldCheck size={11} /> Quiesced
                      </span>
                    )}
                  </div>
                </td>
                <td className="mono">{node.power_state}</td>
                <td className="mono" style={{ fontSize: 12 }}>
                  {node.created_at.slice(0, 19).replace("T", " ")}
                </td>
                <td>
                  <div className="row" style={{ justifyContent: "flex-end", gap: 6, flexWrap: "nowrap" }}>
                    <button
                      className="btn"
                      disabled={busyAction !== null}
                      onClick={() => void handleRevert(node)}
                      title="Revert VM to this snapshot"
                    >
                      <RotateCcw size={12} aria-hidden="true" /> Revert
                    </button>
                    <button
                      className="btn"
                      disabled={busyAction !== null}
                      onClick={() => void handleDeleteNode(node, false)}
                      title="Delete this snapshot only"
                    >
                      <Trash2 size={12} aria-hidden="true" /> Delete
                    </button>
                    {node.has_children && (
                      <button
                        className="btn"
                        disabled={busyAction !== null}
                        onClick={() => void handleDeleteNode(node, true)}
                        title="Delete this snapshot and all descendant snapshots"
                      >
                        <Trash2 size={12} aria-hidden="true" /> Delete Subtree
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
