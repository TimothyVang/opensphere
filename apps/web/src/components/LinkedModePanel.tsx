import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Globe,
  RefreshCw,
  Search,
  Server,
} from "lucide-react";

interface LinkedModePanelProps {
  token: string;
  currentRole?: string;
}

interface LinkedModeNodeView {
  host_id: string;
  name: string;
  address: string;
  driver: string;
  instance_uuid: string | null;
  version: string | null;
  appliance_type: string;
  sso_domain: string;
  replication_partners: string[];
  reachable: boolean;
  vm_count: number;
  datastore_count: number;
  network_count: number;
  error?: string;
}

interface ReplicationStatusView {
  source_host_id: string;
  node: string;
  partner: string;
  domain: string;
  status: "IN_SYNC" | "CONVERGING" | "DEGRADED" | "UNREACHABLE";
  change_lag: number | null;
}

interface LinkedModeTopologyView {
  federated_count: number;
  linked_mode_active: boolean;
  sso_domains: string[];
  nodes: LinkedModeNodeView[];
  replication_status: ReplicationStatusView[];
}

interface FederatedSearchMatchView {
  id: string;
  name: string;
  kind: "vm" | "host" | "datastore" | "network";
  host_id: string | null;
  host_name: string | null;
  summary: Record<string, unknown>;
}

interface FederatedSearchResultView {
  query: string;
  total: number;
  vms: FederatedSearchMatchView[];
  hosts: FederatedSearchMatchView[];
  datastores: FederatedSearchMatchView[];
  networks: FederatedSearchMatchView[];
}

function replicationBadgeClass(status: ReplicationStatusView["status"]): string {
  if (status === "IN_SYNC") return "badge ok";
  if (status === "CONVERGING") return "badge warn";
  return "badge danger";
}

export function LinkedModePanel({ token, currentRole }: LinkedModePanelProps) {
  const [topology, setTopology] = useState<LinkedModeTopologyView | null>(null);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searching, setSearching] = useState(false);
  const [searchResults, setSearchResults] = useState<FederatedSearchResultView | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canAdmin = !currentRole || currentRole === "Administrator";

  const loadTopology = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/vcenter/linked-mode/topology", {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(String(data.detail ?? data.error ?? `HTTP ${res.status}`));
      }
      setTopology(data as LinkedModeTopologyView);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadTopology();
  }, [loadTopology]);

  async function handleSyncAll() {
    setSyncing(true);
    setMsg(null);
    setError(null);
    try {
      const res = await fetch("/api/v1/vcenter/linked-mode/actions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "sync_all_nodes" }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(String(data.detail ?? data.error ?? `HTTP ${res.status}`));
      }
      setMsg(
        `Synchronized ${Number(data.succeeded ?? 0)} / ${Number(data.total ?? 0)} linked nodes` +
          (Number(data.failed ?? 0) > 0 ? ` (${Number(data.failed)} failed)` : "."),
      );
      await loadTopology();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSyncing(false);
    }
  }

  async function handleSearch(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = searchQuery.trim();
    if (!trimmed) {
      setSearchResults(null);
      return;
    }
    setSearching(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/vcenter/linked-mode/actions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "federated_search", query: trimmed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(String(data.detail ?? data.error ?? `HTTP ${res.status}`));
      }
      setSearchResults(data as FederatedSearchResultView);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSearching(false);
    }
  }

  const nodes = topology?.nodes ?? [];
  const replication = topology?.replication_status ?? [];
  const domains = topology?.sso_domains ?? [];

  const groupedSearchSections: Array<{ label: string; items: FederatedSearchMatchView[] }> = searchResults
    ? [
        { label: "Virtual Machines", items: searchResults.vms },
        { label: "Hosts / vCenters", items: searchResults.hosts },
        { label: "Datastores", items: searchResults.datastores },
        { label: "Networks", items: searchResults.networks },
      ]
    : [];

  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="between" style={{ flexWrap: "wrap", gap: 8 }}>
        <div className="row">
          <Globe size={16} />
          <strong>Enhanced Linked Mode &amp; Multi-vCenter Federation</strong>
          <span className={topology?.linked_mode_active ? "badge ok" : "badge neutral"}>
            {topology?.linked_mode_active ? "Linked Mode Active" : "Standalone"}
          </span>
        </div>
        <div className="row">
          <button className="btn" onClick={() => void loadTopology()} disabled={loading || syncing}>
            <RefreshCw size={13} /> Refresh
          </button>
          {canAdmin && (
            <button className="btn primary" onClick={() => void handleSyncAll()} disabled={syncing || loading}>
              <RefreshCw size={13} /> {syncing ? "Syncing…" : "Sync All Linked vCenters"}
            </button>
          )}
        </div>
      </div>

      {msg && (
        <div className="badge ok" style={{ borderRadius: 6, padding: "8px 12px" }}>
          <CheckCircle2 size={13} /> {msg}
        </div>
      )}
      {error && (
        <div className="badge danger" style={{ borderRadius: 6, padding: "8px 12px" }}>
          <AlertTriangle size={13} /> {error}
        </div>
      )}

      <div className="kpi-grid">
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>Federated Nodes</div>
          <div className="mono" style={{ fontSize: 18, marginTop: 6 }}>
            {topology?.federated_count ?? 0}
          </div>
          <div style={{ fontSize: 11.5, color: "var(--fg-muted)", marginTop: 4 }}>
            {nodes.filter((n) => n.reachable).length} reachable
          </div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>SSO Domains</div>
          <div className="row" style={{ flexWrap: "wrap", marginTop: 6 }}>
            {domains.length > 0 ? (
              domains.map((domain) => (
                <span key={domain} className="badge neutral mono">
                  {domain}
                </span>
              ))
            ) : (
              <span className="mono" style={{ fontSize: 12, color: "var(--fg-muted)" }}>
                None detected
              </span>
            )}
          </div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>Replication Links</div>
          <div className="mono" style={{ fontSize: 18, marginTop: 6 }}>
            {replication.length}
          </div>
          <div style={{ fontSize: 11.5, color: "var(--fg-muted)", marginTop: 4 }}>
            {replication.filter((r) => r.status === "IN_SYNC").length} in sync
          </div>
        </div>
      </div>

      <div>
        <div className="row" style={{ marginBottom: 8 }}>
          <Server size={14} />
          <strong>Federated Topology Nodes</strong>
        </div>
        {nodes.length > 0 ? (
          <table className="table">
            <thead>
              <tr>
                <th>Node</th>
                <th>Type</th>
                <th>SSO Domain</th>
                <th>Version</th>
                <th>Inventory</th>
                <th>Partners</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {nodes.map((node) => (
                <tr key={node.host_id}>
                  <td>
                    <div className="mono">{node.name}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>
                      {node.address}
                    </div>
                  </td>
                  <td className="mono">{node.appliance_type}</td>
                  <td className="mono">{node.sso_domain}</td>
                  <td className="mono">{node.version ?? "-"}</td>
                  <td className="mono">
                    {node.vm_count} VMs / {node.datastore_count} DS / {node.network_count} Net
                  </td>
                  <td className="mono">
                    {node.replication_partners.length > 0
                      ? node.replication_partners.join(", ")
                      : "-"}
                  </td>
                  <td>
                    <span className={node.reachable ? "badge ok" : "badge danger"}>
                      {node.reachable ? "Reachable" : "Unreachable"}
                    </span>
                    {node.error && (
                      <div style={{ fontSize: 11, color: "var(--fg-muted)", marginTop: 2 }}>
                        {node.error}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="mono" style={{ fontSize: 12, color: "var(--fg-muted)" }}>
            No federated vCenter or simulator nodes enrolled.
          </div>
        )}
      </div>

      <div>
        <div className="row" style={{ marginBottom: 8 }}>
          <GitBranch size={14} />
          <strong>SSO Replication Status</strong>
        </div>
        {replication.length > 0 ? (
          <table className="table">
            <thead>
              <tr>
                <th>Node</th>
                <th>Partner</th>
                <th>Domain</th>
                <th>Status</th>
                <th>Change Lag</th>
              </tr>
            </thead>
            <tbody>
              {replication.map((row, idx) => (
                <tr key={`${row.source_host_id}-${row.node}-${row.partner}-${idx}`}>
                  <td className="mono">{row.node}</td>
                  <td className="mono">{row.partner}</td>
                  <td className="mono">{row.domain}</td>
                  <td>
                    <span className={replicationBadgeClass(row.status)}>{row.status}</span>
                  </td>
                  <td className="mono">{row.change_lag === null ? "-" : String(row.change_lag)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="mono" style={{ fontSize: 12, color: "var(--fg-muted)" }}>
            No live replication agreements reported.
          </div>
        )}
      </div>

      <div>
        <div className="row" style={{ marginBottom: 8 }}>
          <Search size={14} />
          <strong>Federated Inventory Search</strong>
        </div>
        <form onSubmit={handleSearch} className="row" style={{ gap: 8, marginBottom: 10 }}>
          <input
            className="input mono"
            style={{ flex: 1 }}
            aria-label="Federated inventory search"
            placeholder="Search VMs, hosts, datastores, or networks across all linked vCenters…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <button className="btn primary" type="submit" disabled={searching || !searchQuery.trim()}>
            <Search size={13} /> {searching ? "Searching…" : "Search"}
          </button>
        </form>

        {searchResults && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="mono" style={{ fontSize: 12, color: "var(--fg-muted)" }}>
              {searchResults.total} match{searchResults.total === 1 ? "" : "es"} for &quot;{searchResults.query}&quot;
            </div>
            {groupedSearchSections
              .filter((section) => section.items.length > 0)
              .map((section) => (
                <div key={section.label}>
                  <div className="section-label" style={{ padding: 0, marginBottom: 4 }}>
                    {section.label} ({section.items.length})
                  </div>
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Host / vCenter</th>
                        <th>ID</th>
                      </tr>
                    </thead>
                    <tbody>
                      {section.items.map((item) => (
                        <tr key={`${item.kind}-${item.id}`}>
                          <td className="mono">{item.name}</td>
                          <td className="mono">{item.host_name ?? item.host_id ?? "-"}</td>
                          <td className="mono">{item.id}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
          </div>
        )}
      </div>
    </section>
  );
}
