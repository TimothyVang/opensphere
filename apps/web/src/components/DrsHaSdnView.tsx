import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Copy,
  Cpu,
  Download,
  FileCode2,
  Flame,
  Plus,
  RefreshCw,
  Scissors,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { DvsManagementPanel } from "./DvsManagementPanel";

interface Props {
  token: string;
  clusters: Array<Record<string, unknown>>;
  hosts: Array<Record<string, unknown>>;
  onRefresh: () => void;
}

export function DrsHaSdnView({ token, clusters, hosts, onRefresh }: Props) {
  const [selectedCluster, setSelectedCluster] = useState(String(clusters[0]?.id || "cls-prod"));
  /** The cluster on screen now; a slower answer for another cluster is dropped. */
  const shownCluster = useRef(selectedCluster);
  shownCluster.current = selectedCluster;
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const drs = report?.cluster_id === selectedCluster ? report : null;
  const [pools, setPools] = useState<Array<Record<string, unknown>>>([]);
  const [affinity, setAffinity] = useState<Array<Record<string, unknown>>>([]);
  const [dfwRules, setDfwRules] = useState<Array<Record<string, unknown>>>([]);
  const [backups, setBackups] = useState<Array<Record<string, unknown>>>([]);
  const [pktSrc, setPktSrc] = useState("192.168.99.10");
  const [pktDst, setPktDst] = useState("8.8.8.8");
  const [pktPort, setPktPort] = useState("443");
  const [pktDir, setPktDir] = useState<"INGRESS" | "EGRESS">("EGRESS");
  const [pktEval, setPktEval] = useState<Record<string, unknown> | null>(null);
  const [compiledExport, setCompiledExport] = useState<{
    format: "nftables" | "ovs-ofctl";
    title: string;
    sha256: string;
    summary: string;
    content: string;
    filename: string;
  } | null>(null);
  const [retentionCount, setRetentionCount] = useState("3");
  const [loaded, setLoaded] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  /** The moves on screen for review, kept as shown so the server can refuse a plan that changed since. */
  const [review, setReview] = useState<Array<Record<string, unknown>> | null>(null);
  const [rebalancing, setRebalancing] = useState(false);

  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

  async function load() {
    const [d, p, a, f, b] = await Promise.all([
      fetch(`/api/v1/clusters/${encodeURIComponent(selectedCluster)}/drs`, { headers }).then((r) => r.json()),
      fetch("/api/v1/resource-pools", { headers }).then((r) => r.json()),
      fetch("/api/v1/affinity-rules", { headers }).then((r) => r.json()),
      fetch("/api/v1/firewall/rules", { headers }).then((r) => r.json()),
      fetch("/api/v1/backups", { headers }).then((r) => r.json()),
    ]);
    if (selectedCluster !== shownCluster.current) return;
    setReport(d);
    setPools(p.items || []);
    setAffinity(a.items || []);
    setDfwRules(f.items || []);
    setBackups(b.items || []);
  }

  useEffect(() => {
    setReview(null);
    load().finally(() => setLoaded(true));
  }, [selectedCluster, token]);

  async function runDrs(moves: Array<Record<string, unknown>>) {
    setRebalancing(true);
    try {
      const res = await fetch(`/api/v1/clusters/${encodeURIComponent(selectedCluster)}/drs/rebalance`, {
        method: "POST",
        headers,
        body: JSON.stringify({ expected_moves: moves.map(({ vm_id, from_host_id, to_host_id }) => ({ vm_id, from_host_id, to_host_id })) }),
      });
      const r = (await res.json().catch(() => ({}))) as { migrations_executed?: number; detail?: string };
      const done = r.migrations_executed === 1 ? "1 migration" : `${r.migrations_executed ?? 0} migrations`;
      setNotice(
        !res.ok
          ? `Error: ${r.detail || res.statusText}`
          : moves.every(isSimulated)
            ? `Simulated ${done}. No real VM moved.`
            : `Sent ${done} to the hypervisor. They may still be running; check each result in the task list.`,
      );
      await load();
      onRefresh();
    } catch {
      setNotice("Error: lost contact with the server. Check where the VMs are running before trying again.");
    } finally {
      setReview(null);
      setRebalancing(false);
    }
  }

  function isSimulated(move: Record<string, unknown>): boolean {
    return [move.from_host_id, move.to_host_id].every((id) => hosts.find((h) => h.id === id)?.driver === "simulator");
  }

  async function triggerHa(hostId: string) {
    const r = await fetch(`/api/v1/hosts/${encodeURIComponent(hostId)}/failover-ha`, { method: "POST", headers, body: "{}" }).then((x) => x.json());
    setNotice(`OpenHA failed over ${r.failed_over?.length ?? 0} VM(s) off ${r.failed_host?.name}.`);
    await load();
    onRefresh();
  }

  async function recoverHost(hostId: string) {
    await fetch(`/api/v1/hosts/${encodeURIComponent(hostId)}/recover`, { method: "POST", headers, body: "{}" });
    setNotice("Host recovered and rejoined cluster.");
    await load();
    onRefresh();
  }

  async function testPacket(e: React.FormEvent) {
    e.preventDefault();
    const r = await fetch("/api/v1/firewall/evaluate", {
      method: "POST",
      headers,
      body: JSON.stringify({ src_ip: pktSrc, dst_ip: pktDst, protocol: "TCP", port: Number(pktPort), direction: pktDir }),
    }).then((x) => x.json());
    setPktEval(r);
    load();
  }

  async function exportNftables() {
    const r = await fetch("/api/v1/firewall/export/nftables", { headers }).then((x) => x.json());
    setCompiledExport({
      format: "nftables",
      title: `Linux nftables (${r.table || "inet opensphere_dfw"})`,
      sha256: String(r.sha256 || ""),
      summary: `${r.rules_count ?? 0} rules · ${r.networks_count ?? 0} networks · default ${r.default_policy || "drop"}`,
      content: String(r.ruleset || ""),
      filename: "opensphere-dfw.nft",
    });
  }

  async function exportOvsFlows() {
    const r = await fetch("/api/v1/firewall/export/ovs", { headers }).then((x) => x.json());
    setCompiledExport({
      format: "ovs-ofctl",
      title: `Open vSwitch ovs-ofctl (${Array.isArray(r.bridges) ? r.bridges.join(", ") : "br-opensphere"})`,
      sha256: String(r.sha256 || ""),
      summary: `${r.flows_count ?? 0} flows · ${r.rules_count ?? 0} rules · ${r.networks_count ?? 0} networks`,
      content: String(r.script || ""),
      filename: "opensphere-ovs-flows.sh",
    });
  }

  async function copyExport() {
    if (!compiledExport) return;
    try {
      await navigator.clipboard.writeText(compiledExport.content);
      setNotice(`Copied ${compiledExport.format} ruleset to clipboard.`);
    } catch {
      setNotice("Copy failed: the browser blocked it. Download the file instead.");
    }
  }

  function downloadExport() {
    if (!compiledExport) return;
    const blob = new Blob([compiledExport.content], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = compiledExport.filename;
    a.click();
    setNotice(`Downloaded ${compiledExport.filename}`);
  }

  async function pruneBackups() {
    const keep = Math.max(1, Number(retentionCount) || 3);
    const res = await fetch("/api/v1/backups/prune", {
      method: "POST",
      headers,
      body: JSON.stringify({ retention_count: keep }),
    });
    const r = await res.json();
    if (res.ok) {
      setNotice(`Pruned ${r.deleted_count} older backup(s) (kept ${r.kept_count}, freed ${r.freed_mb} MB).`);
      await load();
      onRefresh();
    } else {
      setNotice(`Prune failed: ${r.detail || res.statusText}`);
    }
  }

  const recs = (drs?.recommendations as Array<Record<string, unknown>> | undefined) || [];
  const hostLoads = (drs?.host_loads as Array<Record<string, unknown>> | undefined) || [];

  if (!loaded) return <div className="card os-gen-muted os-view-loading" role="status">Loading view…</div>;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {notice && <div className={`badge ${notice.startsWith("Error") || notice.toLowerCase().includes("failed") ? "err" : "ok"}`} style={{ borderRadius: 6, padding: "8px 12px" }}>{notice}</div>}

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <Cpu size={16} />
            <strong>OpenDRS &amp; OpenHA Cluster Engine</strong>
            <select aria-label="Cluster" className="select" value={selectedCluster} disabled={rebalancing} onChange={(e) => setSelectedCluster(e.target.value)}>
              {clusters.map((c) => (
                <option key={String(c.id)} value={String(c.id)}>{String(c.name)}</option>
              ))}
            </select>
            {drs ? (
              <span className={`badge ${drs.balanced ? "ok" : "warn"}`}>
                Imbalance: {String(drs.imbalance_score ?? 0)}% · {drs.balanced ? "Balanced" : `${recs.length} recommendation(s)`}
              </span>
            ) : (
              <span className="badge neutral">Checking balance…</span>
            )}
          </div>
          {hosts.some((h) => h.cluster_id === selectedCluster && h.driver === "esxi-bridge") ? (
            <span className="badge neutral" title="On ESXi hosts, DRS and HA are vCenter features. OpenSphere does not run them.">DRS / HA need vCenter</span>
          ) : (
            <button className="btn primary" aria-expanded={review !== null} onClick={() => setReview(review ? null : recs)} disabled={recs.length === 0 || rebalancing}>
              <Zap size={13} /> Review moves
            </button>
          )}
        </div>

        {review && (
          <section aria-label="Rebalance plan" style={{ background: "var(--bg-canvas)", padding: 12, borderRadius: 6, fontSize: 12.5, display: "flex", flexDirection: "column", gap: 10 }}>
            <strong>
              {review.length === 1 ? "1 VM" : `${review.length} VMs`} will {review.every(isSimulated) ? "move in a simulation of" : "be migrated in"} {String(clusters.find((c) => c.id === selectedCluster)?.name ?? selectedCluster)}
            </strong>
            {review.every(isSimulated) && <span style={{ color: "var(--fg-muted)" }}>These hosts are simulated. No real VM will move.</span>}
            {review.map((r) => (
              <div key={String(r.vm_id)}>
                <div className="mono" style={{ overflowWrap: "anywhere" }}><strong>{String(r.vm_name)}</strong>: {String(r.from_host_name)} → {String(r.to_host_name)}</div>
                <div style={{ color: "var(--fg-muted)" }}>{String(r.reason)}</div>
              </div>
            ))}
            <div className="row">
              <button className="btn primary" disabled={rebalancing} onClick={() => void runDrs(review)}>{rebalancing ? "Migrating…" : review.length === 1 ? "Migrate 1 VM" : `Migrate ${review.length} VMs`}</button>
              <button className="btn" disabled={rebalancing} onClick={() => setReview(null)}>Cancel</button>
            </div>
          </section>
        )}

        <table className="table stack">
          <thead><tr><th>Host</th><th>Driver</th><th>VMs</th><th>Allocated vCPU</th><th>Allocated RAM</th><th>Score</th><th>HA</th></tr></thead>
          <tbody>
            {hosts.filter((h) => h.cluster_id === selectedCluster).map((h) => {
              const load = hostLoads.find((l) => l.host_id === h.id);
              const failed = h.status === "failed";
              return (
                <tr key={String(h.id)}>
                  <td>
                    <span className={`dot ${failed ? "err" : "ok"}`} style={{ display: "inline-block", marginRight: 8 }} />
                    <strong className="mono">{String(h.name)}</strong>
                  </td>
                  <td data-label="Driver"><span className="badge neutral mono">{String(h.driver)}</span></td>
                  <td data-label="VMs" className="mono">{String(load?.vm_count ?? 0)}</td>
                  <td data-label="Allocated vCPU" className="mono">{String(load?.allocated_vcpus ?? 0)} / {String(h.cpu_cores)}</td>
                  <td data-label="Allocated RAM" className="mono">{Math.round(Number(load?.allocated_mem_mb ?? 0) / 1024)} / {Math.round(Number(h.memory_mb) / 1024)} GiB</td>
                  <td data-label="Score" className="mono">{String(load?.utilization_score ?? 0)}%</td>
                  <td data-label="HA">
                    {h.driver === "esxi-bridge" ? (
                      <span style={{ color: "var(--fg-muted)" }} data-tooltip="HA on ESXi hosts is a vCenter feature">Needs vCenter</span>
                    ) : failed ? (
                      <button className="btn primary" aria-label={`Recover Host ${String(h.name)}`} onClick={() => recoverHost(String(h.id))}><RefreshCw size={12} /> Recover Host</button>
                    ) : (
                      <button
                        className="btn danger"
                        aria-label={`HA Failover ${String(h.name)}`}
                        title="Mark this host failed and live-migrate its VMs to the healthiest host in the cluster"
                        onClick={() => window.confirm(`Fail over ${String(h.name)}? Its VMs will be live-migrated to other hosts.`) && triggerHa(String(h.id))}
                      >
                        <AlertTriangle size={12} /> HA Failover
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>

        <div className="row" style={{ fontSize: 12, color: "var(--fg-muted)", gap: "4px 20px" }}>
          <span>Resource Pools: {pools.map((p) => String(p.name)).join(", ") || "None"}</span>
          <span>Affinity Rules: {affinity.map((a) => `${String(a.name)} (${String(a.rule_type)})`).join(", ") || "None"}</span>
        </div>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <Flame size={16} />
            <strong>OpenSDN Distributed Firewall (L3/L4 Microsegmentation)</strong>
            <span className="badge neutral">{dfwRules.length} rules · Zero-Trust Default Deny</span>
          </div>
          <div className="row">
            <button className="btn" onClick={exportNftables} data-testid="export-nftables-btn">
              <FileCode2 size={13} /> Export nftables
            </button>
            <button className="btn" onClick={exportOvsFlows} data-testid="export-ovs-btn">
              <FileCode2 size={13} /> Export OVS Flows
            </button>
          </div>
        </div>

        <table className="table">
          <thead><tr><th>Prio</th><th>Rule Name</th><th>Dir</th><th>Action</th><th>Proto</th><th>Source -&gt; Dest : Ports</th><th>Hits</th></tr></thead>
          <tbody>
            {dfwRules.map((r) => (
              <tr key={String(r.id)}>
                <td className="mono">{String(r.priority)}</td>
                <td><strong>{String(r.name)}</strong></td>
                <td className="mono">{String(r.direction)}</td>
                <td><span className={`badge ${r.action === "ALLOW" ? "ok" : "err"}`}>{String(r.action)}</span></td>
                <td className="mono">{String(r.protocol)}</td>
                <td className="mono" style={{ fontSize: 12 }}>{String(r.src_cidr)} -&gt; {String(r.dst_cidr)} :{String(r.port_range)}</td>
                <td className="mono">{String(r.hits)}</td>
              </tr>
            ))}
          </tbody>
        </table>

        <form className="row os-labeled-row" onSubmit={testPacket}>
          <label>Source IP
            <input className="input mono" value={pktSrc} onChange={(e) => setPktSrc(e.target.value)} style={{ width: 140 }} />
          </label>
          <label>Destination IP
            <input className="input mono" value={pktDst} onChange={(e) => setPktDst(e.target.value)} style={{ width: 140 }} />
          </label>
          <label>Destination port
            <input className="input mono" inputMode="numeric" value={pktPort} onChange={(e) => setPktPort(e.target.value)} style={{ width: 100 }} />
          </label>
          <label>Direction
            <select className="select" value={pktDir} onChange={(e) => setPktDir(e.target.value as "INGRESS" | "EGRESS")}>
              <option value="EGRESS">EGRESS</option>
              <option value="INGRESS">INGRESS</option>
            </select>
          </label>
          <button type="submit" className="btn">Test Packet Policy</button>
          {pktEval && (
            <span className={`badge ${pktEval.action === "ALLOW" ? "ok" : "err"}`}>
              {pktEval.action === "ALLOW" ? <ShieldCheck size={13} /> : <ShieldAlert size={13} />}
              {String(pktEval.action)} ({String(pktEval.matched_rule_name)})
            </span>
          )}
        </form>

        {compiledExport && (
          <div style={{ background: "var(--bg-canvas)", border: "1px solid var(--border-subtle)", borderRadius: 6, padding: 12 }}>
            <div className="between" style={{ marginBottom: 8 }}>
              <div className="row">
                <strong>{compiledExport.title}</strong>
                <span className="badge ok mono">{compiledExport.summary}</span>
                <span className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>sha256:{compiledExport.sha256.slice(0, 14)}…</span>
              </div>
              <div className="row">
                <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={copyExport}><Copy size={12} /> Copy</button>
                <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5 }} onClick={downloadExport}><Download size={12} /> Download</button>
              </div>
            </div>
            <pre
              className="mono"
              data-testid="sdn-ruleset-viewer"
              style={{ margin: 0, maxHeight: 240, overflow: "auto", fontSize: 11.5, lineHeight: 1.5, color: "var(--fg-secondary)" }}
            >
              {compiledExport.content}
            </pre>
          </div>
        )}
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 10 }}>
          <div>
            <strong>Built-In VM Backups ({backups.length})</strong>
            <span style={{ fontSize: 12, color: "var(--fg-muted)", marginLeft: 10 }}>SHA-256 verified point-in-time recovery</span>
          </div>
          <div className="row">
            <span style={{ fontSize: 12, color: "var(--fg-muted)" }}>Keep newest:</span>
            <input aria-label="Recovery points to keep"
              className="input mono"
              type="number"
              min={1}
              max={100}
              value={retentionCount}
              onChange={(e) => setRetentionCount(e.target.value)}
              style={{ width: 64, padding: "4px 8px" }}
            />
            <button className="btn" onClick={pruneBackups} data-testid="prune-backups-btn">
              <Scissors size={12} /> Prune Retention
            </button>
          </div>
        </div>
        {backups.length === 0 ? (
          <div style={{ color: "var(--fg-muted)", fontSize: 12.5 }}>No backups yet — capture one from any VM in the Fleet tab.</div>
        ) : (
          <table className="table stack">
            <thead><tr><th>VM</th><th>Policy</th><th>Size</th><th>SHA-256</th><th>Created</th><th></th></tr></thead>
            <tbody>
              {backups.map((b) => (
                <tr key={String(b.id)}>
                  <td><strong>{String(b.vm_name)}</strong></td>
                  <td data-label="Policy" className="mono">{String(b.policy)}</td>
                  <td data-label="Size" className="mono">{String(b.size_mb)} MB</td>
                  <td data-label="SHA-256" className="mono" style={{ fontSize: 11 }}>{String(b.sha256).slice(0, 18)}…</td>
                  <td data-label="Created" className="mono" style={{ fontSize: 12 }}>{String(b.created_at).slice(0, 19).replace("T", " ")}</td>
                  <td>
                    <button
                      className="btn"
                      aria-label={`Restore Clone of ${String(b.vm_name)}`}
                      onClick={async () => {
                        const r = await fetch(`/api/v1/backups/${encodeURIComponent(String(b.id))}/restore`, {
                          method: "POST",
                          headers,
                          body: "{}",
                        });
                        const data = (await r.json().catch(() => ({}))) as { detail?: string };
                        if (!r.ok) {
                          setNotice(`Error: ${data.detail || r.statusText}`);
                          return;
                        }
                        setNotice(`Restored VM from backup ${String(b.id)}`);
                        onRefresh();
                      }}
                    >
                      <Plus size={12} /> Restore Clone
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <DvsManagementPanel token={token} hosts={hosts} onRefresh={onRefresh} />
    </div>
  );
}
