import React, { useEffect, useMemo, useRef, useState } from "react";
import { Copy, HeartPulse, Network, RefreshCw, Server, ShieldCheck, Trash2, Upload } from "lucide-react";

interface Props {
  token: string;
  clusters: Array<Record<string, unknown>>;
  hosts: Array<Record<string, unknown>>;
  vms: Array<Record<string, unknown>>;
  onEnroll?: (clusterId: string) => void;
}

type Json = Record<string, unknown>;
type Fence = { type: "redfish" | "ipmi" | "none"; url: string; username: string; password: string; system_id: string; insecure: boolean };

const emptyFence = (): Fence => ({ type: "redfish", url: "", username: "root", password: "", system_id: "", insecure: true });

function fenceFromStatus(raw: Json | null | undefined): Fence | null {
  if (!raw || typeof raw.type !== "string") return null;
  if (raw.type === "none") return { ...emptyFence(), type: "none", username: "" };
  if (raw.type === "ipmi") return { ...emptyFence(), type: "ipmi", url: String(raw.host || ""), username: String(raw.username || "") };
  if (raw.type === "redfish") {
    return {
      type: "redfish",
      url: String(raw.url || ""),
      username: String(raw.username || "root"),
      password: "",
      system_id: String(raw.system_id || ""),
      insecure: raw.insecure !== false,
    };
  }
  return null;
}

function canPreserveFencePassword(f: Fence, reported: Fence | undefined): boolean {
  return (
    !f.password &&
    reported !== undefined &&
    f.type !== "none" &&
    reported.type === f.type &&
    reported.url === f.url &&
    reported.username === f.username &&
    (f.type !== "redfish" || reported.system_id === f.system_id)
  );
}

function fenceToPayload(f: Fence, reported: Fence | undefined): Json {
  if (f.type === "none") return { type: "none" };
  const keep = canPreserveFencePassword(f, reported);
  if (f.type === "ipmi") {
    return keep ? { type: "ipmi", host: f.url, username: f.username, preserve_password: true } : { type: "ipmi", host: f.url, username: f.username, password: f.password };
  }
  return keep
    ? { type: "redfish", url: f.url, username: f.username, preserve_password: true, system_id: f.system_id || undefined, insecure: f.insecure }
    : { type: "redfish", url: f.url, username: f.username, password: f.password, system_id: f.system_id || undefined, insecure: f.insecure };
}

function passwordPlaceholder(f: Fence, reported: Fence | undefined): string {
  return canPreserveFencePassword(f, reported) ? "kept unless changed" : "";
}

/**
 * Redacted fence settings reported by the HA agents (`self_fence` for each reachable host itself and `peers[].fence`
 * for its peers). Even if all peers of a survivor are down on initial page load, `self_fence` tells the survivor's own
 * setting; with HA off everywhere nothing is retained.
 */
function mergeReportedFences(prev: Readonly<Record<string, Fence>>, agents: Json[]): Readonly<Record<string, Fence>> {
  const enabled: Array<{ hostId: string; status: Json }> = [];
  for (const a of agents) {
    const st = a.status as Json | null | undefined;
    if (st && st.enabled === true) enabled.push({ hostId: String(a.host_id || st.host_id || ""), status: st });
  }
  if (enabled.length === 0) return {};
  const next: Record<string, Fence> = { ...prev };
  for (const { hostId, status } of enabled) {
    const selfForm = fenceFromStatus(status.self_fence as Json | undefined);
    if (hostId && selfForm) next[hostId] = selfForm;
    for (const peer of (status.peers as Json[]) || []) {
      const peerId = String(peer.host_id || "");
      const peerForm = fenceFromStatus(peer.fence as Json | undefined);
      if (peerId && peerForm) next[peerId] = peerForm;
    }
  }
  return next;
}

/** Cluster-wide control of opensphere-hostd host services: overlays, DFW push, HA agents, replication. */
export function HostServicesView({ token, clusters, hosts, vms, onEnroll }: Props) {
  const [cluster, setCluster] = useState(String(clusters[0]?.id || ""));
  const [status, setStatus] = useState<Json | null>(null);
  const [ha, setHa] = useState<Json | null>(null);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  /** Non-secret fence settings reported by reachable HA agents (self + peers), kept across peer outages. */
  const [reportedFences, setReportedFences] = useState<Readonly<Record<string, Fence>>>({});
  const loadSeq = useRef(0);
  /** The cluster on screen now; an action started on another cluster keeps its own `cluster` in its closure. */
  const shownCluster = useRef(cluster);
  shownCluster.current = cluster;

  const [ovId, setOvId] = useState("web");
  const [ovVni, setOvVni] = useState("5001");
  const [ovType, setOvType] = useState<"geneve" | "vxlan">("geneve");

  const [dsDir, setDsDir] = useState("/datastore/nfs01");
  const [isoAddr, setIsoAddr] = useState("");
  const [fences, setFences] = useState<Record<string, Fence>>({});

  const [repVm, setRepVm] = useState("");
  const [repTarget, setRepTarget] = useState("");
  const [repStatus, setRepStatus] = useState<Json | null>(null);

  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  const hostdHosts = useMemo(() => hosts.filter((h) => h.driver === "hostd" && h.cluster_id === cluster), [hosts, cluster]);
  const hostdVms = useMemo(() => vms.filter((v) => hostdHosts.some((h) => h.id === v.host_id)), [vms, hostdHosts]);

  async function req(method: string, path: string, body?: unknown): Promise<Json> {
    const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const j = (await r.json().catch(() => ({}))) as Json;
    if (!r.ok) throw new Error(String(j.detail || j.error || `HTTP ${r.status}`));
    return j;
  }

  async function load() {
    // a refresh requested for a cluster that is no longer shown (an action that finished after a switch) is dropped
    if (cluster !== shownCluster.current) return;
    const seq = ++loadSeq.current;
    if (!cluster || hostdHosts.length === 0) {
      setStatus(null);
      setHa(null);
      return;
    }
    try {
      const [s, h] = await Promise.all([req("GET", `/api/v1/clusters/${encodeURIComponent(cluster)}/host-services`), req("GET", `/api/v1/clusters/${encodeURIComponent(cluster)}/ha/agents`)]);
      // an answer for an earlier poll or another cluster must not overwrite what is shown now
      if (seq !== loadSeq.current || cluster !== shownCluster.current) return;
      setStatus(s);
      setHa(h);
      setReportedFences((prev) => mergeReportedFences(prev, (h.agents as Json[]) || []));
    } catch (e) {
      setNotice({ ok: false, text: e instanceof Error ? e.message : String(e) });
    }
  }

  useEffect(() => {
    // nothing of the previous cluster stays on screen while this one loads
    setStatus(null);
    setHa(null);
    setReportedFences({});
    void load();
    const t = setInterval(() => {
      if (document.visibilityState !== "hidden") void load();
    }, 5000);
    const onVis = () => {
      if (document.visibilityState === "visible") void load();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", onVis);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cluster, hostdHosts.length]);

  async function run(label: string, fn: () => Promise<Json>) {
    setBusy(true);
    setNotice(null);
    try {
      const r = await fn();
      const results = (r.results as Array<{ host_name: string; ok: boolean; error?: string }>) || [];
      const failed = results.filter((x) => !x.ok);
      const mode = r.dry_run ? " (dry run: set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to execute)" : "";
      const warn = Array.isArray(r.warnings) && r.warnings.length ? ` · ${(r.warnings as string[]).join(" · ")}` : "";
      setNotice({
        ok: r.ok !== false && failed.length === 0,
        text: failed.length ? `${label}: failed on ${failed.map((f) => `${f.host_name} (${f.error})`).join(", ")}` : `${label}: ok on ${results.length || 1} host(s)${mode}${warn}`,
      });
      await load();
    } catch (e) {
      setNotice({ ok: false, text: `${label}: ${e instanceof Error ? e.message : String(e)}` });
    } finally {
      setBusy(false);
    }
  }

  const c = encodeURIComponent(cluster);
  const statusHosts = (status?.hosts as Json[]) || [];
  const agents = (ha?.agents as Json[]) || [];
  /** Uses operator edits first, then the HA agent's own redacted fence summary, then the blank default. */
  const fenceFor = (id: string): Fence => fences[id] || reportedFences[id] || emptyFence();
  const setFence = (id: string, patch: Partial<Fence>) => setFences((f) => ({ ...f, [id]: { ...fenceFor(id), ...patch } }));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <Server size={16} />
            <strong>Host Services (opensphere-hostd)</strong>
            <select className="select" value={cluster} onChange={(e) => setCluster(e.target.value)} aria-label="Cluster">
              {clusters.map((cl) => (
                <option key={String(cl.id)} value={String(cl.id)}>{String(cl.name)}</option>
              ))}
            </select>
            <span className="badge neutral">{hostdHosts.length} hostd host(s)</span>
            {status && <span className={`badge ${status.live_executed ? "ok" : "warn"}`}>{status.live_executed ? "live" : "dry run"}</span>}
          </div>
          <button className="btn" onClick={() => void load()} disabled={busy}><RefreshCw size={13} /> Refresh</button>
        </div>
        {notice && (
          <div role="status" className="mono" style={{ fontSize: 12.5, padding: "8px 10px", borderRadius: 6, background: "var(--bg-canvas)", color: notice.ok ? "var(--fg-default)" : "var(--danger, #d14343)" }}>
            {notice.text}
          </div>
        )}
        {hostdHosts.length === 0 ? (
          <div className="row" style={{ fontSize: 13, color: "var(--fg-muted)" }}>
            <span>No hosts in this cluster use the <span className="mono">hostd</span> driver. Enroll a bare-metal host with driver <span className="mono">hostd</span> first.</span>
            {onEnroll && <button type="button" className="btn" onClick={() => onEnroll(cluster)}>Enroll host</button>}
          </div>
        ) : (
          <table className="table">
            <thead><tr><th>Host</th><th>Reachable</th><th>KVM</th><th>VTEP</th><th>Segments</th><th>HA</th></tr></thead>
            <tbody>
              {hostdHosts.map((h) => {
                const s = statusHosts.find((x) => x.host_id === h.id) || {};
                const health = (s.health || {}) as Json;
                const segs = (s.segments as Json[]) || [];
                const haSt = (s.ha || {}) as Json;
                return (
                  <tr key={String(h.id)}>
                    <td><strong className="mono">{String(h.name)}</strong></td>
                    <td>
                      {s.reachable === null || s.reachable === undefined ? (
                        <span className="badge neutral">not probed</span>
                      ) : (
                        <span className={`badge ${s.reachable ? "ok" : "err"}`}>{s.reachable ? "yes" : String(s.error || "no")}</span>
                      )}
                    </td>
                    <td className="mono">{health.kvm_ready ? "ready" : "-"}</td>
                    <td className="mono">{String(s.vtep_ip || "-")}</td>
                    <td className="mono">{segs.map((g) => `${String(g.id)} (${String(g.type)} ${String(g.vni)})`).join(", ") || "-"}</td>
                    <td className="mono">{haSt.enabled ? `on${haSt.isolated ? " · ISOLATED" : ""}` : "off"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {hostdHosts.length > 0 && (
        <>
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="row"><Network size={16} /><strong>Overlay segments &amp; distributed firewall</strong></div>
            <div className="row" style={{ flexWrap: "wrap" }}>
              <input className="input mono" value={ovId} onChange={(e) => setOvId(e.target.value)} placeholder="segment id" aria-label="Segment id" style={{ width: 120 }} />
              <input className="input mono" value={ovVni} onChange={(e) => setOvVni(e.target.value)} placeholder="VNI" aria-label="VNI" style={{ width: 90 }} />
              <select className="select" value={ovType} onChange={(e) => setOvType(e.target.value as "geneve" | "vxlan")} aria-label="Encapsulation">
                <option value="geneve">Geneve</option>
                <option value="vxlan">VXLAN</option>
              </select>
              <button className="btn primary" disabled={busy} onClick={() => run(`Deploy ${ovId}`, () => req("POST", `/api/v1/clusters/${c}/overlays`, { id: ovId, vni: Number(ovVni), type: ovType }))}>
                <Upload size={13} /> Deploy to all hosts
              </button>
              <button className="btn danger" disabled={busy} onClick={() => run(`Remove ${ovId}`, () => req("DELETE", `/api/v1/clusters/${c}/overlays/${encodeURIComponent(ovId)}`))}>
                <Trash2 size={13} /> Remove
              </button>
              <span style={{ flex: 1 }} />
              <button className="btn" disabled={busy} onClick={() => run("Push DFW", () => req("POST", `/api/v1/clusters/${c}/dfw/apply`, { family: "bridge" }))}>
                <ShieldCheck size={13} /> Push DFW to overlay bridges
              </button>
            </div>
            <div style={{ fontSize: 12, color: "var(--fg-muted)" }}>Each host gets its own VTEP (the host part of its address) and every other host as a peer. The DFW push sends the compiled ruleset from the DRS / HA / SDN tab.</div>
          </div>

          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="between">
              <div className="row"><HeartPulse size={16} /><strong>HA agents &amp; fencing</strong></div>
              <div className="row">
                <button className="btn danger" disabled={busy} onClick={() => run("Disable HA", () => req("DELETE", `/api/v1/clusters/${c}/ha/agents`))}>Disable</button>
                <button
                  className="btn primary"
                  disabled={busy}
                  onClick={() =>
                    run("Configure HA", () =>
                      req("PUT", `/api/v1/clusters/${c}/ha/agents`, {
                        datastore_dir: dsDir || undefined,
                        isolation_address: isoAddr || undefined,
                        fence: Object.fromEntries(
                          hostdHosts.map((h) => {
                            const hid = String(h.id);
                            return [hid, fenceToPayload(fenceFor(hid), reportedFences[hid])];
                          }),
                        ),
                      }),
                    )
                  }
                >
                  Apply to all hosts
                </button>
              </div>
            </div>
            <div className="row" style={{ flexWrap: "wrap" }}>
              <label className="row" style={{ fontSize: 12.5 }}>Heartbeat datastore <input className="input mono" value={dsDir} onChange={(e) => setDsDir(e.target.value)} style={{ width: 200 }} /></label>
              <label className="row" style={{ fontSize: 12.5 }}>Isolation address <input className="input mono" value={isoAddr} onChange={(e) => setIsoAddr(e.target.value)} placeholder="e.g. NFS server IP" style={{ width: 160 }} /></label>
            </div>
            <table className="table stack">
              <thead><tr><th>Host</th><th>Fence</th><th>BMC URL / host</th><th>User</th><th>Password</th><th>System id</th><th>Agent state</th></tr></thead>
              <tbody>
                {hostdHosts.map((h) => {
                  const id = String(h.id);
                  const f = fenceFor(id);
                  const a = (agents.find((x) => x.host_id === id)?.status || {}) as Json;
                  const peers = (a.peers as Json[]) || [];
                  return (
                    <tr key={id}>
                      <td><strong className="mono">{String(h.name)}</strong></td>
                      <td data-label="Fence">
                        <select className="select" value={f.type} onChange={(e) => setFence(id, { type: e.target.value as Fence["type"] })} aria-label={`Fence type for ${String(h.name)}`}>
                          <option value="redfish">Redfish</option>
                          <option value="ipmi">IPMI</option>
                          <option value="none">None</option>
                        </select>
                      </td>
                      <td data-label="BMC URL / host"><input aria-label={`BMC address for ${String(h.name)}`} className="input mono" value={f.url} onChange={(e) => setFence(id, { url: e.target.value })} placeholder={f.type === "ipmi" ? "bmc host" : "https://idrac"} style={{ width: 170 }} disabled={f.type === "none"} /></td>
                      <td data-label="User"><input aria-label={`BMC user for ${String(h.name)}`} className="input mono" value={f.username} onChange={(e) => setFence(id, { username: e.target.value })} style={{ width: 80 }} disabled={f.type === "none"} /></td>
                      <td data-label="Password"><input aria-label={`BMC password for ${String(h.name)}`} className="input mono" type="password" value={f.password} onChange={(e) => setFence(id, { password: e.target.value })} placeholder={passwordPlaceholder(f, reportedFences[id])} autoComplete="off" style={{ width: 110 }} disabled={f.type === "none"} /></td>
                      <td data-label="System id"><input aria-label={`BMC system id for ${String(h.name)}`} className="input mono" value={f.system_id} onChange={(e) => setFence(id, { system_id: e.target.value })} placeholder="auto" style={{ width: 130 }} disabled={f.type !== "redfish"} /></td>
                      <td data-label="Agent state" className="mono" style={{ fontSize: 12 }}>
                        {a.enabled ? (
                          <>
                            {a.leader === id ? "leader · " : ""}
                            {peers.map((p) => `${String(hosts.find((x) => x.id === p.host_id)?.name || p.host_id)}: ${String(p.state)}`).join(", ") || "no peers"}
                          </>
                        ) : (
                          "off"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <div style={{ fontSize: 12, color: "var(--fg-muted)" }}>Fence credentials are sent to the hosts only; the control plane does not store them. By default a failed host's VMs are restarted elsewhere only after its fence device confirms the host is off.</div>
            <HaProtectedVms agents={agents} hosts={hosts} vms={vms} />
            <HaEvents agents={agents} hosts={hosts} />
          </div>

          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="row"><Copy size={16} /><strong>Synchronous replication</strong></div>
            <div className="row" style={{ flexWrap: "wrap" }}>
              <select className="select" value={repVm} onChange={(e) => setRepVm(e.target.value)} aria-label="VM">
                <option value="">Select VM…</option>
                {hostdVms.map((v) => (
                  <option key={String(v.id)} value={String(v.id)}>{String(v.name)} ({String(hosts.find((h) => h.id === v.host_id)?.name || "")})</option>
                ))}
              </select>
              <select className="select" value={repTarget} onChange={(e) => setRepTarget(e.target.value)} aria-label="Replica host">
                <option value="">Replica host…</option>
                {hostdHosts.filter((h) => h.id !== hostdVms.find((v) => v.id === repVm)?.host_id).map((h) => (
                  <option key={String(h.id)} value={String(h.id)}>{String(h.name)}</option>
                ))}
              </select>
              <button className="btn primary" disabled={busy || !repVm || !repTarget} onClick={() => run("Start replication", () => req("POST", `/api/v1/vms/${encodeURIComponent(repVm)}/replication`, { target_host_id: repTarget }))}>Start</button>
              <button className="btn" disabled={!repVm} onClick={async () => setRepStatus(await req("GET", `/api/v1/vms/${encodeURIComponent(repVm)}/replication`).catch((e) => ({ error: String(e) })))}>Status</button>
              <button className="btn danger" disabled={busy || !repVm} onClick={() => run("Stop replication", () => req("DELETE", `/api/v1/vms/${encodeURIComponent(repVm)}/replication`))}>Stop</button>
            </div>
            {repStatus && <pre className="mono" style={{ fontSize: 12, margin: 0, whiteSpace: "pre-wrap" }}>{JSON.stringify(repStatus.status ?? repStatus, null, 2)}</pre>}
          </div>
        </>
      )}
    </div>
  );
}

function HaEvents({ agents, hosts }: { agents: Json[]; hosts: Array<Record<string, unknown>> }) {
  const events = agents
    .flatMap((a) =>
      (((a.status as Json | null)?.events as Json[]) || []).map((e): Json & { host: string } => ({ ...e, host: String(hosts.find((h) => h.id === a.host_id)?.name || a.host_id) })),
    )
    .filter((e) => /fence|restart|peer\.|isolat/.test(String(e.type)))
    .sort((x, y) => String(y.at).localeCompare(String(x.at)))
    .slice(0, 12);
  if (events.length === 0) return null;
  return (
    <div style={{ background: "var(--bg-canvas)", padding: 10, borderRadius: 6, fontSize: 12 }}>
      <strong>Recent HA events</strong>
      {events.map((e, i) => (
        <div key={i} className="mono" style={{ marginTop: 4 }}>
          {String(e.at).slice(11, 19)} {e.host}: {String(e.type)} {String(e.detail)}
        </div>
      ))}
    </div>
  );
}

/** The VMs the HA agents will restart, from the newest registry entry any reachable agent reports. */
function HaProtectedVms({ agents, hosts, vms }: { agents: Json[]; hosts: Array<Record<string, unknown>>; vms: Array<Record<string, unknown>> }) {
  const newest = new Map<string, Json>();
  for (const a of agents) {
    for (const entry of ((a.status as Json | null)?.registry as Json[]) || []) {
      const seen = newest.get(String(entry.vm_id));
      if (!seen || Number(entry.epoch) > Number(seen.epoch)) newest.set(String(entry.vm_id), entry);
    }
  }
  if (newest.size === 0) return null;
  return (
    <table className="table" aria-label="HA-protected VMs">
      <thead><tr><th>Protected VM</th><th>Running on</th><th>Restart priority</th><th>Ownership epoch</th></tr></thead>
      <tbody>
        {[...newest.values()].map((entry) => (
          <tr key={String(entry.vm_id)}>
            <td><strong className="mono">{String(vms.find((v) => v.id === entry.vm_id)?.name || entry.vm_id)}</strong></td>
            <td className="mono">{String(hosts.find((h) => h.id === entry.owner)?.name || entry.owner)}</td>
            <td className="mono">{String(entry.ha_priority ?? "medium")}</td>
            <td className="mono">{String(entry.epoch)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
