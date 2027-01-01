import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Cpu,
  Play,
  Power,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  Square,
  Wrench,
} from "lucide-react";
import { HostNetworkingPanel } from "./HostNetworkingPanel";
import { HostHealthLogsPanel } from "./HostHealthLogsPanel";

export interface EsxiHostManageViewProps {
  token: string;
  hosts: Array<Record<string, unknown>>;
  isAdmin: boolean;
  onRefresh: () => void;
  notify: (msg: string) => void;
  onEnroll?: () => void;
}

interface EsxiHostNode {
  external_id: string;
  name: string;
  connection_state: string;
  power_state: string;
  in_maintenance_mode: boolean;
  vendor: string;
  model: string;
  cpu_model: string;
  cpu_cores: number;
  cpu_mhz: number;
  cpu_usage_pct: number;
  memory_mb: number;
  memory_used_mb: number;
  version: string;
}

interface EsxiServiceItem {
  host_external_id: string;
  key: string;
  label: string;
  running: boolean;
  policy: "on" | "off" | "automatic";
}

interface EsxiFirewallPort {
  port: number;
  end_port: number | null;
  protocol: string;
  direction: string;
}

interface EsxiFirewallRuleset {
  host_external_id: string;
  key: string;
  label: string;
  enabled: boolean;
  allowed_all: boolean;
  allowed_ips: string[];
  ports: EsxiFirewallPort[];
}

interface FirewallDraft {
  allowedAll: boolean;
  ipsText: string;
}

export function EsxiHostManageView({
  token,
  hosts,
  isAdmin,
  onRefresh,
  notify,
  onEnroll,
}: EsxiHostManageViewProps) {
  const esxiHosts = useMemo(
    () => hosts.filter((h) => String(h.driver) === "esxi-bridge"),
    [hosts],
  );

  const [selectedHostId, setSelectedHostId] = useState<string>(() =>
    esxiHosts[0] ? String(esxiHosts[0].id) : "",
  );
  const [nodes, setNodes] = useState<EsxiHostNode[]>([]);
  const [selectedNodeRef, setSelectedNodeRef] = useState<string>("");
  const [services, setServices] = useState<EsxiServiceItem[]>([]);
  const [rulesets, setRulesets] = useState<EsxiFirewallRuleset[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [config, setConfig] = useState<Record<string, unknown>>({});
  const [ntpText, setNtpText] = useState("");
  const [syslogHost, setSyslogHost] = useState("");
  const [syslogDir, setSyslogDir] = useState("");
  const [defaultRotate, setDefaultRotate] = useState("");
  const [lockdownMode, setLockdownMode] = useState("lockdownDisabled");
  const [lockdownExceptions, setLockdownExceptions] = useState("");
  const [caPem, setCaPem] = useState("");
  const [certificatePem, setCertificatePem] = useState("");
  const [lifecycleAction, setLifecycleAction] = useState("vlcm_scan");
  const [profileRef, setProfileRef] = useState("");
  const [clusterId, setClusterId] = useState("");
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [evacuatePoweredOff, setEvacuatePoweredOff] = useState<boolean>(false);
  const [powerModalAction, setPowerModalAction] = useState<"reboot" | "shutdown" | null>(null);
  const [confirmHostName, setConfirmHostName] = useState<string>("");
  const [powerForce, setPowerForce] = useState<boolean>(false);
  const [powerReason, setPowerReason] = useState<string>("");

  const [serviceFilter, setServiceFilter] = useState<string>("");
  const [firewallFilter, setFirewallFilter] = useState<string>("");
  const [editingRulesetKey, setEditingRulesetKey] = useState<string | null>(null);
  const [firewallDraft, setFirewallDraft] = useState<FirewallDraft>({
    allowedAll: true,
    ipsText: "",
  });

  useEffect(() => {
    if (esxiHosts.length === 0) {
      if (selectedHostId !== "") setSelectedHostId("");
      return;
    }
    if (!esxiHosts.some((h) => String(h.id) === selectedHostId)) {
      setSelectedHostId(String(esxiHosts[0]!.id));
    }
  }, [esxiHosts, selectedHostId]);

  const selectedHost = useMemo(
    () => esxiHosts.find((h) => String(h.id) === selectedHostId) ?? null,
    [esxiHosts, selectedHostId],
  );

  const apiRequest = useCallback(
    async <T,>(method: string, path: string, body?: Record<string, unknown>): Promise<T> => {
      const res = await fetch(path, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        const msg =
          typeof data.detail === "string" && data.detail
            ? data.detail
            : typeof data.title === "string" && data.title
              ? data.title
              : `HTTP ${res.status}`;
        throw new Error(msg);
      }
      return data as T;
    },
    [token],
  );

  const loadHostDetails = useCallback(
    async (hostId: string, preferredNodeRef?: string) => {
      if (!hostId) {
        setNodes([]);
        setServices([]);
        setRulesets([]);
        return;
      }
      setLoading(true);
      setErrorBanner(null);
      try {
        const encHost = encodeURIComponent(hostId);
        const nodesResp = await apiRequest<{ items?: EsxiHostNode[] }>(
          "GET",
          `/api/v1/hosts/${encHost}/esxi/nodes`,
        );
        const fetchedNodes = Array.isArray(nodesResp.items) ? nodesResp.items : [];
        setNodes(fetchedNodes);

        let activeRef = preferredNodeRef ?? "";
        if (fetchedNodes.length > 0) {
          const exists = fetchedNodes.some((n) => n.external_id === activeRef);
          if (!exists) {
            activeRef = fetchedNodes[0]!.external_id;
          }
        } else {
          activeRef = "";
        }
        setSelectedNodeRef(activeRef);

        const query = activeRef ? `?esxi_host_ref=${encodeURIComponent(activeRef)}` : "";
        const [svcResp, fwResp] = await Promise.all([
          apiRequest<{ items?: EsxiServiceItem[] }>(
            "GET",
            `/api/v1/hosts/${encHost}/esxi/services${query}`,
          ),
          apiRequest<{ items?: EsxiFirewallRuleset[] }>(
            "GET",
            `/api/v1/hosts/${encHost}/esxi/firewall${query}`,
          ),
        ]);
        setServices(Array.isArray(svcResp.items) ? svcResp.items : []);
        setRulesets(Array.isArray(fwResp.items) ? fwResp.items : []);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        setErrorBanner(msg);
      } finally {
        setLoading(false);
      }
    },
    [apiRequest],
  );

  useEffect(() => {
    if (selectedHostId) {
      void loadHostDetails(selectedHostId);
    }
  }, [selectedHostId, loadHostDetails]);

  const activeNode = useMemo(
    () => nodes.find((n) => n.external_id === selectedNodeRef) ?? nodes[0] ?? null,
    [nodes, selectedNodeRef],
  );
  const configPath = selectedHost
    ? `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/esxi/config${selectedNodeRef ? `?esxi_host_ref=${encodeURIComponent(selectedNodeRef)}` : ""}`
    : "";

  const loadConfig = useCallback(async () => {
    if (!configPath) {
      setConfig({});
      return;
    }
    try {
      const data = await apiRequest<Record<string, unknown>>("GET", configPath);
      setConfig(data);
      const ntp = data.ntp_syslog as Record<string, unknown> | undefined;
      setNtpText(Array.isArray(ntp?.ntp_servers) ? (ntp.ntp_servers as string[]).join("\n") : "");
      const syslog = ntp?.syslog as Record<string, unknown> | undefined;
      setSyslogHost(typeof syslog?.log_host === "string" ? syslog.log_host : "");
      setSyslogDir(typeof syslog?.log_dir === "string" ? syslog.log_dir : "");
      setDefaultRotate(typeof syslog?.default_rotate === "number" ? String(syslog.default_rotate) : "");
      const lockdown = data.lockdown as Record<string, unknown> | undefined;
      setLockdownMode(typeof lockdown?.mode === "string" ? lockdown.mode : "lockdownDisabled");
      setLockdownExceptions(Array.isArray(lockdown?.exception_users) ? (lockdown.exception_users as string[]).join("\n") : "");
    } catch (err: unknown) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    }
  }, [apiRequest, configPath]);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  async function submitConfig(path: string, method: string, body: Record<string, unknown>) {
    if (!selectedHost) return;
    setBusyKey("esxi-config");
    try {
      await apiRequest(method, `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/esxi/${path}`, {
        ...body,
        ...(selectedNodeRef ? { esxi_host_ref: selectedNodeRef } : {}),
      });
      notify(`${activeNode?.name ?? String(selectedHost.name)}: ESXi configuration updated`);
      await loadConfig();
      onRefresh();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setErrorBanner(message);
      notify(`Error: ${message}`);
    } finally {
      setBusyKey(null);
    }
  }

  const inMaintenanceMode = activeNode
    ? activeNode.in_maintenance_mode
    : Number(selectedHost?.maintenance_mode ?? 0) === 1;

  const expectedConfirmName = activeNode?.name || String(selectedHost?.name ?? "");

  async function handleMaintenanceToggle() {
    if (!selectedHost) return;
    const targetEnabled = !inMaintenanceMode;
    setBusyKey("maintenance");
    setErrorBanner(null);
    try {
      await apiRequest<Record<string, unknown>>(
        "POST",
        `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/maintenance`,
        {
          enabled: targetEnabled,
          ...(selectedNodeRef ? { esxi_host_ref: selectedNodeRef } : {}),
          ...(targetEnabled ? { evacuate_powered_off_vms: evacuatePoweredOff } : {}),
        },
      );
      notify(
        `${activeNode?.name ?? String(selectedHost.name)}: ${targetEnabled ? "entered" : "exited"} maintenance mode`,
      );
      onRefresh();
      await loadHostDetails(String(selectedHost.id), selectedNodeRef);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      notify(`Error: ${msg}`);
    } finally {
      setBusyKey(null);
    }
  }

  async function handleHostPowerSubmit(ev: React.FormEvent) {
    ev.preventDefault();
    if (!selectedHost || !powerModalAction) return;
    setBusyKey(`power-${powerModalAction}`);
    setErrorBanner(null);
    try {
      await apiRequest<Record<string, unknown>>(
        "POST",
        `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/esxi/power`,
        {
          action: powerModalAction,
          confirm_host_name: confirmHostName.trim(),
          force: powerForce,
          ...(powerReason.trim() ? { reason: powerReason.trim() } : {}),
          ...(selectedNodeRef ? { esxi_host_ref: selectedNodeRef } : {}),
        },
      );
      notify(
        `${activeNode?.name ?? String(selectedHost.name)}: ${powerModalAction === "reboot" ? "RebootHost_Task" : "ShutdownHost_Task"} dispatched`,
      );
      setPowerModalAction(null);
      setConfirmHostName("");
      setPowerReason("");
      setPowerForce(false);
      onRefresh();
      await loadHostDetails(String(selectedHost.id), selectedNodeRef);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      notify(`Error: ${msg}`);
    } finally {
      setBusyKey(null);
    }
  }

  async function handleServiceAction(
    serviceKey: string,
    action: "start" | "stop" | "restart" | "policy",
    policy?: "on" | "off" | "automatic",
  ) {
    if (!selectedHost) return;
    setBusyKey(`svc-${serviceKey}-${action}`);
    setErrorBanner(null);
    try {
      await apiRequest<Record<string, unknown>>(
        "POST",
        `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/esxi/services/${encodeURIComponent(serviceKey)}`,
        {
          action,
          ...(policy ? { policy } : {}),
          ...(selectedNodeRef ? { esxi_host_ref: selectedNodeRef } : {}),
        },
      );
      notify(
        `ESXi service ${serviceKey}: ${action === "policy" ? `startup policy set to ${policy}` : `${action} completed`}`,
      );
      await loadHostDetails(String(selectedHost.id), selectedNodeRef);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      notify(`Error: ${msg}`);
    } finally {
      setBusyKey(null);
    }
  }

  async function handleFirewallToggle(ruleset: EsxiFirewallRuleset) {
    if (!selectedHost) return;
    const nextEnabled = !ruleset.enabled;
    setBusyKey(`fw-toggle-${ruleset.key}`);
    setErrorBanner(null);
    try {
      await apiRequest<Record<string, unknown>>(
        "PATCH",
        `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/esxi/firewall/${encodeURIComponent(ruleset.key)}`,
        {
          enabled: nextEnabled,
          ...(selectedNodeRef ? { esxi_host_ref: selectedNodeRef } : {}),
        },
      );
      notify(`Firewall ruleset ${ruleset.key}: ${nextEnabled ? "enabled" : "disabled"}`);
      await loadHostDetails(String(selectedHost.id), selectedNodeRef);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      notify(`Error: ${msg}`);
    } finally {
      setBusyKey(null);
    }
  }

  async function handleFirewallSaveAllowlist(rulesetKey: string) {
    if (!selectedHost) return;
    const parsedIps = firewallDraft.ipsText
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    setBusyKey(`fw-save-${rulesetKey}`);
    setErrorBanner(null);
    try {
      await apiRequest<Record<string, unknown>>(
        "PATCH",
        `/api/v1/hosts/${encodeURIComponent(String(selectedHost.id))}/esxi/firewall/${encodeURIComponent(rulesetKey)}`,
        {
          allowed_all: firewallDraft.allowedAll,
          allowed_ips: firewallDraft.allowedAll ? [] : parsedIps,
          ...(selectedNodeRef ? { esxi_host_ref: selectedNodeRef } : {}),
        },
      );
      notify(
        `Firewall ruleset ${rulesetKey}: allowlist updated (${firewallDraft.allowedAll ? "All IPs" : `${parsedIps.length} IP/CIDR entry(s)`})`,
      );
      setEditingRulesetKey(null);
      await loadHostDetails(String(selectedHost.id), selectedNodeRef);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      notify(`Error: ${msg}`);
    } finally {
      setBusyKey(null);
    }
  }

  const filteredServices = useMemo(() => {
    const q = serviceFilter.trim().toLowerCase();
    if (!q) return services;
    return services.filter(
      (s) => s.key.toLowerCase().includes(q) || s.label.toLowerCase().includes(q),
    );
  }, [services, serviceFilter]);

  const filteredRulesets = useMemo(() => {
    const q = firewallFilter.trim().toLowerCase();
    if (!q) return rulesets;
    return rulesets.filter(
      (r) => r.key.toLowerCase().includes(q) || r.label.toLowerCase().includes(q),
    );
  }, [rulesets, firewallFilter]);

  if (esxiHosts.length === 0) {
    return (
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div className="row">
          <Server size={16} />
          <strong>ESXi HostSystem Management</strong>
        </div>
        <div style={{ color: "var(--fg-muted)" }}>
          No <span className="mono">esxi-bridge</span> hosts are enrolled. Register a vCenter or ESXi
          host to manage physical HostSystem maintenance mode, power state, daemons, and firewall
          rulesets.
        </div>
        {onEnroll && (
          <div>
            <button type="button" className="btn" onClick={onEnroll}>Enroll host</button>
          </div>
        )}
      </div>
    );
  }

  const cpuCoresDisplay = activeNode?.cpu_cores ?? Number(selectedHost?.cpu_cores ?? 0);
  const cpuMhzDisplay = activeNode?.cpu_mhz ?? Number(selectedHost?.cpu_mhz ?? 0);
  const cpuUsageDisplay = activeNode?.cpu_usage_pct ?? Number(selectedHost?.cpu_usage_pct ?? 0);
  const memTotalMb = activeNode?.memory_mb ?? Number(selectedHost?.memory_mb ?? 0);
  const memUsedMb = activeNode?.memory_used_mb ?? Number(selectedHost?.memory_used_mb ?? 0);
  const memPct = memTotalMb > 0 ? Math.min(100, Math.round((memUsedMb / memTotalMb) * 100)) : 0;
  const vendorModel = [activeNode?.vendor, activeNode?.model].filter(Boolean).join(" ") || "VMware ESXi Host";
  const versionDisplay =
    activeNode?.version || String(selectedHost?.hypervisor_version ?? "") || "ESXi 8.0";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div className="between">
          <div className="row">
            <Server size={16} />
            <strong>ESXi Host Nodes</strong>
            <select
              className="select"
              aria-label="vCenter or ESXi connection"
              value={selectedHostId}
              onChange={(e) => setSelectedHostId(e.target.value)}
            >
              {esxiHosts.map((h) => (
                <option key={String(h.id)} value={String(h.id)}>
                  {String(h.name)} ({String(h.address)})
                </option>
              ))}
            </select>

            {nodes.length > 0 && (
              <select
                className="select"
                aria-label="ESXi HostSystem node"
                value={selectedNodeRef}
                onChange={(e) => {
                  const nextRef = e.target.value;
                  setSelectedNodeRef(nextRef);
                  if (selectedHostId) {
                    void loadHostDetails(selectedHostId, nextRef);
                  }
                }}
              >
                {nodes.map((n) => (
                  <option key={n.external_id} value={n.external_id}>
                    {n.name} ({n.external_id})
                  </option>
                ))}
              </select>
            )}

            <span className={`badge ${inMaintenanceMode ? "warn" : "ok"}`}>
              {inMaintenanceMode ? "Maintenance Mode" : "Normal Operation"}
            </span>
            {activeNode && (
              <span
                className={`badge ${activeNode.connection_state === "connected" ? "ok" : "err"}`}
              >
                {activeNode.connection_state} · {activeNode.power_state}
              </span>
            )}
          </div>

          <div className="row">
            <button
              type="button"
              className="btn"
              disabled={loading || busyKey !== null}
              onClick={() => selectedHostId && void loadHostDetails(selectedHostId, selectedNodeRef)}
            >
              <RefreshCw size={13} /> Refresh
            </button>
          </div>
        </div>

        {errorBanner && (
          <div
            role="alert"
            className="row"
            style={{
              padding: "8px 12px",
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--status-err)",
              color: "var(--status-err)",
            }}
          >
            <AlertTriangle size={14} />
            <span>{errorBanner}</span>
          </div>
        )}

        <div className="kpi-grid">
          <div
            style={{
              padding: 12,
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              boxShadow: "inset 0 0 0 1px var(--border-subtle)",
            }}
          >
            <div className="section-label" style={{ padding: 0 }}>
              Hardware &amp; ESXi Version
            </div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>{vendorModel}</div>
            <div className="mono" style={{ fontSize: 12, color: "var(--fg-secondary)", marginTop: 2 }}>
              {versionDisplay}
            </div>
          </div>

          <div
            style={{
              padding: 12,
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              boxShadow: "inset 0 0 0 1px var(--border-subtle)",
            }}
          >
            <div className="section-label" style={{ padding: 0 }}>
              CPU Utilization
            </div>
            <div className="kpi-val">{cpuUsageDisplay.toFixed(1)}%</div>
            <div style={{ fontSize: 12, color: "var(--fg-secondary)", marginTop: 2 }}>
              <Cpu size={12} style={{ verticalAlign: "middle", marginRight: 4 }} />
              {cpuCoresDisplay} cores @ {cpuMhzDisplay} MHz
              {activeNode?.cpu_model ? ` · ${activeNode.cpu_model}` : ""}
            </div>
          </div>

          <div
            style={{
              padding: 12,
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              boxShadow: "inset 0 0 0 1px var(--border-subtle)",
            }}
          >
            <div className="section-label" style={{ padding: 0 }}>
              Physical Memory
            </div>
            <div className="kpi-val">
              {(memUsedMb / 1024).toFixed(1)} / {(memTotalMb / 1024).toFixed(1)} GiB
            </div>
            <div style={{ fontSize: 12, color: "var(--fg-secondary)", marginTop: 2 }}>
              {memPct}% utilized ({memUsedMb.toLocaleString()} MiB used)
            </div>
          </div>
        </div>

        {isAdmin && (
          <div
            className="between"
            style={{
              paddingTop: 10,
              borderTop: "1px solid var(--border-subtle)",
            }}
          >
            <div className="row">
              <button
                type="button"
                className={`btn ${inMaintenanceMode ? "primary" : ""}`}
                disabled={busyKey !== null}
                onClick={() => void handleMaintenanceToggle()}
              >
                <Wrench size={13} />
                {inMaintenanceMode ? "Exit Maintenance Mode" : "Enter Maintenance Mode"}
              </button>
              {!inMaintenanceMode && (
                <label className="row" style={{ fontSize: 12.5, color: "var(--fg-secondary)", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={evacuatePoweredOff}
                    onChange={(e) => setEvacuatePoweredOff(e.target.checked)}
                  />
                  Evacuate powered-off VMs
                </label>
              )}
            </div>

            <div className="row">
              <button
                type="button"
                className="btn danger"
                disabled={busyKey !== null}
                onClick={() => {
                  setPowerModalAction("reboot");
                  setConfirmHostName("");
                }}
              >
                <RotateCcw size={13} /> Reboot Host
              </button>
              <button
                type="button"
                className="btn danger"
                disabled={busyKey !== null}
                onClick={() => {
                  setPowerModalAction("shutdown");
                  setConfirmHostName("");
                }}
              >
                <Power size={13} /> Shut Down Host
              </button>
            </div>
          </div>
        )}

        {isAdmin && powerModalAction !== null && (
          <form
            onSubmit={(ev) => void handleHostPowerSubmit(ev)}
            style={{
              padding: 12,
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--status-err)",
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            <div className="between">
              <strong style={{ color: "var(--status-err)" }}>
                Confirm {powerModalAction === "reboot" ? "RebootHost_Task" : "ShutdownHost_Task"} on{" "}
                <span className="mono">{expectedConfirmName}</span>
              </strong>
              <button
                type="button"
                className="btn"
                onClick={() => setPowerModalAction(null)}
              >
                Cancel
              </button>
            </div>

            <div className="row">
              <div className="field" style={{ flex: "1 1 220px" }}>
                <label htmlFor="esxi-confirm-host-input">
                  Type <span className="mono">{expectedConfirmName}</span> to confirm
                </label>
                <input
                  id="esxi-confirm-host-input"
                  className="input mono"
                  value={confirmHostName}
                  onChange={(e) => setConfirmHostName(e.target.value)}
                  placeholder={expectedConfirmName}
                  required
                />
              </div>
              <div className="field" style={{ flex: "1 1 220px" }}>
                <label htmlFor="esxi-power-reason-input">Audit reason (optional)</label>
                <input
                  id="esxi-power-reason-input"
                  className="input"
                  value={powerReason}
                  onChange={(e) => setPowerReason(e.target.value)}
                  placeholder="Scheduled firmware / patch window"
                />
              </div>
            </div>

            <div className="between">
              <label className="row" style={{ fontSize: 12.5, color: "var(--fg-secondary)", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={powerForce}
                  onChange={(e) => setPowerForce(e.target.checked)}
                />
                Force {powerModalAction} even if host is not in maintenance mode
              </label>

              <button
                type="submit"
                className="btn danger"
                disabled={
                  busyKey !== null ||
                  (confirmHostName.trim() !== expectedConfirmName &&
                    confirmHostName.trim() !== String(selectedHost?.name ?? ""))
                }
              >
                <Power size={13} /> Confirm{" "}
                {powerModalAction === "reboot" ? "Reboot Host" : "Shut Down Host"}
              </button>
            </div>
          </form>
        )}
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <Wrench size={15} />
            <strong>ESXi Daemons (HostServiceSystem)</strong>
            <span className="badge neutral">{services.length} service(s)</span>
          </div>
          <input
            className="input"
            aria-label="Filter ESXi daemons"
            placeholder="Filter daemons (TSM-SSH, ntpd, vpxa, hostd...)"
            value={serviceFilter}
            onChange={(e) => setServiceFilter(e.target.value)}
            style={{ minWidth: 260 }}
          />
        </div>

        {filteredServices.length === 0 ? (
          <div style={{ color: "var(--fg-muted)", fontSize: 13 }}>
            {loading ? "Loading ESXi daemons..." : "No HostServiceSystem daemons reported."}
          </div>
        ) : (
          <table className="table stack">
            <thead>
              <tr>
                <th>Daemon Key</th>
                <th>Label</th>
                <th>Status</th>
                <th>Startup Policy</th>
                {isAdmin && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {filteredServices.map((svc) => (
                <tr key={svc.key}>
                  <td className="mono">{svc.key}</td>
                  <td data-label="Label">{svc.label}</td>
                  <td data-label="Status">
                    <span className={`badge ${svc.running ? "ok" : "neutral"}`}>
                      {svc.running ? "Running" : "Stopped"}
                    </span>
                  </td>
                  <td data-label="Startup Policy">
                    <select
                      className="select"
                      aria-label={`Startup policy for ${svc.key}`}
                      value={svc.policy}
                      disabled={!isAdmin || busyKey !== null}
                      onChange={(e) =>
                        void handleServiceAction(
                          svc.key,
                          "policy",
                          e.target.value as "on" | "off" | "automatic",
                        )
                      }
                    >
                      <option value="on">on (Start and stop with host)</option>
                      <option value="automatic">automatic (Start if ports open)</option>
                      <option value="off">off (Start and stop manually)</option>
                    </select>
                  </td>
                  {isAdmin && (
                    <td>
                      <div className="row">
                        <button
                          type="button"
                          className="btn"
                          disabled={busyKey !== null || svc.running}
                          onClick={() => void handleServiceAction(svc.key, "start")}
                        >
                          <Play size={12} /> Start
                        </button>
                        <button
                          type="button"
                          className="btn"
                          disabled={busyKey !== null || !svc.running}
                          onClick={() => void handleServiceAction(svc.key, "stop")}
                        >
                          <Square size={12} /> Stop
                        </button>
                        <button
                          type="button"
                          className="btn"
                          disabled={busyKey !== null}
                          onClick={() => void handleServiceAction(svc.key, "restart")}
                        >
                          <RotateCcw size={12} /> Restart
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row">
            <Shield size={15} />
            <strong>ESXi Host Firewall (HostFirewallSystem)</strong>
            <span className="badge neutral">{rulesets.length} ruleset(s)</span>
          </div>
          <input
            className="input"
            aria-label="Filter firewall rulesets"
            placeholder="Filter rulesets (sshServer, nfsClient, ntpClient, syslog...)"
            value={firewallFilter}
            onChange={(e) => setFirewallFilter(e.target.value)}
            style={{ minWidth: 280 }}
          />
        </div>

        {filteredRulesets.length === 0 ? (
          <div style={{ color: "var(--fg-muted)", fontSize: 13 }}>
            {loading ? "Loading ESXi firewall rulesets..." : "No HostFirewallSystem rulesets reported."}
          </div>
        ) : (
          <table className="table stack">
            <thead>
              <tr>
                <th>Ruleset</th>
                <th>Label</th>
                <th>Ports &amp; Direction</th>
                <th>Status</th>
                <th>Allowed IPs</th>
                {isAdmin && <th>Configure</th>}
              </tr>
            </thead>
            <tbody>
              {filteredRulesets.map((rs) => {
                const isEditing = editingRulesetKey === rs.key;
                const portsText =
                  rs.ports.length === 0
                    ? "—"
                    : rs.ports
                        .map((p) => {
                          const range = p.end_port && p.end_port > p.port ? `${p.port}-${p.end_port}` : `${p.port}`;
                          return `${range}/${p.protocol} (${p.direction})`;
                        })
                        .join(", ");

                return (
                  <tr key={rs.key}>
                    <td className="mono">{rs.key}</td>
                    <td data-label="Label">{rs.label}</td>
                    <td data-label="Ports &amp; Direction" className="mono" style={{ fontSize: 12 }}>
                      {portsText}
                    </td>
                    <td data-label="Status">
                      <span className={`badge ${rs.enabled ? "ok" : "neutral"}`}>
                        {rs.enabled ? "Enabled" : "Disabled"}
                      </span>
                    </td>
                    <td data-label="Allowed IPs">
                      {!isEditing ? (
                        rs.allowed_all ? (
                          <span className="badge neutral">All IPs</span>
                        ) : (
                          <span className="mono" style={{ fontSize: 12 }}>
                            {rs.allowed_ips.length > 0 ? rs.allowed_ips.join(", ") : "None"}
                          </span>
                        )
                      ) : (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          <label className="row" style={{ fontSize: 12.5, cursor: "pointer" }}>
                            <input
                              type="checkbox"
                              checked={firewallDraft.allowedAll}
                              onChange={(e) =>
                                setFirewallDraft((prev) => ({
                                  ...prev,
                                  allowedAll: e.target.checked,
                                }))
                              }
                            />
                            Allow connections from all IP addresses
                          </label>
                          {!firewallDraft.allowedAll && (
                            <input
                              className="input mono"
                              aria-label={`Allowed IPs for ${rs.key}`}
                              placeholder="10.0.0.0/24, 192.168.1.10, 2001:db8::/64"
                              value={firewallDraft.ipsText}
                              onChange={(e) =>
                                setFirewallDraft((prev) => ({
                                  ...prev,
                                  ipsText: e.target.value,
                                }))
                              }
                            />
                          )}
                        </div>
                      )}
                    </td>
                    {isAdmin && (
                      <td>
                        <div className="row">
                          <button
                            type="button"
                            className="btn"
                            disabled={busyKey !== null}
                            onClick={() => void handleFirewallToggle(rs)}
                          >
                            {rs.enabled ? "Disable" : "Enable"}
                          </button>

                          {!isEditing ? (
                            <button
                              type="button"
                              className="btn"
                              disabled={busyKey !== null}
                              onClick={() => {
                                setEditingRulesetKey(rs.key);
                                setFirewallDraft({
                                  allowedAll: rs.allowed_all,
                                  ipsText: rs.allowed_ips.join(", "),
                                });
                              }}
                            >
                              Edit IPs
                            </button>
                          ) : (
                            <>
                              <button
                                type="button"
                                className="btn primary"
                                disabled={busyKey !== null}
                                onClick={() => void handleFirewallSaveAllowlist(rs.key)}
                              >
                                Save
                              </button>
                              <button
                                type="button"
                                className="btn"
                                disabled={busyKey !== null}
                                onClick={() => setEditingRulesetKey(null)}
                              >
                                Cancel
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <h3 style={{ margin: 0 }}>NTP &amp; Syslog</h3>
        <label style={{ display: "grid", gap: 6 }}>
          NTP servers (one hostname or IP per line)
          <textarea className="input mono" rows={3} value={ntpText} onChange={(event) => setNtpText(event.target.value)} />
        </label>
        <label style={{ display: "grid", gap: 6 }}>
          Remote syslog host
          <input className="input" value={syslogHost} onChange={(event) => setSyslogHost(event.target.value)} />
        </label>
        <label style={{ display: "grid", gap: 6 }}>
          Syslog directory
          <input className="input mono" value={syslogDir} onChange={(event) => setSyslogDir(event.target.value)} />
        </label>
        <label style={{ display: "grid", gap: 6 }}>
          Default log rotation count
          <input className="input" type="number" min={1} max={1000} value={defaultRotate} onChange={(event) => setDefaultRotate(event.target.value)} />
        </label>
        {isAdmin && <div className="row">
          <button className="btn primary" disabled={busyKey !== null} onClick={() => void submitConfig("ntp", "PATCH", { servers: ntpText.split(/\s+/).filter(Boolean) })}>Save NTP</button>
          <button className="btn" disabled={busyKey !== null || !syslogHost} onClick={() => void submitConfig("syslog", "PATCH", { log_host: syslogHost, ...(syslogDir ? { log_dir: syslogDir } : {}), ...(defaultRotate ? { default_rotate: Number(defaultRotate) } : {}) })}>Save Syslog</button>
        </div>}
      </div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <h3 style={{ margin: 0 }}>Lockdown Mode &amp; Host TLS Certificate</h3>
        <div className="row">
          <select aria-label="Lockdown mode" className="input" value={lockdownMode} onChange={(event) => setLockdownMode(event.target.value)}>
            <option value="lockdownDisabled">Disabled</option>
            <option value="lockdownNormal">Normal</option>
            <option value="lockdownStrict">Strict</option>
          </select>
        <label style={{ display: "grid", gap: 6 }}>
          Lockdown exception users (one username per line)
          <textarea className="input mono" rows={3} value={lockdownExceptions} onChange={(event) => setLockdownExceptions(event.target.value)} />
        </label>
          {isAdmin && <button className="btn" disabled={busyKey !== null} onClick={() => void submitConfig("lockdown", "POST", { mode: lockdownMode, exception_users: lockdownExceptions.split(/\s+/).filter(Boolean) })}>Apply Lockdown &amp; Exceptions</button>}
          {isAdmin && <button className="btn primary" disabled={busyKey !== null} onClick={() => void submitConfig("certificate", "POST", { mode: "openca" })}>OpenCA 1-Click Provision</button>}
        </div>
        <label style={{ display: "grid", gap: 6 }}>
          Custom certificate PEM
          <textarea className="input mono" rows={4} value={certificatePem} onChange={(event) => setCertificatePem(event.target.value)} />
        </label>
        <label style={{ display: "grid", gap: 6 }}>
          Optional CA PEM
          <textarea className="input mono" rows={3} value={caPem} onChange={(event) => setCaPem(event.target.value)} />
        </label>
        {isAdmin && <button className="btn" disabled={busyKey !== null || !certificatePem} onClick={() => void submitConfig("certificate", "POST", { mode: "custom", certificate_pem: certificatePem, ...(caPem ? { ca_pem: caPem } : {}) })}>Install Custom PEM</button>}
        <pre style={{ whiteSpace: "pre-wrap", color: "var(--fg-muted)" }}>{JSON.stringify(config.certificate ?? {}, null, 2)}</pre>
      </div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <h3 style={{ margin: 0 }}>vSphere Lifecycle Manager (vLCM) &amp; Host Profiles</h3>
        <pre style={{ whiteSpace: "pre-wrap", color: "var(--fg-muted)" }}>{JSON.stringify(config.lifecycle ?? {}, null, 2)}</pre>
        <div className="row">
          <select aria-label="Lifecycle action" className="input" value={lifecycleAction} onChange={(event) => setLifecycleAction(event.target.value)}>
            <option value="vlcm_scan">vLCM compliance scan</option>
            <option value="profile_check">Host profile compliance check</option>
            <option value="profile_apply">Apply host profile</option>
          </select>
          <input aria-label="Cluster ID" className="input" placeholder="Cluster ID (vLCM)" value={clusterId} onChange={(event) => setClusterId(event.target.value)} />
          <input aria-label="Host profile" className="input" placeholder="Host profile MoRef" value={profileRef} onChange={(event) => setProfileRef(event.target.value)} />
          {isAdmin && <button className="btn primary" disabled={busyKey !== null} onClick={() => void submitConfig("lifecycle", "POST", { action: lifecycleAction, ...(clusterId ? { cluster_id: clusterId } : {}), ...(profileRef ? { profile_ref: profileRef } : {}) })}>Run action</button>}
        </div>
      </div>
      {selectedHostId && (
        <>
          <HostNetworkingPanel hostId={selectedHostId} esxiHostRef={selectedNodeRef || undefined} token={token} role={isAdmin ? "Administrator" : "User"} notify={notify} />
          <HostHealthLogsPanel hostId={selectedHostId} esxiHostRef={selectedNodeRef || undefined} token={token} role={isAdmin ? "Administrator" : "User"} notify={notify} />
        </>
      )}
    </div>
  );
}

export default EsxiHostManageView;
