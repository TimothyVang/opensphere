import React, { useEffect, useState } from "react";
import { Bot, Cpu, Play, Plug, Terminal } from "lucide-react";

interface Props {
  token: string;
}

export function AiAutomationView({ token }: Props) {
  const [agentCard, setAgentCard] = useState<Record<string, unknown> | null>(null);
  const [mcpTools, setMcpTools] = useState<Array<{ name: string; description: string }>>([]);
  const [drivers, setDrivers] = useState<Array<Record<string, unknown>>>([]);
  const [selectedTool, setSelectedTool] = useState("opensphere_drs_analyze");
  const [toolArgs, setToolArgs] = useState('{"cluster_id":"cls-prod"}');
  const [loaded, setLoaded] = useState(false);
  const [toolOut, setToolOut] = useState<string>("");

  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

  useEffect(() => {
    Promise.all([
      fetch("/.well-known/agent.json").then((r) => r.json()),
      fetch("/mcp", { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) }).then((r) => r.json()),
      fetch("/api/v1/drivers", { headers }).then((r) => r.json()),
    ]).then(([card, rpc, drv]) => {
      setAgentCard(card);
      setMcpTools(rpc.result?.tools || []);
      setDrivers(drv.items || []);
    }).finally(() => setLoaded(true));
  }, [token]);

  async function invokeTool() {
    try {
      const parsed = JSON.parse(toolArgs || "{}");
      const rpc = await fetch("/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method: "tools/call", params: { name: selectedTool, arguments: parsed } }),
      }).then((r) => r.json());
      // The wire format is compact for agents; pretty-print structured results for humans.
      setToolOut(
        rpc.error
          ? JSON.stringify(rpc.error, null, 2)
          : rpc.result?.structuredContent
            ? JSON.stringify(rpc.result.structuredContent, null, 2)
            : rpc.result?.content?.[0]?.text || JSON.stringify(rpc, null, 2),
      );
    } catch (err) {
      setToolOut(err instanceof Error ? err.message : String(err));
    }
  }

  if (!loaded) return <div className="card os-gen-muted os-view-loading" role="status">Loading view…</div>;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="kpi-grid">
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>MCP JSON-RPC 2.0</div>
          <div className="mono" style={{ fontSize: 12.5, marginTop: 6 }}>POST /mcp</div>
          <div style={{ fontSize: 11.5, color: "var(--fg-muted)", marginTop: 4 }}>{mcpTools.length} RBAC-scoped tools exposed</div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>Agent SSO</div>
          <div className="mono" style={{ fontSize: 12.5, marginTop: 6 }}>client_credentials</div>
          <div style={{ fontSize: 11.5, color: "var(--fg-muted)", marginTop: 4 }}>Client: opensphere-ai-agent · dry_run supported</div>
        </div>
        <div className="card">
          <div className="section-label" style={{ padding: 0 }}>Discovery &amp; Specs</div>
          <div className="mono" style={{ fontSize: 11.5, marginTop: 6 }}>/.well-known/agent.json<br />/api/v1/openapi.json · /metrics</div>
        </div>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between">
          <div className="row"><Bot size={16} /> <strong>Live AI Agent MCP Tool Runner</strong></div>
          <span className="badge ok">Protocol: {String(agentCard?.protocol || "mcp-2025-11-25")}</span>
        </div>

        <div className="row">
          <select aria-label="Tool to run" className="select mono" value={selectedTool} onChange={(e) => setSelectedTool(e.target.value)} style={{ minWidth: 260 }}>
            {mcpTools.map((t) => (
              <option key={t.name} value={t.name}>{t.name}</option>
            ))}
          </select>
          <input aria-label="Tool arguments (JSON)" className="input mono" style={{ flex: 1 }} value={toolArgs} onChange={(e) => setToolArgs(e.target.value)} placeholder='{"cluster_id":"cls-prod"}' />
          <button className="btn primary" onClick={invokeTool}><Play size={13} /> Execute MCP Tool</button>
        </div>

        {toolOut && (
          <pre className="mono" style={{ margin: 0, padding: 12, borderRadius: 6, background: "var(--bg-canvas)", overflowX: "auto", maxHeight: 260, fontSize: 12 }}>
            {toolOut}
          </pre>
        )}
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 10 }}>
          <div className="row"><Plug size={15} /> <strong>Multi-Hypervisor Drivers (Zero ESXi Lock-In)</strong></div>
          <span className="badge neutral">{drivers.filter((d) => d.kind !== "simulator").length} drivers</span>
        </div>
        <table className="table">
          <thead><tr><th>Driver</th><th>Standalone Clone</th><th>Live Migration</th><th>Console</th><th>Notes</th></tr></thead>
          <tbody>
            {drivers.filter((d) => d.kind !== "simulator").map((d) => (
              <tr key={String(d.kind)}>
                <td><strong className="mono">{String(d.kind)}</strong><div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{String(d.label)}</div></td>
                <td><span className="badge ok">Yes</span></td>
                <td><span className={`badge ${d.live_migration ? "ok" : "neutral"}`}>{d.live_migration ? "Yes" : "Cold"}</span></td>
                <td className="mono" style={{ fontSize: 12 }}>{String(d.console_protocol)}</td>
                <td style={{ fontSize: 12, color: "var(--fg-secondary)" }}>{String(d.notes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <div className="row" style={{ marginBottom: 8 }}><Terminal size={15} /> <strong>AI Agent MCP + OAuth2 Quick Connect</strong></div>
        <pre className="mono" style={{ margin: 0, padding: 12, borderRadius: 6, background: "var(--bg-canvas)", fontSize: 11.5, overflowX: "auto" }}>
{`# 1. Mint scoped RS256 JWT for autonomous AI agent
curl -s -X POST http://127.0.0.1:8443/oauth2/token \\
  -H 'Content-Type: application/json' \\
  -d '{"grant_type":"client_credentials","client_id":"opensphere-ai-agent","client_secret":"'"$OPENSPHERE_AGENT_CLIENT_SECRET"'","scope":"opensphere:api"}'

# 2. Invoke MCP tool with dry_run safety preview
curl -s -X POST http://127.0.0.1:8443/mcp \\
  -H "Authorization: Bearer $AGENT_TOKEN" -H 'Content-Type: application/json' \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"opensphere_drs_rebalance","arguments":{"cluster_id":"cls-prod","dry_run":true}}}'`}
        </pre>
      </div>
    </div>
  );
}
