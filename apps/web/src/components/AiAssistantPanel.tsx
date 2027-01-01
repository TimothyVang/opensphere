import { Bot, KeyRound, LogIn, Unplug } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { modShortcut } from "../format";

type Provider = {
  id: string;
  name: string;
  auth: string[];
  key_help: string;
  connected: boolean;
  model: string | null;
  connected_by: string | null;
  device_flow_ready: boolean;
};

/** Connect AI model providers (admins) and chat with an assistant that drives OpenSphere through its MCP tools. */
export function AiAssistantPanel(props: { token: string; isAdmin: boolean }) {
  const headers = { Authorization: `Bearer ${props.token}`, "Content-Type": "application/json" };
  const [providers, setProviders] = useState<Provider[]>([]);
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [models, setModels] = useState<Record<string, string[]>>({});
  const [device, setDevice] = useState<{ user_code: string; verification_uri: string } | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    const r = await fetch("/api/v1/ai/providers", { headers });
    const d = await r.json().catch(() => ({ items: [] }));
    const items = (d.items ?? []) as Provider[];
    setProviders(items);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.token]);

  useEffect(() => {
    load().finally(() => setLoaded(true));
    const q = new URLSearchParams(window.location.search);
    if (q.get("ai_connected")) setNote(`Connected ${q.get("ai_connected")}.`);
    if (q.get("ai_error")) setNote(`Error: ${q.get("ai_error")}`);
    if (q.get("ai_connected") || q.get("ai_error")) window.history.replaceState(null, "", window.location.pathname);
  }, [load]);

  const call = async (path: string, method = "POST", body?: unknown) => {
    const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.detail || r.statusText);
    return d;
  };

  async function connectKey(p: Provider) {
    setNote(null);
    try {
      const d = await call(`/api/v1/ai/providers/${p.id}/key`, "POST", { api_key: keys[p.id] ?? "" });
      setModels((m) => ({ ...m, [p.id]: d.models ?? [] }));
      setKeys((k) => ({ ...k, [p.id]: "" }));
      setNote(`${p.name} connected.`);
      await load();
    } catch (err) {
      setNote(`Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function signInOpenRouter() {
    try {
      const d = await call("/api/v1/ai/providers/openrouter/start");
      window.location.href = d.authorize_url;
    } catch (err) {
      setNote(`Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function signInDevice(id: string, label: string) {
    try {
      const d = await call(`/api/v1/ai/providers/${id}/device/start`);
      setDevice({ user_code: d.user_code, verification_uri: d.verification_uri });
      const pollUntilConnected = (waitSec: number): Promise<void> =>
        new Promise((resolve, reject) => {
          window.setTimeout(() => {
            call(`/api/v1/ai/providers/${id}/device/poll`, "POST", { flow: d.flow })
              .then((p) => {
                if (p.status === "connected") resolve();
                else pollUntilConnected(Number(p.interval || waitSec)).then(resolve, reject);
              })
              .catch(reject);
          }, waitSec * 1000);
        });
      await pollUntilConnected(Number(d.interval || 5));
      setDevice(null);
      setNote(`${label} connected.`);
      await load();
    } catch (err) {
      setDevice(null);
      setNote(`Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function loadModels(id: string) {
    try {
      const d = await call(`/api/v1/ai/providers/${id}/models`, "GET");
      setModels((m) => ({ ...m, [id]: d.items ?? [] }));
    } catch (err) {
      setNote(`Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }


  if (!loaded) return <div className="card os-gen-muted os-view-loading" role="status">Loading view…</div>;

  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="row"><Bot size={16} /> <strong>AI providers for the assistant</strong></div>
      {note && <div className={`badge ${note.startsWith("Error") ? "err" : "ok"}`} style={{ borderRadius: 6, padding: "8px 10px" }}>{note}</div>}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: 8 }}>
        {providers.map((p) => (
          <div key={p.id} className="card" style={{ background: "var(--bg-canvas)", display: "flex", flexDirection: "column", gap: 6 }}>
            <div className="between">
              <strong style={{ fontSize: 13 }}>{p.name}</strong>
              <span className={`badge ${p.connected ? "ok" : "neutral"}`}>{p.connected ? "connected" : "not connected"}</span>
            </div>
            {p.connected ? (
              <>
                <div className="row" style={{ gap: 6 }}>
                  <select aria-label={`Model for ${p.name}`}
                    className="input"
                    style={{ flex: 1, minWidth: 0 }}
                    value={p.model ?? ""}
                    onFocus={() => !models[p.id] && loadModels(p.id)}
                    onChange={(e) => call(`/api/v1/ai/providers/${p.id}/model`, "POST", { model: e.target.value }).then(load).catch((err) => setNote(`Error: ${err.message}`))}
                    disabled={!props.isAdmin}
                  >
                    {[p.model ?? "", ...(models[p.id] ?? []).filter((m) => m !== p.model)].filter(Boolean).map((m) => <option key={m}>{m}</option>)}
                  </select>
                  {props.isAdmin && (
                    <button
                      type="button"
                      className="btn"
                      aria-label={`Disconnect ${p.name}`}
                      data-tooltip={`Disconnect ${p.name}`}
                      data-tooltip-tier="fast"
                      onClick={() => call(`/api/v1/ai/providers/${p.id}`, "DELETE").then(load)}
                    >
                      <Unplug size={13} aria-hidden="true" />
                    </button>
                  )}
                </div>
                <div style={{ fontSize: 11, color: "var(--fg-muted)" }}>by {p.connected_by}</div>
              </>
            ) : props.isAdmin ? (
              <>
                {p.auth.includes("oauth_pkce") && (
                  <button className="btn primary" onClick={signInOpenRouter}><LogIn size={13} /> Sign in with OpenRouter</button>
                )}
                {p.auth.includes("device_code") && p.device_flow_ready && (
                  <button className="btn primary" onClick={() => signInDevice(p.id, p.name)}>
                    <LogIn size={13} /> Sign in with {p.id === "chatgpt" ? "ChatGPT" : "GitHub"}
                  </button>
                )}
                {p.auth.includes("api_key") && (
                  <div className="row" style={{ gap: 6, marginTop: "auto" }}>
                    <input aria-label={p.id === "github" ? "GitHub token" : `API key for ${p.name}`}
                      className="input mono"
                      type="password"
                      data-agent-secret="true"
                      autoComplete="off"
                      placeholder={p.id === "github" ? "GitHub token" : "API key"}
                      value={keys[p.id] ?? ""}
                      onChange={(e) => setKeys((k) => ({ ...k, [p.id]: e.target.value }))}
                      style={{ flex: 1, minWidth: 0 }}
                    />
                    <button
                      type="button"
                      className="btn"
                      disabled={!keys[p.id]}
                      aria-label={`Connect ${p.name} with this key`}
                      onClick={() => connectKey(p)}
                    >
                      <KeyRound size={13} aria-hidden="true" /> Connect
                    </button>
                  </div>
                )}
                <div style={{ fontSize: 11, color: "var(--fg-muted)" }}>{p.id === "github" && !p.device_flow_ready ? "Fine-grained token with Models: read" : p.key_help}</div>
              </>
            ) : (
              <div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>An administrator connects providers.</div>
            )}
          </div>
        ))}
      </div>

      {device && (
        <div className="badge warn" style={{ borderRadius: 6, padding: "8px 10px" }}>
          Open <a href={device.verification_uri} target="_blank" rel="noreferrer">{device.verification_uri}</a> and enter <strong className="mono">{device.user_code}</strong>. Waiting…
        </div>
      )}

      <div className="os-gen-muted" style={{ fontSize: 12.5 }}>
        Open the docked <strong>Assistant</strong> inspector from the top bar on any tab. <kbd className="kbd-hint">{modShortcut("J")}</kbd>
      </div>
    </div>
  );
}
