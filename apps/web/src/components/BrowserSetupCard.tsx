import { Check, Copy, Globe, Monitor, Plug, Unplug } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

type Status = {
  enabled: boolean;
  default_mode: string;
  connected: boolean;
  connection: { kind: "user" | "separate" | "custom"; label: string } | null;
  last_error: string | null;
  tabs: Array<{ tab_id: string; title: string; url: string; owned: boolean }>;
  setup: {
    user_chrome: { detected: string | null; link: string; steps: string[] };
    separate: { executable: string | null; profile_dir: string };
    custom_cdp_url: string | null;
  };
};

/**
 * Lets the AI models use a real browser. Your own Chrome (with your sign-ins) needs one switch flipped in Chrome; the
 * card watches for it and connects on its own. A separate Chrome needs nothing.
 */
export function BrowserSetupCard(props: { token: string }) {
  const headers = { Authorization: `Bearer ${props.token}`, "Content-Type": "application/json" };
  const [s, setS] = useState<Status | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const autoTried = useRef(false);

  const load = useCallback(async () => {
    const r = await fetch("/api/v1/browser/status", { headers });
    if (r.ok) setS((await r.json()) as Status);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.token]);

  const post = async (path: string, body?: unknown) => {
    const r = await fetch(path, { method: "POST", headers, body: JSON.stringify(body ?? {}) });
    if (r.ok) setS((await r.json()) as Status);
  };

  const connect = async (mode: "user" | "separate") => {
    setBusy(mode);
    try {
      await post("/api/v1/browser/connect", { mode });
    } finally {
      setBusy(null);
    }
  };

  useEffect(() => {
    void load();
  }, [load]);

  // After "Use my Chrome": poll until Chrome allows remote debugging, then connect by itself.
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(async () => {
      if (document.visibilityState === "hidden") return;
      const r = await fetch("/api/v1/browser/status", { headers });
      if (!r.ok) return;
      const st = (await r.json()) as Status;
      setS(st);
      if (st.connected && st.connection?.kind === "user") setWaiting(false);
      else if (st.setup.user_chrome.detected && !autoTried.current) {
        autoTried.current = true;
        await connect("user");
        setWaiting(false);
      }
    }, 2000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [waiting]);

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(s?.setup.user_chrome.link ?? "chrome://inspect/#remote-debugging");
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard blocked: the link is shown as text */
    }
  };

  if (!s) return null;
  const onUser = s.connected && s.connection?.kind === "user";

  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div className="between">
        <div className="row"><Globe size={16} /> <strong>Browser for the assistant</strong></div>
        <span className={`badge ${s.connected ? "ok" : "neutral"}`}>{s.connected ? s.connection?.label : s.enabled ? "not connected" : "off"}</span>
      </div>
      <div style={{ fontSize: 12.5, color: "var(--fg-muted)" }}>
        The assistant (and agents using OpenSphere's MCP tools) can open pages, read them, click, type and choose, in tabs of their own. It never
        touches your current tab unless asked to borrow it.
      </div>

      {!s.enabled ? (
        <div className="badge neutral" style={{ borderRadius: 6, padding: "8px 10px" }}>Turned off on this server (OPENSPHERE_BROWSER=off).</div>
      ) : (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 8 }}>
            <div className="card" style={{ background: "var(--bg-canvas)", display: "flex", flexDirection: "column", gap: 6 }}>
              <div className="between">
                <strong style={{ fontSize: 13 }}>Your Chrome</strong>
                <span className={`badge ${onUser ? "ok" : s.setup.user_chrome.detected ? "warn" : "neutral"}`}>
                  {onUser ? "in use" : s.setup.user_chrome.detected ? "ready" : "one step"}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>Uses your real browser and sign-ins. No extension.</div>
              {onUser ? null : s.setup.user_chrome.detected ? (
                <button className="btn primary" disabled={busy !== null} onClick={() => connect("user")}>
                  <Plug size={13} /> {busy === "user" ? "Click Allow in Chrome…" : `Connect ${s.setup.user_chrome.detected}`}
                </button>
              ) : (
                <>
                  <ol style={{ margin: 0, paddingLeft: 18, fontSize: 12, display: "flex", flexDirection: "column", gap: 4 }}>
                    <li>
                      Paste this into Chrome's address bar:{" "}
                      <button className="btn" style={{ padding: "2px 6px", fontSize: 11.5 }} onClick={copyLink} title="Copy">
                        <span className="mono">{s.setup.user_chrome.link}</span> {copied ? <Check size={11} /> : <Copy size={11} />}
                      </button>
                    </li>
                    <li>Turn on <strong>Allow remote debugging for this browser instance</strong>.</li>
                    <li>Click <strong>Allow</strong> when Chrome asks. OpenSphere connects by itself.</li>
                  </ol>
                  <button className="btn primary" disabled={waiting} onClick={() => { autoTried.current = false; setWaiting(true); void copyLink(); }}>
                    <Plug size={13} /> {waiting ? "Waiting for Chrome…" : "Use my Chrome"}
                  </button>
                </>
              )}
            </div>

            <div className="card" style={{ background: "var(--bg-canvas)", display: "flex", flexDirection: "column", gap: 6 }}>
              <div className="between">
                <strong style={{ fontSize: 13 }}>Separate Chrome</strong>
                <span className={`badge ${s.connected && s.connection?.kind === "separate" ? "ok" : "neutral"}`}>
                  {s.connected && s.connection?.kind === "separate" ? "in use" : "no setup"}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>
                OpenSphere starts its own Chrome window with its own profile. Sign in there once and it remembers. Used automatically when your Chrome isn't connected.
              </div>
              {s.setup.separate.executable ? (
                !(s.connected && s.connection?.kind === "separate") && (
                  <button className="btn" disabled={busy !== null} onClick={() => connect("separate")}>
                    <Monitor size={13} /> {busy === "separate" ? "Starting…" : "Start it now"}
                  </button>
                )
              ) : (
                <div style={{ fontSize: 11.5 }}>No Chrome, Edge or Brave found on the server. Install Chrome or set OPENSPHERE_BROWSER_EXECUTABLE.</div>
              )}
            </div>
          </div>

          {s.last_error && !s.connected && <div className="badge err" style={{ borderRadius: 6, padding: "8px 10px" }}>{s.last_error}</div>}

          {s.connected && (
            <div className="between" style={{ fontSize: 12 }}>
              <span>
                {s.tabs.length ? `Driving ${s.tabs.length} tab(s): ${s.tabs.map((t) => t.title || t.url).slice(0, 3).join(", ")}` : "No tabs open by the assistant yet."}
              </span>
              <button className="btn" onClick={() => post("/api/v1/browser/disconnect")}><Unplug size={13} /> Disconnect</button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
