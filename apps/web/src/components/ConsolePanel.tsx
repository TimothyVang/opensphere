import React, { useEffect, useRef, useState } from "react";
import { Camera, ChevronDown, Disc, Eye, Gauge, Lock, Maximize2, MousePointerClick, Power, RefreshCw, Send, Bot, Terminal } from "lucide-react";
import { isNativeDesktop, pickLocalIso, setConsoleKeyGrab, subscribeDesktopEvents } from "../desktop/desktopBridge";
import {
  OpenConsole,
  RFB_ENC_COPYRECT,
  RFB_ENC_DESKTOP_SIZE,
  RFB_ENC_JPEG_QUALITY_9,
  RFB_ENC_RAW,
  RFB_ENC_TIGHT,
  RFB_ENC_ZLIB,
  RFB_ENC_ZRLE,
  type ConsoleState,
  type ConsoleStats,
  type OpenConsoleInstance,
} from "@opensphere/console-sdk";
import { takeConsoleTicket } from "../consoleTickets";

if (typeof document !== "undefined") {
  void import("@opensphere/console-sdk/styles/open-console.css");
}

interface ConsolePanelProps {
  vm: { id: string; name: string; power_state: string; guest_os: string };
  token: string;
  /** Ask the AI assistant about this VM instead of typing the text into the guest. */
  onAskAi?: (text: string) => void;
}

type EncodingMode = "auto" | "tight" | "zrle" | "zlib" | "raw";

export type KeyboardLayoutId = "us" | "de" | "jp" | "uk" | "fr" | "es";

/** Translate characters typed on a US keyboard to the selected guest keyboard layout (full shifted & unshifted keymap). */
export function translateKeyboardLayoutText(text: string, layout: KeyboardLayoutId): string {
  const mappings: Record<KeyboardLayoutId, Record<string, string>> = {
    us: {},
    de: {
      y: "z", z: "y", Y: "Z", Z: "Y",
      "@": '"', "#": "§", "^": "&", "&": "/", "*": "(", "(": ")", ")": "=",
      "-": "ß", "_": "?", "=": "´", "+": "`", "[": "ü", "{": "Ü", "]": "+", "}": "*",
      ";": "ö", ":": "Ö", "'": "ä", '"': "Ä", "\\": "#", "|": "'", "/": "-", "?": "_", "`": "^", "~": "°",
    },
    jp: {
      "@": '"', "^": "&", "&": "'", "*": "(", "(": ")", ")": "0",
      "-": "-", "_": "=", "=": "^", "+": "~", "[": "@", "{": "`", "]": "[", "}": "{",
      ";": ";", ":": "+", "'": ":", '"': "*", "\\": "]", "|": "}", "`": "`", "~": "~",
    },
    uk: { '"': "@", "@": '"', "#": "£", "~": "¬", "\\": "#", "|": "~", "`": "`" },
    fr: {
      a: "q", q: "a", A: "Q", Q: "A", z: "w", w: "z", Z: "W", W: "Z",
      m: ",", M: "?", ",": ";", ";": "m", ":": ".", ".": ":", "/": "!", "?": "M",
      "1": "&", "2": "é", "3": '"', "4": "'", "5": "(", "6": "-", "7": "è", "8": "_", "9": "ç", "0": "à",
      "-": ")", "=": "=", "[": "^", "]": "$", "\\": "*", "'": "ù", "`": "²",
    },
    es: {
      "@": '"', "#": "·", "^": "&", "&": "/", "*": "(", "(": ")", ")": "=",
      "-": "'", "_": "?", "=": "¡", "+": "¿", "[": "`", "{": "^", "]": "+", "}": "*",
      ";": "ñ", ":": "Ñ", "'": "´", '"': "¨", "\\": "ç", "|": "Ç", "/": "-", "?": "_", "`": "º", "~": "ª",
    },
  };
  return Array.from(text, (character) => mappings[layout][character] ?? character).join("");
}

// The server picks the first encoding it supports: OpenSphere's simulator takes ZRLE, ESXi (no ZRLE) takes Tight+JPEG,
// which is about 3x smaller and 3x faster to a first frame than ESXi's Zlib.
const ENCODING_PRESETS: Record<EncodingMode, number[]> = {
  auto: [RFB_ENC_ZRLE, RFB_ENC_TIGHT, RFB_ENC_ZLIB, RFB_ENC_COPYRECT, RFB_ENC_RAW, RFB_ENC_DESKTOP_SIZE, RFB_ENC_JPEG_QUALITY_9],
  tight: [RFB_ENC_TIGHT, RFB_ENC_COPYRECT, RFB_ENC_RAW, RFB_ENC_DESKTOP_SIZE, RFB_ENC_JPEG_QUALITY_9],
  zrle: [RFB_ENC_ZRLE, RFB_ENC_COPYRECT, RFB_ENC_RAW, RFB_ENC_DESKTOP_SIZE],
  zlib: [RFB_ENC_ZLIB, RFB_ENC_COPYRECT, RFB_ENC_RAW, RFB_ENC_DESKTOP_SIZE],
  raw: [RFB_ENC_RAW, RFB_ENC_DESKTOP_SIZE],
};

function formatBytes(bytes: number): string {
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

export function ConsolePanel({ vm, token, onAskAi }: ConsolePanelProps) {
  const touch = window.matchMedia("(pointer: coarse)").matches;
  const hostRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<OpenConsoleInstance | null>(null);
  const actualSizeRef = useRef<HTMLButtonElement | null>(null);
  const [state, setState] = useState<ConsoleState>("disconnected");
  const [stats, setStats] = useState<ConsoleStats | null>(null);
  const [encodingMode, setEncodingMode] = useState<EncodingMode>("auto");
  const [cmdInput, setCmdInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [keyboardLayout, setKeyboardLayout] = useState<KeyboardLayoutId>("us");
  const keyboardLayoutRef = useRef<KeyboardLayoutId>(keyboardLayout);
  keyboardLayoutRef.current = keyboardLayout;
  const [policy, setPolicy] = useState<{ max_concurrent_per_vm: number; lock_guest_on_disconnect: boolean } | null>(null);
  const [vmrcBusy, setVmrcBusy] = useState(false);
  const [viewOnly, setViewOnly] = useState(false);
  const [keyGrab, setKeyGrab] = useState(false);
  const [isoNotice, setIsoNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!isNativeDesktop()) return;
    const unsub = subscribeDesktopEvents((msg) => {
      if (msg.type === "keygrab") {
        setKeyGrab(msg.enabled);
      } else if (msg.type === "captured_key") {
        if (!viewOnly) instanceRef.current?.sendKey(msg.keysym, msg.down);
      }
    });
    return () => {
      unsub();
      void setConsoleKeyGrab(false).catch(() => undefined);
    };
  }, [viewOnly]);

  async function toggleKeyGrab() {
    try {
      const res = await setConsoleKeyGrab(!keyGrab);
      setKeyGrab(res.keyGrabActive);
      if (res.keyGrabActive) instanceRef.current?.focus();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not toggle keyboard grab");
    }
  }

  async function handleMountLocalIso() {
    try {
      const res = await pickLocalIso();
      if (res.shared) {
        setIsoNotice(`Streaming ${res.shared.name} (${res.shared.streamUrl})`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not mount local ISO");
    }
  }
  const lastStatsUpdateRef = useRef(0);
  const pendingStatsTimerRef = useRef<number | undefined>(undefined);
  async function connectConsole(mode: EncodingMode = encodingMode) {
    if (!hostRef.current) return;
    setError(null);
    setStats(null);
    instanceRef.current?.destroy();

    try {
      const data = await takeConsoleTicket(vm.id, token, viewOnly);
      if (data.view_only && !viewOnly) setViewOnly(true);

      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}${data.ws_path}`;

      const inst = OpenConsole.createConsole(hostRef.current, {
        enableKeyboard: !(viewOnly || data.view_only),
        enableMouse: !(viewOnly || data.view_only),
        preferredEncodings: ENCODING_PRESETS[mode],
        mapKey: (key) => translateKeyboardLayoutText(key, keyboardLayoutRef.current),
        onReleaseKeyboard: () => (hostRef.current?.tabIndex === 0 ? hostRef.current : actualSizeRef.current)?.focus(),
        onStateChange: (s, detail) => {
          setState(s);
          if (s === "error" && detail) setError(detail);
        },
        onStats: (st) => {
          const now = performance.now();
          if (now - lastStatsUpdateRef.current >= 400) {
            lastStatsUpdateRef.current = now;
            setStats(st);
          } else if (!pendingStatsTimerRef.current) {
            pendingStatsTimerRef.current = window.setTimeout(() => {
              pendingStatsTimerRef.current = undefined;
              lastStatsUpdateRef.current = performance.now();
              setStats(st);
            }, 400);
          }
        },
      });
      instanceRef.current = inst;
      inst.connect(wsUrl);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Console connection failed");
    }
  }

  useEffect(() => {
    connectConsole(encodingMode);
    return () => {
      clearTimeout(pendingStatsTimerRef.current);
      pendingStatsTimerRef.current = undefined;
      instanceRef.current?.destroy();
      instanceRef.current = null;
    };
  }, [vm.id, token, encodingMode, viewOnly]);

  useEffect(() => {
    let active = true;
    fetch("/api/v1/console/policy", { headers: { Authorization: `Bearer ${token}` } })
      .then(async (response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json() as Promise<{ max_concurrent_per_vm: number; lock_guest_on_disconnect: boolean }>;
      })
      .then((value) => { if (active) setPolicy(value); })
      .catch(() => { if (active) setPolicy(null); });
    return () => { active = false; };
  }, [token]);

  async function openVmrc() {
    setVmrcBusy(true);
    try {
      const response = await fetch(`/api/v1/vms/${encodeURIComponent(vm.id)}/vmrc-link`, { headers: { Authorization: `Bearer ${token}` } });
      const result = await response.json() as { url?: string; detail?: string; error?: string };
      if (!response.ok || !result.url) throw new Error(result.detail || result.error || "Unable to get a VMRC link");
      if (!result.url.startsWith("vmrc://")) throw new Error("Invalid VMRC link returned by server");
      window.location.href = result.url;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to open VMRC");
    } finally {
      setVmrcBusy(false);
    }
  }

  function handleSendCmd(e: React.FormEvent) {
    e.preventDefault();
    if (viewOnly || !cmdInput.trim()) return;
    instanceRef.current?.sendInputString(cmdInput + "\n");
    setCmdInput("");
    instanceRef.current?.focus();
  }

  function handleAskAi() {
    const text = cmdInput.trim();
    if (!text || !onAskAi) return;
    onAskAi(text);
    setCmdInput("");
  }

  function handleScreenshot() {
    const dataUrl = instanceRef.current?.capturePng();
    if (!dataUrl) return;
    const a = document.createElement("a");
    a.href = dataUrl;
    a.download = `${vm.name}-console.png`;
    a.click();
  }

  const encLabel = stats?.encoding || "Negotiating";
  const encKey = encLabel.toLowerCase();
  const encBadgeClass =
    encKey === "zrle" || encKey === "tight"
      ? "os-console-badge os-console-badge--zrle"
      : encKey === "zlib"
        ? "os-console-badge os-console-badge--zlib"
        : "os-console-badge os-console-badge--raw";
  const ratioText = stats && stats.compressionRatio > 0 ? `${stats.compressionRatio.toFixed(1)}×` : "—";

  const [moreOpen, setMoreOpen] = useState(false);
  // A whole desktop scaled to a phone is unreadable, so phones start at the guest's own size.
  const [actualSize, setActualSize] = useState(() => window.matchMedia("(max-width: 640px)").matches);
  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="between os-console-bar">
        <div className="row os-console-status" style={{ gap: 8 }}>
          <span className={`dot ${state === "connected" ? "ok" : state === "error" ? "err" : "warn"}`} />
          <strong style={{ fontSize: 14, letterSpacing: "-0.015em", whiteSpace: "nowrap" }}>{vm.name}</strong>
          <div className="os-console-telemetry">
            <span className={encBadgeClass} data-testid="rfb-encoding-badge">
              RFB 3.8 · {encLabel}
            </span>
            {stats && (
              <>
                <span className="os-console-badge os-console-badge--zrle" data-testid="rfb-compression-badge" title="Raw framebuffer bytes vs compressed wire bytes">
                  <Gauge size={11} /> {ratioText} saved
                </span>
                <span className="os-console-metric">
                  {stats.width}×{stats.height} · {stats.fps} fps · {stats.kbps} kbps
                </span>
              </>
            )}
          </div>
        </div>
        <div className="row os-console-actions">
          <button
            type="button"
            className={`btn ${viewOnly ? "primary" : ""}`}
            onClick={() => setViewOnly((v) => !v)}
            title={viewOnly ? "View-only mode active (click to take input control)" : "Interactive input active (click for safe view-only observation)"}
          >
            {viewOnly ? <Eye size={13} /> : <MousePointerClick size={13} />} {viewOnly ? "View-only" : "Interactive"}
          </button>
          {isNativeDesktop() && !viewOnly && (
            <button
              type="button"
              className={keyGrab ? "btn primary" : "btn"}
              onClick={() => void toggleKeyGrab()}
              title={keyGrab ? "Full OS keyboard grab active — press Right Ctrl to release" : "Grab Alt+Tab, Win/Super, and system chords into guest VM (Right Ctrl releases)"}
            >
              <Lock size={12} aria-hidden="true" /> {keyGrab ? "Grabbed (Right Ctrl)" : "Grab Keys"}
            </button>
          )}
          {isNativeDesktop() && (
            <button
              type="button"
              className="btn"
              onClick={() => void handleMountLocalIso()}
              title="Stream a local .iso file over HTTP 206 byte ranges without uploading"
            >
              <Disc size={13} aria-hidden="true" /> Local .ISO
            </button>
          )}
          <select aria-label="Screen encoding"
            className="select mono"
            style={{ fontSize: 11.5, padding: "5px 8px" }}
            value={encodingMode}
            onChange={(e) => setEncodingMode(e.target.value as EncodingMode)}
            title="RFB compression codec preference"
          >
            <option value="auto">Auto codec</option>
            <option value="tight">Tight + JPEG</option>
            <option value="zrle">ZRLE</option>
            <option value="zlib">Zlib</option>
            <option value="raw">Raw</option>
          </select>
          <button
            ref={actualSizeRef}
            className="btn"
            onClick={() => setActualSize((v) => !v)}
            title={actualSize ? "Scale the guest screen to fit" : "Show the guest screen at its own size and scroll around it"}
          >
            {actualSize ? "Fit to screen" : "Actual size"}
          </button>
          <button className="btn" onClick={handleScreenshot} title="Save PNG screenshot" aria-label="Save screenshot">
            <Camera size={13} />
          </button>
          <button className="btn" onClick={() => instanceRef.current?.toggleFullscreen()} title="Toggle fullscreen" aria-label="Toggle fullscreen">
            <Maximize2 size={13} />
          </button>
          <button className="btn" onClick={() => connectConsole(encodingMode)} title="Reconnect console" aria-label="Reconnect console">
            <RefreshCw size={13} />
          </button>
          <div className="action-menu-wrap">
            <button type="button" className="btn" onClick={() => setMoreOpen((v) => !v)} title="Console options">
              Options <ChevronDown size={12} />
            </button>
            {moreOpen && (
              <div className="action-popover" onMouseLeave={() => setMoreOpen(false)}>
                <div style={{ padding: "4px 8px", fontSize: 11, color: "var(--fg-muted)" }}>
                  {policy ? `Max ${policy.max_concurrent_per_vm} sessions · lock ${policy.lock_guest_on_disconnect ? "on" : "off"}` : "Standard console policy"}
                </div>
                <div className="action-sep" />
                <button type="button" className="action-item" disabled={vmrcBusy} onClick={() => { setMoreOpen(false); void openVmrc(); }}>
                  <Terminal size={13} /> {vmrcBusy ? "Opening VMRC…" : "Open in VMRC"}
                </button>
                <button type="button" className="action-item" disabled={viewOnly} onClick={() => { setMoreOpen(false); instanceRef.current?.sendCAD(); }}>
                  <Power size={13} /> Send Ctrl+Alt+Del
                </button>
                <div className="action-sep" />
                <label style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "4px 8px", fontSize: 12, color: "var(--fg-secondary)" }}>
                  <span>Keyboard</span>
                  <select className="select" style={{ padding: "3px 6px", fontSize: 11.5 }} value={keyboardLayout} onChange={(e) => setKeyboardLayout(e.target.value as KeyboardLayoutId)} aria-label="Keyboard layout">
                    <option value="us">US</option>
                    <option value="de">DE</option>
                    <option value="jp">JP</option>
                    <option value="uk">UK</option>
                    <option value="fr">FR</option>
                  </select>
                </label>
              </div>
            )}
          </div>
        </div>
      </div>

      {error && <div className="badge err" style={{ borderRadius: 6, padding: "6px 10px" }}>{error}</div>}
      {isoNotice && <div className="badge ok mono" style={{ padding: "5px 10px" }}>{isoNotice}</div>}

      {(actualSize || !viewOnly) && (
        <p className="os-console-pan-hint">
          {actualSize && (viewOnly || touch) && "Swipe or scroll to see the rest of the desktop, or choose Fit to screen. "}
          {!viewOnly && `${touch ? "With a keyboard, press" : "Press"} Ctrl+Alt+Shift to take the keyboard back from the VM. `}
          {actualSize && !viewOnly && !touch &&
            "Then use the arrow keys to see the rest of the desktop, or swipe sideways, hold Shift and scroll, or use the scrollbars. Plain scrolling goes to the VM."}
        </p>
      )}
      {/* Fill the viewport below the toolbar so a real guest desktop (often 1080p+) is shown at a usable size. */}
      <div
        className={`os-console-viewport ${actualSize ? "actual-size" : ""} ${viewOnly ? "view-only" : ""}`}
        style={{ "--guest-ratio": stats && stats.height > 0 ? `${stats.width} / ${stats.height}` : "4 / 3" } as React.CSSProperties}
      >
        <div ref={hostRef} className="os-console-mount" role="region" aria-label={`Screen of ${vm.name}`} tabIndex={actualSize ? 0 : undefined} />
      </div>

      <form className="row os-console-command" onSubmit={handleSendCmd}>
        <input aria-label="Text to send to the VM"
          className="input mono"
          placeholder={
            onAskAi
              ? "Command for the VM, or question for the assistant"
              : "Text to type into the VM"
          }
          value={cmdInput}
          onChange={(e) => setCmdInput(e.target.value)}
        />
        {onAskAi && (
          <button type="button" className="btn" onClick={handleAskAi} disabled={!cmdInput.trim()} title={`Ask the assistant about ${vm.name} (not typed into the VM)`}>
            <Bot size={13} /> Ask Assistant
          </button>
        )}
        <button type="submit" className="btn primary" disabled={viewOnly}>
          <Send size={13} /> Send + Enter
        </button>
      </form>
      <p style={{ margin: 0, fontSize: 12, color: "var(--fg-muted)" }}>
        Send + Enter types the text into <strong>{vm.name}</strong> and presses Enter.{onAskAi ? " Ask Assistant sends it to the assistant instead; the VM does not receive it." : ""}
      </p>
    </div>
  );
}
