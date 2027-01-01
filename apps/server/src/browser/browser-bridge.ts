/**
 * Browser automation for AI models (OpenSphere's counterpart of omp's browser relay): open tabs in a real Chrome,
 * read the page as numbered elements, click/fill/select/press by element id, navigate, and run JavaScript.
 *
 * No extension. OpenSphere speaks the Chrome DevTools Protocol directly over a WebSocket (`ws`), to one of:
 *  - "user": the user's own running Chrome with their sign-ins. Chrome 144+ can allow this per browser instance
 *    (chrome://inspect/#remote-debugging → "Allow remote debugging for this browser instance"); Chrome then writes
 *    DevToolsActivePort into its profile folder, which OpenSphere finds by itself, and asks the user to approve the
 *    connection once. Chrome 136+ ignores --remote-debugging-port for the default profile, so this switch is the
 *    supported way to drive the real profile without an extension.
 *  - "separate": a Chrome OpenSphere starts itself with its own profile (OPENSPHERE_BROWSER_PROFILE_DIR, default
 *    ~/.opensphere/browser-profile). Zero setup; sign-ins made there are kept for next time.
 *  - "custom": any CDP endpoint (OPENSPHERE_BROWSER_CDP_URL, ws:// or http://host:port).
 * OPENSPHERE_BROWSER picks the default: auto (custom, else user Chrome if allowed, else separate), user, separate, off.
 *
 * Tabs OpenSphere opens are background tabs (the user's own tab and window focus stay put); `attach_to` borrows an
 * existing tab by URL/title text. Closing closes only tabs OpenSphere opened. The browser must run on the same
 * machine as the OpenSphere server (user/separate), or be reachable at OPENSPHERE_BROWSER_CDP_URL.
 */
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import WebSocket from "ws";

export type BrowserMode = "auto" | "user" | "separate";
type Kind = "user" | "separate" | "custom";

export interface ObservedElement {
  id: number;
  tag: string;
  role?: string;
  type?: string;
  name: string;
  value?: string;
  checked?: boolean;
  disabled?: boolean;
  href?: string;
  in_view?: boolean;
}

export interface Observation {
  tab_id: string;
  url: string;
  title: string;
  elements: ObservedElement[];
  elements_total: number;
  text?: string;
}

interface TabRec {
  id: string;
  targetId: string;
  sessionId: string | null;
  owned: boolean;
  url: string;
  title: string;
  elements: ObservedElement[];
}

const ELEMENT_LIMIT = 250;
const TEXT_LIMIT = 8000;
export const USER_CHROME_SETUP_LINK = "chrome://inspect/#remote-debugging";

// ---------------------------------------------------------------- CDP connection

class CdpConnection {
  private nextId = 1;
  private readonly pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  private readonly listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  private closeHandlers: Array<() => void> = [];
  closed = false;

  private constructor(private readonly ws: WebSocket) {
    ws.on("message", (raw) => {
      let msg: any;
      try {
        msg = JSON.parse(String(raw));
      } catch {
        return;
      }
      if (typeof msg.id === "number") {
        const p = this.pending.get(msg.id);
        if (!p) return;
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new Error(`${msg.error.message ?? "CDP error"}${msg.error.data ? `: ${msg.error.data}` : ""}`));
        else p.resolve(msg.result ?? {});
      } else if (msg.method) {
        for (const fn of this.listeners) fn(msg.method, msg.params ?? {}, msg.sessionId);
      }
    });
    ws.on("close", () => this.shutdown(new Error("The browser connection closed")));
    ws.on("error", () => undefined);
  }

  /** Chrome's per-instance remote debugging holds the handshake until the user clicks Allow, hence the long timeout. */
  static connect(url: string, timeoutMs: number): Promise<CdpConnection> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, { perMessageDeflate: false, maxPayload: 256 * 1024 * 1024, handshakeTimeout: timeoutMs });
      const fail = (err: Error) => {
        ws.removeAllListeners();
        ws.on("error", () => undefined);
        try {
          ws.terminate();
        } catch {
          /* already gone */
        }
        reject(err);
      };
      ws.once("open", () => {
        ws.removeAllListeners("error");
        resolve(new CdpConnection(ws));
      });
      ws.once("error", (e) => fail(e instanceof Error ? e : new Error(String(e))));
      ws.once("unexpected-response", (_req, res) => fail(new Error(`HTTP ${res.statusCode} from the browser (the connection was refused or not approved)`)));
    });
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}, sessionId?: string, timeoutMs = 30_000): Promise<T> {
    if (this.closed) return Promise.reject(new Error("The browser connection is closed"));
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Browser did not answer ${method} within ${Math.round(timeoutMs / 1000)}s`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  on(fn: (method: string, params: any, sessionId?: string) => void): void {
    this.listeners.add(fn);
  }

  onClose(fn: () => void): void {
    this.closeHandlers.push(fn);
  }

  private shutdown(err: Error): void {
    if (this.closed) return;
    this.closed = true;
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.pending.clear();
    for (const fn of this.closeHandlers) fn();
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      /* ignore */
    }
    this.shutdown(new Error("The browser connection was closed by OpenSphere"));
  }
}

// ---------------------------------------------------------------- discovery

/** Profile folders of Chromium browsers, most likely first. OPENSPHERE_BROWSER_USER_DATA_DIR comes before all. */
export function userDataDirCandidates(env: NodeJS.ProcessEnv = process.env, platform = process.platform, home = os.homedir()): Array<{ label: string; dir: string }> {
  const out: Array<{ label: string; dir: string }> = [];
  if (env.OPENSPHERE_BROWSER_USER_DATA_DIR) out.push({ label: "Chrome (configured profile)", dir: env.OPENSPHERE_BROWSER_USER_DATA_DIR });
  if (platform === "win32") {
    const local = env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
    out.push(
      { label: "Google Chrome", dir: path.join(local, "Google", "Chrome", "User Data") },
      { label: "Google Chrome Beta", dir: path.join(local, "Google", "Chrome Beta", "User Data") },
      { label: "Google Chrome Canary", dir: path.join(local, "Google", "Chrome SxS", "User Data") },
      { label: "Microsoft Edge", dir: path.join(local, "Microsoft", "Edge", "User Data") },
      { label: "Brave", dir: path.join(local, "BraveSoftware", "Brave-Browser", "User Data") },
      { label: "Chromium", dir: path.join(local, "Chromium", "User Data") },
    );
  } else if (platform === "darwin") {
    const sup = path.join(home, "Library", "Application Support");
    out.push(
      { label: "Google Chrome", dir: path.join(sup, "Google", "Chrome") },
      { label: "Google Chrome Beta", dir: path.join(sup, "Google", "Chrome Beta") },
      { label: "Google Chrome Canary", dir: path.join(sup, "Google", "Chrome Canary") },
      { label: "Microsoft Edge", dir: path.join(sup, "Microsoft Edge") },
      { label: "Brave", dir: path.join(sup, "BraveSoftware", "Brave-Browser") },
      { label: "Chromium", dir: path.join(sup, "Chromium") },
    );
  } else {
    const cfg = env.XDG_CONFIG_HOME ?? path.join(home, ".config");
    out.push(
      { label: "Google Chrome", dir: path.join(cfg, "google-chrome") },
      { label: "Google Chrome Beta", dir: path.join(cfg, "google-chrome-beta") },
      { label: "Microsoft Edge", dir: path.join(cfg, "microsoft-edge") },
      { label: "Brave", dir: path.join(cfg, "BraveSoftware", "Brave-Browser") },
      { label: "Chromium", dir: path.join(cfg, "chromium") },
    );
  }
  return out;
}

/** Executables to start the separate browser with. OPENSPHERE_BROWSER_EXECUTABLE comes first. */
export function browserExecutableCandidates(env: NodeJS.ProcessEnv = process.env, platform = process.platform): string[] {
  const out: string[] = [];
  if (env.OPENSPHERE_BROWSER_EXECUTABLE) out.push(env.OPENSPHERE_BROWSER_EXECUTABLE);
  if (platform === "win32") {
    for (const base of [env.PROGRAMFILES ?? "C:\\Program Files", env["PROGRAMFILES(X86)"] ?? "C:\\Program Files (x86)", env.LOCALAPPDATA ?? ""]) {
      if (!base) continue;
      out.push(path.join(base, "Google", "Chrome", "Application", "chrome.exe"), path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"), path.join(base, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"));
    }
  } else if (platform === "darwin") {
    out.push(
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
      "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
    );
  } else {
    out.push("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge", "/usr/bin/brave-browser", "/snap/bin/chromium");
  }
  return out;
}

function portOpen(port: number, timeoutMs = 800): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.connect({ host: "127.0.0.1", port });
    const done = (ok: boolean) => {
      s.destroy();
      resolve(ok);
    };
    s.setTimeout(timeoutMs, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}

/** ws:// endpoint from a profile's DevToolsActivePort, when that browser is running and listening. */
async function activePortEndpoint(dir: string): Promise<string | null> {
  let raw: string;
  try {
    raw = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8");
  } catch {
    return null;
  }
  const [portLine, wsPath] = raw.split(/\r?\n/);
  const port = Number(portLine);
  if (!Number.isInteger(port) || port <= 0 || port > 65535 || !wsPath?.startsWith("/devtools/browser/")) return null;
  return (await portOpen(port)) ? `ws://127.0.0.1:${port}${wsPath.trim()}` : null;
}

async function customEndpoint(url: string): Promise<string> {
  if (/^wss?:\/\//i.test(url)) return url;
  const base = url.replace(/\/+$/, "");
  const r = await fetch(`${base}/json/version`, { signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`OPENSPHERE_BROWSER_CDP_URL: ${base}/json/version returned HTTP ${r.status}`);
  const ws = String(((await r.json()) as { webSocketDebuggerUrl?: string }).webSocketDebuggerUrl ?? "");
  if (!ws) throw new Error("OPENSPHERE_BROWSER_CDP_URL: no webSocketDebuggerUrl in /json/version");
  return ws;
}

// ---------------------------------------------------------------- page-side scripts

/** The console by its markup (signed in or not), or any page in a tab that holds its session. Storage throws on opaque origins. */
const CONSOLE_PAGE = `(() => {
  if (document.querySelector('link[href="/mcp/server-card"]')) return true;
  try { return sessionStorage.getItem("opensphere_token") !== null; } catch { return false; }
})()`;

/** Collect visible interactive elements, remember them in the page, and describe them. Arg: include text. */
const OBSERVE_FN = `function (includeText, limit, textLimit) {
  const KEY = Symbol.for("opensphere.elements");
  const SEL = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=option],[role=switch],[role=combobox],[role=textbox],[role=searchbox],[role=slider],[contenteditable=""],[contenteditable=true],[onclick],[tabindex]:not([tabindex="-1"])';
  const clean = (s) => String(s || "").replace(/\\s+/g, " ").trim();
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const st = getComputedStyle(el);
    return st.visibility !== "hidden" && st.display !== "none" && Number(st.opacity) > 0.02;
  };
  const nameOf = (el) => {
    const by = el.getAttribute("aria-labelledby");
    const labelled = by ? by.split(/\\s+/).map((i) => { const n = document.getElementById(i); return n ? n.innerText : ""; }).join(" ") : "";
    const lab = el.labels && el.labels.length ? el.labels[0].innerText : "";
    const t = el.tagName;
    const text = t === "INPUT" || t === "TEXTAREA" || t === "SELECT" ? "" : el.innerText;
    return clean(el.getAttribute("aria-label") || labelled || lab || el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("alt") || text || (t === "INPUT" && /^(submit|button|reset)$/i.test(el.type) ? el.value : "") || el.getAttribute("name") || "").slice(0, 100);
  };
  const all = Array.from(document.querySelectorAll(SEL)).filter(visible);
  const els = all.slice(0, limit);
  window[KEY] = els;
  const vh = innerHeight, vw = innerWidth;
  const elements = els.map((el, i) => {
    const t = el.tagName.toLowerCase();
    const r = el.getBoundingClientRect();
    const o = { id: i + 1, tag: t, name: nameOf(el) };
    const role = el.getAttribute("role"); if (role) o.role = role;
    if (t === "input") o.type = (el.type || "text").toLowerCase();
    const secretAttr = el.hasAttribute("data-agent-secret") || !!(el.closest && el.closest("[data-agent-secret]"));
    if (t === "input" || t === "textarea") o.value = secretAttr ? (el.value ? "[redacted]" : "") : o.type === "password" ? (el.value ? "••••" : "") : String(el.value).slice(0, 200);
    if (t === "select") o.value = secretAttr ? "[redacted]" : el.selectedOptions && el.selectedOptions[0] ? clean(el.selectedOptions[0].text).slice(0, 100) : "";
    if (el.isContentEditable && t !== "input" && t !== "textarea") o.value = secretAttr ? "[redacted]" : clean(el.innerText).slice(0, 200);
    if (o.type === "checkbox" || o.type === "radio") o.checked = !!el.checked;
    else if (el.getAttribute("aria-checked")) o.checked = el.getAttribute("aria-checked") === "true";
    if (el.disabled || el.getAttribute("aria-disabled") === "true") o.disabled = true;
    if (t === "a") o.href = String(el.href).slice(0, 300);
    o.in_view = r.bottom > 0 && r.right > 0 && r.top < vh && r.left < vw;
    return o;
  });
  let text;
  if (includeText) text = String(document.body ? document.body.innerText : "").replace(/[ \\t]+\\n/g, "\\n").replace(/\\n{3,}/g, "\\n\\n").trim().slice(0, textLimit);
  return { url: location.href, title: document.title, elements, elements_total: all.length, text };
}`;

/** Scroll element N into view and report its centre, and whether a click there would hit it. */
const LOCATE_FN = `function (id) {
  const els = window[Symbol.for("opensphere.elements")] || [];
  const el = els[id - 1];
  if (!el || !el.isConnected) return { gone: true };
  el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
  const r = el.getBoundingClientRect();
  const x = r.left + r.width / 2, y = r.top + r.height / 2;
  const hit = document.elementFromPoint(x, y);
  return { x, y, hits: !!hit && (hit === el || el.contains(hit) || hit.contains(el)) };
}`;

const ELEMENT_CALL = (body: string) => `function (id, value) {
  const els = window[Symbol.for("opensphere.elements")] || [];
  const el = els[id - 1];
  if (!el || !el.isConnected) return { gone: true };
  ${body}
}`;

/** Focus and select the element's current content so typed text replaces it. */
const FOCUS_SELECT_FN = ELEMENT_CALL(`
  el.scrollIntoView({ block: "center", behavior: "instant" });
  el.focus();
  if (typeof el.select === "function" && (el.tagName === "INPUT" || el.tagName === "TEXTAREA")) el.select();
  else if (el.isContentEditable) { const r = document.createRange(); r.selectNodeContents(el); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }
  return { ok: true, editable: el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable };
`);

/** Make sure the element ends up holding exactly `value` (frameworks that swallow typed input get the native setter). */
const ENSURE_VALUE_FN = ELEMENT_CALL(`
  if (el.isContentEditable) return { value: el.innerText };
  if (el.value === value) return { value: el.value };
  const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
  setter.call(el, value);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return { value: el.value, fallback: true };
`);

const SELECT_FN = ELEMENT_CALL(`
  if (el.tagName !== "SELECT") return { error: "element " + id + " is not a <select>; click it instead" };
  const want = String(value).trim().toLowerCase();
  const opts = Array.from(el.options);
  const opt = opts.find((o) => o.value.toLowerCase() === want) || opts.find((o) => o.text.trim().toLowerCase() === want) || opts.find((o) => o.text.trim().toLowerCase().includes(want));
  if (!opt) return { error: "no option matching " + JSON.stringify(value) + "; options: " + opts.map((o) => o.text.trim()).slice(0, 30).join(" | ") };
  el.value = opt.value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return { selected: opt.text.trim() };
`);

const STATE_FN = ELEMENT_CALL(`return { checked: el.type === "checkbox" || el.type === "radio" ? !!el.checked : el.getAttribute("aria-checked") === "true", focusable: typeof el.focus === "function" };`);
const SYNTH_CLICK_FN = ELEMENT_CALL(`el.click(); return { ok: true };`);
const FOCUS_FN = ELEMENT_CALL(`el.focus(); return { ok: true };`);

// ---------------------------------------------------------------- keys

const KEYS: Record<string, { code: string; keyCode: number; text?: string }> = {
  Enter: { code: "Enter", keyCode: 13, text: "\r" },
  Tab: { code: "Tab", keyCode: 9 },
  Escape: { code: "Escape", keyCode: 27 },
  Backspace: { code: "Backspace", keyCode: 8 },
  Delete: { code: "Delete", keyCode: 46 },
  ArrowUp: { code: "ArrowUp", keyCode: 38 },
  ArrowDown: { code: "ArrowDown", keyCode: 40 },
  ArrowLeft: { code: "ArrowLeft", keyCode: 37 },
  ArrowRight: { code: "ArrowRight", keyCode: 39 },
  Home: { code: "Home", keyCode: 36 },
  End: { code: "End", keyCode: 35 },
  PageUp: { code: "PageUp", keyCode: 33 },
  PageDown: { code: "PageDown", keyCode: 34 },
  Space: { code: "Space", keyCode: 32, text: " " },
};
const MODIFIERS: Record<string, number> = { alt: 1, control: 2, ctrl: 2, meta: 4, cmd: 4, shift: 8 };

/** "Enter", "Control+a", "Shift+Tab" → CDP key event fields. */
export function parseKey(spec: string): { key: string; code: string; keyCode: number; text?: string; modifiers: number } {
  const parts = spec.split("+").map((p) => p.trim()).filter(Boolean);
  if (!parts.length) throw new Error("key is empty");
  let modifiers = 0;
  for (const m of parts.slice(0, -1)) {
    const bit = MODIFIERS[m.toLowerCase()];
    if (!bit) throw new Error(`Unknown modifier ${m} (use Control, Shift, Alt, Meta)`);
    modifiers |= bit;
  }
  const last = parts[parts.length - 1]!;
  const named = Object.keys(KEYS).find((k) => k.toLowerCase() === last.toLowerCase());
  if (named) {
    const k = KEYS[named]!;
    return { key: named === "Space" ? " " : named, code: k.code, keyCode: k.keyCode, text: modifiers & (2 | 4) ? undefined : k.text, modifiers };
  }
  if (last.length === 1) {
    const upper = last.toUpperCase();
    const code = /[A-Z]/.test(upper) ? `Key${upper}` : /[0-9]/.test(last) ? `Digit${last}` : "";
    return { key: last, code, keyCode: upper.charCodeAt(0), text: modifiers & (2 | 4) ? undefined : last, modifiers };
  }
  throw new Error(`Unknown key ${last}; use a single character or one of ${Object.keys(KEYS).join(", ")}`);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- the bridge

export interface BrowserStatus {
  enabled: boolean;
  default_mode: string;
  connected: boolean;
  connection: { kind: Kind; label: string } | null;
  last_error: string | null;
  tabs: Array<{ tab_id: string; title: string; url: string; owned: boolean }>;
  setup: {
    user_chrome: { detected: string | null; link: string; steps: string[] };
    separate: { executable: string | null; profile_dir: string };
    custom_cdp_url: string | null;
  };
}

export class BrowserBridge {
  private conn: CdpConnection | null = null;
  private connection: { kind: Kind; label: string } | null = null;
  private connecting: Promise<void> | null = null;
  private lastError: string | null = null;
  private readonly tabs = new Map<string, TabRec>();
  private seq = 0;

  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  private defaultMode(): string {
    return (this.env.OPENSPHERE_BROWSER ?? "auto").toLowerCase();
  }

  enabled(): boolean {
    return this.defaultMode() !== "off";
  }

  profileDir(): string {
    return this.env.OPENSPHERE_BROWSER_PROFILE_DIR || path.join(os.homedir(), ".opensphere", "browser-profile");
  }

  private executable(): string | null {
    return browserExecutableCandidates(this.env).find((p) => {
      try {
        return fs.statSync(p).isFile();
      } catch {
        return false;
      }
    }) ?? null;
  }

  private async detectUserChrome(): Promise<{ label: string; ws: string } | null> {
    for (const c of userDataDirCandidates(this.env)) {
      const ws = await activePortEndpoint(c.dir);
      if (ws) return { label: c.label, ws };
    }
    return null;
  }

  /** Current state plus everything a person needs to set it up. Never connects or starts anything. */
  async status(): Promise<BrowserStatus> {
    const user = await this.detectUserChrome();
    return {
      enabled: this.enabled(),
      default_mode: this.defaultMode(),
      connected: Boolean(this.conn && !this.conn.closed),
      connection: this.conn && !this.conn.closed ? this.connection : null,
      last_error: this.lastError,
      tabs: [...this.tabs.values()].map((t) => ({ tab_id: t.id, title: t.title, url: t.url, owned: t.owned })),
      setup: {
        user_chrome: {
          detected: user?.label ?? null,
          link: USER_CHROME_SETUP_LINK,
          steps: [
            `In your Chrome, open ${USER_CHROME_SETUP_LINK} (copy it into the address bar; pages cannot link to chrome:// addresses).`,
            'Turn on "Allow remote debugging for this browser instance" (Chrome 144 or newer).',
            "Come back and press Connect, then click Allow in the prompt Chrome shows. OpenSphere keeps that one connection open, so you approve it once per Chrome session.",
          ],
        },
        separate: { executable: this.executable(), profile_dir: this.profileDir() },
        custom_cdp_url: this.env.OPENSPHERE_BROWSER_CDP_URL ?? null,
      },
    };
  }

  /** Connect (once; concurrent callers share the attempt). mode "auto" = configured URL, else user Chrome, else separate. */
  async ensure(mode: BrowserMode | "default" = "default"): Promise<void> {
    if (!this.enabled()) throw new Error("Browser automation is off (OPENSPHERE_BROWSER=off)");
    const want = mode === "default" ? (this.defaultMode() as BrowserMode) : mode;
    if (this.conn && !this.conn.closed && (want === "auto" || this.connection?.kind === want)) return;
    if (this.conn && !this.conn.closed) this.disconnect();
    if (!this.connecting) {
      this.connecting = this.connect(want).finally(() => {
        this.connecting = null;
      });
    }
    return this.connecting;
  }

  private async connect(mode: BrowserMode): Promise<void> {
    try {
      let target: { kind: Kind; label: string; ws: string } | null = null;
      if (mode === "auto" && this.env.OPENSPHERE_BROWSER_CDP_URL) target = { kind: "custom", label: "Configured browser", ws: await customEndpoint(this.env.OPENSPHERE_BROWSER_CDP_URL) };
      if (!target && (mode === "auto" || mode === "user")) {
        const user = await this.detectUserChrome();
        if (user) target = { kind: "user", label: `Your ${user.label}`, ws: user.ws };
        else if (mode === "user") throw new Error(`Your Chrome does not allow remote debugging yet. Open ${USER_CHROME_SETUP_LINK} in Chrome and turn on "Allow remote debugging for this browser instance", then try again.`);
      }
      if (!target) target = { kind: "separate", label: "Separate Chrome (OpenSphere profile)", ws: await this.startSeparate() };
      // The user's Chrome waits for the person to click Allow; give them time.
      const conn = await CdpConnection.connect(target.ws, target.kind === "user" ? 120_000 : 15_000).catch((err: Error) => {
        throw new Error(target!.kind === "user" ? `Could not connect to your Chrome: ${err.message}. If Chrome asked to allow remote debugging, click Allow and try again.` : `Could not connect to the browser: ${err.message}`);
      });
      await conn.send("Target.setDiscoverTargets", { discover: true });
      conn.on((method, params) => this.onEvent(method, params));
      conn.onClose(() => {
        if (this.conn === conn) {
          this.conn = null;
          for (const t of this.tabs.values()) t.sessionId = null;
        }
      });
      this.conn = conn;
      this.connection = { kind: target.kind, label: target.label };
      this.lastError = null;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
      throw err;
    }
  }

  /** Start (or reuse) the separate Chrome with OpenSphere's own profile and return its DevTools endpoint. */
  private async startSeparate(): Promise<string> {
    const dir = this.profileDir();
    const running = await activePortEndpoint(dir);
    if (running) return running;
    const exe = this.executable();
    if (!exe) throw new Error("No Chrome, Edge, Brave or Chromium found to start. Install Chrome or set OPENSPHERE_BROWSER_EXECUTABLE.");
    fs.mkdirSync(dir, { recursive: true });
    try {
      fs.rmSync(path.join(dir, "DevToolsActivePort"), { force: true });
    } catch {
      /* not there */
    }
    const args = ["--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", ...(this.env.OPENSPHERE_BROWSER_HEADLESS === "1" ? ["--headless=new"] : []), "about:blank"];
    const child = spawn(exe, args, { detached: true, stdio: "ignore", windowsHide: false });
    child.on("error", () => undefined);
    child.unref();
    for (let i = 0; i < 100; i++) {
      await sleep(200);
      const ws = await activePortEndpoint(dir);
      if (ws) return ws;
    }
    throw new Error(`Started ${path.basename(exe)} but it did not open its DevTools port within 20 seconds`);
  }

  disconnect(): void {
    this.conn?.close();
    this.conn = null;
    this.connection = null;
    for (const t of this.tabs.values()) t.sessionId = null;
  }

  private onEvent(method: string, params: any): void {
    if (method === "Target.targetDestroyed") {
      for (const [id, t] of this.tabs) if (t.targetId === params.targetId) this.tabs.delete(id);
    } else if (method === "Target.detachedFromTarget") {
      for (const t of this.tabs.values()) if (t.sessionId === params.sessionId) t.sessionId = null;
    } else if (method === "Target.targetInfoChanged" && params.targetInfo) {
      for (const t of this.tabs.values()) {
        if (t.targetId === params.targetInfo.targetId) {
          t.url = params.targetInfo.url;
          t.title = params.targetInfo.title;
        }
      }
    }
  }

  private c(): CdpConnection {
    if (!this.conn || this.conn.closed) throw new Error("Not connected to a browser");
    return this.conn;
  }

  private async session(tab: TabRec): Promise<string> {
    await this.ensure("auto");
    if (tab.sessionId) return tab.sessionId;
    const { targetInfos } = await this.c().send<{ targetInfos: Array<{ targetId: string }> }>("Target.getTargets");
    if (!targetInfos.some((t) => t.targetId === tab.targetId)) {
      this.tabs.delete(tab.id);
      throw new Error(`Tab ${tab.id} was closed`);
    }
    const { sessionId } = await this.c().send<{ sessionId: string }>("Target.attachToTarget", { targetId: tab.targetId, flatten: true });
    tab.sessionId = sessionId;
    // Background tabs behave as if focused (focus events, :focus styles, typing).
    await this.c().send("Emulation.setFocusEmulationEnabled", { enabled: true }, sessionId).catch(() => undefined);
    await this.c().send("Runtime.enable", {}, sessionId).catch(() => undefined);
    return sessionId;
  }

  tab(tabId: string): TabRec {
    const t = this.tabs.get(tabId);
    if (!t) throw new Error(`Unknown tab ${tabId}; open one with opensphere_browser_open (or list them with opensphere_browser_status)`);
    return t;
  }

  /** What a dry run can say without touching the browser. */
  describe(tabId: string, elementId?: number): { tab: { tab_id: string; title: string; url: string; owned: boolean } | null; element: ObservedElement | null } {
    const t = this.tabs.get(tabId);
    return { tab: t ? { tab_id: t.id, title: t.title, url: t.url, owned: t.owned } : null, element: t && elementId ? t.elements.find((e) => e.id === elementId) ?? null : null };
  }

  /** All page tabs in the connected browser (connects first). */
  async listPages(): Promise<Array<{ target_id: string; title: string; url: string; tab_id: string | null }>> {
    await this.ensure("auto");
    const { targetInfos } = await this.c().send<{ targetInfos: Array<{ targetId: string; type: string; title: string; url: string }> }>("Target.getTargets");
    return targetInfos
      .filter((t) => t.type === "page")
      .map((t) => ({ target_id: t.targetId, title: t.title, url: t.url, tab_id: [...this.tabs.values()].find((x) => x.targetId === t.targetId)?.id ?? null }));
  }

  async open(opts: { url?: string; attach_to?: string; mode?: BrowserMode }): Promise<Observation & { owned: boolean; browser: string }> {
    await this.ensure(opts.mode ?? "default");
    let rec: TabRec;
    if (opts.attach_to) {
      const needle = opts.attach_to.toLowerCase();
      const pages = await this.listPages();
      const hit = pages.find((p) => p.target_id === opts.attach_to) ?? pages.find((p) => p.url.toLowerCase().includes(needle) || p.title.toLowerCase().includes(needle));
      if (!hit) throw new Error(`No open tab matches "${opts.attach_to}". Open tabs: ${pages.slice(0, 15).map((p) => `${p.title || "(untitled)"} <${p.url}>`).join("; ")}`);
      const existing = [...this.tabs.values()].find((t) => t.targetId === hit.target_id);
      rec = existing ?? { id: `t${++this.seq}`, targetId: hit.target_id, sessionId: null, owned: false, url: hit.url, title: hit.title, elements: [] };
    } else {
      const { targetId } = await this.c().send<{ targetId: string }>("Target.createTarget", { url: "about:blank", background: true });
      rec = { id: `t${++this.seq}`, targetId, sessionId: null, owned: true, url: "about:blank", title: "", elements: [] };
    }
    this.tabs.set(rec.id, rec);
    const sid = await this.session(rec);
    if (opts.url) {
      const nav = await this.c().send<{ errorText?: string }>("Page.navigate", { url: opts.url }, sid);
      if (nav.errorText) throw new Error(`Could not load ${opts.url}: ${nav.errorText}`);
    }
    await this.settle(rec);
    return { ...(await this.observe(rec.id, { text: true })), owned: rec.owned, browser: this.connection?.label ?? "" };
  }

  private async callFn<T = any>(tab: TabRec, fn: string, args: unknown[] = [], awaitPromise = false): Promise<T> {
    const sid = await this.session(tab);
    const { result: doc } = await this.c().send<{ result: { objectId?: string } }>("Runtime.evaluate", { expression: "document", returnByValue: false }, sid);
    if (!doc.objectId) throw new Error("The page has no document");
    const r = await this.c().send<{ result: { value?: T }; exceptionDetails?: { text: string; exception?: { description?: string } } }>(
      "Runtime.callFunctionOn",
      { objectId: doc.objectId, functionDeclaration: fn, arguments: args.map((value) => ({ value })), returnByValue: true, awaitPromise },
      sid,
    );
    if (r.exceptionDetails) throw new Error(`Page script failed: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
    return r.result.value as T;
  }

  /** Wait for the page to finish loading after an action (also across a navigation it started). */
  private async settle(tab: TabRec, maxMs = 10_000): Promise<void> {
    await sleep(250);
    const end = Date.now() + maxMs;
    while (Date.now() < end) {
      try {
        const sid = await this.session(tab);
        const { result } = await this.c().send<{ result: { value?: string } }>("Runtime.evaluate", { expression: "document.readyState", returnByValue: true }, sid, 5000);
        if (result.value === "complete") return;
      } catch {
        /* navigating: the context is being replaced */
      }
      await sleep(200);
    }
  }

  /**
   * Mission Control approval means a person decided. An agent working in a signed-in console tab could click Approve
   * itself, so agent tools never read or drive the OpenSphere console.
   */
  private async refuseConsole(tab: TabRec): Promise<void> {
    const { result } = await this.c().send<{ result: { value?: boolean } }>("Runtime.evaluate", { expression: CONSOLE_PAGE, returnByValue: true }, await this.session(tab));
    if (!result.value) return;
    this.tabs.delete(tab.id);
    if (tab.owned) await this.c().send("Target.closeTarget", { targetId: tab.targetId });
    else if (tab.sessionId) await this.c().send("Target.detachFromTarget", { sessionId: tab.sessionId }).catch(() => undefined);
    throw new Error("Browser tools cannot use the OpenSphere console. Use the opensphere_* tools; a person approves missions in the console.");
  }

  async observe(tabId: string, opts: { text?: boolean } = {}): Promise<Observation> {
    const tab = this.tab(tabId);
    await this.refuseConsole(tab);
    const o = await this.callFn<Omit<Observation, "tab_id">>(tab, OBSERVE_FN, [opts.text !== false, ELEMENT_LIMIT, TEXT_LIMIT]);
    tab.url = o.url;
    tab.title = o.title;
    tab.elements = o.elements;
    return { tab_id: tab.id, ...o, ...(o.text === undefined ? {} : { text: o.text }) };
  }

  private async mouse(tab: TabRec, type: "mouseMoved" | "mousePressed" | "mouseReleased", x: number, y: number): Promise<void> {
    await this.c().send("Input.dispatchMouseEvent", { type, x, y, button: type === "mouseMoved" ? "none" : "left", buttons: type === "mousePressed" ? 1 : 0, clickCount: type === "mouseMoved" ? 0 : 1 }, await this.session(tab));
  }

  private async locate(tab: TabRec, elementId: number): Promise<{ x: number; y: number; hits: boolean }> {
    const loc = await this.callFn<{ gone?: boolean; x: number; y: number; hits: boolean }>(tab, LOCATE_FN, [elementId]);
    if (loc.gone) throw new Error(`Element ${elementId} is no longer on the page; observe the tab again for fresh ids`);
    return loc;
  }

  private async clickElement(tab: TabRec, elementId: number): Promise<string> {
    const loc = await this.locate(tab, elementId);
    if (!loc.hits) {
      // Something covers it (overlay, sticky header): fall back to the element's own click().
      await this.callFn(tab, SYNTH_CLICK_FN, [elementId]);
      return "clicked (element was covered, so it was clicked directly)";
    }
    await this.mouse(tab, "mouseMoved", loc.x, loc.y);
    await this.mouse(tab, "mousePressed", loc.x, loc.y);
    await this.mouse(tab, "mouseReleased", loc.x, loc.y);
    return "clicked";
  }

  private async pressKey(tab: TabRec, spec: string): Promise<void> {
    const k = parseKey(spec);
    const sid = await this.session(tab);
    const base = { key: k.key, code: k.code, windowsVirtualKeyCode: k.keyCode, nativeVirtualKeyCode: k.keyCode, modifiers: k.modifiers };
    await this.c().send("Input.dispatchKeyEvent", { type: k.text ? "keyDown" : "rawKeyDown", ...base, ...(k.text ? { text: k.text, unmodifiedText: k.text } : {}) }, sid);
    await this.c().send("Input.dispatchKeyEvent", { type: "keyUp", ...base }, sid);
  }

  async act(tabId: string, a: { action: string; element_id?: number; value?: string; key?: string; observe?: boolean }): Promise<{ result: string; observation?: Observation }> {
    const tab = this.tab(tabId);
    await this.refuseConsole(tab);
    const need = () => {
      if (!a.element_id) throw new Error(`${a.action} needs element_id (from opensphere_browser_observe)`);
      return a.element_id;
    };
    let result: string;
    switch (a.action) {
      case "click":
        result = await this.clickElement(tab, need());
        break;
      case "hover": {
        const loc = await this.locate(tab, need());
        await this.mouse(tab, "mouseMoved", loc.x, loc.y);
        result = "hovered";
        break;
      }
      case "fill": {
        const id = need();
        const value = String(a.value ?? "");
        const f = await this.callFn<{ gone?: boolean; editable?: boolean }>(tab, FOCUS_SELECT_FN, [id, value]);
        if (f.gone) throw new Error(`Element ${id} is no longer on the page; observe again`);
        if (!f.editable) throw new Error(`Element ${id} is not a text field; use click or select`);
        const sid = await this.session(tab);
        if (value) await this.c().send("Input.insertText", { text: value }, sid);
        else await this.pressKey(tab, "Backspace");
        const v = await this.callFn<{ value?: string; fallback?: boolean }>(tab, ENSURE_VALUE_FN, [id, value]);
        result = v.fallback ? "filled (set directly; the page ignored typed text)" : "filled";
        break;
      }
      case "select": {
        const s = await this.callFn<{ gone?: boolean; error?: string; selected?: string }>(tab, SELECT_FN, [need(), String(a.value ?? "")]);
        if (s.gone) throw new Error(`Element ${a.element_id} is no longer on the page; observe again`);
        if (s.error) throw new Error(s.error);
        result = `selected "${s.selected}"`;
        break;
      }
      case "check":
      case "uncheck": {
        const id = need();
        const st = await this.callFn<{ gone?: boolean; checked: boolean }>(tab, STATE_FN, [id, null]);
        if (st.gone) throw new Error(`Element ${id} is no longer on the page; observe again`);
        if (st.checked === (a.action === "check")) result = `already ${a.action}ed`;
        else result = (await this.clickElement(tab, id)).replace("clicked", `${a.action}ed`);
        break;
      }
      case "press": {
        const key = String(a.key ?? a.value ?? "");
        if (!key) throw new Error("press needs key, e.g. Enter, Tab, Escape, Control+a");
        if (a.element_id) await this.callFn(tab, FOCUS_FN, [a.element_id, null]);
        await this.pressKey(tab, key);
        result = `pressed ${key}`;
        break;
      }
      case "scroll": {
        if (a.element_id) await this.locate(tab, a.element_id);
        else {
          const dir = String(a.value ?? "down").toLowerCase();
          await this.callFn(tab, `function (d) { const h = innerHeight * 0.85; if (d === "top") scrollTo(0, 0); else if (d === "bottom") scrollTo(0, document.documentElement.scrollHeight); else scrollBy(0, d === "up" ? -h : h); }`, [dir]);
        }
        result = "scrolled";
        break;
      }
      default:
        throw new Error(`Unknown action ${a.action}`);
    }
    await this.settle(tab);
    return { result, ...(a.observe === false ? {} : { observation: await this.observe(tab.id, { text: true }) }) };
  }

  async tabAction(tabId: string, a: { action: string; url?: string }): Promise<{ result: string; observation?: Observation }> {
    const tab = this.tab(tabId);
    if (a.action !== "close") await this.refuseConsole(tab);
    const sid = await this.session(tab);
    switch (a.action) {
      case "navigate": {
        if (!a.url) throw new Error("navigate needs url");
        const nav = await this.c().send<{ errorText?: string }>("Page.navigate", { url: a.url }, sid);
        if (nav.errorText) throw new Error(`Could not load ${a.url}: ${nav.errorText}`);
        break;
      }
      case "back":
      case "forward":
        await this.c().send("Runtime.evaluate", { expression: `history.${a.action}()` }, sid);
        break;
      case "reload":
        await this.c().send("Page.reload", {}, sid);
        break;
      case "close":
        if (tab.owned) await this.c().send("Target.closeTarget", { targetId: tab.targetId });
        else await this.c().send("Target.detachFromTarget", { sessionId: sid }).catch(() => undefined);
        this.tabs.delete(tab.id);
        return { result: tab.owned ? "closed" : "released (it was your tab, so it stays open)" };
      default:
        throw new Error(`Unknown tab action ${a.action}`);
    }
    await this.settle(tab);
    return { result: a.action === "navigate" ? `loaded ${a.url}` : a.action, observation: await this.observe(tab.id, { text: true }) };
  }

  async evaluate(tabId: string, expression: string): Promise<{ value: unknown; type: string }> {
    const tab = this.tab(tabId);
    await this.refuseConsole(tab);
    const sid = await this.session(tab);
    const r = await this.c().send<{ result: { type: string; value?: unknown; description?: string }; exceptionDetails?: { text: string; exception?: { description?: string } } }>(
      "Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true, userGesture: true, timeout: 30_000 },
      sid,
      40_000,
    );
    if (r.exceptionDetails) throw new Error(`Script threw: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
    let value = r.result.value ?? r.result.description ?? null;
    const json = JSON.stringify(value);
    if (json && json.length > 20_000) value = `${json.slice(0, 20_000)}… (truncated)`;
    return { value, type: r.result.type };
  }
}
