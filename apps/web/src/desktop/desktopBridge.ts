export interface DesktopClusterSummary {
  id: string;
  name: string;
  url: string;
  caFingerprintSha256: string | null;
  hasPinnedCa: boolean;
  hasSavedSession: boolean;
  lastConnectedAt: string | null;
}

export interface DesktopIsoShare {
  id: string;
  name: string;
  filePath: string;
  sizeBytes: number;
  streamUrl: string;
  bytesServed: number;
  rangeRequests: number;
}

export interface DesktopRuntimeState {
  platform: string;
  arch: string;
  version: string;
  maximized: boolean;
  fullscreen: boolean;
  alwaysOnTop: boolean;
  keyGrabActive: boolean;
  activeClusterId: string | null;
  clusters: DesktopClusterSummary[];
  isos: DesktopIsoShare[];
}

export interface DesktopBootstrap {
  version: string;
  platform: string;
  arch: string;
  gatewayToken: string;
  activeCluster: DesktopClusterSummary | null;
}

export type DesktopWindowAction =
  | "minimize"
  | "toggleMaximize"
  | "close"
  | "startDrag"
  | "toggleFullscreen"
  | "toggleAlwaysOnTop";

export type DesktopEventMessage =
  | { type: "state"; state: DesktopRuntimeState }
  | { type: "keygrab"; enabled: boolean; reason?: string }
  | { type: "captured_key"; keysym: number; down: boolean };

declare global {
  interface Window {
    __OPENSPHERE_DESKTOP__?: DesktopBootstrap;
  }
}

export function getDesktopBootstrap(): DesktopBootstrap | null {
  if (typeof window === "undefined") return null;
  return window.__OPENSPHERE_DESKTOP__ ?? null;
}

export function isNativeDesktop(): boolean {
  return getDesktopBootstrap() !== null;
}

async function desktopFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const boot = getDesktopBootstrap();
  if (!boot) {
    throw new Error("Native desktop runtime is not active");
  }
  const headers = new Headers(init.headers || {});
  headers.set("X-OpenSphere-Desktop-Token", boot.gatewayToken);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(path, { ...init, headers });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(String(data.detail || data.error || res.statusText || "Desktop IPC failed"));
  }
  return data as T;
}

export async function fetchDesktopState(): Promise<DesktopRuntimeState> {
  return desktopFetch<DesktopRuntimeState>("/desktop/v1/state");
}

export async function addClusterProfile(input: {
  name: string;
  url: string;
  caPem?: string;
  trustOnFirstUse?: boolean;
  activate?: boolean;
}): Promise<{
  state: DesktopRuntimeState;
  activeCluster: DesktopClusterSummary | null;
  savedSession: { access_token: string; user: Record<string, unknown> } | null;
}> {
  return desktopFetch("/desktop/v1/clusters", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function selectClusterProfile(id: string): Promise<{
  state: DesktopRuntimeState;
  activeCluster: DesktopClusterSummary | null;
  savedSession: { access_token: string; user: Record<string, unknown> } | null;
}> {
  return desktopFetch("/desktop/v1/clusters/select", {
    method: "POST",
    body: JSON.stringify({ id }),
  });
}

export async function deleteClusterProfile(id: string): Promise<{ state: DesktopRuntimeState }> {
  return desktopFetch(`/desktop/v1/clusters/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function saveNativeSession(accessToken: string, user: Record<string, unknown>): Promise<void> {
  if (!isNativeDesktop()) return;
  try {
    await desktopFetch("/desktop/v1/session/save", {
      method: "POST",
      body: JSON.stringify({ access_token: accessToken, user }),
    });
  } catch {
    /* non-fatal keyring sync */
  }
}

export async function clearNativeSession(): Promise<void> {
  if (!isNativeDesktop()) return;
  try {
    await desktopFetch("/desktop/v1/session/clear", { method: "POST", body: "{}" });
  } catch {
    /* non-fatal keyring sync */
  }
}

export async function sendWindowAction(action: DesktopWindowAction): Promise<DesktopRuntimeState | null> {
  if (!isNativeDesktop()) return null;
  try {
    return await desktopFetch<DesktopRuntimeState>("/desktop/v1/window", {
      method: "POST",
      body: JSON.stringify({ action }),
    });
  } catch {
    return null;
  }
}

export async function setConsoleKeyGrab(enabled: boolean): Promise<{ keyGrabActive: boolean }> {
  return desktopFetch<{ keyGrabActive: boolean }>("/desktop/v1/keygrab", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
}

export async function pickLocalIso(): Promise<{ state: DesktopRuntimeState; shared: DesktopIsoShare | null }> {
  return desktopFetch("/desktop/v1/iso/pick", { method: "POST", body: "{}" });
}

export async function shareLocalIso(filePath: string): Promise<{ state: DesktopRuntimeState; shared: DesktopIsoShare }> {
  return desktopFetch("/desktop/v1/iso/share", {
    method: "POST",
    body: JSON.stringify({ filePath }),
  });
}

export async function unshareLocalIso(id: string): Promise<{ state: DesktopRuntimeState }> {
  return desktopFetch(`/desktop/v1/iso/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function launchNativeSsh(input: { host: string; user?: string; port?: number }): Promise<{ launched: boolean; command: string }> {
  return desktopFetch("/desktop/v1/ssh", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function subscribeDesktopEvents(onMessage: (msg: DesktopEventMessage) => void): () => void {
  const boot = getDesktopBootstrap();
  if (!boot) return () => undefined;
  let closed = false;
  let ws: WebSocket | null = null;
  let retryTimer: number | undefined;

  const connect = () => {
    if (closed) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${proto}//${window.location.host}/desktop/v1/events?token=${encodeURIComponent(boot.gatewayToken)}`);
    ws.onmessage = (ev) => {
      try {
        const parsed = JSON.parse(String(ev.data)) as DesktopEventMessage;
        onMessage(parsed);
      } catch {
        /* ignore malformed frame */
      }
    };
    ws.onclose = () => {
      if (!closed) {
        retryTimer = window.setTimeout(connect, 1500);
      }
    };
  };
  connect();

  return () => {
    closed = true;
    if (retryTimer !== undefined) window.clearTimeout(retryTimer);
    ws?.close();
  };
}
