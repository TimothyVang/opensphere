/**
 * Console ticket pre-warming. Asking for a ticket makes the server start fetching the hypervisor's console
 * (for vCenter VMs, a WEBMKS ticket, the slowest step of opening a console). Doing that when a VM is selected or
 * "Open Console" is hovered means the console is usually ready by the time it is opened.
 */
export interface ConsoleTicket {
  ticket: string;
  ws_path: string;
  expires_at: string;
  view_only?: boolean;
}

const FRESH_MS = 20_000; // well inside the server's 60 s ticket TTL
let cached: { vmId: string; token: string; viewOnly: boolean; at: number; ticket: Promise<ConsoleTicket | null> } | null = null;

function request(vmId: string, token: string, prefetch: boolean, viewOnly = false, signal?: AbortSignal): Promise<ConsoleTicket> {
  return fetch(`/api/v1/vms/${encodeURIComponent(vmId)}/console-ticket${prefetch ? "?prefetch=1" : ""}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ view_only: viewOnly }),
    signal,
  }).then(async (res) => {
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Failed to acquire console ticket");
    return data as ConsoleTicket;
  });
}

/** Previews never consume or replace the interactive prewarm slot. */
export async function requestConsolePreview(vmId: string, token: string, signal: AbortSignal): Promise<ConsoleTicket> {
  const ticket = await request(vmId, token, false, true, signal);
  if (ticket.view_only !== true) throw new Error("The server did not grant a view-only ticket.");
  return ticket;
}

/** Start fetching a console for `vmId` in the background (no-op if a fresh one is already pending). */
export function prewarmConsole(vmId: string, token: string, viewOnly = false): void {
  if (!vmId || !token) return;
  if (cached && cached.vmId === vmId && cached.token === token && cached.viewOnly === viewOnly && Date.now() - cached.at < FRESH_MS) return;
  cached = { vmId, token, viewOnly, at: Date.now(), ticket: request(vmId, token, true, viewOnly).catch(() => null) };
}

/** A single-use ticket for `vmId`: the one pre-warmed by this session when fresh, else a new one. */
export async function takeConsoleTicket(vmId: string, token: string, viewOnly = false): Promise<ConsoleTicket> {
  const c = cached;
  cached = null;
  if (c && c.vmId === vmId && c.token === token && c.viewOnly === viewOnly && Date.now() - c.at < FRESH_MS) {
    const t = await c.ticket;
    if (t) return t;
  }
  return request(vmId, token, false, viewOnly);
}
