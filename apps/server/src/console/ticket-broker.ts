import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

export interface IssuedTicket {
  ticket: string;
  vm_id: string;
  ws_path: string;
  expires_at: string;
  protocol: "rfb-3.8";
  view_only?: boolean;
}

export class ConsoleTicketBroker {
  constructor(private db: DatabaseSync) {}

  issue(vmId: string, userId: string, username: string, ttlSec = 60, opts?: { viewOnly?: boolean }): IssuedTicket {
    const ticket = `ctk_${crypto.randomBytes(24).toString("base64url")}`;
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlSec * 1000).toISOString();
    const viewOnly = opts?.viewOnly === true;
    this.db.prepare(`
      INSERT INTO console_tickets (ticket, vm_id, user_id, username, view_only, expires_at, used, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 0, ?)
    `).run(ticket, vmId, userId, username, viewOnly ? 1 : 0, expiresAt, now.toISOString());
    return {
      ticket,
      vm_id: vmId,
      ws_path: `/ws/console/${ticket}`,
      expires_at: expiresAt,
      protocol: "rfb-3.8",
      ...(viewOnly ? { view_only: true } : {}),
    };
  }

  consume(ticket: string): { vm_id: string; user_id: string; username: string; view_only: boolean } | null {
    const row = this.db.prepare("SELECT * FROM console_tickets WHERE ticket = ?").get(ticket) as Record<string, unknown> | undefined;
    if (!row || Number(row.used) === 1) return null;
    if (new Date(String(row.expires_at)).getTime() < Date.now()) return null;
    this.db.prepare("UPDATE console_tickets SET used = 1 WHERE ticket = ?").run(ticket);
    return {
      vm_id: String(row.vm_id),
      user_id: String(row.user_id),
      username: String(row.username),
      view_only: Number(row.view_only ?? 0) === 1,
    };
  }
}
