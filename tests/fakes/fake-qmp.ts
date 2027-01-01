// In-process fake QEMU QMP / guest-agent socket for hostd tests. Never talks to a real QEMU.
// Listens on a named pipe (Windows) or a UNIX socket (POSIX) and records every command it receives.
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export interface FakeQmpCommand {
  execute: string;
  arguments?: Record<string, unknown>;
}

export type FakeQmpReply =
  | { return: unknown; events?: Array<{ event: string; data?: Record<string, unknown> }> }
  | { error: { class: string; desc: string } }
  /** No reply at all, as qemu-ga does for a successful guest-shutdown. */
  | { silent: true };

export interface FakeQmpServer {
  path: string;
  commands: FakeQmpCommand[];
  close(): Promise<void>;
}

export function fakeSocketPath(label: string): string {
  const id = `${label}-${crypto.randomUUID().slice(0, 8)}`;
  return process.platform === "win32" ? `\\\\.\\pipe\\opensphere-test-${id}` : path.join(os.tmpdir(), `os-${id}.sock`);
}

/**
 * `greeting: true` behaves like QMP (sends the {"QMP":...} banner and accepts qmp_capabilities); false behaves like
 * the QEMU guest agent (no banner). `handle` returns the reply for each command; events are written after the reply.
 */
export async function startFakeQmp(
  handle: (cmd: FakeQmpCommand) => FakeQmpReply | undefined,
  opts: { greeting?: boolean; label?: string } = {},
): Promise<FakeQmpServer> {
  const greeting = opts.greeting !== false;
  const sockPath = fakeSocketPath(opts.label ?? (greeting ? "qmp" : "qga"));
  const commands: FakeQmpCommand[] = [];
  const sockets = new Set<net.Socket>();
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    sock.on("error", () => undefined);
    sock.setEncoding("utf8");
    if (greeting) sock.write(`${JSON.stringify({ QMP: { version: { qemu: { major: 9, minor: 1, micro: 0 } }, capabilities: [] } })}\n`);
    let buf = "";
    sock.on("data", (chunk: string) => {
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as FakeQmpCommand & { id?: unknown };
        const cmd: FakeQmpCommand = { execute: msg.execute, ...(msg.arguments ? { arguments: msg.arguments } : {}) };
        let reply: FakeQmpReply | undefined;
        if (msg.execute === "qmp_capabilities") reply = { return: {} };
        else if (msg.execute === "guest-sync") reply = { return: (msg.arguments as { id?: unknown } | undefined)?.id ?? 0 };
        else {
          commands.push(cmd);
          reply = handle(cmd) ?? { error: { class: "CommandNotFound", desc: `fake does not implement ${msg.execute}` } };
        }
        const id = msg.id !== undefined ? { id: msg.id } : {};
        if ("silent" in reply) continue;
        if ("error" in reply) sock.write(`${JSON.stringify({ error: reply.error, ...id })}\n`);
        else {
          sock.write(`${JSON.stringify({ return: reply.return, ...id })}\n`);
          for (const ev of reply.events ?? []) {
            setTimeout(() => {
              if (!sock.destroyed) sock.write(`${JSON.stringify({ event: ev.event, data: ev.data ?? {}, timestamp: { seconds: 0, microseconds: 0 } })}\n`);
            }, 5);
          }
        }
      }
    });
  });
  if (process.platform !== "win32" && fs.existsSync(sockPath)) fs.rmSync(sockPath, { force: true });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(sockPath, () => resolve());
  });
  return {
    path: sockPath,
    commands,
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (process.platform !== "win32") fs.rmSync(sockPath, { force: true });
    },
  };
}
