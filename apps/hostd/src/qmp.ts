/**
 * Minimal QEMU Machine Protocol (QMP) client — clean-room MIT.
 * Line-delimited JSON over a UNIX socket: greeting -> qmp_capabilities -> commands.
 * Replies are matched by `id`; asynchronous events are buffered so callers can wait on them.
 */
import net from "node:net";

export interface QmpEvent {
  event: string;
  data?: Record<string, unknown>;
  timestamp?: { seconds: number; microseconds: number };
}

type Pending = { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: NodeJS.Timeout };

export class QmpClient {
  private buf = "";
  private seq = 0;
  private pending = new Map<string, Pending>();
  private events: QmpEvent[] = [];
  private waiters: Array<{ match: (e: QmpEvent) => boolean; resolve: (e: QmpEvent) => void }> = [];
  private closed = false;

  private constructor(private sock: net.Socket) {
    sock.setEncoding("utf8");
    sock.on("data", (chunk: string) => this.onData(chunk));
    const fail = (err: Error) => {
      this.closed = true;
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(err);
      }
      this.pending.clear();
    };
    sock.on("error", fail);
    sock.on("close", () => fail(new Error("QMP socket closed")));
  }

  /** Connect, read the greeting and negotiate capabilities. */
  static async connect(socketPath: string, timeoutMs = 5000): Promise<QmpClient> {
    const sock = net.createConnection(socketPath);
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`QMP connect timeout: ${socketPath}`)), timeoutMs);
      sock.once("connect", () => {
        clearTimeout(t);
        resolve();
      });
      sock.once("error", (e) => {
        clearTimeout(t);
        reject(e);
      });
    });
    const client = new QmpClient(sock);
    await client.greeting(timeoutMs);
    await client.execute("qmp_capabilities");
    return client;
  }

  /** Connect with retries while QEMU is still creating its socket. */
  static async connectRetry(socketPath: string, totalMs = 10_000): Promise<QmpClient> {
    const deadline = Date.now() + totalMs;
    let last: unknown;
    while (Date.now() < deadline) {
      try {
        return await QmpClient.connect(socketPath, 2000);
      } catch (e) {
        last = e;
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    throw new Error(`QMP unavailable at ${socketPath}: ${last instanceof Error ? last.message : String(last)}`);
  }

  private greetingResolve: (() => void) | null = null;
  private gotGreeting = false;

  private greeting(timeoutMs: number): Promise<void> {
    if (this.gotGreeting) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("QMP greeting timeout")), timeoutMs);
      this.greetingResolve = () => {
        clearTimeout(t);
        resolve();
      };
    });
  }

  private onData(chunk: string) {
    this.buf += chunk;
    let idx: number;
    while ((idx = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, idx).trim();
      this.buf = this.buf.slice(idx + 1);
      if (!line) continue;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(line) as Record<string, unknown>;
      } catch {
        continue;
      }
      if ("QMP" in msg) {
        this.gotGreeting = true;
        this.greetingResolve?.();
        continue;
      }
      if (typeof msg.event === "string") {
        const ev = msg as unknown as QmpEvent;
        const w = this.waiters.findIndex((x) => x.match(ev));
        if (w >= 0) {
          const [waiter] = this.waiters.splice(w, 1);
          waiter.resolve(ev);
        } else {
          this.events.push(ev);
          if (this.events.length > 500) this.events.shift();
        }
        continue;
      }
      const id = typeof msg.id === "string" ? msg.id : "";
      const p = this.pending.get(id);
      if (!p) continue;
      this.pending.delete(id);
      clearTimeout(p.timer);
      if (msg.error) {
        const e = msg.error as { class?: string; desc?: string };
        p.reject(new Error(`QMP ${e.class || "Error"}: ${e.desc || "unknown"}`));
      } else {
        p.resolve(msg.return);
      }
    }
  }

  execute<T = unknown>(command: string, args?: Record<string, unknown>, timeoutMs = 30_000): Promise<T> {
    if (this.closed) return Promise.reject(new Error("QMP connection is closed"));
    const id = `os-${++this.seq}`;
    const payload: Record<string, unknown> = { execute: command, id };
    if (args) payload.arguments = args;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`QMP ${command} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      this.sock.write(JSON.stringify(payload) + "\n");
    });
  }

  /** Resolve with the first (buffered or future) event matching `name` and `pred`. */
  waitEvent(name: string | string[], pred: (e: QmpEvent) => boolean = () => true, timeoutMs = 60_000): Promise<QmpEvent> {
    const names = Array.isArray(name) ? name : [name];
    const match = (e: QmpEvent) => names.includes(e.event) && pred(e);
    const i = this.events.findIndex(match);
    if (i >= 0) return Promise.resolve(this.events.splice(i, 1)[0]);
    return new Promise((resolve, reject) => {
      const entry = {
        match,
        resolve: (e: QmpEvent) => {
          clearTimeout(t);
          resolve(e);
        },
      };
      const t = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== entry);
        reject(new Error(`Timed out waiting for QMP event ${name}`));
      }, timeoutMs);
      this.waiters.push(entry);
    });
  }

  close() {
    this.closed = true;
    this.sock.end();
    this.sock.destroy();
  }
}

/** One-shot helper: connect, run a command, disconnect. */
export async function qmpOnce<T = unknown>(socketPath: string, command: string, args?: Record<string, unknown>): Promise<T> {
  const c = await QmpClient.connect(socketPath, 3000);
  try {
    return await c.execute<T>(command, args);
  } finally {
    c.close();
  }
}
