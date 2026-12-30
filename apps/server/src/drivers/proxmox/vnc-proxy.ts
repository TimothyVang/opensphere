/**
 * Single-use loopback RFB proxy for Proxmox VE `vncproxy` consoles.
 *
 * PVE opens a one-time VNC port on the node and authenticates it with classic VNC authentication (security type 2),
 * using the vncproxy ticket as the password. OpenSphere's console bridge speaks RFB with security type None to a
 * `tcp://` backend, so this proxy:
 *   1. connects to the node port right away (PVE only waits a few seconds for it) and completes the VNC-auth DES
 *      challenge/response with the ticket;
 *   2. listens on 127.0.0.1:<random> for exactly one connection, offers that client security type None, and from
 *      ClientInit on pipes bytes both ways.
 * The ticket stays in this process; the listener closes after the first connection or after `idleTimeoutMs`.
 */
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import net from "node:net";
import tls from "node:tls";
import { normalizeFingerprint } from "./client.js";
export interface VncAuthProxy {
  port: number;
  close(): void;
}

function reverseBits(b: number): number {
  let r = 0;
  for (let i = 0; i < 8; i++) if (b & (1 << i)) r |= 1 << (7 - i);
  return r;
}

/** VNC authentication response: DES-ECB(challenge) keyed with the first 8 password bytes, each bit-reversed. */
export function vncAuthResponse(password: string, challenge: Buffer): Buffer {
  if (challenge.length !== 16) throw new Error("VNC auth challenge must be 16 bytes");
  const key = Buffer.alloc(8);
  Buffer.from(password, "latin1").copy(key, 0, 0, 8);
  for (let i = 0; i < 8; i++) key[i] = reverseBits(key[i]!);
  // Single DES is not exposed by OpenSSL 3's default provider; 3DES-EDE with K1=K2=K3 is the same cipher.
  const c = crypto.createCipheriv("des-ede3-ecb", Buffer.concat([key, key, key]), null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(challenge), c.final()]);
}

interface RfbTransport {
  write(data: Buffer | string): unknown;
  on(ev: "data", cb: (d: Buffer) => void): unknown;
  off(ev: "data", cb: (d: Buffer) => void): unknown;
  once(ev: "error", cb: (e: Error) => void): unknown;
  once(ev: "close", cb: () => void): unknown;
}

/** Reads exactly `n` bytes from a socket or WebSocket binary transport. */
class ByteReader {
  private buf = Buffer.alloc(0);
  private waiter: { n: number; resolve: (b: Buffer) => void; reject: (e: Error) => void } | null = null;
  private failed: Error | null = null;

  constructor(private readonly sock: RfbTransport) {
    sock.on("data", this.onData);
    sock.once("error", (e) => this.fail(e));
    sock.once("close", () => this.fail(new Error("VNC connection closed during the handshake")));
  }
  private readonly onData = (d: Buffer) => {
    this.buf = Buffer.concat([this.buf, d]);
    this.flush();
  };

  private fail(e: Error) {
    this.failed ??= e;
    const w = this.waiter;
    this.waiter = null;
    w?.reject(this.failed);
  }

  private flush() {
    const w = this.waiter;
    if (w && this.buf.length >= w.n) {
      this.waiter = null;
      const out = this.buf.subarray(0, w.n);
      this.buf = this.buf.subarray(w.n);
      w.resolve(Buffer.from(out));
    }
  }

  read(n: number): Promise<Buffer> {
    if (this.failed) return Promise.reject(this.failed);
    return new Promise((resolve, reject) => {
      this.waiter = { n, resolve, reject };
      this.flush();
    });
  }

  /** Stops buffering and returns whatever arrived beyond the handshake. */
  detach(): Buffer {
    this.sock.off("data", this.onData);
    const rest = this.buf;
    this.buf = Buffer.alloc(0);
    return rest;
  }
}

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let t: NodeJS.Timeout;
  return Promise.race([
    p.finally(() => clearTimeout(t)),
    new Promise<T>((_, reject) => {
      t = setTimeout(() => reject(new Error(`${what} timed out after ${ms} ms`)), ms);
    }),
  ]);
}

async function readFailureReason(r: ByteReader): Promise<string> {
  try {
    const len = (await withTimeout(r.read(4), 1000, "reason")).readUInt32BE(0);
    return len > 0 && len < 1024 ? (await withTimeout(r.read(len), 1000, "reason")).toString("utf8") : "";
  } catch {
    return "";
  }
}

/** Client side of the upstream handshake (RFB 3.3/3.7/3.8) with VNC authentication. Steps are inherently ordered. */
async function authenticateUpstream(sock: RfbTransport, r: ByteReader, password: string): Promise<void> {
  const ver = (await r.read(12)).toString("latin1");
  const m = /^RFB (\d{3})\.(\d{3})\n$/.exec(ver);
  if (!m) throw new Error("PVE VNC port did not speak RFB");
  const minor = Number(m[1]) > 3 ? 8 : Math.min(Number(m[2]), 8);
  const use = minor >= 8 ? 8 : minor >= 7 ? 7 : 3;
  sock.write(`RFB 003.00${use}\n`);
  let secType: number;
  if (use === 3) {
    secType = (await r.read(4)).readUInt32BE(0);
    if (secType === 0) throw new Error(`PVE VNC refused the connection: ${await readFailureReason(r)}`);
  } else {
    const count = (await r.read(1))[0]!;
    if (count === 0) throw new Error(`PVE VNC refused the connection: ${await readFailureReason(r)}`);
    const types = [...(await r.read(count))];
    if (types.includes(2)) secType = 2;
    else if (types.includes(1)) secType = 1;
    else throw new Error(`PVE VNC offers no supported security type (offered ${types.join(",")}; VeNCrypt/TLS is not supported by this proxy)`);
    sock.write(Buffer.from([secType]));
  }
  if (secType === 2) {
    const challenge = await r.read(16);
    sock.write(vncAuthResponse(password, challenge));
  } else if (secType !== 1) {
    throw new Error(`PVE VNC requires unsupported security type ${secType}`);
  }
  if (secType === 2 || use === 8) {
    const result = (await r.read(4)).readUInt32BE(0);
    if (result !== 0) {
      const reason = use === 8 ? await readFailureReason(r) : "";
      throw new Error(`PVE VNC authentication failed${reason ? `: ${reason}` : ""}`);
    }
  }
}

/** Server side of the downstream handshake: RFB 3.8, security type None. */
async function acceptDownstream(sock: net.Socket, r: ByteReader): Promise<void> {
  sock.write("RFB 003.008\n");
  const ver = (await r.read(12)).toString("latin1");
  if (!/^RFB 003\.00[378]\n$/.test(ver)) throw new Error("console client did not speak RFB 3.x");
  if (ver === "RFB 003.003\n") {
    const t = Buffer.alloc(4);
    t.writeUInt32BE(1);
    sock.write(t);
    return;
  }
  sock.write(Buffer.from([1, 1]));
  const choice = (await r.read(1))[0];
  if (choice !== 1) throw new Error("console client did not select security type None");
  if (ver === "RFB 003.008\n") sock.write(Buffer.from([0, 0, 0, 0]));
}

/**
 * Authenticates to `host:port` with `password`, then returns a loopback listener for one console client.
 * Rejects (and closes everything) when the upstream handshake fails, so the caller can report "unavailable".
 */
export async function startVncAuthProxy(opts: { host: string; port: number; password: string; connectTimeoutMs?: number; idleTimeoutMs?: number }): Promise<VncAuthProxy> {
  const upstream = net.connect({ host: opts.host, port: opts.port });
  upstream.setNoDelay(true);
  upstream.on("error", () => undefined); // surfaced through the handshake promise or the pipe's close
  const ur = new ByteReader(upstream);
  try {
    await withTimeout(
      new Promise<void>((resolve, reject) => {
        upstream.once("connect", resolve);
        upstream.once("error", reject);
      }),
      opts.connectTimeoutMs ?? 10_000,
      `connect to PVE VNC ${opts.host}:${opts.port}`,
    );
    await withTimeout(authenticateUpstream(upstream, ur, opts.password), opts.connectTimeoutMs ?? 10_000, "PVE VNC handshake");
  } catch (err) {
    upstream.destroy();
    throw err;
  }

  const server = net.createServer({ pauseOnConnect: false });
  let used = false;
  const close = () => {
    clearTimeout(idle);
    server.close();
    if (!used) upstream.destroy();
  };
  const idle = setTimeout(close, opts.idleTimeoutMs ?? 60_000);
  idle.unref?.();
  server.on("connection", (client) => {
    if (used) {
      client.destroy();
      return;
    }
    used = true;
    clearTimeout(idle);
    server.close();
    client.setNoDelay(true);
    client.on("error", () => undefined);
    const cr = new ByteReader(client);
    withTimeout(acceptDownstream(client, cr), 10_000, "console client handshake")
      .then(() => {
        const fromClient = cr.detach();
        const fromServer = ur.detach();
        if (fromServer.length) client.write(fromServer);
        if (fromClient.length) upstream.write(fromClient);
        client.pipe(upstream);
        upstream.pipe(client);
        client.on("close", () => upstream.destroy());
        upstream.on("close", () => client.destroy());
      })
      .catch(() => {
        client.destroy();
        upstream.destroy();
      });
  });
  server.on("error", () => close());
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  upstream.once("close", () => {
    if (!used) close();
  });
  return { port: (server.address() as net.AddressInfo).port, close };
}
/**
 * Multi-node Proxmox VE HTTPS `/vncwebsocket` bridge (SPEC-08):
 * Routes RFB traffic through the PVE API HTTPS port (8006) WebSocket upgrade so guests on ANY cluster node
 * (not just the API hostname) work behind firewalls without opening raw VNC ports on compute nodes.
 */
export function buildPveWebSocketUpgradeRequest(opts: {
  wsPath: string;
  hostHeader: string;
  authHeader: string;
  wsKey?: string;
}): string {
  const key = opts.wsKey || crypto.randomBytes(16).toString("base64");
  return [
    `GET ${opts.wsPath} HTTP/1.1`,
    `Host: ${opts.hostHeader}`,
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Key: ${key}`,
    "Sec-WebSocket-Version: 13",
    "Sec-WebSocket-Protocol: binary",
    `Authorization: ${opts.authHeader}`,
    "",
    "",
  ].join("\r\n");
}

export function encodeWsClientFrame(opcode: number, payload: Buffer): Buffer {
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let hdr: Buffer;
  if (len < 126) {
    hdr = Buffer.from([0x80 | (opcode & 0x0f), 0x80 | len]);
  } else if (len <= 0xffff) {
    hdr = Buffer.allocUnsafe(4);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 0x80 | 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.allocUnsafe(10);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 0x80 | 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) masked[i] = payload[i]! ^ mask[i & 3]!;
  return Buffer.concat([hdr, mask, masked]);
}

/**
 * RFC 6455 binary WebSocket frame adapter implementing RfbTransport:
 * - Preserves leftover bytes after HTTP 101 `\r\n\r\n`
 * - Encodes/decodes 7-bit, 16-bit, and 64-bit payload lengths (`len > 65535`)
 * - Replies Pong (`0xA`) to Ping (`0x9`), handles Close (`0x8`), ignores Pong/Text, forwards only Binary (`0x2`) and Continuation (`0x0`)
 */
class WsRfbTransport extends EventEmitter implements RfbTransport {
  private wsBuf: Buffer = Buffer.alloc(0);
  private closed = false;
  private started = false;
  private activeMessageOpcode: number | null = null;

  constructor(private readonly sock: tls.TLSSocket) {
    super();
    sock.on("error", (err) => {
      if (!this.closed) {
        this.closed = true;
        this.emit("error", err);
      }
    });
    sock.on("close", () => {
      if (!this.closed) {
        this.closed = true;
        this.emit("close");
      }
    });
  }

  start(leftover: Buffer): void {
    if (this.started) return;
    this.started = true;
    this.sock.on("data", this.onRawData);
    if (leftover.length > 0) this.onRawData(leftover);
  }

  write(data: Buffer | string): boolean {
    if (this.closed || this.sock.destroyed) return false;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, "latin1");
    return this.sock.write(encodeWsClientFrame(0x2, buf));
  }

  destroy(): void {
    if (this.closed) return;
    this.closed = true;
    this.sock.off("data", this.onRawData);
    if (!this.sock.destroyed) this.sock.destroy();
    this.emit("close");
  }

  private readonly onRawData = (chunk: Buffer): void => {
    if (this.closed) return;
    this.wsBuf = this.wsBuf.length ? Buffer.concat([this.wsBuf, chunk]) : Buffer.from(chunk);
    while (this.wsBuf.length >= 2) {
      const b0 = this.wsBuf[0]!;
      const b1 = this.wsBuf[1]!;
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.wsBuf.length < 4) break;
        len = this.wsBuf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.wsBuf.length < 10) break;
        const bigLen = this.wsBuf.readBigUInt64BE(2);
        if (bigLen > 64n * 1024n * 1024n) {
          this.emit("error", new Error("PVE vncwebsocket frame exceeds 64 MiB limit"));
          this.destroy();
          return;
        }
        len = Number(bigLen);
        off = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (this.wsBuf.length < off + maskLen + len) break;
      let payload = Buffer.from(this.wsBuf.subarray(off + maskLen, off + maskLen + len));
      if (masked) {
        const mask = this.wsBuf.subarray(off, off + 4);
        for (let i = 0; i < payload.length; i++) payload[i] = payload[i]! ^ mask[i & 3]!;
      }
      this.wsBuf = this.wsBuf.subarray(off + maskLen + len);

      if (opcode === 0x9) {
        // Ping -> reply Pong with identical payload
        if (!this.sock.destroyed) this.sock.write(encodeWsClientFrame(0xA, payload));
      } else if (opcode === 0xA) {
        // Pong -> ignore
      } else if (opcode === 0x8) {
        // Close -> echo Close frame and tear down
        if (!this.sock.destroyed) {
          this.sock.write(encodeWsClientFrame(0x8, payload.subarray(0, 2)));
        }
        this.destroy();
        return;
      } else if (opcode === 0x2) {
        this.activeMessageOpcode = fin ? null : 0x2;
        if (payload.length > 0) this.emit("data", payload);
      } else if (opcode === 0x0) {
        const shouldForward = this.activeMessageOpcode === 0x2 || this.activeMessageOpcode === null;
        if (fin) this.activeMessageOpcode = null;
        if (shouldForward && payload.length > 0) this.emit("data", payload);
      } else {
        // Ignore non-binary data opcodes (e.g. text frames)
        if (!fin) this.activeMessageOpcode = opcode;
      }
    }
  };
}

export async function startPveWebSocketVncProxy(opts: {
  apiHost: string;
  apiPort: number;
  wsPath: string;
  authHeader: string;
  tlsFingerprint?: string | null;
  password: string;
  connectTimeoutMs?: number;
  idleTimeoutMs?: number;
}): Promise<VncAuthProxy> {
  const expectedFp = opts.tlsFingerprint ? normalizeFingerprint(opts.tlsFingerprint) : null;
  const timeoutMs = opts.connectTimeoutMs ?? 10_000;
  const { sock: upstreamSock, leftover } = await withTimeout(
    new Promise<{ sock: tls.TLSSocket; leftover: Buffer }>((resolve, reject) => {
      const sock = tls.connect(
        {
          host: opts.apiHost,
          port: opts.apiPort,
          ...(net.isIP(opts.apiHost) ? {} : { servername: opts.apiHost }),
          rejectUnauthorized: !expectedFp,
          timeout: timeoutMs,
        },
        () => {
          if (expectedFp) {
            const actual = normalizeFingerprint(sock.getPeerCertificate()?.fingerprint256);
            if (!actual || actual !== expectedFp) {
              sock.destroy(new Error(`PVE vncwebsocket TLS fingerprint mismatch`));
              return;
            }
          }
          sock.write(buildPveWebSocketUpgradeRequest({ wsPath: opts.wsPath, hostHeader: `${opts.apiHost}:${opts.apiPort}`, authHeader: opts.authHeader }));
          let hdrBuf = Buffer.alloc(0);
          const sep = Buffer.from("\r\n\r\n");
          const onChunk = (chunk: Buffer) => {
            hdrBuf = Buffer.concat([hdrBuf, chunk]);
            const endIdx = hdrBuf.indexOf(sep);
            if (endIdx < 0) {
              if (hdrBuf.length > 16_384) {
                sock.off("data", onChunk);
                sock.destroy(new Error("PVE vncwebsocket upgrade response header too large"));
              }
              return;
            }
            sock.off("data", onChunk);
            const headerText = hdrBuf.subarray(0, endIdx).toString("latin1");
            if (!/^HTTP\/1\.1 101 /i.test(headerText)) {
              sock.destroy(new Error(`PVE vncwebsocket upgrade failed: ${headerText.split("\r\n")[0]}`));
              return;
            }
            resolve({ sock, leftover: Buffer.from(hdrBuf.subarray(endIdx + 4)) });
          };
          sock.on("data", onChunk);
        },
      );
      sock.once("error", reject);
    }),
    timeoutMs,
    "PVE vncwebsocket upgrade",
  );

  upstreamSock.setNoDelay(true);
  const wsTransport = new WsRfbTransport(upstreamSock);
  wsTransport.on("error", () => undefined);
  const ur = new ByteReader(wsTransport);
  wsTransport.start(leftover);
  try {
    await withTimeout(authenticateUpstream(wsTransport, ur, opts.password), timeoutMs, "PVE WebSocket VNC handshake");
  } catch (err) {
    wsTransport.destroy();
    throw err;
  }

  const server = net.createServer({ pauseOnConnect: false });
  let used = false;
  const close = () => {
    clearTimeout(timer);
    server.close();
    if (!used) wsTransport.destroy();
  };
  const timer = setTimeout(close, opts.idleTimeoutMs ?? 30_000);
  timer.unref?.();

  server.on("connection", (client) => {
    if (used) {
      client.destroy();
      return;
    }
    used = true;
    clearTimeout(timer);
    server.close();
    client.setNoDelay(true);
    client.on("error", () => undefined);
    const cr = new ByteReader(client);
    withTimeout(acceptDownstream(client, cr), 10_000, "console client handshake")
      .then(() => {
        const fromClient = cr.detach();
        const fromServer = ur.detach();
        if (fromServer.length) client.write(fromServer);
        if (fromClient.length) wsTransport.write(fromClient);
        client.on("data", (buf: Buffer) => {
          wsTransport.write(buf);
        });
        wsTransport.on("data", (buf: Buffer) => {
          if (!client.destroyed) client.write(buf);
        });
        client.once("close", () => wsTransport.destroy());
        wsTransport.once("close", () => client.destroy());
      })
      .catch(() => {
        client.destroy();
        wsTransport.destroy();
      });
  });
  server.on("error", () => close());
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  wsTransport.once("close", () => {
    if (!used) close();
  });
  return { port: (server.address() as net.AddressInfo).port, close };
}
