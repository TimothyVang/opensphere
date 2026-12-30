// In-process fake Proxmox VE `/api2/json` HTTPS server (self-signed certificate) plus a fake node VNC port that
// requires classic VNC authentication with the vncproxy ticket. Never talks to a real PVE host.
import crypto from "node:crypto";
import https from "node:https";
import net from "node:net";
import { createRootCaCertificate } from "../../apps/server/src/sso/pki.js";

export interface FakePveGuest {
  vmid: number;
  node: string;
  type: "qemu" | "lxc";
  name: string;
  status: "running" | "stopped" | "paused";
  maxcpu: number;
  maxmem: number;
  maxdisk: number;
  template?: number;
}

export interface FakePveRequest {
  method: string;
  path: string;
  query: Record<string, string>;
  body: Record<string, string>;
  authorization: string | undefined;
}

export interface FakePve {
  port: number;
  apiUrl: string;
  /** SHA-256 fingerprint of the server certificate, AA:BB:... */
  fingerprint: string;
  tokenId: string;
  tokenSecret: string;
  guests: FakePveGuest[];
  requests: FakePveRequest[];
  /** Number of VNC clients that passed VNC authentication with a valid ticket. */
  vncAuthenticated: number;
  /** Bytes the VNC server received after ClientInit (forwarded by the proxy). */
  vncReceived: Buffer[];
  /** Make the next task (UPID) finish with this exit status instead of OK, with these task log lines. */
  failNextTask(exitstatus: string, log?: string[]): void;
  close(): Promise<void>;
}

const VNC_W = 640;
const VNC_H = 480;

function reverseBits(b: number): number {
  let r = 0;
  for (let i = 0; i < 8; i++) if (b & (1 << i)) r |= 1 << (7 - i);
  return r;
}

/** Classic VNC authentication response: DES-ECB of the challenge with the bit-reversed 8-byte password as key. */
export function vncAuthResponse(password: string, challenge: Buffer): Buffer {
  const key = Buffer.alloc(8);
  Buffer.from(password, "latin1").copy(key, 0, 0, 8);
  for (let i = 0; i < 8; i++) key[i] = reverseBits(key[i]!);
  const c = crypto.createCipheriv("des-ede3-ecb", Buffer.concat([key, key, key]), null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(challenge), c.final()]);
}

export async function startFakePve(opts: { nodes?: string[]; guests?: FakePveGuest[]; tokenId?: string; tokenSecret?: string } = {}): Promise<FakePve> {
  const ca = createRootCaCertificate("fake-pve.lab.local", ["127.0.0.1", "localhost"], 30);
  const certPem = ca.record.pem_cert;
  const keyPem = ca.privateKeyPem;
  const fingerprint = new crypto.X509Certificate(certPem).fingerprint256;
  const nodes = opts.nodes ?? ["pve1", "pve2"];
  const tokenId = opts.tokenId ?? "opensphere@pve!ci";
  const tokenSecret = opts.tokenSecret ?? crypto.randomUUID();
  const guests: FakePveGuest[] = opts.guests ?? [
    { vmid: 101, node: "pve1", type: "qemu", name: "web-01", status: "running", maxcpu: 2, maxmem: 2048 * 1048576, maxdisk: 32 * 1073741824 },
    { vmid: 102, node: "pve2", type: "qemu", name: "db-01", status: "stopped", maxcpu: 4, maxmem: 8192 * 1048576, maxdisk: 100 * 1073741824 },
    { vmid: 200, node: "pve1", type: "lxc", name: "dns-ct", status: "running", maxcpu: 1, maxmem: 512 * 1048576, maxdisk: 8 * 1073741824 },
    { vmid: 9000, node: "pve1", type: "qemu", name: "tmpl-ubuntu", status: "stopped", maxcpu: 2, maxmem: 2048 * 1048576, maxdisk: 10 * 1073741824, template: 1 },
  ];
  const requests: FakePveRequest[] = [];
  const tasks = new Map<string, { polls: number; exitstatus: string; log: string[] }>();
  let nextFailure: string | null = null;
  let nextLog: string[] = [];
  const vncTickets = new Set<string>();
  const vncSockets = new Set<net.Socket>();
  const state = { vncAuthenticated: 0, vncReceived: [] as Buffer[] };

  // One VNC listener per fake: vncproxy hands out its port with a fresh ticket.
  const vnc = net.createServer((sock) => {
    vncSockets.add(sock);
    sock.on("close", () => vncSockets.delete(sock));
    sock.on("error", () => undefined);
    const challenge = crypto.randomBytes(16);
    let stage = 0;
    let buf = Buffer.alloc(0);
    sock.write("RFB 003.008\n");
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        if (stage === 0 && buf.length >= 12) {
          buf = buf.subarray(12);
          sock.write(Buffer.from([1, 2])); // one security type: VNC authentication
          stage = 1;
        } else if (stage === 1 && buf.length >= 1) {
          if (buf[0] !== 2) return void sock.destroy();
          buf = buf.subarray(1);
          sock.write(challenge);
          stage = 2;
        } else if (stage === 2 && buf.length >= 16) {
          const resp = buf.subarray(0, 16);
          buf = buf.subarray(16);
          const ok = [...vncTickets].some((t) => vncAuthResponse(t, challenge).equals(resp));
          const result = Buffer.alloc(4);
          result.writeUInt32BE(ok ? 0 : 1);
          sock.write(result);
          if (!ok) {
            const reason = Buffer.from("authentication failed");
            const len = Buffer.alloc(4);
            len.writeUInt32BE(reason.length);
            sock.end(Buffer.concat([len, reason]));
            return;
          }
          state.vncAuthenticated++;
          stage = 3;
        } else if (stage === 3 && buf.length >= 1) {
          buf = buf.subarray(1); // ClientInit (shared flag)
          const name = Buffer.from("fake-pve-vm");
          const init = Buffer.alloc(24);
          init.writeUInt16BE(VNC_W, 0);
          init.writeUInt16BE(VNC_H, 2);
          Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]).copy(init, 4);
          init.writeUInt32BE(name.length, 20);
          sock.write(Buffer.concat([init, name]));
          stage = 4;
        } else if (stage === 4 && buf.length > 0) {
          state.vncReceived.push(Buffer.from(buf));
          buf = Buffer.alloc(0);
        } else return;
      }
    });
  });
  await new Promise<void>((resolve) => vnc.listen(0, "127.0.0.1", resolve));
  const vncPort = (vnc.address() as net.AddressInfo).port;

  const newUpid = (node: string, type: string, id: string): string => {
    const upid = `UPID:${node}:0000${crypto.randomBytes(2).toString("hex").toUpperCase()}:00${crypto.randomBytes(3).toString("hex").toUpperCase()}:${Math.floor(Date.now() / 1000).toString(16).toUpperCase()}:${type}:${id}:${tokenId}:`;
    tasks.set(upid, { polls: 0, exitstatus: nextFailure ?? "OK", log: nextFailure ? nextLog : ["TASK OK"] });
    nextFailure = null;
    nextLog = [];
    return upid;
  };
  const guestOf = (node: string, type: string, vmid: string) => guests.find((g) => g.node === node && g.type === type && String(g.vmid) === vmid);

  const server = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    const url = new URL(req.url || "/", "https://fake-pve");
    let raw = "";
    req.on("data", (d) => (raw += String(d)));
    req.on("end", () => {
      const ctype = String(req.headers["content-type"] || "");
      const body: Record<string, string> = {};
      if (raw) {
        if (ctype.includes("json")) for (const [k, v] of Object.entries(JSON.parse(raw) as Record<string, unknown>)) body[k] = String(v);
        else for (const [k, v] of new URLSearchParams(raw)) body[k] = v;
      }
      const query = Object.fromEntries(url.searchParams);
      const path = url.pathname.replace(/^\/api2\/json/, "");
      const authorization = req.headers.authorization;
      requests.push({ method: String(req.method), path, query, body, authorization });
      const send = (status: number, data: unknown, extra: Record<string, unknown> = {}) => {
        res.writeHead(status, { "content-type": "application/json;charset=UTF-8" });
        res.end(JSON.stringify({ data, ...extra }));
      };
      if (!url.pathname.startsWith("/api2/json/")) return send(404, null);
      if (authorization !== `PVEAPIToken=${tokenId}=${tokenSecret}`) {
        res.writeHead(401, { "content-type": "application/json" });
        return res.end(JSON.stringify({ data: null, message: "authentication failure" }));
      }
      const m = req.method;
      let mm: RegExpExecArray | null;
      if (m === "GET" && path === "/version") return send(200, { version: "8.2.4", release: "8.2", repoid: "faa83925" });
      if (m === "GET" && path === "/nodes") {
        return send(200, nodes.map((n, i) => ({ node: n, status: "online", cpu: 0.05 * (i + 1), maxcpu: 16, mem: 8 * 1073741824, maxmem: 64 * 1073741824, uptime: 86400 })));
      }
      if (m === "GET" && path === "/cluster/resources") {
        if (query.type !== "vm") return send(400, null, { errors: { type: "expected vm" } });
        return send(200, guests.map((g) => ({ id: `${g.type}/${g.vmid}`, type: g.type, vmid: g.vmid, node: g.node, name: g.name, status: g.status, maxcpu: g.maxcpu, maxmem: g.maxmem, maxdisk: g.maxdisk, template: g.template ?? 0 })));
      }
      if (m === "GET" && (mm = /^\/nodes\/([^/]+)\/tasks\/([^/]+)\/log$/.exec(path))) {
        const t = tasks.get(decodeURIComponent(mm[2]!));
        if (!t) return send(404, null, { message: "no such task" });
        return send(200, t.log.map((line, i) => ({ n: i + 1, t: line })));
      }
      if (m === "GET" && (mm = /^\/nodes\/([^/]+)\/tasks\/([^/]+)\/status$/.exec(path))) {
        const upid = decodeURIComponent(mm[2]!);
        const t = tasks.get(upid);
        if (!t) return send(404, null, { message: "no such task" });
        t.polls++;
        return send(200, t.polls < 2 ? { upid, node: mm[1], status: "running" } : { upid, node: mm[1], status: "stopped", exitstatus: t.exitstatus });
      }
      if (m === "POST" && (mm = /^\/nodes\/([^/]+)\/(qemu|lxc)\/(\d+)\/status\/(start|stop|shutdown|reboot|reset|suspend|resume)$/.exec(path))) {
        const g = guestOf(mm[1]!, mm[2]!, mm[3]!);
        if (!g) return send(500, null, { message: `Configuration file 'nodes/${mm[1]}/${mm[2]}-server/${mm[3]}.conf' does not exist` });
        const action = mm[4]!;
        g.status = action === "start" || action === "resume" || action === "reboot" || action === "reset" ? "running" : action === "suspend" ? "paused" : "stopped";
        return send(200, newUpid(mm[1]!, `${mm[2] === "qemu" ? "qm" : "vz"}${action}`, mm[3]!));
      }
      if (m === "POST" && (mm = /^\/nodes\/([^/]+)\/(qemu|lxc)\/(\d+)\/vncproxy$/.exec(path))) {
        const ticket = `PVEVNC:${crypto.randomBytes(6).toString("hex").toUpperCase()}::${crypto.randomBytes(24).toString("base64")}`;
        vncTickets.add(ticket);
        return send(200, { port: String(vncPort), ticket, cert: certPem, user: tokenId, upid: newUpid(mm[1]!, "vncproxy", mm[3]!) });
      }
      if (m === "POST" && (mm = /^\/nodes\/([^/]+)\/(qemu|lxc)\/(\d+)\/remote_migrate$/.exec(path))) {
        if (!body["target-endpoint"] || !body["target-storage"] || !body["target-bridge"]) return send(400, null, { errors: { "target-endpoint": "property is missing" } });
        // Like PVE's parameter verification errors, which can quote the offending value.
        if (body["target-storage"] === "no-such-storage") return send(400, null, { message: `Parameter verification failed. target-endpoint '${body["target-endpoint"]}': storage no-such-storage unknown` });
        return send(200, newUpid(mm[1]!, mm[2] === "qemu" ? "qmigrate" : "vzmigrate", mm[3]!));
      }
      if (m === "POST" && (mm = /^\/nodes\/([^/]+)\/(qemu|lxc)\/(\d+)\/snapshot$/.exec(path))) return send(200, newUpid(mm[1]!, "qmsnapshot", mm[3]!));
      if (m === "GET" && (mm = /^\/nodes\/([^/]+)\/storage$/.exec(path))) {
        return send(200, [
          { storage: "local", type: "dir", content: "iso,vztmpl,backup", active: 1, enabled: 1, shared: 0, total: 100 * 1073741824, used: 20 * 1073741824, avail: 80 * 1073741824 },
          { storage: "pbs-main", type: "pbs", content: "backup", active: 1, enabled: 1, shared: 1, total: 4000 * 1073741824, used: 1000 * 1073741824, avail: 3000 * 1073741824 },
          { storage: "pbs-offsite", type: "pbs", content: "backup", active: 0, enabled: 1, shared: 1 },
        ]);
      }
      return send(501, null, { message: `fake PVE: ${m} ${path} not implemented` });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;

  return {
    port,
    apiUrl: `https://127.0.0.1:${port}`,
    fingerprint,
    tokenId,
    tokenSecret,
    guests,
    requests,
    get vncAuthenticated() {
      return state.vncAuthenticated;
    },
    get vncReceived() {
      return state.vncReceived;
    },
    failNextTask(exitstatus: string, log: string[] = []) {
      nextFailure = exitstatus;
      nextLog = log;
    },
    close: async () => {
      for (const s of vncSockets) s.destroy();
      server.closeAllConnections();
      await Promise.all([new Promise<void>((r) => server.close(() => r())), new Promise<void>((r) => vnc.close(() => r()))]);
    },
  };
}
