/**
 * A2A push-notification delivery (spec §4.3, §13.2) with SSRF protection.
 *
 * - Webhook URLs must be https, unless the host is in OPENSPHERE_A2A_PUSH_ALLOW_HOSTS.
 * - Every resolved address must be public (no loopback, private, link-local, CGNAT, multicast,
 *   unspecified, or IPv4-mapped/IPv6 equivalents), unless the host is allowlisted.
 * - The connection is pinned to the address that passed validation (custom `lookup`), so DNS
 *   rebinding between check and use cannot redirect the request. Redirects are never followed.
 * - 10 s timeout, up to 3 attempts with exponential backoff, deliveries serialized per config so
 *   receivers see events in order.
 */
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";

export interface PushTarget {
  url: string;
  token?: string;
  authentication?: { scheme: string; credentials?: string };
}

const TIMEOUT_MS = 10_000;
const MAX_ATTEMPTS = 3;

function allowlist(): Set<string> {
  return new Set(
    (process.env.OPENSPHERE_A2A_PUSH_ALLOW_HOSTS ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}

function isAllowlisted(u: URL): boolean {
  const list = allowlist();
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  return list.has(host) || list.has(`${host}:${port}`);
}

/**
 * Non-public ranges, matched by real subnet arithmetic (net.BlockList), so every textual form of an
 * address (hex IPv4-mapped "::ffff:7f00:1", IPv4-compatible "::7f00:1", NAT64, 6to4, Teredo) is covered.
 */
// Separate lists: a single BlockList maps IPv4 into ::ffff:0:0/96, so IPv6 rules would match every IPv4 address.
const BLOCKED_V4 = new net.BlockList();
const BLOCKED_V6 = new net.BlockList();
for (const [addr, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24],
  ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) BLOCKED_V4.addSubnet(addr, bits, "ipv4");
for (const [addr, bits] of [
  ["::", 128], ["::1", 128], ["::ffff:0:0", 96], ["::", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64],
  ["2001::", 32], ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
] as const) BLOCKED_V6.addSubnet(addr, bits, "ipv6");

/** True only for globally routable unicast addresses. */
export function isPublicAddress(address: string): boolean {
  const a = address.replace(/^\[|\]$/g, "");
  const family = net.isIP(a);
  if (family === 4) return !BLOCKED_V4.check(a, "ipv4");
  if (family === 6) return !BLOCKED_V6.check(a, "ipv6");
  return false;
}

/** Synchronous checks done when a config is created; address checks happen again at send time. */
export function validatePushUrl(raw: string): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("Push notification url must be an absolute URL");
  }
  if (u.username || u.password) throw new Error("Push notification url must not contain credentials");
  const allowed = isAllowlisted(u);
  if (u.protocol !== "https:" && !(allowed && u.protocol === "http:")) throw new Error("Push notification url must use https");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (!allowed) {
    if (net.isIP(host) && !isPublicAddress(host)) throw new Error("Push notification url points to a non-public address");
    if (/^(localhost|.*\.localhost|.*\.local|.*\.internal)$/i.test(host)) throw new Error("Push notification url points to a non-public host");
  }
  return u;
}

function pinnedLookup(allowPrivate: boolean): net.LookupFunction {
  return (hostname, options, callback) => {
    dns.lookup(hostname, { all: true, family: (options as dns.LookupOptions).family ?? 0 }, (err, addresses) => {
      if (err) return callback(err, "", 0);
      const usable = (addresses as dns.LookupAddress[]).filter((a) => allowPrivate || isPublicAddress(a.address));
      if (!usable.length) return callback(Object.assign(new Error(`Refusing to deliver to non-public address for ${hostname}`), { code: "EPUSHBLOCKED" }), "", 0);
      if ((options as dns.LookupOptions).all) return (callback as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, usable);
      return callback(null, usable[0].address, usable[0].family);
    });
  };
}

function postOnce(target: PushTarget, body: string, contentType: string): Promise<number> {
  const u = validatePushUrl(target.url);
  const allowPrivate = isAllowlisted(u);
  // Node skips `lookup` for IP literals, so check them here too.
  const literal = u.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(literal) && !allowPrivate && !isPublicAddress(literal)) {
    return Promise.reject(Object.assign(new Error("Refusing to deliver to a non-public address"), { code: "EPUSHBLOCKED" }));
  }
  const headers: Record<string, string> = { "Content-Type": contentType, "Content-Length": String(Buffer.byteLength(body)), "User-Agent": "OpenSphere-A2A/3.0" };
  if (target.authentication?.scheme) headers.Authorization = `${target.authentication.scheme} ${target.authentication.credentials ?? ""}`.trim();
  if (target.token) headers["X-A2A-Notification-Token"] = target.token;
  const mod = u.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      {
        protocol: u.protocol,
        hostname: u.hostname.replace(/^\[|\]$/g, ""),
        port: u.port || undefined,
        path: `${u.pathname}${u.search}`,
        method: "POST",
        headers,
        lookup: pinnedLookup(allowPrivate),
        timeout: TIMEOUT_MS,
        // No pooled sockets: every delivery resolves and validates its own connection.
        agent: false,
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode ?? 0));
      },
    );
    req.on("timeout", () => req.destroy(new Error("Push notification timed out")));
    req.on("error", reject);
    req.end(body);
  });
}

export class PushDispatcher {
  private chains = new Map<string, Promise<void>>();
  /** Delivery results, kept small, for diagnostics and tests. */
  readonly log: Array<{ configId: string; status: number | string; attempt: number }> = [];

  /** Queue one delivery for a config; deliveries to the same config stay ordered. */
  deliver(configId: string, target: PushTarget, payload: unknown, contentType: string): Promise<void> {
    const body = JSON.stringify(payload);
    const prev = this.chains.get(configId) ?? Promise.resolve();
    const next = prev.then(async () => {
      for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
        try {
          const status = await postOnce(target, body, contentType);
          this.record(configId, status, attempt);
          if (status >= 200 && status < 300) return;
          if (status >= 400 && status < 500 && status !== 408 && status !== 429) return; // receiver rejected it; retrying will not help
        } catch (err) {
          this.record(configId, (err as { code?: string }).code ?? "error", attempt);
          if ((err as { code?: string }).code === "EPUSHBLOCKED" || /must use https|non-public|credentials|absolute URL/.test(String((err as Error).message))) return;
        }
        if (attempt < MAX_ATTEMPTS) await new Promise((r) => setTimeout(r, 250 * 2 ** (attempt - 1)));
      }
    });
    // Compare against the promise actually stored, or finished chains would never be removed.
    const tracked: Promise<void> = next.finally(() => {
      if (this.chains.get(configId) === tracked) this.chains.delete(configId);
    });
    this.chains.set(configId, tracked);
    return next;
  }

  /** Resolves when every queued delivery has finished (used by tests and graceful shutdown). */
  async drain(): Promise<void> {
    while (this.chains.size) {
      const current = [...this.chains.values()];
      await Promise.allSettled(current);
      // Yield to the event loop so a chain that keeps growing can never starve it.
      await new Promise((r) => setImmediate(r));
    }
  }

  private record(configId: string, status: number | string, attempt: number): void {
    this.log.push({ configId, status, attempt });
    if (this.log.length > 200) this.log.shift();
  }
}
