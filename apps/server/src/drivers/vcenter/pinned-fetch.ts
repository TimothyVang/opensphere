import http from "node:http";
import tls from "node:tls";

import { normalizeFingerprint } from "../proxmox/client.js";

const CONNECT_TIMEOUT_MS = 10_000;
const NULL_BODY_STATUS: ReadonlySet<number> = new Set([101, 204, 205, 304]);
const UNTRUSTED_CERT_CODES: ReadonlySet<string> = new Set([
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "CERT_UNTRUSTED",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "INVALID_PURPOSE",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);

/** Returns the pinned SHA-256 fingerprint for `host:port`, or null to use normal certificate checks. */
export type PinLookup = (endpoint: string) => string | null;

export function endpointOf(url: URL): string {
  return `${url.hostname}:${url.port || "443"}`;
}

function certificateErrorCode(err: unknown): string | null {
  const cause = err instanceof Error ? err.cause : undefined;
  if (typeof cause !== "object" || cause === null || !("code" in cause)) return null;
  return typeof cause.code === "string" && UNTRUSTED_CERT_CODES.has(cause.code) ? cause.code : null;
}

function responseBody(res: http.IncomingMessage): ReadableStream<Uint8Array> {
  const chunks = res.iterator();
  return new ReadableStream({
    async pull(controller) {
      const { done, value } = await chunks.next();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    cancel() {
      res.destroy();
    },
  });
}

/** Opens a TLS socket and checks the (normalized) pin before the caller can write any HTTP byte. */
export function connectPinned(url: URL, pin: string, signal?: AbortSignal | null): Promise<tls.TLSSocket> {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const { promise, resolve, reject } = Promise.withResolvers<tls.TLSSocket>();
  const socket = tls.connect({
    host,
    port: Number(url.port || 443),
    servername: /^[\d.]+$|:/.test(host) ? undefined : host,
    rejectUnauthorized: false,
    timeout: CONNECT_TIMEOUT_MS,
  });
  const onAbort = () => socket.destroy(signal?.reason instanceof Error ? signal.reason : new Error("Request aborted"));
  signal?.addEventListener("abort", onAbort, { once: true });
  socket.once("timeout", () => socket.destroy(new Error(`TLS connection to ${endpointOf(url)} timed out`)));
  socket.once("error", reject);
  socket.once("close", () => signal?.removeEventListener("abort", onAbort));
  socket.once("secureConnect", () => {
    if (normalizeFingerprint(socket.getPeerCertificate().fingerprint256) !== pin) {
      socket.destroy(
        new Error(`TLS fingerprint mismatch for ${endpointOf(url)}: the server certificate is not the pinned one`),
      );
      return;
    }
    socket.setTimeout(0);
    socket.removeAllListeners("timeout");
    socket.removeListener("error", reject);
    resolve(socket);
  });
  return promise;
}

async function requestPinned(url: URL, pin: string, init: RequestInit): Promise<Response> {
  init.signal?.throwIfAborted();
  const { body } = init;
  const headers = new Headers(init.headers);
  headers.set("host", url.host);
  if (body != null && typeof body !== "string" && !(body instanceof Uint8Array)) {
    throw new TypeError("Pinned HTTPS requests accept only string or byte bodies");
  }
  if (body != null) headers.set("content-length", String(Buffer.byteLength(body)));

  const socket = await connectPinned(url, pin, init.signal);
  const { promise, resolve, reject } = Promise.withResolvers<Response>();
  const req = http.request(
    {
      method: init.method ?? "GET",
      path: `${url.pathname}${url.search}`,
      headers: Object.fromEntries(headers),
      signal: init.signal ?? undefined,
      createConnection: () => socket,
    },
    (res) => {
      const responseHeaders = new Headers();
      for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
        responseHeaders.append(res.rawHeaders[i] ?? "", res.rawHeaders[i + 1] ?? "");
      }
      const status = res.statusCode ?? 502;
      const empty = NULL_BODY_STATUS.has(status) || init.method === "HEAD";
      if (empty) res.resume();
      resolve(
        new Response(empty ? null : responseBody(res), {
          status,
          statusText: res.statusMessage,
          headers: responseHeaders,
        }),
      );
    },
  );
  req.once("error", reject);
  req.end(body ?? undefined);
  return promise;
}

/** A `fetch` that trusts a host's pinned certificate instead of the system authorities when one is set. */
export function createPinnedFetch(pinFor: PinLookup): typeof fetch {
  return async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const stored = pinFor(endpointOf(url));
    if (stored) {
      if (url.protocol !== "https:") {
        throw new Error(
          `${endpointOf(url)} has a pinned tls_fingerprint, so it is only reached over https, not ${url.protocol}//`,
        );
      }
      const pin = normalizeFingerprint(stored);
      if (!pin) throw new Error("Invalid tls_fingerprint: expected a SHA-256 fingerprint (AA:BB:... 32 bytes)");
      return requestPinned(url, pin, init);
    }
    try {
      return await fetch(input, init);
    } catch (err) {
      const code = certificateErrorCode(err);
      if (!code) throw err;
      throw new Error(
        `The certificate of ${endpointOf(url)} is not trusted (${code}). Set the host's tls_fingerprint to its SHA-256 certificate fingerprint, or start OpenSphere with NODE_EXTRA_CA_CERTS=<its CA file>`,
        { cause: err },
      );
    }
  };
}
