import crypto from "node:crypto";

export interface SigningKeyPair {
  kid: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicJwk: Record<string, unknown>;
}

export interface SerializedSigningKeyPair {
  kid: string;
  publicPem: string;
  privatePem: string;
  publicJwk: Record<string, unknown>;
}

export interface ExternalJwtVerifyOptions {
  expectedIssuer: string;
  expectedAudience: string;
  expectedNonce?: string;
  clockSkewSec?: number;
}

export function createRsaSigningKeyPair(modulusLength = 2048): SigningKeyPair {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength,
  });
  const jwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  const kid = crypto
    .createHash("sha256")
    .update(`${jwk.n}.${jwk.e}`)
    .digest("base64url")
    .slice(0, 16);
  return {
    kid,
    privateKey,
    publicKey,
    publicJwk: {
      ...jwk,
      kid,
      use: "sig",
      alg: "RS256",
    },
  };
}

export function exportSigningKeyPairToPem(kp: SigningKeyPair): SerializedSigningKeyPair {
  const publicPem = kp.publicKey.export({ format: "pem", type: "spki" }).toString();
  const privatePem = kp.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  return {
    kid: kp.kid,
    publicPem,
    privatePem,
    publicJwk: kp.publicJwk,
  };
}

export function importRsaSigningKeyPairFromPem(
  kid: string,
  publicPem: string,
  privatePem: string,
  publicJwk?: Record<string, unknown>,
): SigningKeyPair {
  const privateKey = crypto.createPrivateKey(privatePem);
  const publicKey = publicPem ? crypto.createPublicKey(publicPem) : crypto.createPublicKey(privateKey);
  const derivedJwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  const resolvedJwk: Record<string, unknown> = publicJwk
    ? { ...derivedJwk, ...publicJwk, kid, use: "sig", alg: "RS256" }
    : { ...derivedJwk, kid, use: "sig", alg: "RS256" };
  return {
    kid,
    privateKey,
    publicKey,
    publicJwk: resolvedJwk,
  };
}

function b64u(input: Buffer | string): string {
  return Buffer.from(input).toString("base64url");
}

export function decodeJwtHeader(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    return JSON.parse(Buffer.from(parts[0], "base64url").toString("utf-8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function signJwtRs256(payload: Record<string, unknown>, kp: SigningKeyPair, expiresInSec = 3600): string {
  const now = Math.floor(Date.now() / 1000);
  const fullPayload = {
    iat: now,
    exp: now + expiresInSec,
    jti: crypto.randomUUID(),
    ...payload,
  };
  const header = { alg: "RS256", typ: "JWT", kid: kp.kid };
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(fullPayload))}`;
  const sig = crypto.sign("RSA-SHA256", Buffer.from(signingInput), kp.privateKey).toString("base64url");
  return `${signingInput}.${sig}`;
}

export function verifyJwtRs256(token: string, kp: Pick<SigningKeyPair, "publicKey">): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;
    const header = JSON.parse(Buffer.from(h, "base64url").toString("utf-8")) as Record<string, unknown>;
    if (header.alg !== "RS256") return null;
    const valid = crypto.verify("RSA-SHA256", Buffer.from(`${h}.${p}`), kp.publicKey, Buffer.from(s, "base64url"));
    if (!valid) return null;
    const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf-8")) as Record<string, unknown>;
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === "number" && payload.exp < now) return null;
    if (typeof payload.nbf === "number" && payload.nbf > now) return null;
    return payload;
  } catch {
    return null;
  }
}

export function verifyJwtRs256Any(
  token: string,
  keys: Array<Pick<SigningKeyPair, "kid" | "publicKey">>,
): Record<string, unknown> | null {
  const header = decodeJwtHeader(token);
  if (!header || header.alg !== "RS256") return null;
  const kid = typeof header.kid === "string" ? header.kid : undefined;

  if (kid) {
    const matched = keys.find((k) => k.kid === kid);
    if (matched) {
      return verifyJwtRs256(token, matched);
    }
  }

  for (const kp of keys) {
    const payload = verifyJwtRs256(token, kp);
    if (payload) return payload;
  }
  return null;
}

function normalizeIssuer(iss: string): string {
  return iss.replace(/\/+$/, "");
}

export function verifyExternalJwtWithJwk(
  token: string,
  jwks: Array<Record<string, unknown>>,
  options: ExternalJwtVerifyOptions,
): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Remote ID token is not a valid 3-segment JWT");
  }
  const [hB64, pB64, sB64] = parts;
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(hB64, "base64url").toString("utf-8")) as Record<string, unknown>;
    payload = JSON.parse(Buffer.from(pB64, "base64url").toString("utf-8")) as Record<string, unknown>;
  } catch {
    throw new Error("Remote ID token header or payload is malformed JSON");
  }

  const alg = String(header.alg || "");
  if (alg !== "RS256" && alg !== "ES256") {
    throw new Error(`Unsupported remote ID token signing algorithm '${alg}' (expected RS256 or ES256)`);
  }

  const headerKid = typeof header.kid === "string" ? header.kid : undefined;
  const expectedKty = alg === "RS256" ? "RSA" : "EC";
  const candidates = jwks.filter((k) => {
    if (k.use && k.use !== "sig") return false;
    if (k.kty !== expectedKty) return false;
    if (headerKid && k.kid && k.kid !== headerKid) return false;
    return true;
  });

  if (candidates.length === 0) {
    throw new Error(`No matching ${expectedKty} JWK found in remote JWKS for kid='${headerKid ?? "none"}'`);
  }

  const signingInput = Buffer.from(`${hB64}.${pB64}`, "utf-8");
  const sigBuf = Buffer.from(sB64, "base64url");
  let signatureValid = false;

  for (const jwk of candidates) {
    try {
      const pubKey = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: "jwk" });
      if (alg === "RS256") {
        if (crypto.verify("RSA-SHA256", signingInput, pubKey, sigBuf)) {
          signatureValid = true;
          break;
        }
      } else {
        if (crypto.verify("sha256", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBuf)) {
          signatureValid = true;
          break;
        }
      }
    } catch {
      // Try next candidate JWK
    }
  }

  if (!signatureValid) {
    throw new Error("Remote ID token cryptographic signature verification failed");
  }

  const clockSkew = options.clockSkewSec ?? 60;
  const now = Math.floor(Date.now() / 1000);

  if (typeof payload.iss !== "string" || normalizeIssuer(payload.iss) !== normalizeIssuer(options.expectedIssuer)) {
    throw new Error(`Remote ID token issuer mismatch: got '${String(payload.iss)}', expected '${options.expectedIssuer}'`);
  }

  const aud = payload.aud;
  const audMatches =
    typeof aud === "string"
      ? aud === options.expectedAudience
      : Array.isArray(aud)
        ? aud.map(String).includes(options.expectedAudience)
        : false;
  if (!audMatches) {
    throw new Error(`Remote ID token audience mismatch: expected '${options.expectedAudience}'`);
  }
  if (Array.isArray(aud) && aud.length > 1 && payload.azp && String(payload.azp) !== options.expectedAudience) {
    throw new Error(`Remote ID token azp mismatch: expected '${options.expectedAudience}'`);
  }

  if (typeof payload.exp !== "number" || payload.exp + clockSkew < now) {
    throw new Error("Remote ID token is expired");
  }
  if (typeof payload.nbf === "number" && payload.nbf - clockSkew > now) {
    throw new Error("Remote ID token is not yet valid (nbf)");
  }

  if (options.expectedNonce !== undefined) {
    if (typeof payload.nonce !== "string" || payload.nonce !== options.expectedNonce) {
      throw new Error("Remote ID token nonce mismatch");
    }
  }

  return payload;
}

export function importWebAuthnPublicKey(keyMaterial: string): crypto.KeyObject {
  const trimmed = keyMaterial.trim();
  if (!trimmed) {
    throw new Error("WebAuthn credential public key is empty");
  }

  let keyObj: crypto.KeyObject;
  if (trimmed.startsWith("-----BEGIN ")) {
    keyObj = crypto.createPublicKey(trimmed);
  } else if (trimmed.startsWith("{")) {
    const jwk = JSON.parse(trimmed) as crypto.JsonWebKey;
    keyObj = crypto.createPublicKey({ key: jwk, format: "jwk" });
  } else {
    // Support standard base64 or base64url encoded SPKI DER
    const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const der = Buffer.from(normalized + "=".repeat(padLen), "base64");
    keyObj = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  }

  if (keyObj.type !== "public") {
    throw new Error("WebAuthn credential key must be a public key");
  }
  const keyType = keyObj.asymmetricKeyType;
  if (keyType !== "ec" && keyType !== "rsa") {
    throw new Error(`Unsupported WebAuthn public key type '${String(keyType)}' (expected EC P-256 or RSA)`);
  }
  if (keyType === "ec") {
    const namedCurve = keyObj.asymmetricKeyDetails?.namedCurve;
    if (namedCurve && namedCurve !== "prime256v1" && namedCurve !== "P-256") {
      throw new Error(`Unsupported WebAuthn EC curve '${namedCurve}' (expected P-256 / prime256v1)`);
    }
  }
  return keyObj;
}

export function verifyWebAuthnSignature(
  publicKey: crypto.KeyObject,
  authenticatorData: Buffer,
  clientDataJson: Buffer,
  signature: Buffer,
): boolean {
  const clientDataHash = crypto.createHash("sha256").update(clientDataJson).digest();
  const signedData = Buffer.concat([authenticatorData, clientDataHash]);

  if (publicKey.asymmetricKeyType === "rsa") {
    return crypto.verify("RSA-SHA256", signedData, publicKey, signature);
  }

  if (publicKey.asymmetricKeyType === "ec") {
    // W3C WebAuthn uses ASN.1 DER signatures for ES256; also tolerate raw 64-byte IEEE P1363 if DER returns false.
    if (crypto.verify("sha256", signedData, { key: publicKey, dsaEncoding: "der" }, signature)) {
      return true;
    }
    if (signature.length === 64) {
      return crypto.verify("sha256", signedData, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
    }
    return false;
  }

  return false;
}

// ---- Clean-room ASN.1 DER Primitives (RFC 5280 / ITU-T X.690) ----

export function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

export function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

export function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

export function derBool(value: boolean): Buffer {
  return derTag(0x01, Buffer.from([value ? 0xff : 0x00]));
}

export function derInt(buf: Buffer): Buffer {
  if (buf.length === 0) return derTag(0x02, Buffer.from([0x00]));
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0x00 && (buf[start + 1] & 0x80) === 0) {
    start++;
  }
  const trimmed = buf.subarray(start);
  const content = trimmed[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), trimmed]) : trimmed;
  return derTag(0x02, content);
}

export function derNull(): Buffer {
  return Buffer.from([0x05, 0x00]);
}

export function encodeOidBytes(dottedOid: string): number[] {
  const parts = dottedOid.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length < 2 || parts.some((n) => Number.isNaN(n) || n < 0)) {
    throw new Error(`Invalid OID: ${dottedOid}`);
  }
  const out: number[] = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    if (val === 0) {
      out.push(0);
      continue;
    }
    const stack: number[] = [];
    stack.push(val & 0x7f);
    val = Math.floor(val / 128);
    while (val > 0) {
      stack.push((val & 0x7f) | 0x80);
      val = Math.floor(val / 128);
    }
    for (let j = stack.length - 1; j >= 0; j--) {
      out.push(stack[j]);
    }
  }
  return out;
}

export function derOid(oid: string | number[]): Buffer {
  const bytes = typeof oid === "string" ? encodeOidBytes(oid) : oid;
  return derTag(0x06, Buffer.from(bytes));
}

export function derUtf8(s: string): Buffer {
  return derTag(0x0c, Buffer.from(s, "utf-8"));
}

export function derIa5(s: string): Buffer {
  return derTag(0x16, Buffer.from(s, "ascii"));
}

export function derOctetString(content: Buffer): Buffer {
  return derTag(0x04, content);
}

export function derBitString(content: Buffer, unusedBits = 0): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits & 0x07]), content]));
}

export function derUtcTime(d: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const s = `${String(d.getUTCFullYear()).slice(-2)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(s, "ascii"));
}

export function derGeneralizedTime(d: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const s = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derTag(0x18, Buffer.from(s, "ascii"));
}

export function derTime(d: Date): Buffer {
  return d.getUTCFullYear() >= 2050 ? derGeneralizedTime(d) : derUtcTime(d);
}

// ---- Password Hashing, PKCE & RFC 6238 TOTP ----

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexHash] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hexHash, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function verifyPkceS256(codeVerifier: string, expectedChallenge: string): boolean {
  const actual = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
  if (actual.length !== expectedChallenge.length) return false;
  return crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expectedChallenge));
}

// RFC 4648 Base32 + RFC 6238 TOTP (6-digit, 30s period, HMAC-SHA1)
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateTotpSecret(numBytes = 20): string {
  const bytes = crypto.randomBytes(numBytes);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function decodeBase32(secret: string): Buffer {
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpCode(secret: string, timestampMs = Date.now(), stepSec = 30): string {
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac("sha1", decodeBase32(secret)).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

export function verifyTotpCode(secret: string, code: string, window = 1): boolean {
  const clean = code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  const now = Date.now();
  for (let delta = -window; delta <= window; delta++) {
    const candidate = generateTotpCode(secret, now + delta * 30_000);
    if (crypto.timingSafeEqual(Buffer.from(clean), Buffer.from(candidate))) {
      return true;
    }
  }
  return false;
}

export function buildTotpUri(username: string, secret: string, issuer = "OpenSphere"): string {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(username)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}
