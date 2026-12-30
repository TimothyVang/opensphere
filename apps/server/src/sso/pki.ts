import crypto from "node:crypto";
import net from "node:net";
import type { DatabaseSync } from "node:sqlite";
import { decryptAtRest, encryptAtRest } from "./rbac.js";
import {
  derBitString,
  derBool,
  derInt,
  derNull,
  derOctetString,
  derOid,
  derSeq,
  derSet,
  derTag,
  derTime,
  derUtf8,
} from "./crypto.js";

export interface IssuedCertRecord {
  id: string;
  common_name: string;
  cert_type: "root_ca" | "host_mtls" | "service_tls" | "oidc_signing";
  serial_hex: string;
  fingerprint_sha256: string;
  sans: string[];
  pem_cert: string;
  not_before: string;
  not_after: string;
  revoked: number;
  revoked_at?: string | null;
  created_at: string;
  /** Returned once at issuance time (never persisted unencrypted in the certificates table). */
  private_key_pem?: string;
}

export interface CaSigningMaterial {
  certPem: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  subjectCn: string;
  ski: Buffer;
}

export interface RootCaBundle {
  record: IssuedCertRecord;
  privateKeyPem: string;
  publicKeyPem: string;
  signer: CaSigningMaterial;
}

export interface CrlEntry {
  id: string;
  common_name: string;
  cert_type: IssuedCertRecord["cert_type"];
  serial_hex: string;
  fingerprint_sha256: string;
  revoked_at: string;
}

export interface CrlDocument {
  issuer: string;
  root_ca_fingerprint_sha256: string;
  this_update: string;
  next_update: string;
  revoked_count: number;
  revoked: CrlEntry[];
}

export interface CertificateVerificationResult {
  valid: boolean;
  verified_by_ca: boolean;
  issuer_matches: boolean;
  within_validity: boolean;
  revoked: boolean;
  subject: string;
  issuer: string;
  serial_number: string;
  fingerprint256: string;
  is_ca: boolean;
  subject_alt_name: string | null;
  not_before: string;
  not_after: string;
  reason?: string;
}

const OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11";
const OID_COMMON_NAME = "2.5.4.3";
const OID_ORGANIZATION = "2.5.4.10";
const OID_SUBJECT_KEY_ID = "2.5.29.14";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SUBJECT_ALT_NAME = "2.5.29.17";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_AUTHORITY_KEY_ID = "2.5.29.35";
const OID_EXT_KEY_USAGE = "2.5.29.37";
const OID_EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
const OID_EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

function computeSkiFromPublicKey(publicKey: crypto.KeyObject): Buffer {
  const spkiDer = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  return crypto.createHash("sha1").update(spkiDer).digest();
}

function buildDistinguishedName(commonName: string, org = "OpenSphere"): Buffer {
  const orgAttr = derSet(derSeq(derOid(OID_ORGANIZATION), derUtf8(org)));
  const cnAttr = derSet(derSeq(derOid(OID_COMMON_NAME), derUtf8(commonName)));
  return derSeq(orgAttr, cnAttr);
}

function buildExtension(oid: string, critical: boolean, valueDer: Buffer): Buffer {
  const parts: Buffer[] = [derOid(oid)];
  if (critical) {
    parts.push(derBool(true));
  }
  parts.push(derOctetString(valueDer));
  return derSeq(...parts);
}

function ipv4ToBuffer(ip: string): Buffer {
  const octets = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
    throw new Error(`Invalid IPv4 address for SAN: ${ip}`);
  }
  return Buffer.from(octets);
}

function ipv6ToBuffer(ip: string): Buffer {
  let addr = ip.toLowerCase();
  // Convert trailing IPv4 mapped part (e.g. ::ffff:127.0.0.1) to two 16-bit hex groups
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = ipv4ToBuffer(addr.slice(lastColon + 1));
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) throw new Error(`Invalid IPv6 address for SAN: ${ip}`);
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 1 && missing !== 0)) {
    throw new Error(`Invalid IPv6 address for SAN: ${ip}`);
  }
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const val = Number.parseInt(groups[i], 16);
    if (Number.isNaN(val) || val < 0 || val > 0xffff) {
      throw new Error(`Invalid IPv6 group for SAN: ${ip}`);
    }
    buf.writeUInt16BE(val, i * 2);
  }
  return buf;
}

function buildSanExtensionValue(rawSans: string[]): Buffer {
  const seen = new Set<string>();
  const entries: Buffer[] = [];

  for (const raw of rawSans) {
    const trimmed = raw.trim();
    if (!trimmed) continue;

    let value = trimmed;
    let forcedKind: "ip" | "dns" | null = null;
    if (/^ip:/i.test(trimmed)) {
      forcedKind = "ip";
      value = trimmed.slice(3).trim();
    } else if (/^dns:/i.test(trimmed)) {
      forcedKind = "dns";
      value = trimmed.slice(4).trim();
    }
    if (!value) continue;

    const ipKind = net.isIP(value);
    const dedupeKey = `${ipKind > 0 || forcedKind === "ip" ? "IP" : "DNS"}:${value.toLowerCase()}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    if (ipKind === 4) {
      // GeneralName [7] IMPLICIT OCTET STRING (iPAddress)
      entries.push(derTag(0x87, ipv4ToBuffer(value)));
    } else if (ipKind === 6) {
      entries.push(derTag(0x87, ipv6ToBuffer(value)));
    } else {
      // GeneralName [2] IMPLICIT IA5String (dNSName)
      entries.push(derTag(0x82, Buffer.from(value, "ascii")));
    }
  }

  return derSeq(...entries);
}

function buildKeyUsageBitString(certType: IssuedCertRecord["cert_type"]): Buffer {
  if (certType === "root_ca") {
    // keyCertSign (bit 5 = 0x04) | cRLSign (bit 6 = 0x02) => 0x06, 1 trailing unused bit
    return derBitString(Buffer.from([0x06]), 1);
  }
  if (certType === "oidc_signing") {
    // digitalSignature (bit 0 = 0x80) => 0x80, 7 trailing unused bits
    return derBitString(Buffer.from([0x80]), 7);
  }
  // service_tls / host_mtls: digitalSignature (0x80) | keyEncipherment (0x20) => 0xa0, 5 trailing unused bits
  return derBitString(Buffer.from([0xa0]), 5);
}

function encodeX509Cert(params: {
  commonName: string;
  certType: IssuedCertRecord["cert_type"];
  sans: string[];
  validityDays: number;
  subjectPublicKey: crypto.KeyObject;
  signingKey: crypto.KeyObject;
  issuerCn: string;
  issuerSki?: Buffer;
}): {
  pem: string;
  serialHex: string;
  fingerprint: string;
  notBefore: Date;
  notAfter: Date;
  normalizedSans: string[];
} {
  const spkiDer = params.subjectPublicKey.export({ format: "der", type: "spki" }) as Buffer;
  const subjectSki = computeSkiFromPublicKey(params.subjectPublicKey);
  const authoritySki = params.issuerSki ?? subjectSki;

  const serialBuf = crypto.randomBytes(12);
  serialBuf[0] = (serialBuf[0] & 0x7f) || 0x01; // Guarantee positive non-zero canonical DER serial
  const serialHex = serialBuf.toString("hex").toUpperCase();

  const notBefore = new Date(Date.now() - 5_000); // 5s backdate for clock-skew safety
  const notAfter = new Date(notBefore.getTime() + params.validityDays * 86_400_000);

  const sha256WithRsaAlg = derSeq(derOid(OID_SHA256_WITH_RSA), derNull());
  const issuer = buildDistinguishedName(params.issuerCn);
  const subject = buildDistinguishedName(params.commonName);
  const validity = derSeq(derTime(notBefore), derTime(notAfter));

  const isCa = params.certType === "root_ca";
  const effectiveSans =
    params.sans.length > 0 ? [...params.sans] : isCa ? [] : [params.commonName];

  const extensions: Buffer[] = [];
  // 1. BasicConstraints (critical): CA:TRUE for root CA, CA:FALSE (empty SEQUENCE per DER default) for leaf
  const bcValue = isCa ? derSeq(derBool(true)) : derSeq();
  extensions.push(buildExtension(OID_BASIC_CONSTRAINTS, true, bcValue));

  // 2. KeyUsage (critical)
  extensions.push(buildExtension(OID_KEY_USAGE, true, buildKeyUsageBitString(params.certType)));

  // 3. ExtendedKeyUsage on leaf certs
  if (!isCa) {
    const ekuOids =
      params.certType === "oidc_signing"
        ? [derOid(OID_EKU_CLIENT_AUTH)]
        : [derOid(OID_EKU_SERVER_AUTH), derOid(OID_EKU_CLIENT_AUTH)];
    extensions.push(buildExtension(OID_EXT_KEY_USAGE, false, derSeq(...ekuOids)));
  }

  // 4. SubjectKeyIdentifier
  extensions.push(buildExtension(OID_SUBJECT_KEY_ID, false, derOctetString(subjectSki)));

  // 5. AuthorityKeyIdentifier ([0] IMPLICIT keyIdentifier)
  extensions.push(buildExtension(OID_AUTHORITY_KEY_ID, false, derSeq(derTag(0x80, authoritySki))));

  // 6. SubjectAltName (DNS / IP entries)
  if (effectiveSans.length > 0) {
    extensions.push(buildExtension(OID_SUBJECT_ALT_NAME, false, buildSanExtensionValue(effectiveSans)));
  }

  const version = derTag(0xa0, derInt(Buffer.from([0x02]))); // X.509 v3 (INTEGER 2)
  const extensionsField = derTag(0xa3, derSeq(...extensions));
  const tbsCert = derSeq(
    version,
    derInt(serialBuf),
    sha256WithRsaAlg,
    issuer,
    validity,
    subject,
    spkiDer,
    extensionsField,
  );

  const signature = crypto.sign("RSA-SHA256", tbsCert, params.signingKey);
  const fullDer = derSeq(tbsCert, sha256WithRsaAlg, derBitString(signature, 0));

  const b64 = fullDer.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  const pem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  const fingerprint = crypto
    .createHash("sha256")
    .update(fullDer)
    .digest("hex")
    .toUpperCase()
    .match(/.{2}/g)!
    .join(":");

  return {
    pem,
    serialHex,
    fingerprint,
    notBefore,
    notAfter,
    normalizedSans: effectiveSans,
  };
}

/**
 * Generates a self-signed OpenCA X.509v3 Root CA certificate + RSA-2048 keypair.
 */
export function createRootCaCertificate(
  commonName = "OpenSphere Root CA",
  sans: string[] = ["ca.opensphere.local"],
  validityDays = 3650,
): RootCaBundle {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const encoded = encodeX509Cert({
    commonName,
    certType: "root_ca",
    sans,
    validityDays,
    subjectPublicKey: publicKey,
    signingKey: privateKey,
    issuerCn: commonName,
  });

  const record: IssuedCertRecord = {
    id: `cert-${crypto.randomUUID().slice(0, 8)}`,
    common_name: commonName,
    cert_type: "root_ca",
    serial_hex: encoded.serialHex,
    fingerprint_sha256: encoded.fingerprint,
    sans: encoded.normalizedSans,
    pem_cert: encoded.pem,
    not_before: encoded.notBefore.toISOString(),
    not_after: encoded.notAfter.toISOString(),
    revoked: 0,
    revoked_at: null,
    created_at: new Date().toISOString(),
  };

  return {
    record,
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    signer: {
      certPem: encoded.pem,
      privateKey,
      publicKey,
      subjectCn: commonName,
      ski: computeSkiFromPublicKey(publicKey),
    },
  };
}

/**
 * Clean-room internal certificate authority (OpenCA — replaces legacy VMCA/VECS).
 * Mints real RSA-2048 keypairs and DER-encoded X.509v3 certificates with full extensions.
 * When `caSigner` is provided for a leaf certificate, the certificate is cryptographically
 * signed by the Root CA's private key (verifiable via Node's `X509Certificate.verify()`).
 */
export function issueInternalCertificate(
  commonName: string,
  certType: IssuedCertRecord["cert_type"],
  sans: string[],
  validityDays = 365,
  caSigner?: CaSigningMaterial,
): IssuedCertRecord {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const isCa = certType === "root_ca";
  const effectiveValidity = isCa && validityDays === 365 ? 3650 : validityDays;

  const encoded = encodeX509Cert({
    commonName,
    certType,
    sans,
    validityDays: effectiveValidity,
    subjectPublicKey: publicKey,
    signingKey: !isCa && caSigner ? caSigner.privateKey : privateKey,
    issuerCn: !isCa && caSigner ? caSigner.subjectCn : isCa ? commonName : "OpenSphere Root CA",
    issuerSki: !isCa && caSigner ? caSigner.ski : undefined,
  });

  return {
    id: `cert-${crypto.randomUUID().slice(0, 8)}`,
    common_name: commonName,
    cert_type: certType,
    serial_hex: encoded.serialHex,
    fingerprint_sha256: encoded.fingerprint,
    sans: encoded.normalizedSans,
    pem_cert: encoded.pem,
    not_before: encoded.notBefore.toISOString(),
    not_after: encoded.notAfter.toISOString(),
    revoked: 0,
    revoked_at: null,
    created_at: new Date().toISOString(),
    private_key_pem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function normalizeSerial(serial: string): string {
  return serial.replace(/:/g, "").replace(/^0+/, "").toUpperCase();
}

interface DerElement {
  tag: number;
  start: number;
  contentStart: number;
  end: number;
}

function readDerElement(data: Buffer, offset: number): DerElement {
  if (offset < 0 || offset + 2 > data.length) throw new Error("Malformed PKCS#10 DER");
  const tag = data[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new Error("Unsupported high-tag DER value in PKCS#10 request");
  let cursor = offset + 1;
  const firstLength = data[cursor++]!;
  let length = firstLength;
  if ((firstLength & 0x80) !== 0) {
    const count = firstLength & 0x7f;
    if (count === 0 || count > 4 || cursor + count > data.length || data[cursor] === 0) {
      throw new Error("Malformed PKCS#10 DER length");
    }
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + data[cursor++]!;
    if (length < 128) throw new Error("Non-canonical PKCS#10 DER length");
  }
  const end = cursor + length;
  if (end > data.length) throw new Error("Truncated PKCS#10 DER value");
  return { tag, start: offset, contentStart: cursor, end };
}

function parseAndVerifyCsr(csrPem: string): { publicKey: crypto.KeyObject; commonName: string } {
  if (csrPem.length > 65_536 || !/^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (?:NEW )?CERTIFICATE REQUEST-----\s*$/.test(csrPem.trim())) {
    throw new Error("Invalid PKCS#10 certificate signing request PEM");
  }
  const base64 = csrPem.replace(/-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----|-----END (?:NEW )?CERTIFICATE REQUEST-----|\s/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) throw new Error("Invalid PKCS#10 certificate signing request encoding");
  const der = Buffer.from(base64, "base64");
  if (der.length === 0 || der.length > 49_152 || der.toString("base64") !== base64) throw new Error("Invalid PKCS#10 certificate signing request DER");
  const outer = readDerElement(der, 0);
  if (outer.tag !== 0x30 || outer.end !== der.length) throw new Error("Invalid PKCS#10 request sequence");
  const requestInfo = readDerElement(der, outer.contentStart);
  const algorithm = readDerElement(der, requestInfo.end);
  const signatureBits = readDerElement(der, algorithm.end);
  if (requestInfo.tag !== 0x30 || algorithm.tag !== 0x30 || signatureBits.tag !== 0x03 || signatureBits.end !== outer.end) {
    throw new Error("Malformed PKCS#10 certificate signing request");
  }
  const algorithmOid = Buffer.from("06092a864886f70d01010b", "hex");
  if (!der.subarray(algorithm.contentStart, algorithm.end).includes(algorithmOid)) {
    throw new Error("Only SHA-256 with RSA PKCS#10 signatures are supported");
  }
  const version = readDerElement(der, requestInfo.contentStart);
  const subject = readDerElement(der, version.end);
  const subjectPublicKeyInfo = readDerElement(der, subject.end);
  if (version.tag !== 0x02 || subject.tag !== 0x30 || subjectPublicKeyInfo.tag !== 0x30 || subjectPublicKeyInfo.end > requestInfo.end) {
    throw new Error("Malformed PKCS#10 request subject or public key");
  }
  const publicKey = crypto.createPublicKey({
    key: der.subarray(subjectPublicKeyInfo.start, subjectPublicKeyInfo.end),
    format: "der",
    type: "spki",
  });
  const unusedBits = der[signatureBits.contentStart]!;
  if (unusedBits !== 0) throw new Error("Unsupported non-byte-aligned PKCS#10 signature");
  const signature = der.subarray(signatureBits.contentStart + 1, signatureBits.end);
  if (!crypto.verify("RSA-SHA256", der.subarray(requestInfo.start, requestInfo.end), publicKey, signature)) {
    throw new Error("PKCS#10 request self-signature is invalid");
  }
  const subjectFields = der.subarray(subject.contentStart, subject.end);
  const commonNameOid = Buffer.from("0603550403", "hex");
  const oidOffset = subjectFields.indexOf(commonNameOid);
  let commonName = "";
  if (oidOffset >= 0) {
    const value = readDerElement(subjectFields, oidOffset + commonNameOid.length);
    commonName = subjectFields.subarray(value.contentStart, value.end).toString("utf8").trim();
  }
  return { publicKey, commonName };
}

export class PkiService {
  constructor(private db: DatabaseSync) {
    this.ensureTables();
    this.ensureRootCa();
  }

  private ensureTables(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS signing_keys (
        kid TEXT PRIMARY KEY,
        purpose TEXT NOT NULL CHECK (purpose IN ('oidc_rs256', 'pki_root_ca')),
        algorithm TEXT NOT NULL DEFAULT 'RS256',
        public_pem TEXT NOT NULL,
        private_pem TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'previous', 'retired')) DEFAULT 'active',
        created_at TEXT NOT NULL,
        rotated_at TEXT
      );
    `);
  }

  private loadActiveRootCa(): { record: IssuedCertRecord; signer: CaSigningMaterial } | null {
    const certRow = this.db
      .prepare("SELECT * FROM certificates WHERE cert_type = 'root_ca' AND revoked = 0 ORDER BY created_at DESC LIMIT 1")
      .get() as Record<string, unknown> | undefined;
    const keyRow = this.db
      .prepare("SELECT * FROM signing_keys WHERE purpose = 'pki_root_ca' AND status = 'active' ORDER BY created_at DESC LIMIT 1")
      .get() as Record<string, unknown> | undefined;

    if (!certRow || !keyRow) return null;

    try {
      const decryptedPem = decryptAtRest(String(keyRow.private_pem)) ?? String(keyRow.private_pem);
      if (!String(keyRow.private_pem).startsWith("enc:v1:")) {
        this.db.prepare("UPDATE signing_keys SET private_pem = ? WHERE kid = ?").run(encryptAtRest(decryptedPem), String(keyRow.kid));
      }
      const privateKey = crypto.createPrivateKey(decryptedPem);
      const publicKey = crypto.createPublicKey(privateKey);
      const pemCert = String(certRow.pem_cert);
      const x509 = new crypto.X509Certificate(pemCert);
      if (!x509.verify(publicKey)) {
        return null;
      }
      const record: IssuedCertRecord = {
        id: String(certRow.id),
        common_name: String(certRow.common_name),
        cert_type: "root_ca",
        serial_hex: String(certRow.serial_hex),
        fingerprint_sha256: String(certRow.fingerprint_sha256),
        sans: JSON.parse(String(certRow.sans || "[]")),
        pem_cert: pemCert,
        not_before: String(certRow.not_before),
        not_after: String(certRow.not_after),
        revoked: Number(certRow.revoked || 0),
        revoked_at: certRow.revoked_at ? String(certRow.revoked_at) : null,
        created_at: String(certRow.created_at),
      };
      return {
        record,
        signer: {
          certPem: pemCert,
          privateKey,
          publicKey,
          subjectCn: record.common_name,
          ski: computeSkiFromPublicKey(publicKey),
        },
      };
    } catch {
      return null;
    }
  }

  private persistRootCaBundle(bundle: RootCaBundle): void {
    const now = new Date().toISOString();
    this.db
      .prepare("UPDATE signing_keys SET status = 'previous', rotated_at = ? WHERE purpose = 'pki_root_ca' AND status = 'active'")
      .run(now);
    const jwk = bundle.signer.publicKey.export({ format: "jwk" }) as Record<string, unknown>;
    const kid = `ca-${bundle.record.id}`;
    this.db
      .prepare(`
        INSERT INTO signing_keys (kid, purpose, algorithm, public_pem, private_pem, public_jwk, status, created_at)
        VALUES (?, 'pki_root_ca', 'RS256', ?, ?, ?, 'active', ?)
      `)
      .run(kid, bundle.publicKeyPem, encryptAtRest(bundle.privateKeyPem), JSON.stringify({ ...jwk, kid, use: "sig" }), now);

    this.db
      .prepare(`
        INSERT INTO certificates (id, common_name, cert_type, serial_hex, fingerprint_sha256, sans, pem_cert, not_before, not_after, revoked, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
      `)
      .run(
        bundle.record.id,
        bundle.record.common_name,
        bundle.record.cert_type,
        bundle.record.serial_hex,
        bundle.record.fingerprint_sha256,
        JSON.stringify(bundle.record.sans),
        bundle.record.pem_cert,
        bundle.record.not_before,
        bundle.record.not_after,
        bundle.record.created_at,
      );
  }

  private ensureRootCa(): { record: IssuedCertRecord; signer: CaSigningMaterial } {
    const existing = this.loadActiveRootCa();
    if (existing) return existing;

    const bundle = createRootCaCertificate("OpenSphere Root CA", ["ca.opensphere.local"], 3650);
    this.persistRootCaBundle(bundle);
    return { record: bundle.record, signer: bundle.signer };
  }

  listCertificates(): IssuedCertRecord[] {
    const rows = this.db.prepare("SELECT * FROM certificates ORDER BY created_at DESC").all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      ...(r as unknown as IssuedCertRecord),
      sans: JSON.parse(String(r.sans || "[]")),
    }));
  }

  signCsr(
    csrPem: string,
    opts: { common_name?: string; cert_type?: "host_mtls" | "service_tls" | "oidc_signing"; sans?: string[]; validity_days?: number },
    actor?: string,
  ): {
    id: string;
    cert_type: "host_mtls" | "service_tls" | "oidc_signing";
    pem_cert: string;
    ca_pem: string;
    fingerprint_sha256: string;
    serial_hex: string;
    not_before: string;
    not_after: string;
  } {
    void actor;
    const csr = parseAndVerifyCsr(csrPem);
    const { asymmetricKeyType, asymmetricKeyDetails } = csr.publicKey;
    if (
      !(asymmetricKeyType === "rsa" && (asymmetricKeyDetails?.modulusLength ?? 0) >= 2048) &&
      !(asymmetricKeyType === "ec" && (asymmetricKeyDetails?.namedCurve === "prime256v1" || asymmetricKeyDetails?.namedCurve === "secp384r1")) &&
      asymmetricKeyType !== "ed25519"
    ) {
      throw new Error("CSR public key must be RSA with at least 2048 bits, EC prime256v1 or secp384r1, or Ed25519");
    }
    const commonName = opts.common_name?.trim() || csr.commonName;
    if (!commonName || commonName.length > 253) throw new Error("A certificate common name of 1-253 characters is required");
    const validityDays = opts.validity_days ?? 365;
    if (!Number.isInteger(validityDays) || validityDays < 1 || validityDays > 3650) {
      throw new Error("Certificate validity_days must be an integer from 1 to 3650");
    }
    const certType = opts.cert_type ?? "host_mtls";
    const sans = opts.sans?.map((san) => san.trim()) ?? [commonName];
    if (sans.length > 32 || sans.some((san) => !san || san.length > 253)) {
      throw new Error("Certificate SANs must contain at most 32 non-empty values of at most 253 characters");
    }
    const { record: caRecord } = this.ensureRootCa();
    const active = this.loadActiveRootCa();
    if (!active) throw new Error("OpenCA Root CA signing material is unavailable");
    const encoded = encodeX509Cert({
      commonName,
      certType,
      sans,
      validityDays,
      subjectPublicKey: csr.publicKey,
      signingKey: active.signer.privateKey,
      issuerCn: active.signer.subjectCn,
      issuerSki: active.signer.ski,
    });
    const cert: IssuedCertRecord = {
      id: `cert-${crypto.randomUUID().slice(0, 8)}`,
      common_name: commonName,
      cert_type: certType,
      serial_hex: encoded.serialHex,
      fingerprint_sha256: encoded.fingerprint,
      sans: encoded.normalizedSans,
      pem_cert: encoded.pem,
      not_before: encoded.notBefore.toISOString(),
      not_after: encoded.notAfter.toISOString(),
      revoked: 0,
      revoked_at: null,
      created_at: new Date().toISOString(),
    };
    this.db.prepare(`
      INSERT INTO certificates (id, common_name, cert_type, serial_hex, fingerprint_sha256, sans, pem_cert, not_before, not_after, revoked, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    `).run(cert.id, cert.common_name, cert.cert_type, cert.serial_hex, cert.fingerprint_sha256, JSON.stringify(cert.sans), cert.pem_cert, cert.not_before, cert.not_after, cert.created_at);
    return {
      id: cert.id,
      cert_type: certType,
      pem_cert: cert.pem_cert,
      ca_pem: caRecord.pem_cert,
      fingerprint_sha256: cert.fingerprint_sha256,
      serial_hex: cert.serial_hex,
      not_before: cert.not_before,
      not_after: cert.not_after,
    };
  }

  issue(
    commonName: string,
    certType: IssuedCertRecord["cert_type"],
    sans: string[],
    validityDays = 365,
  ): IssuedCertRecord {
    if (certType === "root_ca") {
      const bundle = createRootCaCertificate(commonName, sans, validityDays === 365 ? 3650 : validityDays);
      this.persistRootCaBundle(bundle);
      return bundle.record;
    }

    const { signer } = this.ensureRootCa();
    const cert = issueInternalCertificate(commonName, certType, sans, validityDays, signer);
    this.db
      .prepare(`
        INSERT INTO certificates (id, common_name, cert_type, serial_hex, fingerprint_sha256, sans, pem_cert, not_before, not_after, revoked, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
      `)
      .run(
        cert.id,
        cert.common_name,
        cert.cert_type,
        cert.serial_hex,
        cert.fingerprint_sha256,
        JSON.stringify(cert.sans),
        cert.pem_cert,
        cert.not_before,
        cert.not_after,
        cert.created_at,
      );
    return cert;
  }

  revoke(id: string): boolean {
    const now = new Date().toISOString();
    const res = this.db
      .prepare("UPDATE certificates SET revoked = 1, revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND revoked = 0")
      .run(now, id);
    return res.changes > 0;
  }

  getRootCaPem(): string {
    return this.ensureRootCa().record.pem_cert;
  }

  getCertificateChainPem(id: string): string | null {
    const row = this.db.prepare("SELECT cert_type, pem_cert FROM certificates WHERE id = ?").get(id) as
      | { cert_type: string; pem_cert: string }
      | undefined;
    if (!row) return null;
    if (row.cert_type === "root_ca") {
      return `${row.pem_cert.trim()}\n`;
    }
    const rootPem = this.getRootCaPem();
    return `${row.pem_cert.trim()}\n${rootPem.trim()}\n`;
  }

  getCrlJson(): CrlDocument {
    const { record: root } = this.ensureRootCa();
    const rows = this.db
      .prepare("SELECT id, common_name, cert_type, serial_hex, fingerprint_sha256, revoked_at, created_at FROM certificates WHERE revoked = 1 ORDER BY COALESCE(revoked_at, created_at) DESC")
      .all() as Array<Record<string, unknown>>;

    const now = new Date();
    const nextUpdate = new Date(now.getTime() + 24 * 3600_000);
    const revoked: CrlEntry[] = rows.map((r) => ({
      id: String(r.id),
      common_name: String(r.common_name),
      cert_type: String(r.cert_type) as IssuedCertRecord["cert_type"],
      serial_hex: String(r.serial_hex),
      fingerprint_sha256: String(r.fingerprint_sha256),
      revoked_at: String(r.revoked_at || r.created_at),
    }));

    return {
      issuer: `O=OpenSphere, CN=${root.common_name}`,
      root_ca_fingerprint_sha256: root.fingerprint_sha256,
      this_update: now.toISOString(),
      next_update: nextUpdate.toISOString(),
      revoked_count: revoked.length,
      revoked,
    };
  }

  getTrustBundlePem(): string {
    this.ensureRootCa();
    const rows = this.db.prepare("SELECT pem_cert FROM certificates WHERE cert_type = 'root_ca' AND revoked = 0 ORDER BY created_at DESC").all() as Array<{ pem_cert: string }>;
    return rows.map((r) => r.pem_cert.trim()).join("\n") + "\n";
  }

  /** RFC 5280 DER-encoded X.509v2 Certificate Revocation List signed by the active Root CA. */
  getCrlDer(): Buffer {
    const { signer } = this.ensureRootCa();
    const json = this.getCrlJson();
    const sigAlg = derSeq(derOid("1.2.840.113549.1.1.11"), derNull());
    const issuer = buildDistinguishedName(signer.subjectCn);
    const thisUp = derTime(new Date(json.this_update));
    const nextUp = derTime(new Date(json.next_update));
    const revEntries = json.revoked.map((r) => {
      const hex = normalizeSerial(r.serial_hex);
      const padded = hex.length % 2 === 1 ? `0${hex}` : hex;
      return derSeq(derInt(Buffer.from(padded || "01", "hex")), derTime(new Date(r.revoked_at)));
    });
    const tbsParts = [derInt(Buffer.from([1])), sigAlg, issuer, thisUp, nextUp];
    if (revEntries.length) tbsParts.push(derSeq(...revEntries));
    const tbs = derSeq(...tbsParts);
    const sig = crypto.sign("sha256", tbs, signer.privateKey);
    return derSeq(tbs, sigAlg, derBitString(sig));
  }

  getCrlPem(): string {
    const b64 = this.getCrlDer().toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
    return `-----BEGIN X509 CRL-----\n${b64}\n-----END X509 CRL-----\n`;
  }

  checkOcsp(serialOrFingerprint: string): { cert_status: "good" | "revoked" | "unknown"; checked_at: string; revoked_at: string | null; serial_hex: string | null } {
    const norm = normalizeSerial(serialOrFingerprint);
    const upper = serialOrFingerprint.toUpperCase();
    const rows = this.db.prepare("SELECT serial_hex, fingerprint_sha256, revoked, revoked_at FROM certificates").all() as Array<{ serial_hex: string; fingerprint_sha256: string; revoked: number; revoked_at: string | null }>;
    const hit = rows.find((r) => normalizeSerial(r.serial_hex) === norm || r.fingerprint_sha256.toUpperCase() === upper);
    const now = new Date().toISOString();
    if (!hit) return { cert_status: "unknown", checked_at: now, revoked_at: null, serial_hex: null };
    return { cert_status: hit.revoked === 1 ? "revoked" : "good", checked_at: now, revoked_at: hit.revoked_at, serial_hex: hit.serial_hex };
  }

  verifyCertificateAgainstCa(certPem: string): CertificateVerificationResult {
    this.ensureRootCa();
    const rootRows = this.db.prepare("SELECT pem_cert FROM certificates WHERE cert_type = 'root_ca' AND revoked = 0 ORDER BY created_at DESC").all() as Array<{ pem_cert: string }>;
    let targetCert: crypto.X509Certificate;
    try {
      targetCert = new crypto.X509Certificate(certPem);
    } catch {
      throw new Error("Invalid X.509 PEM certificate format");
    }
    let verifiedByCa = false;
    let issuerMatches = false;
    for (const r of rootRows) {
      const rootCert = new crypto.X509Certificate(r.pem_cert);
      if (targetCert.verify(rootCert.publicKey)) {
        verifiedByCa = true;
        if (targetCert.checkIssued(rootCert)) issuerMatches = true;
        break;
      }
    }

    const now = Date.now();
    const notBeforeMs = new Date(targetCert.validFrom).getTime();
    const notAfterMs = new Date(targetCert.validTo).getTime();
    const withinValidity = now >= notBeforeMs && now <= notAfterMs;

    const normSerial = normalizeSerial(targetCert.serialNumber);
    const fp = targetCert.fingerprint256.toUpperCase();
    const revokedRows = this.db
      .prepare("SELECT serial_hex, fingerprint_sha256 FROM certificates WHERE revoked = 1")
      .all() as Array<{ serial_hex: string; fingerprint_sha256: string }>;
    const revoked = revokedRows.some(
      (r) =>
        normalizeSerial(r.serial_hex) === normSerial ||
        r.fingerprint_sha256.toUpperCase() === fp,
    );

    const reasons: string[] = [];
    if (!verifiedByCa) reasons.push("cryptographic signature does not verify against OpenCA Root CA");
    if (!issuerMatches) reasons.push("certificate issuer DN does not match OpenCA Root CA");
    if (!withinValidity) reasons.push("certificate is expired or not yet valid");
    if (revoked) reasons.push("certificate has been revoked in OpenCA CRL");

    const valid = verifiedByCa && issuerMatches && withinValidity && !revoked;

    return {
      valid,
      verified_by_ca: verifiedByCa,
      issuer_matches: issuerMatches,
      within_validity: withinValidity,
      revoked,
      subject: targetCert.subject,
      issuer: targetCert.issuer,
      serial_number: targetCert.serialNumber,
      fingerprint256: targetCert.fingerprint256,
      is_ca: targetCert.ca,
      subject_alt_name: targetCert.subjectAltName ?? null,
      not_before: new Date(notBeforeMs).toISOString(),
      not_after: new Date(notAfterMs).toISOString(),
      ...(reasons.length > 0 ? { reason: reasons.join("; ") } : {}),
    };
  }
}
