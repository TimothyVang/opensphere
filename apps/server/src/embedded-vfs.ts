import crypto from "node:crypto";
import zlib from "node:zlib";
import { EMBEDDED_BUNDLE } from "./embedded-vfs.generated.js";

export interface DecodedEmbeddedWebAsset {
  mtimeMs: number;
  etag: string;
  contentType: string;
  immutable: boolean;
  raw: Buffer;
  br: Buffer | null;
  gzip: Buffer | null;
}

const decodedCache = new Map<string, DecodedEmbeddedWebAsset>();
const COMPRESSIBLE_TYPES: Record<string, true> = {
  "text/html; charset=utf-8": true,
  "application/javascript; charset=utf-8": true,
  "text/css; charset=utf-8": true,
  "image/svg+xml": true,
  "application/json": true,
};

export function isCompiledSingleBinary(moduleDir: string): boolean {
  if (moduleDir.includes("$bunfs")) return true;
  if ("isSea" in process && typeof process.isSea === "function") {
    return Boolean(process.isSea());
  }
  return false;
}

export function isEntrypointModule(meta: ImportMeta, moduleFilePath: string): boolean {
  if ("main" in meta && meta.main === true) return true;
  if (!process.argv[1]) return false;
  return moduleFilePath === process.argv[1];
}

export function getEmbeddedSchemaSql(): string {
  if (!EMBEDDED_BUNDLE.schemaSql) {
    throw new Error("schema.sql is missing on disk and no embedded VFS bundle was compiled into this binary");
  }
  return EMBEDDED_BUNDLE.schemaSql;
}

export function getEmbeddedSkillMd(): string | null {
  return EMBEDDED_BUNDLE.skillMd;
}

export function getEmbeddedWebAsset(relPath: string): DecodedEmbeddedWebAsset | null {
  const clean = relPath.replace(/^\/+/, "").replace(/\\/g, "/");
  const hit = decodedCache.get(clean);
  if (hit) return hit;

  const entry = EMBEDDED_BUNDLE.webAssets[clean];
  if (!entry) return null;

  const raw = Buffer.from(entry.base64, "base64");
  const etag = `"${crypto.createHash("sha256").update(raw).digest("base64url").slice(0, 27)}"`;
  const compress = Boolean(COMPRESSIBLE_TYPES[entry.contentType]) && raw.byteLength >= 512;
  const decoded: DecodedEmbeddedWebAsset = {
    mtimeMs: 0,
    etag,
    contentType: entry.contentType,
    immutable: entry.immutable,
    raw,
    br: compress ? zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 6 } }) : null,
    gzip: compress ? zlib.gzipSync(raw, { level: 6 }) : null,
  };
  decodedCache.set(clean, decoded);
  return decoded;
}
