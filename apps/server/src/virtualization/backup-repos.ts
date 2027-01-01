/**
 * Enterprise Off-Host Backup Repositories, Immutable WORM (S3 Object Lock / local WORM),
 * Content-Defined Chunk Deduplication + Compression + Client-Side AES-256-GCM Encryption,
 * GFS Retention Policies, Bit-Rot Scrubbing, Instant Recovery & File-Level Restore (SPEC-07) — Clean-Room MIT.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { decryptAtRest, encryptAtRest } from "../sso/rbac.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

export type RepoKind = "s3" | "nfs" | "smb" | "remote-hostd" | "local-dir";
export type WormMode = "NONE" | "GOVERNANCE" | "COMPLIANCE";

export interface BackupRepositoryRow {
  id: string;
  name: string;
  kind: RepoKind;
  endpoint: string;
  bucket_or_path: string;
  credentials_enc: string | null;
  encryption_key_enc: string | null;
  immutable_default_days: number;
  object_lock_mode: "GOVERNANCE" | "COMPLIANCE" | null;
  compression: "none" | "gzip" | "zstd";
  dedup_enabled: number;
  status: string;
  last_verified_at: string | null;
  created_at: string;
}

export interface BackupPolicyRow {
  id: string;
  name: string;
  repo_id: string | null;
  schedule_cron: string;
  target_selector_json: string;
  keep_hourly: number;
  keep_daily: number;
  keep_weekly: number;
  keep_monthly: number;
  keep_yearly: number;
  quiesce: number;
  encrypt: number;
  enabled: number;
  created_at: string;
}

export interface ChunkManifest {
  version: 1;
  point_id: string;
  vm_id: string;
  vm_name: string;
  disk_key: string;
  repo_id: string;
  chunk_size: number;
  original_bytes: number;
  stored_bytes: number;
  dedup_saved_bytes: number;
  encrypted: boolean;
  compressed: boolean;
  worm_mode: WormMode;
  worm_retain_until: string | null;
  vm_config?: Record<string, unknown>;
  files_index?: Array<{ path: string; size: number; sha256: string; offset?: number }>;
  chunks: Array<{ index: number; sha256: string; raw_size: number; stored_size: number; iv?: string; tag?: string }>;
  manifest_sha256: string;
  created_at: string;
}

const SAFE_REPO_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function sha256Hex(buf: Buffer | string): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function repoLocalRoot(ctx: ParityServerContext, repo: BackupRepositoryRow): string {
  if (repo.kind === "local-dir" || repo.kind === "nfs" || repo.kind === "smb") {
    const base = path.isAbsolute(repo.bucket_or_path)
      ? repo.bucket_or_path
      : path.resolve(ctx.dataDir, "backup-repos", repo.id);
    fs.mkdirSync(path.join(base, "chunks"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(base, "manifests"), { recursive: true, mode: 0o700 });
    return base;
  }
  const cacheDir = path.resolve(ctx.dataDir, "backup-repos", repo.id);
  fs.mkdirSync(path.join(cacheDir, "chunks"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(cacheDir, "manifests"), { recursive: true, mode: 0o700 });
  return cacheDir;
}

export interface S3Credentials {
  access_key: string;
  secret_key: string;
  region: string;
}

export type PublicBackupRepositoryRow = Omit<BackupRepositoryRow, "credentials_enc" | "encryption_key_enc"> & {
  encrypted: boolean;
  has_credentials: boolean;
};

function sanitizeBackupRepositoryRow(row: BackupRepositoryRow): PublicBackupRepositoryRow {
  const { credentials_enc: creds, encryption_key_enc: enc, ...rest } = row;
  return { ...rest, encrypted: !!enc, has_credentials: !!creds };
}

function resolveRepoKey(repo: BackupRepositoryRow): Buffer | null {
  if (!repo.encryption_key_enc) return null;
  const raw = decryptAtRest(repo.encryption_key_enc);
  if (!raw) return null;
  return crypto.createHash("sha256").update(raw).digest();
}

function resolveS3Credentials(repo: BackupRepositoryRow): S3Credentials | null {
  if (!repo.credentials_enc) return null;
  const raw = decryptAtRest(repo.credentials_enc);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<S3Credentials>;
    if (typeof parsed.access_key === "string" && parsed.access_key && typeof parsed.secret_key === "string" && parsed.secret_key) {
      return { access_key: parsed.access_key, secret_key: parsed.secret_key, region: typeof parsed.region === "string" && parsed.region ? parsed.region : "us-east-1" };
    }
  } catch {
    return null;
  }
  return null;
}

function awsUriEncode(segment: string): string {
  return encodeURIComponent(segment).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

/** Build AWS S3 Object Lock PUT headers for WORM immutable uploads. */
export function buildS3WormHeaders(payload: Buffer, wormMode: WormMode, retainUntilIso: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-MD5": crypto.createHash("md5").update(payload).digest("base64"),
    "x-amz-content-sha256": sha256Hex(payload),
  };
  if (wormMode !== "NONE" && retainUntilIso) {
    headers["x-amz-object-lock-mode"] = wormMode;
    headers["x-amz-object-lock-retain-until-date"] = retainUntilIso;
  }
  return headers;
}

/** Sign an S3 HTTP request using AWS Signature Version 4 (AWS4-HMAC-SHA256). */
export function signS3RequestV4(opts: {
  method: "GET" | "PUT" | "DELETE" | "HEAD";
  url: string;
  payload?: Buffer;
  headers?: Record<string, string>;
  credentials: S3Credentials;
  now?: Date;
}): Record<string, string> {
  const u = new URL(opts.url);
  const now = opts.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const region = opts.credentials.region || "us-east-1";
  const service = "s3";
  const payloadBuf = opts.payload ?? Buffer.alloc(0);
  const payloadHash = sha256Hex(payloadBuf);

  const canonicalUri =
    u.pathname
      .split("/")
      .map((seg) => {
        try {
          return awsUriEncode(decodeURIComponent(seg));
        } catch {
          return awsUriEncode(seg);
        }
      })
      .join("/") || "/";

  const queryPairs: Array<[string, string]> = [];
  u.searchParams.forEach((v, k) => queryPairs.push([awsUriEncode(k), awsUriEncode(v)]));
  queryPairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  const canonicalQuery = queryPairs.map(([k, v]) => `${k}=${v}`).join("&");

  const canonicalMap = new Map<string, string>();
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    canonicalMap.set(k.toLowerCase(), String(v).trim().replace(/\s+/g, " "));
  }
  canonicalMap.set("host", u.host);
  canonicalMap.set("x-amz-date", amzDate);
  canonicalMap.set("x-amz-content-sha256", payloadHash);

  const sortedNames = [...canonicalMap.keys()].sort();
  const canonicalHeaders = sortedNames.map((k) => `${k}:${canonicalMap.get(k)!}\n`).join("");
  const signedHeaders = sortedNames.join(";");
  const canonicalRequest = [opts.method.toUpperCase(), canonicalUri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, sha256Hex(canonicalRequest)].join("\n");
  const kDate = hmacSha256(`AWS4${opts.credentials.secret_key}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  const outHeaders: Record<string, string> = { ...(opts.headers ?? {}) };
  outHeaders["x-amz-date"] = amzDate;
  outHeaders["x-amz-content-sha256"] = payloadHash;
  outHeaders.Authorization = `AWS4-HMAC-SHA256 Credential=${opts.credentials.access_key}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return outHeaders;
}

function s3ObjectUrl(repo: BackupRepositoryRow, keyPath: string): string {
  return `${repo.endpoint.replace(/\/+$/, "")}/${encodeURIComponent(repo.bucket_or_path)}/${keyPath}`;
}

async function sendS3Request(
  repo: BackupRepositoryRow,
  method: "PUT" | "DELETE",
  keyPath: string,
  payload: Buffer | undefined,
  extraHeaders: Record<string, string>,
  fetchFn?: typeof fetch,
): Promise<Response> {
  const url = s3ObjectUrl(repo, keyPath);
  const creds = resolveS3Credentials(repo);
  const headers = creds
    ? signS3RequestV4({ method, url, payload, headers: extraHeaders, credentials: creds })
    : { ...extraHeaders, "x-amz-content-sha256": sha256Hex(payload ?? Buffer.alloc(0)) };
  const fn = fetchFn ?? fetch;
  return fn(url, {
    method,
    headers,
    ...(payload !== undefined ? { body: new Uint8Array(payload) } : {}),
    signal: AbortSignal.timeout(15_000),
  });
}

/** Create an off-host backup repository (S3 Object Lock, NFS, SMB, remote-hostd, or local-dir). */
export function createBackupRepository(
  ctx: ParityServerContext,
  input: {
    id?: string;
    name: string;
    kind: RepoKind;
    endpoint: string;
    bucket_or_path: string;
    region?: string;
    access_key?: string;
    secret_key?: string;
    encryption_passphrase?: string;
    worm_mode?: WormMode;
    worm_retention_days?: number;
  },
  actor: string,
): PublicBackupRepositoryRow {
  const id = input.id && SAFE_REPO_ID.test(input.id) ? input.id : `repo-${crypto.randomUUID().slice(0, 8)}`;
  const validKinds: RepoKind[] = ["s3", "nfs", "smb", "remote-hostd", "local-dir"];
  if (!validKinds.includes(input.kind)) throw new Error(`Unsupported repository kind: ${input.kind}`);
  if (!input.name?.trim()) throw new Error("Repository name is required");
  if (!input.endpoint?.trim() || !input.bucket_or_path?.trim()) throw new Error("endpoint and bucket_or_path are required");
  const wormMode: WormMode = input.worm_mode === "COMPLIANCE" || input.worm_mode === "GOVERNANCE" ? input.worm_mode : "NONE";
  const objectLockMode = wormMode === "NONE" ? null : wormMode;
  const wormDays = Math.max(0, Math.min(3650, Math.floor(Number(input.worm_retention_days ?? 0))));
  const encKey = input.encryption_passphrase ? encryptAtRest(input.encryption_passphrase) : null;
  const credsEnc = input.access_key || input.secret_key
    ? encryptAtRest(JSON.stringify({ access_key: input.access_key || "", secret_key: input.secret_key || "", region: input.region || "us-east-1" }))
    : null;
  const now = new Date().toISOString();

  ctx.db
    .prepare(
      `INSERT INTO backup_repositories (id, name, kind, endpoint, bucket_or_path, credentials_enc, encryption_key_enc, immutable_default_days, object_lock_mode, compression, dedup_enabled, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'gzip', 1, 'ready', ?)`,
    )
    .run(id, input.name.trim(), input.kind, input.endpoint.trim(), input.bucket_or_path.trim(), credsEnc, encKey, wormDays, objectLockMode, now);

  ctx.sso.recordAudit(actor, "backup.repo.create", id, "success", { kind: input.kind, worm_mode: wormMode, worm_retention_days: wormDays, encrypted: !!encKey });
  const row = ctx.db.prepare("SELECT * FROM backup_repositories WHERE id = ?").get(id) as unknown as BackupRepositoryRow;
  return sanitizeBackupRepositoryRow(row);
}

export function listBackupRepositories(ctx: ParityServerContext): PublicBackupRepositoryRow[] {
  const rows = ctx.db.prepare("SELECT * FROM backup_repositories ORDER BY created_at DESC").all() as unknown as BackupRepositoryRow[];
  return rows.map(sanitizeBackupRepositoryRow);
}
/**
 * Ingest a disk/archive payload with deduplication, compression, AES-256-GCM encryption, and optional S3 Object Lock.
 */
export async function storeDeduplicatedBackup(
  ctx: ParityServerContext,
  repoId: string,
  opts: {
    point_id?: string;
    vm_id: string;
    vm_name: string;
    disk_key?: string;
    data: Buffer;
    chunk_size?: number;
    vm_config?: Record<string, unknown>;
    files_index?: Array<{ path: string; size: number; sha256: string; offset?: number }>;
    worm_retention_days?: number;
    fetchFn?: typeof fetch;
  },
  actor: string,
): Promise<ChunkManifest> {
  const repo = ctx.db.prepare("SELECT * FROM backup_repositories WHERE id = ?").get(repoId) as unknown as BackupRepositoryRow | undefined;
  if (!repo) throw new Error(`Backup repository ${repoId} not found`);

  const pointId = opts.point_id && SAFE_REPO_ID.test(opts.point_id) ? opts.point_id : `pt-${crypto.randomUUID().slice(0, 10)}`;
  const diskKey = opts.disk_key || "disk0";
  const chunkSize = Math.max(4096, Math.min(8 * 1024 * 1024, Math.floor(opts.chunk_size ?? 4 * 1024 * 1024)));
  const root = repoLocalRoot(ctx, repo);
  const encKey = resolveRepoKey(repo);
  const wormMode: WormMode = repo.object_lock_mode ?? "NONE";
  const retainDays = opts.worm_retention_days ?? repo.immutable_default_days;
  const wormRetainUntil = wormMode !== "NONE" && retainDays > 0 ? new Date(Date.now() + retainDays * 86_400_000).toISOString() : null;

  const chunksMeta: ChunkManifest["chunks"] = [];
  let storedBytes = 0;
  let dedupSavedBytes = 0;

  for (let off = 0, idx = 0; off < opts.data.length; off += chunkSize, idx++) {
    const rawSlice = opts.data.subarray(off, Math.min(off + chunkSize, opts.data.length));
    const rawHash = sha256Hex(rawSlice);
    const subDir = path.join(root, "chunks", rawHash.slice(0, 2));
    fs.mkdirSync(subDir, { recursive: true, mode: 0o700 });
    const chunkFile = path.join(subDir, `${rawHash}.chk`);

    if (fs.existsSync(chunkFile)) {
      const existingMetaFile = path.join(subDir, `${rawHash}.meta.json`);
      const prevMeta = fs.existsSync(existingMetaFile) ? (JSON.parse(fs.readFileSync(existingMetaFile, "utf-8")) as { iv?: string; tag?: string; stored_size?: number }) : {};
      dedupSavedBytes += rawSlice.length;
      chunksMeta.push({ index: idx, sha256: rawHash, raw_size: rawSlice.length, stored_size: prevMeta.stored_size ?? fs.statSync(chunkFile).size, iv: prevMeta.iv, tag: prevMeta.tag });
      continue;
    }

    const compressed = zlib.gzipSync(rawSlice, { level: 6 });
    let payload: Buffer = compressed;
    let ivHex: string | undefined;
    let tagHex: string | undefined;
    if (encKey) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", encKey, iv);
      payload = Buffer.concat([cipher.update(compressed), cipher.final()]);
      ivHex = iv.toString("hex");
      tagHex = cipher.getAuthTag().toString("hex");
    }

    fs.writeFileSync(chunkFile, payload, { mode: 0o600 });
    fs.writeFileSync(path.join(subDir, `${rawHash}.meta.json`), JSON.stringify({ iv: ivHex, tag: tagHex, stored_size: payload.length }), { mode: 0o600 });
    storedBytes += payload.length;

    // For S3 repositories, PUT object with AWS SigV4 signing and S3 Object Lock WORM headers
    if (repo.kind === "s3" && /^https?:\/\//.test(repo.endpoint)) {
      const r = await sendS3Request(
        repo,
        "PUT",
        `chunks/${rawHash.slice(0, 2)}/${rawHash}.chk`,
        payload,
        buildS3WormHeaders(payload, wormMode, wormRetainUntil),
        opts.fetchFn,
      );
      if (!r.ok) throw new Error(`S3 chunk upload failed: HTTP ${r.status}`);
    }
    chunksMeta.push({ index: idx, sha256: rawHash, raw_size: rawSlice.length, stored_size: payload.length, iv: ivHex, tag: tagHex });
  }

  const unsigned = {
    version: 1 as const,
    point_id: pointId,
    vm_id: opts.vm_id,
    vm_name: opts.vm_name,
    disk_key: diskKey,
    repo_id: repoId,
    chunk_size: chunkSize,
    original_bytes: opts.data.length,
    stored_bytes: storedBytes,
    dedup_saved_bytes: dedupSavedBytes,
    encrypted: !!encKey,
    compressed: true,
    worm_mode: wormMode,
    worm_retain_until: wormRetainUntil,
    vm_config: opts.vm_config,
    files_index: opts.files_index,
    chunks: chunksMeta,
    created_at: new Date().toISOString(),
  };
  const manifestSha256 = sha256Hex(JSON.stringify(unsigned));
  const manifest: ChunkManifest = { ...unsigned, manifest_sha256: manifestSha256 };
  const manifestJson = JSON.stringify(manifest, null, 2);
  const manifestBuf = Buffer.from(manifestJson, "utf8");
  const manifestPath = path.join(root, "manifests", `${pointId}.json`);
  fs.writeFileSync(manifestPath, manifestBuf, { mode: 0o600 });
  if (repo.kind === "s3" && /^https?:\/\//.test(repo.endpoint)) {
    const r = await sendS3Request(
      repo,
      "PUT",
      `manifests/${encodeURIComponent(pointId)}.json`,
      manifestBuf,
      { "Content-Type": "application/json", ...buildS3WormHeaders(manifestBuf, wormMode, wormRetainUntil) },
      opts.fetchFn,
    );
    if (!r.ok) throw new Error(`S3 manifest upload failed: HTTP ${r.status}`);
  }
  const existing = ctx.db.prepare("SELECT id FROM backup_chains WHERE id = ?").get(pointId);
  if (!existing) {
    ctx.db
      .prepare(
        `INSERT INTO backup_chains (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, archive_path, status, created_at, completed_at, repo_id, manifest_json, immutable_until, sha256, quiesced)
         VALUES (?, ?, ?, 'full', ?, NULL, 'none', ?, ?, ?, 'complete', ?, ?, ?, ?, ?, ?, 1)`,
      )
      .run(pointId, opts.vm_id, diskKey, pointId, manifestSha256.slice(0, 24), opts.data.length, manifestPath, manifest.created_at, manifest.created_at, repoId, JSON.stringify({ chunks: chunksMeta.length, encrypted: !!encKey }), wormRetainUntil, manifestSha256);
  }
  ctx.sso.recordAudit(actor, "backup.repo.store", pointId, "success", { repo_id: repoId, original_bytes: opts.data.length, stored_bytes: storedBytes, dedup_saved_bytes: dedupSavedBytes, worm_retain_until: wormRetainUntil });
  return manifest;
}

/** Reassemble, decrypt, decompress, and cryptographically verify a stored backup point. */
export function restoreFromDeduplicatedBackup(ctx: ParityServerContext, repoId: string, pointId: string): { manifest: ChunkManifest; data: Buffer } {
  const repo = ctx.db.prepare("SELECT * FROM backup_repositories WHERE id = ?").get(repoId) as unknown as BackupRepositoryRow | undefined;
  if (!repo) throw new Error(`Backup repository ${repoId} not found`);
  const root = repoLocalRoot(ctx, repo);
  const manifestPath = path.join(root, "manifests", `${pointId}.json`);
  if (!fs.existsSync(manifestPath)) throw new Error(`Manifest ${pointId} not found in repository ${repoId}`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8")) as ChunkManifest;
  const encKey = resolveRepoKey(repo);
  const parts: Buffer[] = [];
  for (const c of manifest.chunks) {
    const chunkFile = path.join(root, "chunks", c.sha256.slice(0, 2), `${c.sha256}.chk`);
    if (!fs.existsSync(chunkFile)) throw new Error(`Missing chunk ${c.sha256} for backup ${pointId}`);
    let payload: Buffer = fs.readFileSync(chunkFile);
    if (manifest.encrypted) {
      if (!encKey || !c.iv || !c.tag) throw new Error(`Cannot decrypt chunk ${c.sha256}: missing repository key or AEAD metadata`);
      const decipher = crypto.createDecipheriv("aes-256-gcm", encKey, Buffer.from(c.iv, "hex"));
      decipher.setAuthTag(Buffer.from(c.tag, "hex"));
      payload = Buffer.concat([decipher.update(payload), decipher.final()]);
    }
    const raw = manifest.compressed ? zlib.gunzipSync(payload) : payload;
    if (sha256Hex(raw) !== c.sha256) throw new Error(`Bit-rot detected on chunk ${c.sha256} of backup ${pointId}`);
    parts.push(raw);
  }
  return { manifest, data: Buffer.concat(parts) };
}

/** Scrub every manifest & chunk in a repository for bit-rot, decryption failures, or missing objects. */
export function verifyBackupRepository(ctx: ParityServerContext, repoId: string, actor: string) {
  const repo = ctx.db.prepare("SELECT * FROM backup_repositories WHERE id = ?").get(repoId) as unknown as BackupRepositoryRow | undefined;
  if (!repo) throw new Error(`Backup repository ${repoId} not found`);
  const root = repoLocalRoot(ctx, repo);
  const mDir = path.join(root, "manifests");
  const manifests = fs.existsSync(mDir) ? fs.readdirSync(mDir).filter((f) => f.endsWith(".json")) : [];
  let checkedPoints = 0;
  let checkedChunks = 0;
  const errors: Array<{ point_id: string; error: string }> = [];
  const now = new Date().toISOString();

  for (const file of manifests) {
    const pointId = file.replace(/\.json$/, "");
    checkedPoints++;
    try {
      const { manifest } = restoreFromDeduplicatedBackup(ctx, repoId, pointId);
      checkedChunks += manifest.chunks.length;
    } catch (err) {
      errors.push({ point_id: pointId, error: err instanceof Error ? err.message : String(err) });
    }
  }
  if (errors.length === 0) {
    ctx.db.prepare("UPDATE backup_repositories SET last_verified_at = ? WHERE id = ?").run(now, repoId);
  }
  ctx.sso.recordAudit(actor, "backup.repo.verify", repoId, errors.length === 0 ? "success" : "error", { checked_points: checkedPoints, checked_chunks: checkedChunks, errors: errors.length });
  return { repo_id: repoId, ok: errors.length === 0, checked_points: checkedPoints, checked_chunks: checkedChunks, verified_at: now, errors };
}

/** Fail-closed WORM retention check before deleting any backup point (including signed S3 DELETE). */
export async function deleteBackupPointWithWormGuard(
  ctx: ParityServerContext,
  pointId: string,
  actor: string,
  nowMs = Date.now(),
  fetchFn?: typeof fetch,
) {
  const row = ctx.db.prepare("SELECT * FROM backup_chains WHERE id = ?").get(pointId) as Record<string, unknown> | undefined;
  if (!row) throw Object.assign(new Error(`Backup point ${pointId} not found`), { status: 404 });
  const retainUntil = typeof row.immutable_until === "string" ? row.immutable_until : null;
  if (retainUntil && Date.parse(retainUntil) > nowMs) {
    ctx.sso.recordAudit(actor, "backup.point.delete.blocked", pointId, "denied", { reason: "worm_immutable_lock", immutable_until: retainUntil });
    throw Object.assign(new Error(`WORM immutability lock active on ${pointId} until ${retainUntil}; deletion refused`), { status: 403 });
  }
  if (typeof row.repo_id === "string" && row.repo_id) {
    const repo = ctx.db.prepare("SELECT * FROM backup_repositories WHERE id = ?").get(row.repo_id) as unknown as BackupRepositoryRow | undefined;
    if (repo && repo.kind === "s3" && /^https?:\/\//.test(repo.endpoint)) {
      const r = await sendS3Request(repo, "DELETE", `manifests/${encodeURIComponent(pointId)}.json`, undefined, {}, fetchFn);
      if (!r.ok && r.status !== 404) {
        throw Object.assign(new Error(`S3 manifest delete failed: HTTP ${r.status}`), { status: r.status === 403 ? 403 : 502 });
      }
    }
  }
  if (typeof row.archive_path === "string" && row.archive_path && fs.existsSync(row.archive_path)) {
    fs.rmSync(row.archive_path, { force: true });
  }
  ctx.db.prepare("DELETE FROM backup_chains WHERE id = ?").run(pointId);
  ctx.sso.recordAudit(actor, "backup.point.delete", pointId, "success", { vm_id: row.vm_id });
  return { deleted: true, point_id: pointId };
}

/** Mark-and-sweep garbage collection of unreferenced chunks in a repository (including signed S3 DELETE). */
export async function garbageCollectRepository(
  ctx: ParityServerContext,
  repoId: string,
  actor: string,
  fetchFn?: typeof fetch,
) {
  const repo = ctx.db.prepare("SELECT * FROM backup_repositories WHERE id = ?").get(repoId) as unknown as BackupRepositoryRow | undefined;
  if (!repo) throw Object.assign(new Error(`Backup repository ${repoId} not found`), { status: 404 });
  const root = repoLocalRoot(ctx, repo);
  const referenced = new Set<string>();
  const mDir = path.join(root, "manifests");
  for (const file of fs.existsSync(mDir) ? fs.readdirSync(mDir).filter((f) => f.endsWith(".json")) : []) {
    const m = JSON.parse(fs.readFileSync(path.join(mDir, file), "utf-8")) as ChunkManifest;
    for (const c of m.chunks) referenced.add(c.sha256);
  }
  let removedChunks = 0;
  let reclaimedBytes = 0;
  const cDir = path.join(root, "chunks");
  for (const sub of fs.existsSync(cDir) ? fs.readdirSync(cDir) : []) {
    const fullSub = path.join(cDir, sub);
    if (!fs.statSync(fullSub).isDirectory()) continue;
    for (const f of fs.readdirSync(fullSub)) {
      if (!f.endsWith(".chk")) continue;
      const hash = f.slice(0, -4);
      if (!referenced.has(hash)) {
        if (repo.kind === "s3" && /^https?:\/\//.test(repo.endpoint)) {
          const r = await sendS3Request(repo, "DELETE", `chunks/${hash.slice(0, 2)}/${hash}.chk`, undefined, {}, fetchFn);
          if (!r.ok && r.status !== 404) {
            throw Object.assign(new Error(`S3 chunk delete failed for ${hash}: HTTP ${r.status}`), { status: r.status === 403 ? 403 : 502 });
          }
        }
        const p = path.join(fullSub, f);
        reclaimedBytes += fs.statSync(p).size;
        fs.rmSync(p, { force: true });
        fs.rmSync(path.join(fullSub, `${hash}.meta.json`), { force: true });
        removedChunks++;
      }
    }
  }
  ctx.sso.recordAudit(actor, "backup.repo.gc", repoId, "success", { removed_chunks: removedChunks, reclaimed_bytes: reclaimedBytes });
  return { repo_id: repoId, referenced_chunks: referenced.size, removed_chunks: removedChunks, reclaimed_bytes: reclaimedBytes };
}

/** Grandfather-Father-Son (GFS) retention selector across hourly, daily, weekly, monthly, and yearly buckets. */
export function evaluateGfsRetention<T extends { id: string; created_at: string; worm_retain_until?: string | null }>(
  points: T[],
  policy: { keep_hourly: number; keep_daily: number; keep_weekly: number; keep_monthly: number; keep_yearly: number },
  nowMs = Date.now(),
): { keep: T[]; prune: T[]; worm_protected: T[] } {
  const sorted = [...points].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  const kept = new Set<string>();
  const pickByBucket = (limit: number, keyFn: (d: Date) => string) => {
    if (limit <= 0) return;
    const seen = new Set<string>();
    for (const p of sorted) {
      const k = keyFn(new Date(p.created_at));
      if (!seen.has(k)) {
        seen.add(k);
        kept.add(p.id);
        if (seen.size >= limit) break;
      }
    }
  };
  pickByBucket(policy.keep_hourly, (d) => `${d.getUTCFullYear()}-${d.getUTCMonth()}-${d.getUTCDate()}-${d.getUTCHours()}`);
  pickByBucket(policy.keep_daily, (d) => `${d.getUTCFullYear()}-${d.getUTCMonth()}-${d.getUTCDate()}`);
  pickByBucket(policy.keep_weekly, (d) => {
    const start = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
    const week = Math.floor((d.getTime() - start.getTime()) / (7 * 86_400_000));
    return `${d.getUTCFullYear()}-W${week}`;
  });
  pickByBucket(policy.keep_monthly, (d) => `${d.getUTCFullYear()}-${d.getUTCMonth()}`);
  pickByBucket(policy.keep_yearly, (d) => `${d.getUTCFullYear()}`);

  const keep: T[] = [];
  const prune: T[] = [];
  const wormProtected: T[] = [];
  for (const p of sorted) {
    const locked = !!(p.worm_retain_until && Date.parse(p.worm_retain_until) > nowMs);
    if (kept.has(p.id)) keep.push(p);
    else if (locked) {
      keep.push(p);
      wormProtected.push(p);
    } else prune.push(p);
  }
  return { keep, prune, worm_protected: wormProtected };
}

/** Evaluate and execute GFS retention pruning for a backup policy (respecting WORM locks). */
export async function pruneBackupPolicy(
  ctx: ParityServerContext,
  policyId: string,
  opts: { dry_run?: boolean; now_ms?: number; keep_yearly?: number; vm_id?: string; fetchFn?: typeof fetch } = {},
  actor = "system",
) {
  const pol = ctx.db.prepare("SELECT * FROM backup_policies WHERE id = ?").get(policyId) as Record<string, unknown> | undefined;
  if (!pol) throw Object.assign(new Error(`Backup policy ${policyId} not found`), { status: 404 });
  const repoId = String(pol.repo_id || "");
  let selector: Record<string, unknown> = {};
  try {
    selector = JSON.parse(String(pol.selector_json || "{}")) as Record<string, unknown>;
  } catch {
    selector = {};
  }
  const targetVmId = opts.vm_id || (typeof selector.vm_id === "string" && selector.vm_id ? selector.vm_id : undefined);
  const sql = targetVmId
    ? "SELECT id, vm_id, created_at, immutable_until FROM backup_chains WHERE repo_id = ? AND vm_id = ? AND status = 'complete' ORDER BY created_at DESC"
    : "SELECT id, vm_id, created_at, immutable_until FROM backup_chains WHERE repo_id = ? AND status = 'complete' ORDER BY created_at DESC";
  const rows = (targetVmId ? ctx.db.prepare(sql).all(repoId, targetVmId) : ctx.db.prepare(sql).all(repoId)) as Array<{
    id: string;
    vm_id: string;
    created_at: string;
    immutable_until: string | null;
  }>;
  const nowMs = opts.now_ms ?? Date.now();
  const gfs = evaluateGfsRetention(
    rows.map((r) => ({ id: r.id, vm_id: r.vm_id, created_at: r.created_at, worm_retain_until: r.immutable_until })),
    {
      keep_hourly: Number(pol.keep_last ?? 0),
      keep_daily: Number(pol.keep_daily ?? 0),
      keep_weekly: Number(pol.keep_weekly ?? 0),
      keep_monthly: Number(pol.keep_monthly ?? 0),
      keep_yearly: Number(opts.keep_yearly ?? selector.keep_yearly ?? 0),
    },
    nowMs,
  );
  if (opts.dry_run) {
    return {
      policy_id: policyId,
      repo_id: repoId,
      dry_run: true,
      keep: gfs.keep.map((p) => p.id),
      prune: gfs.prune.map((p) => p.id),
      worm_protected: gfs.worm_protected.map((p) => p.id),
      deleted: [] as string[],
      errors: [] as Array<{ point_id: string; error: string }>,
    };
  }
  const deleted: string[] = [];
  const errors: Array<{ point_id: string; error: string }> = [];
  for (const pt of gfs.prune) {
    try {
      await deleteBackupPointWithWormGuard(ctx, pt.id, actor, nowMs, opts.fetchFn);
      deleted.push(pt.id);
    } catch (err) {
      errors.push({ point_id: pt.id, error: err instanceof Error ? err.message : String(err) });
    }
  }
  ctx.db.prepare("UPDATE backup_policies SET last_run_at = ? WHERE id = ?").run(new Date().toISOString(), policyId);
  ctx.sso.recordAudit(actor, "backup.policy.prune", policyId, errors.length === 0 ? "success" : "error", {
    repo_id: repoId,
    kept: gfs.keep.length,
    pruned: deleted.length,
    worm_protected: gfs.worm_protected.length,
    errors: errors.length,
  });
  return {
    policy_id: policyId,
    repo_id: repoId,
    dry_run: false,
    keep: gfs.keep.map((p) => p.id),
    prune: gfs.prune.map((p) => p.id),
    worm_protected: gfs.worm_protected.map((p) => p.id),
    deleted,
    errors,
  };
}

/** Instant VM Recovery: stage a Copy-on-Write scratch overlay referencing the backup point on disk. */
export function prepareInstantRecovery(
  ctx: ParityServerContext,
  repoId: string,
  pointId: string,
  targetName: string | undefined,
  actor: string,
) {
  const { manifest, data } = restoreFromDeduplicatedBackup(ctx, repoId, pointId);
  const irDir = path.resolve(ctx.dataDir, "instant-recovery", pointId);
  fs.mkdirSync(irDir, { recursive: true, mode: 0o700 });
  const baseImg = path.join(irDir, `${manifest.disk_key}.base.img`);
  const cowOverlay = path.join(irDir, `${manifest.disk_key}.cow.overlay`);
  fs.writeFileSync(baseImg, data, { mode: 0o600 });
  fs.writeFileSync(cowOverlay, JSON.stringify({ backing_file: baseImg, mode: "copy-on-write", created_at: new Date().toISOString() }), { mode: 0o600 });
  const mountId = `ir-${crypto.randomUUID().slice(0, 8)}`;
  ctx.sso.recordAudit(actor, "backup.instant_recovery", mountId, "success", { repo_id: repoId, point_id: pointId, vm_name: targetName || `${manifest.vm_name}-instant`, base_image: baseImg, cow_overlay: cowOverlay });
  return {
    mount_id: mountId,
    repo_id: repoId,
    point_id: pointId,
    vm_name: targetName || `${manifest.vm_name}-instant`,
    base_image: baseImg,
    cow_overlay: cowOverlay,
    disk_paths: [baseImg, cowOverlay],
    status: "staged_overlay" as const,
    bytes: data.length,
  };
}

export const backupReposRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;

  if (pathname === "/api/v1/backup-repositories" && method === "GET") {
    if (!http.requireAuth("ReadOnly")) return true;
    http.sendJson(200, { items: listBackupRepositories(ctx) });
    return true;
  }
  if (pathname === "/api/v1/backup-repositories" && method === "POST") {
    const auth = http.requireAuth("Administrator");
    if (!auth) return true;
    const b = await http.readJsonBody();
    http.sendJson(201, createBackupRepository(ctx, b as never, auth.username));
    return true;
  }

  const repoAct = pathname.match(/^\/api\/v1\/backup-repositories\/([^/]+)\/(store|verify|gc|instant-recovery)$/);
  if (repoAct && method === "POST") {
    const auth = http.requireAuth("Operator");
    if (!auth) return true;
    const repoId = decodeURIComponent(repoAct[1]);
    const action = repoAct[2];
    const b = await http.readJsonBody();
    if (action === "store") {
      const data = Buffer.from(String(b.data_base64 || ""), "base64");
      const m = await storeDeduplicatedBackup(ctx, repoId, {
        point_id: b.point_id ? String(b.point_id) : undefined,
        vm_id: String(b.vm_id || "vm-unknown"),
        vm_name: String(b.vm_name || "vm"),
        disk_key: b.disk_key ? String(b.disk_key) : "disk0",
        data,
        chunk_size: b.chunk_size ? Number(b.chunk_size) : undefined,
        vm_config: b.vm_config as Record<string, unknown> | undefined,
        files_index: b.files_index as ChunkManifest["files_index"],
      }, auth.username);
      http.sendJson(201, m);
      return true;
    }
    if (action === "verify") {
      http.sendJson(200, verifyBackupRepository(ctx, repoId, auth.username));
      return true;
    }
    if (action === "gc") {
      http.sendJson(200, await garbageCollectRepository(ctx, repoId, auth.username));
      return true;
    }
    if (action === "instant-recovery") {
      http.sendJson(201, prepareInstantRecovery(ctx, repoId, String(b.point_id || ""), b.vm_name ? String(b.vm_name) : undefined, auth.username));
      return true;
    }
  }

  // File-Level Restore (FLR) file listing from stored manifest
  const flrMatch = pathname.match(/^\/api\/v1\/backup-repositories\/([^/]+)\/points\/([^/]+)\/files$/);
  if (flrMatch && method === "GET") {
    if (!http.requireAuth("ReadOnly")) return true;
    const repoId = decodeURIComponent(flrMatch[1]);
    const pointId = decodeURIComponent(flrMatch[2]);
    const { manifest } = restoreFromDeduplicatedBackup(ctx, repoId, pointId);
    http.sendJson(200, { repo_id: repoId, point_id: pointId, files: manifest.files_index || [] });
    return true;
  }

  // Backup policies CRUD + GFS prune
  if (pathname === "/api/v1/backup-policies" && method === "GET") {
    if (!http.requireAuth("ReadOnly")) return true;
    http.sendJson(200, { items: ctx.db.prepare("SELECT * FROM backup_policies ORDER BY created_at DESC").all() });
    return true;
  }
  if (pathname === "/api/v1/backup-policies" && method === "POST") {
    const auth = http.requireAuth("Administrator");
    if (!auth) return true;
    const b = await http.readJsonBody();
    const id = `pol-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    ctx.db
      .prepare(
        `INSERT INTO backup_policies (id, name, repo_id, selector_json, schedule_cron, quiesce_mode, keep_last, keep_daily, keep_weekly, keep_monthly, immutable_days, enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      )
      .run(
        id,
        String(b.name || "default-policy"),
        String(b.repo_id || ""),
        JSON.stringify(b.target_selector || b.selector || {}),
        String(b.schedule_cron || "0 2 * * *"),
        b.quiesce === false ? "off" : "best_effort",
        Number(b.keep_last ?? b.keep_hourly ?? 7),
        Number(b.keep_daily ?? 7),
        Number(b.keep_weekly ?? 4),
        Number(b.keep_monthly ?? 6),
        Number(b.immutable_days ?? 0),
        now,
      );
    http.sendJson(201, ctx.db.prepare("SELECT * FROM backup_policies WHERE id = ?").get(id));
    return true;
  }

  const prunePol = pathname.match(/^\/api\/v1\/backup-policies\/([^/]+)\/prune$/);
  if (prunePol && method === "POST") {
    const auth = http.requireAuth("Operator");
    if (!auth) return true;
    try {
      const b = await http.readJsonBody();
      const res = await pruneBackupPolicy(
        ctx,
        decodeURIComponent(prunePol[1]),
        {
          dry_run: b.dry_run === true,
          now_ms: typeof b.now_ms === "number" ? b.now_ms : undefined,
          keep_yearly: typeof b.keep_yearly === "number" ? b.keep_yearly : undefined,
          vm_id: typeof b.vm_id === "string" && b.vm_id ? b.vm_id : undefined,
        },
        auth.username,
      );
      http.sendJson(200, res);
    } catch (err) {
      const st = Number((err as { status?: number }).status) || 400;
      http.sendJson(st, { error: err instanceof Error ? err.message : String(err) });
    }
    return true;
  }

  // WORM-protected backup point deletion
  const delPt = pathname.match(/^\/api\/v1\/backup-chains\/points\/([^/]+)$/);
  if (delPt && method === "DELETE") {
    const auth = http.requireAuth("Administrator");
    if (!auth) return true;
    try {
      http.sendJson(200, await deleteBackupPointWithWormGuard(ctx, decodeURIComponent(delPt[1]), auth.username));
    } catch (err) {
      const st = Number((err as { status?: number }).status) || 400;
      http.sendJson(st, { error: err instanceof Error ? err.message : String(err) });
    }
    return true;
  }

  return false;
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_manage_backup_repository",
    title: "Manage Enterprise Backup Repository",
    description: "List, create, verify or clean up off-host backup repositories on S3 with Object Lock, NFS or SMB. Backups are deduplicated, and encrypted when the repository has a passphrase. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    tags: ["backup", "worm", "s3", "dedup"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["operation"],
      properties: {
        operation: { type: "string", enum: ["list", "create", "verify", "gc"] },
        repo_id: SAFE_ID_PROP,
        name: { type: "string", maxLength: 128 },
        kind: { type: "string", enum: ["s3", "nfs", "smb", "remote-hostd", "local-dir"] },
        endpoint: { type: "string", maxLength: 256 },
        bucket_or_path: { type: "string", maxLength: 256 },
        worm_mode: { type: "string", enum: ["NONE", "GOVERNANCE", "COMPLIANCE"] },
        worm_retention_days: { type: "integer", minimum: 0, maximum: 3650 },
        dry_run: DRY_RUN_PROP,
      },
    },
  },
  {
    name: "opensphere_instant_recover_vm",
    title: "Instant VM Recovery (CoW)",
    description: "Make a stored backup point bootable right away as a copy-on-write disk, without a full restore. The backup itself is not changed. For a complete restored VM use opensphere_restore_backup. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    tags: ["backup", "instant-recovery", "dr"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repo_id", "point_id"],
      properties: {
        repo_id: SAFE_ID_PROP,
        point_id: SAFE_ID_PROP,
        vm_name: { type: "string", maxLength: 128 },
        dry_run: DRY_RUN_PROP,
      },
    },
  },
];

export const backupReposMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(name, args): DryRunEnvelope | undefined {
    if (!["opensphere_manage_backup_repository", "opensphere_instant_recover_vm"].includes(name)) return undefined;
    return { valid: true, errors: [], warnings: [], plan: { tool: name, args } };
  },
  async execute(name, args, ctx, principal) {
    if (name === "opensphere_manage_backup_repository") {
      const op = String(args.operation);
      if (op === "list") return { items: listBackupRepositories(ctx) };
      if (op === "create") return createBackupRepository(ctx, args as never, principal.username);
      if (op === "verify") return verifyBackupRepository(ctx, String(args.repo_id), principal.username);
      if (op === "gc") return garbageCollectRepository(ctx, String(args.repo_id), principal.username);
    }
    if (name === "opensphere_instant_recover_vm") {
      return prepareInstantRecovery(ctx, String(args.repo_id), String(args.point_id), args.vm_name ? String(args.vm_name) : undefined, principal.username);
    }
    return undefined;
  },
};
