/**
 * Day-2 hygiene scanners: forgotten snapshots, orphaned virtual disks, and certificates close to expiry (gap audit
 * row 12, roadmap item 6).
 *
 * Sources per host driver:
 * - snapshot_sprawl: vCenter snapshot trees + layoutEx delta sizes (esxi-bridge, live), otherwise the inventory
 *   `snapshots` table (simulator, hostd, kvm-ssh, ...). hostd adds the qcow2 snapshot table (vm-state size, disk size).
 * - orphan_disk: vCenter datastore browse vs. every VM's layoutEx (esxi-bridge, live); hostd's own orphan-disk route,
 *   cross-checked against every other hostd host's referenced files for shared datastores.
 * - cert_expiry: ESXi host certificates, the vCenter machine SSL certificate (VECS, when readable), OpenCA-issued
 *   certificates in `certificates`.
 *
 * Findings are upserted into `hygiene_findings` keyed by (kind, object_ref), so a rescan refreshes a finding instead of
 * duplicating it. Each finding carries a `scope` in detail_json; a scope that was scanned successfully resolves its
 * findings that are gone. A scope that failed or was skipped leaves its findings alone.
 *
 * Remediation (delete the snapshot, reap the orphan disk, renew the certificate through OpenCA) is destructive: it
 * needs a dry_run plan whose single-use confirm_token (10 minutes, same principal) is then passed back, re-verifies
 * the target right before acting, and is audited.
 *
 * `hygieneMcpModule` and `hygieneRestHandler` are registered once in `parity-registry.ts`.
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { AuthPrincipal } from "../sso/oidc.js";
import { PkiService } from "../sso/pki.js";
import { isLiveDriversEnabled, type HypervisorHost, type HypervisorVmSpec } from "../drivers/index.js";
import { deleteDatastoreFile, browseDatastoreFolder } from "../drivers/vcenter/storage-network.js";
import { deleteVmSnapshotWithOptions } from "../drivers/vcenter/snapshots.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { findOrphanUnits, groupDiskUnits, type DiskFileEntry } from "../../../hostd/src/disk-units.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  sanitizeParityError,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";
import { deleteVmSnapshotTreeItem, protectedSnapshotGuardReason } from "./vcenter-snapshots.js";
import { checkDatastoreDeleteVmGuard, resolveRemoteDatastoreName } from "./vcenter-storage-network.js";
import { replaceEsxiCertificateWithPolicy } from "./vcenter-esxi-config-vlcm.js";
import { hostdOrphanDisks, hostdReap, hostdReferenced, hostdSnapshots, type HostdFetch, type HostdSnapshotInfo } from "./hygiene-hostd.js";
import {
  browseDatastoreTreeWithMeta,
  fetchVcenterVmLayouts,
  listEsxiHostCertificates,
  listVcenterStsAndVecsCertificates,
  normDsPath,
  readVcenterTlsCertificate,
  snapshotDeltaBytes,
  vcenterReferences,
  type VcVmLayout,
} from "./hygiene-vcenter.js";
import { ProxmoxClient, resolveSecretRef } from "../drivers/proxmox/client.js";

export const HYGIENE_FINDINGS_TABLE = "hygiene_findings";

export type HygieneKind = "snapshot_sprawl" | "orphan_disk" | "cert_expiry";
export type HygieneSeverity = "info" | "warning" | "critical";
export const HYGIENE_KINDS: readonly HygieneKind[] = ["snapshot_sprawl", "orphan_disk", "cert_expiry"];

/** A row of `hygiene_findings`. `detail_json` is a JSON object (age, size, expiry date, ...). */
export interface HygieneFindingRow {
  id: string;
  kind: HygieneKind;
  object_ref: string;
  host_id: string | null;
  severity: HygieneSeverity;
  detail_json: string;
  detected_at: string;
  resolved_at: string | null;
}

export interface HygieneScanOptions {
  kinds?: HygieneKind[];
  host_id?: string;
  /** Snapshots older than this are reported (default 72). */
  snapshot_max_age_hours?: number;
  /** Certificates expiring within this many days are reported (default 30). */
  cert_warn_days?: number;
  /** Disk files modified more recently than this are never reported as orphans (default 60). */
  orphan_min_age_minutes?: number;
}

export interface HygieneRemediation {
  action: "delete_snapshot" | "reap_orphan_disk" | "renew_certificate" | "manual";
  label: string;
  destructive: boolean;
  reason?: string;
}

/** A finding as the API returns it: detail parsed, plus what remediation is offered. */
export interface HygieneFindingView extends Omit<HygieneFindingRow, "detail_json"> {
  detail: Record<string, unknown>;
  remediation: HygieneRemediation;
}

export interface HygieneScanResult {
  scanned_at: string;
  findings: HygieneFindingView[];
  resolved: number;
  errors: string[];
  /** Sources that were not scanned and why (live drivers off, unsupported driver, endpoint not readable). */
  skipped: string[];
}

export const HYGIENE_DEFAULTS = { snapshot_max_age_hours: 72, cert_warn_days: 30, orphan_min_age_minutes: 60 } as const;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const TOKEN_TTL_MS = 10 * 60_000;
const CRITICAL_DELTA_BYTES = 100 * 1024 ** 3;

// ---------------------------------------------------------------------------------------------------------------
// Severity rules
// ---------------------------------------------------------------------------------------------------------------

/** warning past the age limit; critical at 3x the limit or with 100 GiB or more of delta. */
export function snapshotSeverity(ageHours: number, maxAgeHours: number, deltaBytes: number | null): HygieneSeverity {
  if (ageHours >= maxAgeHours * 3 || (deltaBytes ?? 0) >= CRITICAL_DELTA_BYTES) return "critical";
  return "warning";
}

/** null when outside the warning window; critical when expired or within 7 days. */
export function certSeverity(daysLeft: number, warnDays: number): HygieneSeverity | null {
  if (daysLeft > warnDays) return null;
  return daysLeft <= 7 ? "critical" : "warning";
}

// ---------------------------------------------------------------------------------------------------------------
// Test hooks (dependency injection)
// ---------------------------------------------------------------------------------------------------------------

interface HygieneDeps {
  /** undefined: global fetch when OPENSPHERE_ENABLE_LIVE_DRIVERS=1; null: never contact hostd; a function: use it. */
  hostdFetch?: HostdFetch | null;
  now?: () => number;
}
let deps: HygieneDeps = {};

/** Replace dependencies for a test; returns a function that restores the previous ones. */
export function setHygieneDepsForTests(next: HygieneDeps): () => void {
  const prev = deps;
  deps = { ...prev, ...next };
  return () => {
    deps = prev;
  };
}

function nowMs(): number {
  return deps.now ? deps.now() : Date.now();
}

function hostdFetchFn(): HostdFetch | null {
  if (deps.hostdFetch === null) return null;
  if (deps.hostdFetch) return deps.hostdFetch;
  return isLiveDriversEnabled() ? (input, init) => fetch(input, init) : null;
}

// ---------------------------------------------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------------------------------------------

interface Candidate {
  kind: HygieneKind;
  object_ref: string;
  host_id: string | null;
  severity: HygieneSeverity;
  detail: Record<string, unknown> & { scope: string };
}

function parseDetail(raw: string): Record<string, unknown> {
  try {
    const v = JSON.parse(raw) as unknown;
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

export function estimateCommitStun(deltaBytes: number | null, writeMbps = 150): { estimated_commit_sec: number | null; stun_risk: "low" | "medium" | "high" } {
  if (deltaBytes === null || !Number.isFinite(deltaBytes) || deltaBytes <= 0) {
    return { estimated_commit_sec: null, stun_risk: "low" };
  }
  const bytesPerSec = Math.max(10, writeMbps) * 1024 * 1024;
  const sec = Math.max(1, Math.round(deltaBytes / bytesPerSec));
  const risk = deltaBytes >= CRITICAL_DELTA_BYTES || sec >= 600 ? "high" : deltaBytes >= 20 * 1024 ** 3 || sec >= 120 ? "medium" : "low";
  return { estimated_commit_sec: sec, stun_risk: risk };
}

export function remediationFor(kind: HygieneKind, detail: Record<string, unknown>): HygieneRemediation {
  if (kind === "snapshot_sprawl") return { action: "delete_snapshot", label: "Delete snapshot", destructive: true };
  if (kind === "orphan_disk") return { action: "reap_orphan_disk", label: "Reap orphan disk", destructive: true };
  const source = String(detail.source ?? "");
  if (source === "esxi") return { action: "renew_certificate", label: "Renew with OpenCA", destructive: true };
  if (source === "openca") {
    const t = String(detail.cert_type ?? "");
    if (t === "service_tls" || t === "host_mtls") return { action: "renew_certificate", label: "Reissue from OpenCA", destructive: false };
    return { action: "manual", label: "Manual", destructive: false, reason: t === "root_ca" ? "Rotating the OpenCA root needs every relying party to trust the new root first." : "This certificate type is rotated by its own service." };
  }
  if (source === "vcenter_sts") return { action: "manual", label: "Refresh STS Cert", destructive: true, reason: "Renew vCenter STS signing certificate via Certificate Management / fixsts before lockout." };
  if (source === "vcenter_tls") return { action: "manual", label: "Manual", destructive: false, reason: "Renew the vCenter machine SSL certificate with vCenter Certificate Management (it restarts vCenter services)." };
  if (source === "proxmox_node_tls") return { action: "manual", label: "Renew Proxmox Cert", destructive: false, reason: "Upload renewed certificate to Proxmox via POST /nodes/{node}/certificates/custom or ACME." };
  return { action: "manual", label: "Manual", destructive: false, reason: "No automatic remediation for this finding." };
}

function toView(row: HygieneFindingRow): HygieneFindingView {
  const { detail_json, ...rest } = row;
  const detail = parseDetail(detail_json);
  return { ...rest, detail, remediation: remediationFor(row.kind, detail) };
}

function asFindingRow(r: Record<string, unknown>): HygieneFindingRow {
  return {
    id: String(r.id),
    kind: String(r.kind) as HygieneKind,
    object_ref: String(r.object_ref),
    host_id: typeof r.host_id === "string" ? r.host_id : null,
    severity: String(r.severity) as HygieneSeverity,
    detail_json: String(r.detail_json ?? "{}"),
    detected_at: String(r.detected_at),
    resolved_at: typeof r.resolved_at === "string" ? r.resolved_at : null,
  };
}

function getFindingRow(db: DatabaseSync, id: string): HygieneFindingRow | undefined {
  const row = db.prepare("SELECT * FROM hygiene_findings WHERE id = ?").get(id);
  return row ? asFindingRow(row) : undefined;
}

function persist(db: DatabaseSync, candidates: Candidate[], scannedScopes: Set<string>, nowIso: string): { ids: string[]; resolved: number } {
  const ids: string[] = [];
  let resolved = 0;
  const select = db.prepare("SELECT id, resolved_at FROM hygiene_findings WHERE kind = ? AND object_ref = ?");
  const update = db.prepare("UPDATE hygiene_findings SET host_id = ?, severity = ?, detail_json = ?, detected_at = CASE WHEN resolved_at IS NULL THEN detected_at ELSE ? END, resolved_at = NULL WHERE id = ?");
  const insert = db.prepare("INSERT INTO hygiene_findings (id, kind, object_ref, host_id, severity, detail_json, detected_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
  const openInScope = db.prepare("SELECT id, kind, object_ref FROM hygiene_findings WHERE resolved_at IS NULL AND json_extract(detail_json, '$.scope') = ?");
  const resolve = db.prepare("UPDATE hygiene_findings SET resolved_at = ? WHERE id = ?");
  db.exec("BEGIN IMMEDIATE");
  try {
    const seen = new Set<string>();
    for (const c of candidates) {
      const key = `${c.kind}\u0000${c.object_ref}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const json = JSON.stringify(c.detail);
      const existing = select.get(c.kind, c.object_ref) as { id: string } | undefined;
      if (existing) {
        update.run(c.host_id, c.severity, json, nowIso, existing.id);
        ids.push(existing.id);
      } else {
        const id = `hyg-${crypto.randomUUID().slice(0, 12)}`;
        insert.run(id, c.kind, c.object_ref, c.host_id, c.severity, json, nowIso);
        ids.push(id);
      }
    }
    for (const scope of scannedScopes) {
      for (const row of openInScope.all(scope) as Array<{ id: string; kind: string; object_ref: string }>) {
        if (!seen.has(`${row.kind}\u0000${row.object_ref}`)) {
          resolve.run(nowIso, row.id);
          resolved++;
        }
      }
    }
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
  return { ids, resolved };
}

// ---------------------------------------------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------------------------------------------

interface NormalizedOptions {
  kinds: Set<HygieneKind>;
  host_id?: string;
  snapshot_max_age_hours: number;
  cert_warn_days: number;
  orphan_min_age_minutes: number;
}

function intOpt(v: unknown, def: number, min: number, max: number, label: string): number {
  if (v === undefined || v === null) return def;
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw new Error(`${label} must be an integer from ${min} to ${max}`);
  return v;
}

export function normalizeScanOptions(raw: Record<string, unknown>): NormalizedOptions {
  let kinds = new Set<HygieneKind>(HYGIENE_KINDS);
  if (raw.kinds !== undefined) {
    if (!Array.isArray(raw.kinds) || raw.kinds.length === 0 || raw.kinds.some((k) => !HYGIENE_KINDS.includes(k as HygieneKind))) {
      throw new Error(`kinds must be a non-empty list of ${HYGIENE_KINDS.join(", ")}`);
    }
    kinds = new Set(raw.kinds as HygieneKind[]);
  }
  if (raw.host_id !== undefined && (typeof raw.host_id !== "string" || !raw.host_id)) throw new Error("host_id must be a host id");
  return {
    kinds,
    ...(typeof raw.host_id === "string" ? { host_id: raw.host_id } : {}),
    snapshot_max_age_hours: intOpt(raw.snapshot_max_age_hours, HYGIENE_DEFAULTS.snapshot_max_age_hours, 1, 8760, "snapshot_max_age_hours"),
    cert_warn_days: intOpt(raw.cert_warn_days, HYGIENE_DEFAULTS.cert_warn_days, 1, 365, "cert_warn_days"),
    orphan_min_age_minutes: intOpt(raw.orphan_min_age_minutes, HYGIENE_DEFAULTS.orphan_min_age_minutes, 0, 10_080, "orphan_min_age_minutes"),
  };
}

interface ScanState {
  candidates: Candidate[];
  scopes: Set<string>;
  errors: string[];
  skipped: string[];
}

const round1 = (n: number) => Math.round(n * 10) / 10;

function hostsInScope(ctx: ParityServerContext, hostId?: string): HypervisorHost[] {
  if (hostId) return [ctx.getHost(hostId)];
  const rows = ctx.db.prepare("SELECT id FROM hosts ORDER BY name").all() as Array<{ id: string }>;
  return rows.map((r) => ctx.getHost(r.id));
}

function vcenterLive(ctx: ParityServerContext, host: HypervisorHost): boolean {
  return ctx.vcenterFor(host).canExecuteLiveHttp();
}

/** Inventory snapshots (simulator, hostd, kvm, and vCenter when it cannot be read live). */
function collectDbSnapshots(ctx: ParityServerContext, host: HypervisorHost, opts: NormalizedOptions, state: ScanState, hostdInfo: Map<string, HostdSnapshotInfo> | null) {
  const scope = `snapshot:${host.id}`;
  const rows = ctx.db
    .prepare("SELECT s.id, s.name, s.created_at, s.vm_id, v.name AS vm_name, v.external_id AS vm_external_id, v.lease_snapshot_id FROM snapshots s JOIN vms v ON v.id = s.vm_id WHERE v.host_id = ? ORDER BY s.created_at")
    .all(host.id) as Array<{ id: string; name: string; created_at: string; vm_id: string; vm_name: string; vm_external_id: string | null; lease_snapshot_id: string | null }>;
  const now = nowMs();
  for (const r of rows) {
    const created = Date.parse(r.created_at);
    if (!Number.isFinite(created)) continue;
    const ageHours = (now - created) / HOUR_MS;
    if (ageHours <= opts.snapshot_max_age_hours) continue;
    const extra = hostdInfo?.get(`${r.vm_external_id ?? r.vm_id}\u0000${r.name}`);
    const realDelta = extra ? Number(extra.disk_file_bytes ?? 0) + Number(extra.vm_state_bytes ?? 0) : null;
    const stun = estimateCommitStun(realDelta);
    state.candidates.push({
      kind: "snapshot_sprawl",
      object_ref: `snapshot:${r.id}`,
      host_id: host.id,
      severity: snapshotSeverity(ageHours, opts.snapshot_max_age_hours, realDelta),
      detail: {
        scope,
        source: "inventory",
        driver: host.driver,
        vm_id: r.vm_id,
        vm_name: r.vm_name,
        snapshot_id: r.id,
        snapshot_name: r.name,
        created_at: r.created_at,
        age_hours: round1(ageHours),
        max_age_hours: opts.snapshot_max_age_hours,
        delta_bytes: realDelta,
        ...stun,
        ...(extra ? { vm_state_bytes: extra.vm_state_bytes, disk_file_bytes: extra.disk_file_bytes, disk_path: extra.disk_path } : {}),
        ...(r.lease_snapshot_id === r.id ? { lease_snapshot: true } : {}),
      },
    });
  }
  state.scopes.add(scope);
}

function collectVcenterSnapshots(ctx: ParityServerContext, host: HypervisorHost, layouts: VcVmLayout[], opts: NormalizedOptions, state: ScanState) {
  const scope = `snapshot:${host.id}`;
  const now = nowMs();
  const vmIdByRef = new Map(
    (ctx.db.prepare("SELECT id, external_id FROM vms WHERE host_id = ? AND external_id IS NOT NULL").all(host.id) as Array<{ id: string; external_id: string }>).map((r) => [r.external_id, r.id]),
  );
  for (const vm of layouts) {
    for (const snap of vm.snapshots) {
      const created = Date.parse(snap.created_at);
      if (!Number.isFinite(created)) continue;
      const ageHours = (now - created) / HOUR_MS;
      if (ageHours <= opts.snapshot_max_age_hours) continue;
      const delta = snapshotDeltaBytes(vm, snap.external_id);
      const stun = estimateCommitStun(delta);
      state.candidates.push({
        kind: "snapshot_sprawl",
        object_ref: `snapshot:vc:${host.id}:${vm.ref}:${snap.external_id}`,
        host_id: host.id,
        severity: snapshotSeverity(ageHours, opts.snapshot_max_age_hours, delta),
        detail: {
          scope,
          source: "vcenter",
          driver: host.driver,
          vm_ref: vm.ref,
          vm_name: vm.name,
          vm_id: vmIdByRef.get(vm.ref) ?? null,
          snapshot_ref: snap.external_id,
          snapshot_name: snap.name,
          created_at: snap.created_at,
          age_hours: round1(ageHours),
          max_age_hours: opts.snapshot_max_age_hours,
          delta_bytes: delta,
          ...stun,
          is_current: snap.is_current,
        },
      });
    }
  }
  state.scopes.add(scope);
}

function hostDatastores(ctx: ParityServerContext, hostId: string): Array<{ id: string; name: string }> {
  return ctx.db.prepare("SELECT id, name FROM datastores WHERE host_id = ? AND accessible = 1 ORDER BY name").all(hostId) as Array<{ id: string; name: string }>;
}

async function collectVcenterOrphans(ctx: ParityServerContext, host: HypervisorHost, layouts: VcVmLayout[], opts: NormalizedOptions, state: ScanState) {
  const transport = ctx.vcenterFor(host);
  const refs = vcenterReferences(layouts);
  for (const ds of hostDatastores(ctx, host.id)) {
    let remote: string;
    try {
      remote = resolveRemoteDatastoreName(ctx, host, ds.id);
    } catch (err) {
      state.errors.push(`${host.name}: datastore ${ds.name}: ${sanitizeParityError(err)}`);
      continue;
    }
    const scope = `orphan:${host.id}:${remote}`;
    try {
      const browse = await browseDatastoreTreeWithMeta(transport, host, remote);
      if (browse.truncated) {
        state.skipped.push(`${host.name}: datastore ${remote} crawl truncated after ${browse.calls} calls (${browse.skipped_folders.length} folders skipped)`);
      }
      for (const unit of findOrphanUnits(browse.entries, refs.isReferenced, { now: nowMs(), minAgeMs: opts.orphan_min_age_minutes * 60_000, excludeFolders: refs.excludeFolders })) {
        state.candidates.push({
          kind: "orphan_disk",
          object_ref: unit.root_path,
          host_id: host.id,
          severity: "warning",
          detail: { scope, source: "vcenter", driver: host.driver, datastore: remote, folder: unit.folder, path: unit.root_path, format: unit.format, files: unit.files.map((f) => f.path), size_bytes: unit.size_bytes, modified: unit.modified, snapshot_chain: unit.snapshot_chain, scan_truncated: browse.truncated },
        });
      }
      // a truncated crawl has not seen every folder: findings it did not re-detect are not proven gone
      if (!browse.truncated) state.scopes.add(scope);
    } catch (err) {
      state.errors.push(`${host.name}: datastore ${remote}: ${sanitizeParityError(err)}`);
    }
  }
}

async function otherHostdReferences(ctx: ParityServerContext, fetchFn: HostdFetch, exceptHostId: string): Promise<{ paths: Set<string>; rel: Set<string>; failed: string[] }> {
  const paths = new Set<string>();
  const rel = new Set<string>();
  const failed: string[] = [];
  const others = (ctx.db.prepare("SELECT id FROM hosts WHERE driver = 'hostd' AND id != ?").all(exceptHostId) as Array<{ id: string }>).map((r) => ctx.getHost(r.id));
  const results = await Promise.allSettled(others.map((other) => hostdReferenced(fetchFn, other)));
  results.forEach((res, i) => {
    if (res.status === "rejected") {
      failed.push(`${others[i]!.name}: ${sanitizeParityError(res.reason)}`);
      return;
    }
    for (const f of res.value.files) paths.add(f.toLowerCase());
    for (const [ds, list] of Object.entries(res.value.by_datastore)) for (const p of list) rel.add(`${ds}\u0000${p}`.toLowerCase());
  });
  return { paths, rel, failed };
}

/** True when another hostd host's VMs use one of these files (same absolute path, or same datastore-relative path). */
function usedByOtherHostd(datastore: string, paths: string[], relPaths: string[], others: { paths: Set<string>; rel: Set<string> }): boolean {
  return paths.some((p) => others.paths.has(p.toLowerCase())) || relPaths.some((r) => others.rel.has(`${datastore}\u0000${r}`.toLowerCase()));
}

async function collectHostd(ctx: ParityServerContext, host: HypervisorHost, opts: NormalizedOptions, state: ScanState) {
  const fetchFn = hostdFetchFn();
  let hostdSnaps: Map<string, HostdSnapshotInfo> | null = null;
  if (!fetchFn) {
    state.skipped.push(`${host.name}: hostd not contacted (live drivers are off; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1)`);
  } else if (opts.kinds.has("snapshot_sprawl")) {
    try {
      hostdSnaps = new Map((await hostdSnapshots(fetchFn, host)).map((s) => [`${s.vm_id}\u0000${s.snapshot}`, s]));
    } catch (err) {
      state.errors.push(`${host.name}: snapshot sizes: ${sanitizeParityError(err)}`);
    }
  }
  if (opts.kinds.has("snapshot_sprawl")) collectDbSnapshots(ctx, host, opts, state, hostdSnaps);
  if (!fetchFn || !opts.kinds.has("orphan_disk")) return;
  try {
    const items = await hostdOrphanDisks(fetchFn, host, opts.orphan_min_age_minutes);
    const shared = items.some((i) => i.shared_datastore !== false);
    const others = shared ? await otherHostdReferences(ctx, fetchFn, host.id) : { paths: new Set<string>(), rel: new Set<string>(), failed: [] };
    if (others.failed.length) state.errors.push(`${host.name}: shared datastores not checked against unreachable hostd hosts (${others.failed.join("; ")})`);
    for (const item of items) {
      const isShared = item.shared_datastore !== false;
      if (isShared && others.failed.length) continue;
      const files = item.files ?? [{ path: item.path, size_bytes: item.size_bytes }];
      if (isShared && usedByOtherHostd(item.datastore, files.map((f) => f.path), item.rel_files ?? [], others)) continue;
      state.candidates.push({
        kind: "orphan_disk",
        object_ref: `hostd:${host.id}:${item.path}`,
        host_id: host.id,
        severity: "warning",
        detail: { scope: `orphan:${host.id}:${item.datastore}`, source: "hostd", driver: host.driver, datastore: item.datastore, path: item.path, format: item.format ?? null, files: files.map((f) => f.path), rel_files: item.rel_files ?? [], size_bytes: item.size_bytes, modified: item.modified, shared_datastore: isShared },
      });
    }
    // every datastore hostd reported on is a scanned scope; shared ones only when all peers answered
    const dsNames = new Set<string>(["_local", ...((ctx.db.prepare("SELECT name FROM datastores WHERE host_id = ?").all(host.id) as Array<{ name: string }>).map((r) => r.name))]);
    for (const it of items) dsNames.add(it.datastore);
    for (const name of dsNames) if (name === "_local" || !others.failed.length) state.scopes.add(`orphan:${host.id}:${name}`);
  } catch (err) {
    state.errors.push(`${host.name}: orphan disks: ${sanitizeParityError(err)}`);
  }
}

async function collectEsxi(ctx: ParityServerContext, host: HypervisorHost, opts: NormalizedOptions, state: ScanState) {
  if (!vcenterLive(ctx, host)) {
    state.skipped.push(`${host.name}: vCenter not contacted (live drivers are off; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1); snapshots come from the inventory`);
    if (opts.kinds.has("snapshot_sprawl")) collectDbSnapshots(ctx, host, opts, state, null);
    return;
  }
  const transport = ctx.vcenterFor(host);
  if (opts.kinds.has("snapshot_sprawl") || opts.kinds.has("orphan_disk")) {
    let layouts: VcVmLayout[] | null = null;
    try {
      layouts = await fetchVcenterVmLayouts(transport, host);
    } catch (err) {
      state.errors.push(`${host.name}: VM layouts: ${sanitizeParityError(err)}`);
    }
    if (layouts) {
      if (opts.kinds.has("snapshot_sprawl")) collectVcenterSnapshots(ctx, host, layouts, opts, state);
      if (opts.kinds.has("orphan_disk")) await collectVcenterOrphans(ctx, host, layouts, opts, state);
    }
  }
  if (!opts.kinds.has("cert_expiry")) return;
  const now = nowMs();
  try {
    const scope = `cert:esxi:${host.id}`;
    for (const c of await listEsxiHostCertificates(transport, host)) {
      const expires = c.not_after ? Date.parse(c.not_after) : NaN;
      if (!Number.isFinite(expires)) {
        state.skipped.push(`${host.name}: ${c.host_name} reported no certificate expiry`);
        continue;
      }
      const days = (expires - now) / DAY_MS;
      const severity = certSeverity(days, opts.cert_warn_days);
      if (!severity) continue;
      state.candidates.push({
        kind: "cert_expiry",
        object_ref: `esxi-cert:${host.id}:${c.host_ref}`,
        host_id: host.id,
        severity,
        detail: { scope, source: "esxi", esxi_host_ref: c.host_ref, esxi_host_name: c.host_name, subject: c.subject, issuer: c.issuer, thumbprint: c.thumbprint, not_after: c.not_after, days_left: round1(days), warn_days: opts.cert_warn_days },
      });
    }
    state.scopes.add(scope);
  } catch (err) {
    state.errors.push(`${host.name}: ESXi certificates: ${sanitizeParityError(err)}`);
  }
  try {
    const tls = await readVcenterTlsCertificate(transport, host);
    const scope = `cert:vecs:${host.id}`;
    if (!tls) {
      state.skipped.push(`${host.name}: vCenter machine SSL certificate (VECS) is not readable with these credentials`);
    } else {
      const days = (Date.parse(tls.valid_to) - now) / DAY_MS;
      const severity = Number.isFinite(days) ? certSeverity(days, opts.cert_warn_days) : null;
      if (severity) {
        state.candidates.push({
          kind: "cert_expiry",
          object_ref: `vcenter-tls:${host.id}`,
          host_id: host.id,
          severity,
          detail: { scope, source: "vcenter_tls", subject: tls.subject, thumbprint: tls.thumbprint, not_after: tls.valid_to, days_left: round1(days), warn_days: opts.cert_warn_days },
        });
      }
      state.scopes.add(scope);
    }
  } catch (err) {
    state.errors.push(`${host.name}: vCenter TLS certificate: ${sanitizeParityError(err)}`);
  }
  try {
    const stsAndVecs = await listVcenterStsAndVecsCertificates(transport, host);
    const stsScope = `cert:vcenter_sts:${host.id}`;
    for (const c of stsAndVecs) {
      const days = (Date.parse(c.valid_to) - now) / DAY_MS;
      const severity = Number.isFinite(days) ? certSeverity(days, opts.cert_warn_days) : null;
      if (!severity) continue;
      state.candidates.push({
        kind: "cert_expiry",
        object_ref: `vcenter-cert:${host.id}:${c.store}`,
        host_id: host.id,
        severity,
        detail: {
          scope: stsScope,
          source: c.store === "STS_SIGNING_CERT" ? "vcenter_sts" : "vcenter_tls",
          store: c.store,
          subject: c.subject,
          thumbprint: c.thumbprint,
          not_after: c.valid_to,
          days_left: round1(days),
          warn_days: opts.cert_warn_days,
        },
      });
    }
    state.scopes.add(stsScope);
  } catch (err) {
    state.errors.push(`${host.name}: vCenter STS/VECS certificates: ${sanitizeParityError(err)}`);
  }
}

async function collectProxmox(ctx: ParityServerContext, host: HypervisorHost, opts: NormalizedOptions, state: ScanState) {
  if (!isLiveDriversEnabled()) {
    if (opts.kinds.has("snapshot_sprawl")) collectDbSnapshots(ctx, host, opts, state, null);
    if (opts.kinds.has("orphan_disk")) state.skipped.push(`${host.name}: Proxmox not contacted while live drivers are off`);
    return;
  }
  const ep = ctx.db.prepare("SELECT api_url, token_id, secret_ref, tls_fingerprint, default_node FROM proxmox_endpoints WHERE host_id = ? LIMIT 1").get(host.id) as
    | { api_url: string; token_id: string; secret_ref: string; tls_fingerprint: string | null; default_node: string | null }
    | undefined;
  if (!ep) {
    if (opts.kinds.has("snapshot_sprawl")) collectDbSnapshots(ctx, host, opts, state, null);
    return;
  }
  const client = new ProxmoxClient({ api_url: ep.api_url, token_id: ep.token_id, token_secret: resolveSecretRef(ep.secret_ref), tls_fingerprint: ep.tls_fingerprint ?? null });
  const now = nowMs();
  const guests = await client.listGuests();
  const activeVmids = new Set(guests.map((g) => g.vmid));
  if (opts.kinds.has("snapshot_sprawl")) {
    const scope = `snapshot:${host.id}`;
    for (const g of guests) {
      try {
        const snaps = await client.request<Array<{ name: string; snaptime?: number; description?: string }>>("GET", `/nodes/${encodeURIComponent(g.node)}/${g.type}/${g.vmid}/snapshot`);
        for (const s of snaps) {
          if (s.name === "current" || !s.snaptime) continue;
          const ageHours = (now - s.snaptime * 1000) / HOUR_MS;
          if (ageHours <= opts.snapshot_max_age_hours) continue;
          state.candidates.push({
            kind: "snapshot_sprawl",
            object_ref: `snapshot:pve:${host.id}:${g.type}:${g.vmid}:${s.name}`,
            host_id: host.id,
            severity: snapshotSeverity(ageHours, opts.snapshot_max_age_hours, null),
            detail: { scope, source: "proxmox", driver: "proxmox", pve_node: g.node, pve_type: g.type, vmid: g.vmid, vm_name: g.name, snapshot_name: s.name, created_at: new Date(s.snaptime * 1000).toISOString(), age_hours: round1(ageHours), max_age_hours: opts.snapshot_max_age_hours, delta_bytes: null, ...estimateCommitStun(null) },
          });
        }
      } catch (err) {
        state.errors.push(`${host.name}: PVE snapshots ${g.vmid}: ${sanitizeParityError(err)}`);
      }
    }
    state.scopes.add(scope);
  }
  if (opts.kinds.has("orphan_disk")) {
    const nodes = await client.listNodes();
    for (const node of nodes) {
      if (node.status !== "online") continue;
      const storages = await client.request<Array<{ storage: string; content?: string; active?: number }>>("GET", `/nodes/${encodeURIComponent(node.node)}/storage`);
      for (const st of storages) {
        if (!st.active || !(st.content ?? "").includes("images")) continue;
        const scope = `orphan:${host.id}:${node.node}:${st.storage}`;
        try {
          const items = await client.request<Array<{ volid: string; vmid?: number; size?: number; ctime?: number; format?: string }>>("GET", `/nodes/${encodeURIComponent(node.node)}/storage/${encodeURIComponent(st.storage)}/content?content=images`);
          for (const vol of items) {
            if (vol.vmid && activeVmids.has(vol.vmid)) continue;
            if (vol.ctime && now - vol.ctime * 1000 < opts.orphan_min_age_minutes * 60_000) continue;
            state.candidates.push({
              kind: "orphan_disk",
              object_ref: `pve:${host.id}:${node.node}:${st.storage}:${vol.volid}`,
              host_id: host.id,
              severity: "warning",
              detail: { scope, source: "proxmox", driver: "proxmox", pve_node: node.node, storage: st.storage, volid: vol.volid, path: vol.volid, files: [vol.volid], format: vol.format ?? "raw", size_bytes: vol.size ?? 0, modified: vol.ctime ? new Date(vol.ctime * 1000).toISOString() : null },
            });
          }
          state.scopes.add(scope);
        } catch (err) {
          state.errors.push(`${host.name}: PVE storage ${st.storage}: ${sanitizeParityError(err)}`);
        }
      }
    }
  }
  if (opts.kinds.has("cert_expiry")) {
    const nodes = await client.listNodes();
    const scope = `cert:proxmox:${host.id}`;
    for (const node of nodes) {
      if (node.status !== "online") continue;
      try {
        const certs = await client.request<Array<{ filename?: string; subject?: string; notafter?: number; fingerprint?: string }>>("GET", `/nodes/${encodeURIComponent(node.node)}/certificates/info`);
        for (const c of certs) {
          if (!c.notafter) continue;
          const days = (c.notafter * 1000 - now) / DAY_MS;
          const severity = certSeverity(days, opts.cert_warn_days);
          if (!severity) continue;
          state.candidates.push({
            kind: "cert_expiry",
            object_ref: `pve-cert:${host.id}:${node.node}:${c.filename ?? "pve-ssl.pem"}`,
            host_id: host.id,
            severity,
            detail: { scope, source: "proxmox_node_tls", pve_node: node.node, filename: c.filename ?? "pve-ssl.pem", subject: c.subject ?? node.node, thumbprint: c.fingerprint ?? null, not_after: new Date(c.notafter * 1000).toISOString(), days_left: round1(days), warn_days: opts.cert_warn_days },
          });
        }
      } catch (err) {
        state.errors.push(`${host.name}: PVE node cert ${node.node}: ${sanitizeParityError(err)}`);
      }
    }
    state.scopes.add(scope);
  }
}

/** OpenCA-issued certificates: the newest non-revoked certificate per (common name, type), so a renewal supersedes. */
function collectOpenCa(ctx: ParityServerContext, opts: NormalizedOptions, state: ScanState) {
  const rows = ctx.db
    .prepare("SELECT id, common_name, cert_type, serial_hex, fingerprint_sha256, sans, not_after FROM certificates WHERE revoked = 0")
    .all() as Array<{ id: string; common_name: string; cert_type: string; serial_hex: string; fingerprint_sha256: string; sans: string; not_after: string }>;
  const newest = new Map<string, (typeof rows)[number]>();
  for (const r of rows) {
    const key = `${r.common_name}\u0000${r.cert_type}`;
    const cur = newest.get(key);
    if (!cur || Date.parse(r.not_after) > Date.parse(cur.not_after)) newest.set(key, r);
  }
  const now = nowMs();
  const scope = "cert:openca";
  for (const r of newest.values()) {
    const days = (Date.parse(r.not_after) - now) / DAY_MS;
    const severity = Number.isFinite(days) ? certSeverity(days, opts.cert_warn_days) : null;
    if (!severity) continue;
    let sans: string[] = [];
    try {
      sans = JSON.parse(r.sans) as string[];
    } catch {
      sans = [];
    }
    state.candidates.push({
      kind: "cert_expiry",
      object_ref: `openca:${r.id}`,
      host_id: null,
      severity,
      detail: { scope, source: "openca", certificate_id: r.id, common_name: r.common_name, cert_type: r.cert_type, sans, serial_hex: r.serial_hex, fingerprint_sha256: r.fingerprint_sha256, not_after: r.not_after, days_left: round1(days), warn_days: opts.cert_warn_days },
    });
  }
  state.scopes.add(scope);
}

interface LastScan {
  scanned_at: string;
  actor: string;
  findings: number;
  resolved: number;
  errors: string[];
  skipped: string[];
}
const lastScans = new WeakMap<DatabaseSync, LastScan>();
const scanLocks = new WeakMap<DatabaseSync, Promise<unknown>>();

/** Run a scan (serialized per database) and persist its findings. */
export async function runHygieneScan(ctx: ParityServerContext, rawOptions: Record<string, unknown>, actor: string): Promise<HygieneScanResult> {
  const opts = normalizeScanOptions(rawOptions);
  const prev = scanLocks.get(ctx.db) ?? Promise.resolve();
  const run = prev.catch(() => undefined).then(() => scanOnce(ctx, opts, actor));
  scanLocks.set(ctx.db, run);
  return run;
}

async function scanOnce(ctx: ParityServerContext, opts: NormalizedOptions, actor: string): Promise<HygieneScanResult> {
  const state: ScanState = { candidates: [], scopes: new Set(), errors: [], skipped: [] };
  for (const host of hostsInScope(ctx, opts.host_id)) {
    try {
      if (host.driver === "esxi-bridge") await collectEsxi(ctx, host, opts, state);
      else if (host.driver === "hostd") await collectHostd(ctx, host, opts, state);
      else if (host.driver === "proxmox") await collectProxmox(ctx, host, opts, state);
      else {
        if (opts.kinds.has("snapshot_sprawl")) collectDbSnapshots(ctx, host, opts, state, null);
        if (opts.kinds.has("orphan_disk")) state.skipped.push(`${host.name}: orphan-disk scan is not available for driver ${host.driver}`);
      }
    } catch (err) {
      state.errors.push(`${host.name}: ${sanitizeParityError(err)}`);
    }
  }
  if (opts.kinds.has("cert_expiry") && !opts.host_id) collectOpenCa(ctx, opts, state);
  const scannedAt = new Date(nowMs()).toISOString();
  const { ids, resolved } = persist(ctx.db, state.candidates, state.scopes, scannedAt);
  const findings = ids.map((id) => getFindingRow(ctx.db, id)).filter((r): r is HygieneFindingRow => Boolean(r)).map(toView);
  const scanSummary: LastScan = { scanned_at: scannedAt, actor, findings: findings.length, resolved, errors: state.errors, skipped: state.skipped };
  lastScans.set(ctx.db, scanSummary);
  try {
    ctx.db
      .prepare("INSERT INTO hygiene_scans (id, actor, host_id, scanned_at, findings_count, resolved_count, errors_json, skipped_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(`hscan-${crypto.randomBytes(6).toString("hex")}`, actor, opts.host_id ?? null, scannedAt, findings.length, resolved, JSON.stringify(state.errors), JSON.stringify(state.skipped));
  } catch { /* pre-M0003 fallback */ }
  ctx.sso.recordAudit(actor, "hygiene.scan", opts.host_id ?? "fleet", state.errors.length ? "error" : "success", { kinds: [...opts.kinds], findings: findings.length, resolved, errors: state.errors.length });
  return { scanned_at: scannedAt, findings, resolved, errors: state.errors, skipped: state.skipped };
}

export interface FindingsFilter {
  kind?: string;
  severity?: string;
  host_id?: string;
  include_resolved?: boolean;
  limit?: number;
}

export function listHygieneFindings(ctx: ParityServerContext, filter: FindingsFilter) {
  const where: string[] = [];
  const params: string[] = [];
  if (!filter.include_resolved) where.push("resolved_at IS NULL");
  if (filter.kind) {
    where.push("kind = ?");
    params.push(filter.kind);
  }
  if (filter.severity) {
    where.push("severity = ?");
    params.push(filter.severity);
  }
  if (filter.host_id) {
    where.push("host_id = ?");
    params.push(filter.host_id);
  }
  const sql = `FROM hygiene_findings ${where.length ? `WHERE ${where.join(" AND ")}` : ""}`;
  const limit = Math.max(1, Math.min(500, filter.limit ?? 200));
  const rows = ctx.db
    .prepare(`SELECT * ${sql} ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, kind, detected_at LIMIT ${limit}`)
    .all(...params)
    .map(asFindingRow);
  const total = (ctx.db.prepare(`SELECT COUNT(*) AS n ${sql}`).get(...params) as { n: number }).n;
  const counts: Record<string, number> = { snapshot_sprawl: 0, orphan_disk: 0, cert_expiry: 0, critical: 0, warning: 0, info: 0 };
  for (const r of ctx.db.prepare(`SELECT kind, severity, COUNT(*) AS n ${sql} GROUP BY kind, severity`).all(...params) as Array<{ kind: string; severity: string; n: number }>) {
    counts[r.kind] = (counts[r.kind] ?? 0) + r.n;
    counts[r.severity] = (counts[r.severity] ?? 0) + r.n;
  }
  let lastScan = lastScans.get(ctx.db) ?? null;
  if (!lastScan) {
    try {
      const row = ctx.db.prepare("SELECT actor, scanned_at, findings_count, resolved_count, errors_json, skipped_json FROM hygiene_scans ORDER BY scanned_at DESC LIMIT 1").get() as Record<string, unknown> | undefined;
      if (row) {
        lastScan = {
          scanned_at: String(row.scanned_at),
          actor: String(row.actor),
          findings: Number(row.findings_count),
          resolved: Number(row.resolved_count),
          errors: JSON.parse(String(row.errors_json ?? "[]")) as string[],
          skipped: JSON.parse(String(row.skipped_json ?? "[]")) as string[],
        };
      }
    } catch { /* pre-M0003 fallback */ }
  }
  return { items: rows.map(toView), total, counts, last_scan: lastScan, defaults: HYGIENE_DEFAULTS };
}

function tokenHash(raw: string): string {
  return crypto.createHash("sha256").update(raw).digest("hex");
}

function sweepTokens(db: DatabaseSync) {
  try {
    db.prepare("DELETE FROM hygiene_confirm_tokens WHERE expires_at <= ? OR used = 1").run(new Date().toISOString());
  } catch { /* pre-M0003 fallback */ }
}

interface RemediationPlan {
  errors: string[];
  warnings: string[];
  plan: Record<string, unknown>;
  finding?: HygieneFindingRow;
  detail: Record<string, unknown>;
  host?: HypervisorHost;
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function buildPlan(ctx: ParityServerContext, findingId: string): RemediationPlan {
  const errors: string[] = [];
  const warnings: string[] = [];
  const finding = getFindingRow(ctx.db, findingId);
  if (!finding) return { errors: [`Finding ${findingId} not found`], warnings, plan: {}, detail: {} };
  const detail = parseDetail(finding.detail_json);
  const remediation = remediationFor(finding.kind, detail);
  const plan: Record<string, unknown> = { finding_id: finding.id, kind: finding.kind, object_ref: finding.object_ref, severity: finding.severity, action: remediation.action, destructive: remediation.destructive };
  if (finding.resolved_at) errors.push(`Finding ${finding.id} is already resolved`);
  let host: HypervisorHost | undefined;
  if (finding.host_id) {
    try {
      host = ctx.getHost(finding.host_id);
      plan.host = { id: host.id, name: host.name, driver: host.driver };
    } catch {
      errors.push(`Host ${finding.host_id} no longer exists`);
    }
  }
  switch (remediation.action) {
    case "manual":
      errors.push(`No automatic remediation: ${remediation.reason ?? "handle this finding manually"}`);
      break;
    case "delete_snapshot": {
      const vmId = str(detail.vm_id);
      plan.snapshot = { name: detail.snapshot_name, created_at: detail.created_at, age_hours: detail.age_hours, delta_bytes: detail.delta_bytes ?? null };
      plan.vm = { id: vmId || null, ref: detail.vm_ref ?? null, name: detail.vm_name };
      if (vmId) {
        const guard = protectedSnapshotGuardReason(ctx, vmId);
        if (guard) errors.push(guard);
      }
      if (detail.source === "inventory") {
        if (!ctx.db.prepare("SELECT 1 FROM snapshots WHERE id = ? AND vm_id = ?").get(str(detail.snapshot_id), vmId)) errors.push("The snapshot no longer exists; rescan");
      } else if (detail.source === "proxmox") {
        if (!isLiveDriversEnabled()) errors.push("Live Proxmox access is disabled (OPENSPHERE_ENABLE_LIVE_DRIVERS)");
      } else if (host && !vcenterLive(ctx, host)) {
        errors.push("Live vCenter access is disabled (OPENSPHERE_ENABLE_LIVE_DRIVERS)");
      }
      const stun = estimateCommitStun(typeof detail.delta_bytes === "number" ? detail.delta_bytes : null);
      plan.commit_estimate = stun;
      if (stun.stun_risk === "high") warnings.push(`High snapshot commit stun risk (~${stun.estimated_commit_sec}s): schedule during a maintenance window.`);
      warnings.push("Deleting a snapshot merges its changes into the parent disk; the point in time is gone for good.");
      break;
    }
    case "reap_orphan_disk": {
      const files = Array.isArray(detail.files) ? detail.files.map(String) : [];
      plan.files = files;
      plan.size_bytes = detail.size_bytes ?? null;
      plan.datastore = detail.datastore ?? detail.storage ?? null;
      if (!host) break;
      if (detail.source === "vcenter") {
        if (!vcenterLive(ctx, host)) errors.push("Live vCenter access is disabled (OPENSPHERE_ENABLE_LIVE_DRIVERS)");
        for (const f of files) {
          const m = /^\[[^\]]+\]\s*(.+)$/.exec(f);
          const guard = m ? checkDatastoreDeleteVmGuard(ctx, host.id, m[1]!) : null;
          if (guard) errors.push(guard);
        }
      } else if (detail.source === "hostd") {
        if (!hostdFetchFn()) errors.push("hostd is not contacted while live drivers are off (OPENSPHERE_ENABLE_LIVE_DRIVERS)");
      } else if (detail.source === "proxmox") {
        if (!isLiveDriversEnabled()) errors.push("Live Proxmox access is disabled (OPENSPHERE_ENABLE_LIVE_DRIVERS)");
      } else {
        errors.push("Unknown orphan-disk source; rescan");
      }
      warnings.push(`Permanently deletes ${files.length} file(s) (${Number(detail.size_bytes ?? 0)} bytes). The files are re-checked against every VM right before deletion.`);
      warnings.push("Disks of VMs registered outside this vCenter/host (other vCenters, standalone ESXi) cannot be seen; confirm the files are not theirs.");
      break;
    }
    case "renew_certificate": {
      if (detail.source === "esxi") {
        if (host && host.driver !== "esxi-bridge") errors.push("ESXi certificate renewal requires an esxi-bridge host");
        if (host && !vcenterLive(ctx, host)) errors.push("Live vCenter access is disabled (OPENSPHERE_ENABLE_LIVE_DRIVERS)");
        plan.method = "ESXi generates a CSR, OpenCA signs it, the signed certificate and the OpenCA chain are installed on the host";
        plan.esxi_host = { ref: detail.esxi_host_ref, name: detail.esxi_host_name };
        warnings.push("Installing a host certificate restarts ESXi management agents (hostd/vpxa) on that host; vCenter briefly loses the connection.");
      } else {
        const cert = ctx.db.prepare("SELECT id, revoked FROM certificates WHERE id = ?").get(str(detail.certificate_id)) as { id: string; revoked: number } | undefined;
        if (!cert) errors.push("The certificate no longer exists; rescan");
        else if (cert.revoked) errors.push("The certificate is revoked");
        plan.method = "OpenCA issues a new certificate with the same common name, type and SANs (valid 365 days); the old one stays valid until it expires";
        plan.certificate = { id: detail.certificate_id, common_name: detail.common_name, cert_type: detail.cert_type, not_after: detail.not_after };
        warnings.push("Services that use this certificate must be pointed at the reissued one.");
      }
      break;
    }
  }
  return { errors, warnings, plan, finding, detail, ...(host ? { host } : {}) };
}

export function planHygieneRemediation(ctx: ParityServerContext, findingId: string, principal: AuthPrincipal): DryRunEnvelope {
  sweepTokens(ctx.db);
  const p = buildPlan(ctx, findingId);
  const valid = p.errors.length === 0;
  const plan = { ...p.plan };
  if (valid) {
    const token = crypto.randomBytes(24).toString("base64url");
    const expiresIso = new Date(Date.now() + TOKEN_TTL_MS).toISOString();
    ctx.db
      .prepare("INSERT INTO hygiene_confirm_tokens (token_hash, finding_id, actor, plan_json, expires_at, used, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
      .run(tokenHash(token), findingId, principal.sub, JSON.stringify(plan), expiresIso, new Date().toISOString());
    plan.confirm_token = token;
    plan.confirm_expires_at = expiresIso;
    plan.next = "Call again with this confirm_token (and without dry_run) to execute.";
  }
  return { valid, errors: p.errors, warnings: p.warnings, plan };
}

function vmSpecFromRef(ref: string, name: string): HypervisorVmSpec {
  return { id: ref, external_id: ref, name, guest_os: "", vcpus: 1, memory_mb: 1, disk_gb: 1 };
}

async function reapVcenter(ctx: ParityServerContext, host: HypervisorHost, detail: Record<string, unknown>) {
  const transport = ctx.vcenterFor(host);
  const datastore = str(detail.datastore);
  const folder = str(detail.folder);
  const rootPath = str(detail.path);
  // Re-verify right before deleting: current VM layouts and the folder's current files.
  const refs = vcenterReferences(await fetchVcenterVmLayouts(transport, host));
  if (refs.excludeFolders.has(folder.toLowerCase())) throw new Error("A VM whose disk layout cannot be read owns this folder; refusing to delete");
  const listing = await browseDatastoreFolder(transport, host, datastore, folder);
  const entries: DiskFileEntry[] = listing.entries.filter((e) => !e.is_folder).map((e) => ({ path: e.path, folder: e.folder || folder, name: e.name, size_bytes: e.size_bytes, modified: e.modified }));
  const unit = groupDiskUnits(entries).find((u) => normDsPath(u.root_path) === normDsPath(rootPath));
  if (!unit) throw new Error("The disk files are gone; rescan");
  if (unit.files.some((f) => refs.isReferenced(f.path)) || refs.isReferenced(unit.root_path)) throw new Error("A VM now references this disk; refusing to delete");
  if (unit.size_bytes !== Number(detail.size_bytes)) throw new Error("The disk changed since it was scanned; rescan before reaping");
  // extents, change tracking and snapshot deltas first, the base descriptor last
  const ordered = [...unit.files].sort((a, b) => Number(normDsPath(a.path) === normDsPath(unit.root_path)) - Number(normDsPath(b.path) === normDsPath(unit.root_path)));
  const deleted: string[] = [];
  for (const f of ordered) {
    const m = /^\[[^\]]+\]\s*(.+)$/.exec(f.path);
    if (!m) throw new Error(`Unexpected datastore path ${f.path}`);
    const guard = checkDatastoreDeleteVmGuard(ctx, host.id, m[1]!);
    if (guard) throw new Error(guard);
    const res = await deleteDatastoreFile(transport, host, datastore, m[1]!);
    if (!res.ok) throw new Error(`${f.path}: ${res.detail}`);
    deleted.push(f.path);
  }
  return { deleted, freed_bytes: unit.size_bytes };
}

async function reapHostd(ctx: ParityServerContext, host: HypervisorHost, detail: Record<string, unknown>) {
  const fetchFn = hostdFetchFn();
  if (!fetchFn) throw new Error("hostd is not contacted while live drivers are off");
  if (detail.shared_datastore !== false) {
    const others = await otherHostdReferences(ctx, fetchFn, host.id);
    if (others.failed.length) throw new Error(`Cannot verify the shared datastore against every hostd host (${others.failed.join("; ")})`);
    const files = Array.isArray(detail.files) ? detail.files.map(String) : [];
    const rel = Array.isArray(detail.rel_files) ? detail.rel_files.map(String) : [];
    if (usedByOtherHostd(str(detail.datastore), files, rel, others)) throw new Error("Another hostd host's VM uses this disk; refusing to delete");
  }
  return hostdReap(fetchFn, host, { datastore: str(detail.datastore), path: str(detail.path), size_bytes: Number(detail.size_bytes), modified: str(detail.modified) });
}

async function reapProxmox(ctx: ParityServerContext, host: HypervisorHost, detail: Record<string, unknown>) {
  const ep = ctx.db.prepare("SELECT api_url, token_id, secret_ref, tls_fingerprint FROM proxmox_endpoints WHERE host_id = ? LIMIT 1").get(host.id) as
    | { api_url: string; token_id: string; secret_ref: string; tls_fingerprint: string | null }
    | undefined;
  if (!ep) throw new Error("Proxmox endpoint not found for host");
  const client = new ProxmoxClient({ api_url: ep.api_url, token_id: ep.token_id, token_secret: resolveSecretRef(ep.secret_ref), tls_fingerprint: ep.tls_fingerprint ?? null });
  const node = str(detail.pve_node);
  const storage = str(detail.storage);
  const volid = str(detail.volid || detail.path);
  await client.request("DELETE", `/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/content/${encodeURIComponent(volid)}`);
  return { deleted: [volid], freed_bytes: Number(detail.size_bytes ?? 0) };
}

export async function executeHygieneRemediation(ctx: ParityServerContext, findingId: string, confirmToken: string | undefined, principal: AuthPrincipal) {
  sweepTokens(ctx.db);
  const hash = confirmToken ? tokenHash(confirmToken) : "";
  const pending = hash
    ? (ctx.db.prepare("SELECT finding_id, actor, expires_at, used FROM hygiene_confirm_tokens WHERE token_hash = ?").get(hash) as { finding_id: string; actor: string; expires_at: string; used: number } | undefined)
    : undefined;
  if (!pending || pending.used === 1 || pending.finding_id !== findingId || pending.actor !== principal.sub || Date.parse(pending.expires_at) <= Date.now()) {
    throw new Error("A valid confirm_token is required: run this remediation with dry_run=true first and pass back plan.confirm_token");
  }
  ctx.db.prepare("UPDATE hygiene_confirm_tokens SET used = 1 WHERE token_hash = ?").run(hash);
  const p = buildPlan(ctx, findingId);
  if (p.errors.length || !p.finding) throw new Error(p.errors.join("; ") || "Invalid remediation");
  const finding = p.finding;
  const detail = p.detail;
  const action = remediationFor(finding.kind, detail).action;
  const actor = principal.username;
  try {
    let result: unknown;
    if (action === "delete_snapshot") {
      const vmId = str(detail.vm_id);
      const dbSnap = detail.source === "inventory"
        ? str(detail.snapshot_id)
        : vmId
          ? ((ctx.db.prepare("SELECT id FROM snapshots WHERE vm_id = ? AND external_id = ?").get(vmId, str(detail.snapshot_ref)) as { id: string } | undefined)?.id ?? "")
          : "";
      if (dbSnap) {
        result = await deleteVmSnapshotTreeItem(ctx, vmId, dbSnap, { remove_children: false }, actor);
      } else if (detail.source === "proxmox") {
        const ep = ctx.db.prepare("SELECT api_url, token_id, secret_ref, tls_fingerprint FROM proxmox_endpoints WHERE host_id = ? LIMIT 1").get(p.host!.id) as
          | { api_url: string; token_id: string; secret_ref: string; tls_fingerprint: string | null }
          | undefined;
        if (!ep) throw new Error("Proxmox endpoint not found for host");
        const client = new ProxmoxClient({ api_url: ep.api_url, token_id: ep.token_id, token_secret: resolveSecretRef(ep.secret_ref), tls_fingerprint: ep.tls_fingerprint ?? null });
        const upid = await client.snapshot(str(detail.pve_node), str(detail.pve_type) as "qemu" | "lxc", Number(detail.vmid), "delete", str(detail.snapshot_name));
        result = { deleted: detail.snapshot_name, upid };
      } else {
        const host = p.host!;
        const res = await deleteVmSnapshotWithOptions(ctx.vcenterFor(host), host, vmSpecFromRef(str(detail.vm_ref), str(detail.vm_name)), str(detail.snapshot_ref), { remove_children: false });
        if (!res.ok) throw new Error(res.detail);
        result = { deleted: detail.snapshot_ref, driver_execution: res };
      }
    } else if (action === "reap_orphan_disk") {
      result = detail.source === "vcenter" ? await reapVcenter(ctx, p.host!, detail) : detail.source === "proxmox" ? await reapProxmox(ctx, p.host!, detail) : await reapHostd(ctx, p.host!, detail);
    } else if (action === "renew_certificate") {
      if (detail.source === "esxi") {
        const res = await replaceEsxiCertificateWithPolicy(ctx, p.host!.id, { mode: "openca", esxi_host_ref: str(detail.esxi_host_ref) }, actor);
        if (!res.ok) throw new Error(res.detail);
        result = { installed: true, esxi_host: detail.esxi_host_name, driver_execution: { live_executed: res.live_executed, detail: res.detail } };
      } else {
        const sans = Array.isArray(detail.sans) ? detail.sans.map(String) : [str(detail.common_name)];
        const cert = new PkiService(ctx.db).issue(str(detail.common_name), detail.cert_type as "service_tls" | "host_mtls", sans, 365);
        result = { certificate_id: cert.id, common_name: cert.common_name, not_after: cert.not_after, fingerprint_sha256: cert.fingerprint_sha256 };
      }
    } else {
      throw new Error("No automatic remediation for this finding");
    }
    const nowIso = new Date(nowMs()).toISOString();
    const nextDetail = { ...detail, remediated_at: nowIso, remediated_by: actor, remediation: action };
    ctx.db.prepare("UPDATE hygiene_findings SET resolved_at = ?, detail_json = ? WHERE id = ?").run(nowIso, JSON.stringify(nextDetail), finding.id);
    ctx.sso.recordAudit(actor, "hygiene.remediate", finding.object_ref, "success", { finding_id: finding.id, kind: finding.kind, action, host_id: finding.host_id });
    return { status: "remediated", finding_id: finding.id, action, result };
  } catch (err) {
    ctx.sso.recordAudit(actor, "hygiene.remediate", finding.object_ref, "error", { finding_id: finding.id, kind: finding.kind, action, error: sanitizeParityError(err) });
    throw err;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Periodic scan
// ---------------------------------------------------------------------------------------------------------------

/** Run `scan` every `intervalMs` (unref'd timer, overlapping runs skipped). Returns a stop function. */
export function startHygieneScheduler(scan: () => Promise<unknown>, intervalMs: number): () => void {
  let running = false;
  const timer = setInterval(() => {
    if (running) return;
    running = true;
    scan()
      .catch((err) => console.error(`[hygiene] scheduled scan failed: ${err instanceof Error ? err.message : String(err)}`))
      .finally(() => {
        running = false;
      });
  }, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}

/** The scheduled fleet-wide scan (default thresholds). */
export function runScheduledHygieneScan(ctx: ParityServerContext): Promise<HygieneScanResult> {
  return runHygieneScan(ctx, {}, "system:hygiene-scheduler");
}

// ---------------------------------------------------------------------------------------------------------------
// MCP tools
// ---------------------------------------------------------------------------------------------------------------

const kindsProp = { type: "array", minItems: 1, maxItems: 3, uniqueItems: true, items: { type: "string", enum: [...HYGIENE_KINDS] }, description: "Scanners to run (default: all)." };
const hostIdProp = { ...SAFE_ID_PROP, description: "Limit to one host (OpenSphere host ID). OpenCA certificates are only scanned fleet-wide." };

const tools: McpToolDef[] = [
  {
    name: "opensphere_hygiene_scan",
    title: "Run day-2 hygiene scan",
    description: "Scan for snapshots older than 72h (with delta size), orphaned .vmdk/.qcow2/raw disks no VM references, and ESXi/vCenter/OpenCA certificates expiring within 30 days. Persists findings (a rescan updates them and resolves the ones that are gone). Changes nothing on the hosts.",
    minRole: "Operator",
    mutating: true,
    destructive: false,
    idempotent: true,
    openWorld: true,
    tags: ["hygiene", "snapshots", "storage", "certificates"],
    inputSchema: {
      type: "object",
      properties: {
        kinds: kindsProp,
        host_id: hostIdProp,
        snapshot_max_age_hours: { type: "integer", minimum: 1, maximum: 8760, description: "Report snapshots older than this many hours (default 72)." },
        cert_warn_days: { type: "integer", minimum: 1, maximum: 365, description: "Report certificates expiring within this many days (default 30)." },
        orphan_min_age_minutes: { type: "integer", minimum: 0, maximum: 10080, description: "Ignore disk files modified more recently than this (default 60)." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_hygiene_findings",
    title: "List hygiene findings",
    description: "List day-2 hygiene findings (snapshot sprawl, orphan disks, expiring certificates) with severity, detail and the offered remediation. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["hygiene", "read"],
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: [...HYGIENE_KINDS] },
        severity: { type: "string", enum: ["info", "warning", "critical"] },
        host_id: { ...SAFE_ID_PROP },
        include_resolved: { type: "boolean", description: "Include resolved findings (default false)." },
        limit: { type: "integer", minimum: 1, maximum: 500 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_hygiene_remediate",
    title: "Remediate hygiene finding",
    description: "Fix one finding: delete the forgotten snapshot, reap the orphan disk (every file of it), or renew the certificate through OpenCA. Call with dry_run=true first; the plan returns a single-use confirm_token (10 minutes) that the real call must pass back. The target is re-verified right before acting, and the action is audited.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["hygiene", "remediation"],
    inputSchema: {
      type: "object",
      required: ["finding_id"],
      properties: {
        finding_id: { ...SAFE_ID_PROP, description: "Finding ID from opensphere_hygiene_findings." },
        confirm_token: { type: "string", minLength: 16, maxLength: 128, pattern: "^[A-Za-z0-9_-]+$", description: "plan.confirm_token from the dry_run call." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function planScan(ctx: ParityServerContext, args: Record<string, unknown>): DryRunEnvelope {
  try {
    const opts = normalizeScanOptions(args);
    const hosts = hostsInScope(ctx, opts.host_id).map((h) => {
      const sources: string[] = [];
      const live = h.driver === "esxi-bridge" ? vcenterLive(ctx, h) : h.driver === "hostd" ? Boolean(hostdFetchFn()) : false;
      if (opts.kinds.has("snapshot_sprawl")) sources.push(h.driver === "esxi-bridge" && live ? "vCenter snapshot trees + layoutEx" : "inventory snapshots");
      if (opts.kinds.has("orphan_disk") && live && (h.driver === "esxi-bridge" || h.driver === "hostd")) sources.push(h.driver === "hostd" ? "hostd orphan-disk scan" : "vCenter datastore browse");
      if (opts.kinds.has("cert_expiry") && h.driver === "esxi-bridge" && live) sources.push("ESXi + vCenter certificates");
      return { id: h.id, name: h.name, driver: h.driver, live, sources };
    });
    return {
      valid: true,
      errors: [],
      warnings: [],
      plan: {
        kinds: [...opts.kinds],
        thresholds: { snapshot_max_age_hours: opts.snapshot_max_age_hours, cert_warn_days: opts.cert_warn_days, orphan_min_age_minutes: opts.orphan_min_age_minutes },
        hosts,
        openca: opts.kinds.has("cert_expiry") && !opts.host_id,
        writes: "hygiene_findings only; nothing on the hosts changes",
      },
    };
  } catch (err) {
    return { valid: false, errors: [sanitizeParityError(err)], warnings: [], plan: {} };
  }
}

function findingsFilterFrom(args: Record<string, unknown>): FindingsFilter {
  return {
    ...(typeof args.kind === "string" ? { kind: args.kind } : {}),
    ...(typeof args.severity === "string" ? { severity: args.severity } : {}),
    ...(typeof args.host_id === "string" ? { host_id: args.host_id } : {}),
    include_resolved: args.include_resolved === true,
    ...(typeof args.limit === "number" ? { limit: args.limit } : {}),
  };
}

export const hygieneMcpModule: ParityMcpModule = {
  tools,
  planDryRun(toolName, args, ctx, principal) {
    if (toolName === "opensphere_hygiene_scan") return planScan(ctx, args);
    if (toolName === "opensphere_hygiene_remediate") return planHygieneRemediation(ctx, str(args.finding_id), principal);
    return undefined;
  },
  execute(toolName, args, ctx, principal) {
    switch (toolName) {
      case "opensphere_hygiene_scan": {
        const { dry_run: _d, ...rest } = args;
        return runHygieneScan(ctx, rest, principal.username);
      }
      case "opensphere_hygiene_findings":
        return listHygieneFindings(ctx, findingsFilterFrom(args));
      case "opensphere_hygiene_remediate":
        return executeHygieneRemediation(ctx, str(args.finding_id), typeof args.confirm_token === "string" ? args.confirm_token : undefined, principal);
      default:
        return undefined;
    }
  },
};

// ---------------------------------------------------------------------------------------------------------------
// REST: /api/v1/hygiene/*
// ---------------------------------------------------------------------------------------------------------------

const FINDING_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** REST routes under /api/v1/hygiene/*. Returns true when it handled (and answered) the request. */
export const hygieneRestHandler: ParityRestHandler = async (ctx, http) => {
  if (!http.pathname.startsWith("/api/v1/hygiene/")) return false;
  if (http.pathname === "/api/v1/hygiene/findings" && http.method === "GET") {
    const principal = http.requireAuth("ReadOnly");
    if (!principal) return true;
    const q = http.url.searchParams;
    const kind = q.get("kind") ?? undefined;
    const severity = q.get("severity") ?? undefined;
    if (kind && !HYGIENE_KINDS.includes(kind as HygieneKind)) {
      http.sendProblem(400, "Invalid request", "unknown kind");
      return true;
    }
    if (severity && !["info", "warning", "critical"].includes(severity)) {
      http.sendProblem(400, "Invalid request", "unknown severity");
      return true;
    }
    const limitRaw = q.get("limit");
    const limit = limitRaw ? Number(limitRaw) : undefined;
    if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 500)) {
      http.sendProblem(400, "Invalid request", "limit must be an integer from 1 to 500");
      return true;
    }
    http.sendJson(200, listHygieneFindings(ctx, { kind, severity, host_id: q.get("host_id") ?? undefined, include_resolved: q.get("include_resolved") === "1" || q.get("include_resolved") === "true", ...(limit !== undefined ? { limit } : {}) }));
    return true;
  }
  if (http.pathname === "/api/v1/hygiene/scan" && http.method === "POST") {
    const principal = http.requireAuth("Operator");
    if (!principal) return true;
    const body = await http.readJsonBody();
    if (body.dry_run === true) {
      const env = planScan(ctx, body);
      http.sendJson(env.valid ? 200 : 400, { dry_run: true, ...env });
      return true;
    }
    try {
      const { dry_run: _d, ...rest } = body;
      http.replyIdem(200, await runHygieneScan(ctx, rest, principal.username));
    } catch (err) {
      http.sendProblem(400, "Invalid request", sanitizeParityError(err));
    }
    return true;
  }
  const m = /^\/api\/v1\/hygiene\/findings\/([^/]+)\/remediate$/.exec(http.pathname);
  if (m && http.method === "POST") {
    const principal = http.requireAuth("Administrator");
    if (!principal) return true;
    const id = decodeURIComponent(m[1]!);
    if (!FINDING_ID_RE.test(id)) {
      http.sendProblem(400, "Invalid request", "invalid finding id");
      return true;
    }
    const body = await http.readJsonBody();
    if (body.dry_run === true) {
      const env = planHygieneRemediation(ctx, id, principal);
      http.sendJson(env.valid ? 200 : 409, { dry_run: true, ...env });
      return true;
    }
    try {
      http.replyIdem(200, await executeHygieneRemediation(ctx, id, typeof body.confirm_token === "string" ? body.confirm_token : undefined, principal));
    } catch (err) {
      http.sendProblem(409, "Remediation refused", sanitizeParityError(err));
    }
    return true;
  }
  return false;
};
