/**
 * Control-plane side of the hostd hygiene routes (apps/hostd/src/hygiene.ts). Plain HTTP with the hostd bearer token,
 * like OpenSphereHostdAdapter. The caller decides whether hostd may be contacted (live drivers or an injected fetch).
 */
import type { HypervisorHost } from "../drivers/index.js";
import type { HostdOrphanDisk } from "../../../hostd/src/hygiene.js";

export type HostdFetch = (input: string, init?: RequestInit) => Promise<Response>;

export interface HostdSnapshotInfo {
  vm_id: string;
  vm_name: string;
  disk_path: string;
  snapshot: string;
  snapshot_id: string;
  created_at: string;
  vm_state_bytes: number;
  disk_file_bytes: number;
}

export interface HostdReferenced {
  host_id: string;
  files: string[];
  by_datastore: Record<string, string[]>;
}

const SAFE_ADDR_RE = /^(https?:\/\/)?[A-Za-z0-9.\-:[\]]+(:\d+)?\/?$/;

export function hostdBaseUrl(host: Pick<HypervisorHost, "address">): string {
  const addr = host.address.trim().replace(/\/+$/, "");
  if (!SAFE_ADDR_RE.test(addr)) throw new Error("Invalid hostd address");
  if (addr.startsWith("http://") || addr.startsWith("https://")) return addr;
  return addr.includes(":") ? `http://${addr}` : `http://${addr}:8445`;
}

async function call<T>(fetchFn: HostdFetch, host: HypervisorHost, method: string, route: string, body?: unknown): Promise<T> {
  const token = process.env.OPENSPHERE_HOSTD_TOKEN || "";
  const res = await fetchFn(`${hostdBaseUrl(host)}${route}`, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = {};
  }
  if (!res.ok) throw Object.assign(new Error(String(json.error || `hostd HTTP ${res.status}`)), { status: res.status });
  return json as T;
}

export async function hostdOrphanDisks(fetchFn: HostdFetch, host: HypervisorHost, minAgeMinutes: number): Promise<HostdOrphanDisk[]> {
  const out = await call<{ items?: HostdOrphanDisk[] }>(fetchFn, host, "GET", `/host/v1/hygiene/orphan-disks?min_age_minutes=${minAgeMinutes}`);
  return Array.isArray(out.items) ? out.items : [];
}

export async function hostdSnapshots(fetchFn: HostdFetch, host: HypervisorHost): Promise<HostdSnapshotInfo[]> {
  const out = await call<{ items?: HostdSnapshotInfo[] }>(fetchFn, host, "GET", "/host/v1/hygiene/snapshots");
  return Array.isArray(out.items) ? out.items : [];
}

export async function hostdReferenced(fetchFn: HostdFetch, host: HypervisorHost): Promise<HostdReferenced> {
  const out = await call<Partial<HostdReferenced>>(fetchFn, host, "GET", "/host/v1/hygiene/referenced");
  return { host_id: String(out.host_id ?? host.id), files: Array.isArray(out.files) ? out.files : [], by_datastore: out.by_datastore ?? {} };
}

export async function hostdReap(
  fetchFn: HostdFetch,
  host: HypervisorHost,
  body: { datastore: string; path: string; size_bytes: number; modified: string; dry_run?: boolean },
): Promise<{ deleted?: string[]; would_delete?: string[]; freed_bytes?: number }> {
  return call(fetchFn, host, "POST", "/host/v1/hygiene/orphan-disks/reap", body);
}
