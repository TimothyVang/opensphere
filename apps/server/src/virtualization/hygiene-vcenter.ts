/**
 * vCenter collectors for the day-2 hygiene scanner: every VM's file layout (what is referenced, snapshot delta sizes),
 * a recursive datastore listing through the existing HostDatastoreBrowser code, ESXi host certificates and the
 * vCenter machine SSL certificate (VECS, when the REST endpoint is readable). Read-only.
 */
import { browseDatastoreFolder } from "../drivers/vcenter/storage-network.js";
import { getEsxiCertificateStatus } from "../drivers/vcenter/esxi-config-vlcm.js";
import { parseVmSnapshotTreeXml } from "../drivers/vcenter/snapshots.js";
import { xmlAllBlocks, xmlTag, xmlUnescape, type VcenterTransport } from "../drivers/vcenter/transport.js";
import type { HypervisorHost } from "../drivers/index.js";
import type { DiskFileEntry } from "../../../hostd/src/disk-units.js";

export interface VcLayoutFile {
  key: number;
  name: string;
  type: string;
  size: number;
}

export type VcSnapshotNode = ReturnType<typeof parseVmSnapshotTreeXml>["snapshots"][number];

export interface VcVmLayout {
  ref: string;
  name: string;
  template: boolean;
  /** False when vCenter returned no file layout (inaccessible or orphaned VM): its folder must be left alone. */
  layout_known: boolean;
  files: VcLayoutFile[];
  /** File keys of the current disk chains (the running point). */
  current_chain: Set<number>;
  snapshot_layouts: Map<string, { data_key: number | null; memory_key: number | null; chain: Set<number> }>;
  snapshots: VcSnapshotNode[];
}

const DEFAULT_MAX_BROWSE_CALLS = 1000;
const DEFAULT_MAX_BROWSE_DEPTH = 4;

function text(xml: string, tag: string): string {
  const raw = xmlTag(xml, tag);
  return raw === null ? "" : xmlUnescape(raw).trim();
}

function fileKeys(xml: string): Set<number> {
  const out = new Set<number>();
  for (const block of xmlAllBlocks(xml, "fileKey")) {
    const n = Number(text(block, "fileKey"));
    if (Number.isFinite(n)) out.add(n);
  }
  return out;
}

/** Normalized datastore path for comparisons ("[ds1] vm/vm.vmdk", case-insensitive, single spaces). */
export function normDsPath(p: string): string {
  return p.trim().replace(/\s+/g, " ").replace(/^\[([^\]]*)\]\s*/, "[$1] ").toLowerCase();
}

export function parseVmLayout(obj: { ref: string; text(name: string): string | null; props: Map<string, string> }): VcVmLayout {
  const filesXml = obj.props.get("layoutEx.file") ?? "";
  const files: VcLayoutFile[] = xmlAllBlocks(filesXml, "VirtualMachineFileLayoutExFileInfo").map((b) => ({
    key: Number(text(b, "key")),
    name: text(b, "name"),
    type: text(b, "type"),
    size: Number(text(b, "size")) || 0,
  })).filter((f) => f.name);
  const current = new Set<number>();
  for (const disk of xmlAllBlocks(obj.props.get("layoutEx.disk") ?? "", "VirtualMachineFileLayoutExDiskLayout")) {
    for (const k of fileKeys(disk)) current.add(k);
  }
  const snapshotLayouts = new Map<string, { data_key: number | null; memory_key: number | null; chain: Set<number> }>();
  for (const block of xmlAllBlocks(obj.props.get("layoutEx.snapshot") ?? "", "VirtualMachineFileLayoutExSnapshotLayout")) {
    const head = block.split(/<(?:[A-Za-z0-9_.-]+:)?disk[\s>]/)[0] ?? block;
    const key = text(head, "key");
    if (!key) continue;
    const dataKey = text(head, "dataKey");
    const memoryKey = text(head, "memoryKey");
    snapshotLayouts.set(key, {
      data_key: dataKey ? Number(dataKey) : null,
      memory_key: memoryKey ? Number(memoryKey) : null,
      chain: fileKeys(block.slice(head.length)),
    });
  }
  const snapshotXml = obj.props.get("snapshot") ?? "";
  const snapshots = snapshotXml ? parseVmSnapshotTreeXml(obj.ref, snapshotXml, false).snapshots : [];
  return {
    ref: obj.ref,
    name: obj.text("name")?.trim() || obj.ref,
    template: (obj.text("config.template") ?? "").trim().toLowerCase() === "true",
    layout_known: files.length > 0,
    files,
    current_chain: current,
    snapshot_layouts: snapshotLayouts,
    snapshots,
  };
}

/** Every VM (and template) vCenter manages, with its file layout and snapshot tree, in one property-collector call. */
export async function fetchVcenterVmLayouts(transport: VcenterTransport, host: HypervisorHost): Promise<VcVmLayout[]> {
  return transport.withSoap(host, async (soap) => {
    const view = await soap.createContainerView("VirtualMachine");
    try {
      const objs = await soap.retrieveProps("VirtualMachine", view.refs, ["name", "config.template", "layoutEx.file", "layoutEx.disk", "layoutEx.snapshot", "snapshot"]);
      return objs.map(parseVmLayout);
    } finally {
      await view.destroy();
    }
  });
}

/**
 * Bytes a snapshot holds: files written after it was taken (in its children's chains, or in the current chain when it
 * is the current snapshot, minus its own chain) plus its memory/state files. Null when vCenter gave no layout for it.
 */
export function snapshotDeltaBytes(vm: VcVmLayout, snapshotRef: string): number | null {
  const own = vm.snapshot_layouts.get(snapshotRef);
  if (!own) return null;
  const size = new Map(vm.files.map((f) => [f.key, f.size]));
  const node = vm.snapshots.find((s) => s.external_id === snapshotRef);
  const next = new Set<number>();
  for (const child of vm.snapshots.filter((s) => s.parent_external_id === snapshotRef)) {
    for (const k of vm.snapshot_layouts.get(child.external_id)?.chain ?? []) next.add(k);
  }
  if (node?.is_current) for (const k of vm.current_chain) next.add(k);
  let bytes = 0;
  for (const k of next) if (!own.chain.has(k)) bytes += size.get(k) ?? 0;
  for (const k of [own.data_key, own.memory_key]) if (k !== null) bytes += size.get(k) ?? 0;
  return bytes;
}

/** Referenced-path check across all VM layouts, plus the folders that must be skipped (VMs with unknown layout). */
export function vcenterReferences(layouts: readonly VcVmLayout[]): { isReferenced(path: string): boolean; excludeFolders: Set<string> } {
  const refs = new Set<string>();
  const excludeFolders = new Set<string>();
  for (const vm of layouts) {
    for (const f of vm.files) refs.add(normDsPath(f.name));
    if (!vm.layout_known) excludeFolders.add(vm.name.toLowerCase());
  }
  return { isReferenced: (p) => refs.has(normDsPath(p)), excludeFolders };
}

export interface DatastoreBrowseResult {
  entries: DiskFileEntry[];
  truncated: boolean;
  calls: number;
  skipped_folders: string[];
}

/** How many folder searches one datastore crawl keeps in flight: each is a vCenter task, and one at a time takes minutes. */
const BROWSE_CONCURRENCY = 6;

/** Runs at most `max` tasks at once; the rest wait their turn in arrival order. */
function limitConcurrency(max: number) {
  let inFlight = 0;
  const waiting: Array<() => void> = [];
  return async <T>(task: () => Promise<T>): Promise<T> => {
    if (inFlight < max) inFlight++;
    else {
      const slot = Promise.withResolvers<void>();
      waiting.push(slot.resolve);
      await slot.promise;
    }
    try {
      return await task();
    } finally {
      // a waiting task takes over this slot; otherwise the slot is freed
      const next = waiting.shift();
      if (next) next();
      else inFlight--;
    }
  };
}

/** Disk-related files on a datastore with explicit truncation reporting (no silent drop). Entries are sorted by path. */
export async function browseDatastoreTreeWithMeta(
  transport: VcenterTransport,
  host: HypervisorHost,
  datastore: string,
  opts?: { maxCalls?: number; maxDepth?: number },
): Promise<DatastoreBrowseResult> {
  const maxCalls = opts?.maxCalls ?? DEFAULT_MAX_BROWSE_CALLS;
  const maxDepth = opts?.maxDepth ?? DEFAULT_MAX_BROWSE_DEPTH;
  const out: DiskFileEntry[] = [];
  const skippedFolders: string[] = [];
  let calls = 0;
  let truncated = false;
  const limited = limitConcurrency(BROWSE_CONCURRENCY);
  let failed = false;
  let failure: unknown;
  const walk = async (folder: string, depth: number): Promise<void> => {
    // decided when the search gets its turn, so a search that waited sees a failure or a spent call budget
    const res = await limited(async () => {
      if (failed) return null;
      if (calls >= maxCalls) {
        truncated = true;
        skippedFolders.push(folder || "/");
        return null;
      }
      calls++;
      try {
        return await browseDatastoreFolder(transport, host, datastore, folder);
      } catch (err) {
        if (!failed) {
          failed = true;
          failure = err;
        }
        return null;
      }
    });
    if (res === null) return;
    const subfolders: string[] = [];
    for (const e of res.entries) {
      if (e.is_folder) {
        if (e.name.startsWith(".")) continue;
        const nextFolder = folder ? `${folder}/${e.name}` : e.name;
        if (depth < maxDepth) subfolders.push(nextFolder);
        else {
          truncated = true;
          skippedFolders.push(nextFolder);
        }
        continue;
      }
      out.push({ path: e.path, folder: e.folder || folder, name: e.name, size_bytes: e.size_bytes, modified: e.modified });
    }
    await Promise.all(subfolders.map((sub) => walk(sub, depth + 1)));
  };
  // the walk returns once every search that had started is finished; after a failure no further search starts
  await walk("", 0);
  if (failed) throw failure;
  out.sort((a, b) => a.path.localeCompare(b.path));
  return { entries: out, truncated, calls, skipped_folders: skippedFolders.sort() };
}

/** Backwards-compatible datastore tree walk returning flat entries. */
export async function browseDatastoreTree(transport: VcenterTransport, host: HypervisorHost, datastore: string): Promise<DiskFileEntry[]> {
  return (await browseDatastoreTreeWithMeta(transport, host, datastore)).entries;
}

export interface EsxiCertInfo {
  host_ref: string;
  host_name: string;
  subject: string | null;
  issuer: string | null;
  not_after: string | null;
  thumbprint: string | null;
}

/** The certificate of every ESXi host this vCenter manages (HostCertificateManager.certificateInfo). */
export async function listEsxiHostCertificates(transport: VcenterTransport, host: HypervisorHost): Promise<EsxiCertInfo[]> {
  const hosts = await transport.withSoap(host, async (soap) => {
    const view = await soap.createContainerView("HostSystem");
    try {
      const rows = await soap.retrieveProps("HostSystem", view.refs, ["name"]);
      return rows.map((r) => ({ ref: r.ref, name: r.text("name")?.trim() || r.ref }));
    } finally {
      await view.destroy();
    }
  });
  return Promise.all(
    hosts.map(async (h) => {
      const c = await getEsxiCertificateStatus(transport, host, h.ref);
      const s = (k: string) => (typeof c[k] === "string" && c[k] ? String(c[k]) : null);
      return { host_ref: h.ref, host_name: h.name, subject: s("subject"), issuer: s("issuer"), not_after: s("notAfter"), thumbprint: s("thumbprint") };
    }),
  );
}

export interface VcenterCertEntry {
  store: string;
  valid_to: string;
  subject: string | null;
  thumbprint: string | null;
  renewable: boolean;
}

/** vCenter STS signing certificate + trusted roots + solution-user stores via vCenter certificate-management REST APIs. */
export async function listVcenterStsAndVecsCertificates(transport: VcenterTransport, host: HypervisorHost): Promise<VcenterCertEntry[]> {
  const out: VcenterCertEntry[] = [];
  await transport.withRest(host, async (call) => {
    try {
      const stsRes = await call("GET", "/api/vcenter/certificate-management/vcenter/signing-certificate");
      if (stsRes.ok) {
        const json = (await stsRes.json()) as Record<string, unknown>;
        const active = (json.active_cert_chain as { cert_chain?: Array<Record<string, unknown>> } | undefined)?.cert_chain?.[0] ?? json;
        const validTo = typeof active.valid_to === "string" ? active.valid_to : typeof json.valid_to === "string" ? json.valid_to : null;
        if (validTo) {
          out.push({
            store: "STS_SIGNING_CERT",
            valid_to: validTo,
            subject: typeof active.subject_dn === "string" ? active.subject_dn : "STS Signing Certificate",
            thumbprint: typeof active.thumbprint === "string" ? active.thumbprint : null,
            renewable: true,
          });
        }
      }
    } catch { /* endpoint unsupported on older vCenter */ }
    try {
      const rootsRes = await call("GET", "/api/vcenter/certificate-management/vcenter/trusted-root-chains");
      if (rootsRes.ok) {
        const list = (await rootsRes.json()) as Array<{ chain?: string }> | { value?: Array<{ chain?: string }> };
        const items = Array.isArray(list) ? list : Array.isArray(list.value) ? list.value : [];
        for (const item of items.slice(0, 16)) {
          if (!item.chain) continue;
          const detail = await call("GET", `/api/vcenter/certificate-management/vcenter/trusted-root-chains/${encodeURIComponent(item.chain)}`);
          if (!detail.ok) continue;
          const d = (await detail.json()) as Record<string, unknown>;
          if (typeof d.valid_to === "string") {
            out.push({
              store: `TRUSTED_ROOT:${item.chain}`,
              valid_to: d.valid_to,
              subject: typeof d.subject_dn === "string" ? d.subject_dn : item.chain,
              thumbprint: typeof d.thumbprint === "string" ? d.thumbprint : null,
              renewable: false,
            });
          }
        }
      }
    } catch { /* endpoint unsupported on older vCenter */ }
  });
  return out;
}

/** vCenter machine SSL certificate from VECS via REST; null when the endpoint is not readable (404/403/401). */
export async function readVcenterTlsCertificate(transport: VcenterTransport, host: HypervisorHost): Promise<{ valid_to: string; subject: string | null; thumbprint: string | null } | null> {
  return transport.withRest(host, async (call) => {
    const res = await call("GET", "/api/vcenter/certificate-management/vcenter/tls");
    if (res.status === 401 || res.status === 403 || res.status === 404) return null;
    if (!res.ok) throw new Error(`vCenter TLS certificate: HTTP ${res.status}`);
    const json = (await res.json()) as Record<string, unknown>;
    const validTo = typeof json.valid_to === "string" ? json.valid_to : null;
    if (!validTo) return null;
    return {
      valid_to: validTo,
      subject: typeof json.subject_dn === "string" ? json.subject_dn : null,
      thumbprint: typeof json.thumbprint === "string" ? json.thumbprint : null,
    };
  });
}
