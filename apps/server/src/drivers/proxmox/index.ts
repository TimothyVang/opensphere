/**
 * Proxmox VE feature entry point: endpoint enrollment, inventory sync, PBS status, cross-cluster remote-migrate.
 *
 * `proxmoxMcpModule` and `proxmoxRestHandler` are registered once in `virtualization/parity-registry.ts`.
 * `bindProxmoxEndpointStore` (called once from `createOpenSphereApp`) gives the registry's ProxmoxAdapter its
 * endpoint lookups backed by `proxmox_endpoints`. Token secrets are only ever read from their `secret_ref` at call
 * time; they are never written to the database, the task list, the audit log or a response.
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { DryRunEnvelope, ParityMcpModule, ParityRestHandler, ParityServerContext } from "../../virtualization/parity-context.js";
import { DRY_RUN_PROP, SAFE_ID_PROP, sanitizeParityError } from "../../virtualization/parity-context.js";
import type { McpToolDef } from "../../mcp/mcp-server.js";
import type { HypervisorDriverRegistry, HypervisorHost } from "../index.js";
import {
  assertApiUrl,
  assertNodeName,
  assertTokenId,
  assertVmid,
  guestExternalId,
  normalizeFingerprint,
  parseGuestRef,
  redactedTargetEndpoint,
  resolveSecretRef,
  type ProxmoxEndpointRow,
  type ProxmoxGuestType,
  type ProxmoxPbsDatastore,
} from "./client.js";
import { ProxmoxAdapter, type ProxmoxEndpointStore, type ResolvedProxmoxEndpoint } from "./driver.js";
import { discoverClusterPbsDatastores } from "./pbs.js";

export * from "./client.js";
export { ProxmoxAdapter } from "./driver.js";
export type { ProxmoxEndpointStore, ResolvedProxmoxEndpoint } from "./driver.js";
export { buildPveWebSocketUpgradeRequest, startPveWebSocketVncProxy, startVncAuthProxy, vncAuthResponse } from "./vnc-proxy.js";
export const PROXMOX_ENDPOINTS_TABLE = "proxmox_endpoints";

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAPPING_RE = /^[A-Za-z0-9][A-Za-z0-9_.:=,-]{0,127}$/;
const MiB = 1048576;

class ProxmoxRequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Endpoint store
// ---------------------------------------------------------------------------------------------------------------

const str = (v: unknown): string => (v === null || v === undefined ? "" : String(v));
const strOrNull = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));

/** A `proxmox_endpoints` row from SQLite, field by field. */
function toEndpointRow(r: Record<string, unknown> | undefined): ProxmoxEndpointRow | undefined {
  if (!r) return undefined;
  const status = r.status === "connected" || r.status === "error" ? r.status : "unknown";
  return {
    id: str(r.id),
    name: str(r.name),
    host_id: strOrNull(r.host_id),
    api_url: str(r.api_url),
    token_id: str(r.token_id),
    secret_ref: str(r.secret_ref),
    tls_fingerprint: strOrNull(r.tls_fingerprint),
    default_node: strOrNull(r.default_node),
    status,
    last_error: strOrNull(r.last_error),
    last_seen_at: strOrNull(r.last_seen_at),
    created_at: str(r.created_at),
  };
}

function endpointByHost(db: DatabaseSync, hostId: string): ProxmoxEndpointRow | undefined {
  return toEndpointRow(db.prepare("SELECT * FROM proxmox_endpoints WHERE host_id = ?").get(hostId));
}

function endpointById(db: DatabaseSync, id: string): ProxmoxEndpointRow | undefined {
  return toEndpointRow(db.prepare("SELECT * FROM proxmox_endpoints WHERE id = ?").get(id));
}

function resolveRow(row: ProxmoxEndpointRow): ResolvedProxmoxEndpoint {
  return { api_url: row.api_url, token_id: row.token_id, token_secret: resolveSecretRef(row.secret_ref), tls_fingerprint: row.tls_fingerprint, default_node: row.default_node };
}

export function createProxmoxEndpointStore(db: DatabaseSync): ProxmoxEndpointStore {
  return {
    resolve: (hostId) => {
      const row = endpointByHost(db, hostId);
      return row ? resolveRow(row) : null;
    },
    report: (hostId, ok, error) => {
      db.prepare("UPDATE proxmox_endpoints SET status = ?, last_error = ?, last_seen_at = CASE WHEN ? THEN ? ELSE last_seen_at END WHERE host_id = ?").run(
        ok ? "connected" : "error",
        ok ? null : sanitizeParityError(error ?? "error").slice(0, 300),
        ok ? 1 : 0,
        new Date().toISOString(),
        hostId,
      );
    },
  };
}

/** Wires the registry's Proxmox adapter to `proxmox_endpoints`. Called once per app. */
export function bindProxmoxEndpointStore(registry: HypervisorDriverRegistry, db: DatabaseSync): void {
  const adapter = registry.get("proxmox");
  if (adapter instanceof ProxmoxAdapter) adapter.setEndpointStore(createProxmoxEndpointStore(db));
}

function adapterOf(ctx: ParityServerContext): ProxmoxAdapter {
  const a = ctx.drivers.get("proxmox");
  if (!(a instanceof ProxmoxAdapter)) throw new ProxmoxRequestError(500, "The Proxmox VE driver is not available");
  return a;
}

function publicEndpoint(row: ProxmoxEndpointRow): ProxmoxEndpointRow {
  return { ...row };
}

// ---------------------------------------------------------------------------------------------------------------
// Enroll
// ---------------------------------------------------------------------------------------------------------------

interface EnrollInput {
  name: string;
  cluster_id: string;
  api_url: string;
  token_id: string;
  secret_ref: string;
  tls_fingerprint: string | null;
  default_node: string | null;
}

function validateEnroll(ctx: ParityServerContext, args: Record<string, unknown>): { input: EnrollInput | null; errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const take = <T>(fn: () => T): T | null => {
    try {
      return fn();
    } catch (e) {
      errors.push(e instanceof Error ? e.message : String(e));
      return null;
    }
  };
  const name = String(args.name ?? "").trim();
  if (!SAFE_ID_RE.test(name)) errors.push("Invalid name: letters, digits, '.', '_' and '-' (max 64)");
  const clusterId = String(args.cluster_id ?? "");
  if (!ctx.db.prepare("SELECT id FROM clusters WHERE id = ?").get(clusterId)) errors.push(`Cluster ${clusterId || "(missing)"} not found`);
  const apiUrl = take(() => assertApiUrl(String(args.api_url ?? "")));
  const tokenId = take(() => assertTokenId(String(args.token_id ?? "")));
  const secretRef = String(args.secret_ref ?? "").trim();
  take(() => resolveSecretRef(secretRef));
  let fp: string | null = null;
  if (args.tls_fingerprint !== undefined && args.tls_fingerprint !== null && args.tls_fingerprint !== "") {
    fp = normalizeFingerprint(String(args.tls_fingerprint));
    if (!fp) errors.push("Invalid tls_fingerprint: expected a SHA-256 fingerprint (AA:BB:... 32 bytes)");
  } else warnings.push("No tls_fingerprint: the PVE certificate must chain to the system trust store (PVE's default self-signed certificate will be refused).");
  const defaultNode = args.default_node ? take(() => assertNodeName(String(args.default_node))) : null;
  if (name && ctx.db.prepare("SELECT id FROM proxmox_endpoints WHERE name = ?").get(name)) errors.push(`A Proxmox VE endpoint named ${name} is already enrolled`);
  if (apiUrl) {
    const dup = ctx.db.prepare("SELECT name FROM proxmox_endpoints WHERE api_url = ?").get(apiUrl) as { name: string } | undefined;
    if (dup) errors.push(`${apiUrl} is already enrolled as ${dup.name}`);
  }
  if (errors.length || !apiUrl || !tokenId) return { input: null, errors, warnings };
  return { input: { name, cluster_id: clusterId, api_url: apiUrl, token_id: tokenId, secret_ref: secretRef, tls_fingerprint: fp, default_node: defaultNode }, errors, warnings };
}

function planEnroll(ctx: ParityServerContext, args: Record<string, unknown>): DryRunEnvelope {
  const { input, errors, warnings } = validateEnroll(ctx, args);
  return {
    valid: errors.length === 0,
    errors,
    warnings,
    plan: {
      would_enroll: input ? { name: input.name, cluster_id: input.cluster_id, api_url: input.api_url, token_id: input.token_id, secret_ref: input.secret_ref, tls_fingerprint: input.tls_fingerprint, default_node: input.default_node } : null,
      steps: [
        "GET /api2/json/version and /nodes with the API token (TLS pinned when tls_fingerprint is set)",
        "record the endpoint in proxmox_endpoints (secret_ref only, never the secret) and a hosts row with driver 'proxmox'",
        "import QEMU and LXC guests from /cluster/resources into the VM inventory",
      ],
    },
  };
}

export async function enrollProxmoxEndpoint(ctx: ParityServerContext, args: Record<string, unknown>, actor: string) {
  const { input, errors } = validateEnroll(ctx, args);
  if (!input) throw new ProxmoxRequestError(400, errors.join("; "));
  const adapter = adapterOf(ctx);
  const client = adapter.clientForConfig({ api_url: input.api_url, token_id: input.token_id, token_secret: resolveSecretRef(input.secret_ref), tls_fingerprint: input.tls_fingerprint });
  let version: { version: string };
  let nodes: Awaited<ReturnType<typeof client.listNodes>>;
  try {
    [version, nodes] = await Promise.all([client.version(), client.listNodes()]);
  } catch (err) {
    ctx.sso.recordAudit(actor, "proxmox.enroll", input.name, "error", { api_url: input.api_url, error: sanitizeParityError(err).slice(0, 300) });
    throw new ProxmoxRequestError(502, `Cannot reach ${input.api_url}: ${sanitizeParityError(err)}`);
  }
  if (input.default_node && !nodes.some((n) => n.node === input.default_node)) {
    throw new ProxmoxRequestError(400, `default_node ${input.default_node} is not a node of ${input.api_url} (nodes: ${nodes.map((n) => n.node).join(", ")})`);
  }
  const host = ctx.fleet.registerHost(
    {
      cluster_id: input.cluster_id,
      name: input.name,
      address: input.api_url,
      driver: "proxmox",
      cpu_model: `Proxmox VE (${nodes.length} node${nodes.length === 1 ? "" : "s"})`,
      cpu_cores: Math.max(1, nodes.reduce((s, n) => s + (n.maxcpu ?? 0), 0)),
      memory_mb: Math.max(1, Math.round(nodes.reduce((s, n) => s + (n.maxmem ?? 0), 0) / MiB)),
      hypervisor_version: `Proxmox VE ${version.version}`,
    },
    actor,
  ) as { id: string };
  const id = `pve-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO proxmox_endpoints (id, name, host_id, api_url, token_id, secret_ref, tls_fingerprint, default_node, status, last_error, last_seen_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'connected', NULL, ?, ?)`,
    )
    .run(id, input.name, host.id, input.api_url, input.token_id, input.secret_ref, input.tls_fingerprint, input.default_node, now, now);
  ctx.sso.recordAudit(actor, "proxmox.enroll", id, "success", { name: input.name, api_url: input.api_url, token_id: input.token_id, host_id: host.id, nodes: nodes.length });
  let sync: Record<string, unknown>;
  try {
    sync = await ctx.fleet.syncHostInventory(host.id, actor);
  } catch (err) {
    sync = { error: sanitizeParityError(err) };
  }
  return {
    endpoint: publicEndpoint(endpointById(ctx.db, id)!),
    host_id: host.id,
    version: version.version,
    nodes: nodes.map((n) => ({ node: n.node, status: n.status, maxcpu: n.maxcpu ?? null, maxmem_mb: n.maxmem ? Math.round(n.maxmem / MiB) : null })),
    sync,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// List / PBS status / sync
// ---------------------------------------------------------------------------------------------------------------

export function listProxmoxEndpoints(db: DatabaseSync): ProxmoxEndpointRow[] {
  return db
    .prepare("SELECT * FROM proxmox_endpoints ORDER BY name")
    .all()
    .map((r) => toEndpointRow(r)!)
    .map(publicEndpoint);
}

function hostOf(ctx: ParityServerContext, row: ProxmoxEndpointRow): HypervisorHost {
  if (!row.host_id) throw new ProxmoxRequestError(409, `Endpoint ${row.name} has no inventory host (it was removed); enroll it again`);
  return ctx.getHost(row.host_id);
}

export async function proxmoxPbsStatus(
  ctx: ParityServerContext,
  endpointId: string,
): Promise<{ endpoint_id: string; node: string; nodes_scanned: string[]; datastores: ProxmoxPbsDatastore[] }> {
  const row = endpointById(ctx.db, endpointId);
  if (!row) throw new ProxmoxRequestError(404, `Proxmox VE endpoint ${endpointId} not found`);
  const host = hostOf(ctx, row);
  const adapter = adapterOf(ctx);
  const client = adapter.clientFor(host);
  const store = createProxmoxEndpointStore(ctx.db);
  try {
    const discovered = await discoverClusterPbsDatastores(client);
    let nodesScanned = discovered.nodes_scanned;
    let datastores = discovered.items;
    if (nodesScanned.length === 0) {
      if (!row.default_node) throw new Error("no online node");
      datastores = await client.pbsDatastores(row.default_node);
      nodesScanned = [row.default_node];
    }
    const node = row.default_node ?? nodesScanned[0]!;
    store.report(host.id, true);
    return { endpoint_id: row.id, node, nodes_scanned: nodesScanned, datastores };
  } catch (err) {
    store.report(host.id, false, err instanceof Error ? err.message : String(err));
    throw new ProxmoxRequestError(502, `PBS status from ${row.name} failed: ${sanitizeParityError(err)}`);
  }
}
async function listWithStorage(ctx: ParityServerContext, includeStorage: boolean) {
  const rows = listProxmoxEndpoints(ctx.db);
  if (!includeStorage) return { endpoints: rows };
  const endpoints = await Promise.all(
    rows.map(async (r) => {
      try {
        const s = await proxmoxPbsStatus(ctx, r.id);
        return { ...endpointById(ctx.db, r.id)!, pbs: { node: s.node, datastores: s.datastores } };
      } catch (err) {
        return { ...endpointById(ctx.db, r.id)!, pbs: { error: sanitizeParityError(err) } };
      }
    }),
  );
  return { endpoints };
}

function endpointFromArgs(ctx: ParityServerContext, args: Record<string, unknown>): ProxmoxEndpointRow {
  const id = args.endpoint_id ? String(args.endpoint_id) : "";
  const hostId = args.host_id ? String(args.host_id) : "";
  const row = id ? endpointById(ctx.db, id) : hostId ? endpointByHost(ctx.db, hostId) : undefined;
  if (!id && !hostId) throw new ProxmoxRequestError(400, "Pass endpoint_id or host_id");
  if (!row) throw new ProxmoxRequestError(404, `Proxmox VE endpoint ${id || `for host ${hostId}`} not found`);
  return row;
}

function startSync(ctx: ParityServerContext, args: Record<string, unknown>, actor: string) {
  const row = endpointFromArgs(ctx, args);
  const host = hostOf(ctx, row);
  return { endpoint_id: row.id, ...ctx.fleet.startHostInventorySync(host.id, actor) };
}

// ---------------------------------------------------------------------------------------------------------------
// Remote migrate (cross-cluster)
// ---------------------------------------------------------------------------------------------------------------

interface MigratePrepared {
  vm: Record<string, unknown>;
  guest: { type: "qemu" | "lxc"; vmid: number; node: string };
  sourceRow: ProxmoxEndpointRow;
  targetRow: ProxmoxEndpointRow;
  sourceHost: HypervisorHost;
  targetHost: HypervisorHost;
  targetStorage: string;
  targetBridge: string;
  targetVmid?: number;
  online: boolean;
  deleteSource: boolean;
  bwlimitKiB?: number;
}

function prepareMigrate(ctx: ParityServerContext, args: Record<string, unknown>): { prep: MigratePrepared | null; errors: string[]; warnings: string[]; plan: Record<string, unknown> } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const vmId = String(args.vm_id ?? "");
  const vm = ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as Record<string, unknown> | undefined;
  if (!vm) return { prep: null, errors: [`VM ${vmId} not found`], warnings, plan: {} };
  const guest = parseGuestRef(String(vm.external_id ?? ""));
  if (!guest) errors.push(`VM ${String(vm.name)} is not a Proxmox guest (sync its host first)`);
  const sourceRow = endpointByHost(ctx.db, String(vm.host_id));
  if (!sourceRow) errors.push(`VM ${String(vm.name)} is not on an enrolled Proxmox VE endpoint`);
  const targetRow = endpointById(ctx.db, String(args.target_endpoint_id ?? ""));
  if (!targetRow) errors.push(`Target endpoint ${String(args.target_endpoint_id ?? "")} not found`);
  else if (!targetRow.host_id) errors.push(`Target endpoint ${targetRow.name} has no inventory host`);
  if (sourceRow && targetRow && sourceRow.id === targetRow.id) errors.push("Source and target are the same endpoint; use PVE's intra-cluster migration");
  const targetStorage = String(args.target_storage ?? "");
  const targetBridge = String(args.target_bridge ?? "");
  if (!MAPPING_RE.test(targetStorage)) errors.push("Invalid target_storage: a storage id, a src:dst mapping list, or 1 for same-name");
  if (!MAPPING_RE.test(targetBridge)) errors.push("Invalid target_bridge: a bridge name, a src:dst mapping list, or 1 for same-name");
  const targetVmid = args.target_vmid !== undefined ? Number(args.target_vmid) : undefined;
  if (targetVmid !== undefined && (!Number.isInteger(targetVmid) || targetVmid < 100 || targetVmid > 999_999_999)) errors.push("Invalid target_vmid");
  const running = vm.power_state === "poweredOn";
  const online = typeof args.online === "boolean" ? args.online : running;
  const deleteSource = args.delete_source === true;
  const bw = args.bandwidth_limit_mbps !== undefined ? Number(args.bandwidth_limit_mbps) : undefined;
  for (const r of [sourceRow, targetRow]) {
    if (!r) continue;
    try {
      resolveSecretRef(r.secret_ref);
    } catch (e) {
      errors.push(`${r.name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (guest?.type === "lxc" && online) warnings.push("LXC containers cannot live-migrate: the container is stopped, moved and started again (restart mode).");
  if (running && !online) warnings.push("The guest is running and online=false: PVE refuses offline migration of a running guest.");
  if (deleteSource) warnings.push("delete_source=true removes the guest and its disks from the source cluster after a successful migration.");
  else warnings.push("The source guest stays on the source cluster (stopped and locked as migrated) until you remove it.");
  if (targetStorage === "1" || targetBridge === "1") warnings.push("A mapping of 1 sends each storage/bridge to the same-named one on the target; it must exist there.");
  const plan: Record<string, unknown> = {
    source: guest && sourceRow ? { endpoint_id: sourceRow.id, host_id: sourceRow.host_id, name: sourceRow.name, node: guest.node, type: guest.type, vmid: guest.vmid, vm_id: vmId, vm_name: vm.name } : null,
    target: targetRow ? { endpoint_id: targetRow.id, host_id: targetRow.host_id, name: targetRow.name, api_url: targetRow.api_url } : null,
    target_endpoint: targetRow ? redactedTargetEndpoint({ tokenId: targetRow.token_id, hostname: new URL(targetRow.api_url).hostname, port: Number(new URL(targetRow.api_url).port || 8006), fingerprint: targetRow.tls_fingerprint }) : null,
    target_storage: targetStorage,
    target_bridge: targetBridge,
    target_vmid: targetVmid ?? guest?.vmid ?? null,
    online,
    delete_source: deleteSource,
    bandwidth_limit_mbps: bw ?? null,
    steps: guest ? [`POST /nodes/${guest.node}/${guest.type}/${guest.vmid}/remote_migrate`, "wait for the migration UPID", "move the VM to the target endpoint's host in the inventory"] : [],
  };
  if (errors.length || !guest || !sourceRow || !targetRow) return { prep: null, errors, warnings, plan };
  return {
    prep: {
      vm,
      guest,
      sourceRow,
      targetRow,
      sourceHost: ctx.getHost(String(vm.host_id)),
      targetHost: ctx.getHost(targetRow.host_id!),
      targetStorage,
      targetBridge,
      targetVmid,
      online,
      deleteSource,
      bwlimitKiB: bw ? Math.max(1, Math.round((bw * 1_000_000) / 8 / 1024)) : undefined,
    },
    errors,
    warnings,
    plan,
  };
}

/** Starts the migration as a tracked task (finished in the background; MCP/A2A wait for it). */
export function startProxmoxRemoteMigrate(ctx: ParityServerContext, args: Record<string, unknown>, actor: string) {
  const { prep, errors } = prepareMigrate(ctx, args);
  if (!prep) throw new ProxmoxRequestError(errors.some((e) => /not found/.test(e)) ? 404 : 400, errors.join("; "));
  const adapter = adapterOf(ctx);
  const target = adapter.clientFor(prep.targetHost);
  const vmId = String(prep.vm.id);
  const taskId = ctx.fleet.startBackgroundTask("proxmox.remote_migrate", "vm", vmId, String(prep.vm.name), actor, async () => {
    const res = await adapter.remoteMigrate(prep.sourceHost, prep.targetHost, prep.guest, {
      target,
      targetStorage: prep.targetStorage,
      targetBridge: prep.targetBridge,
      targetVmid: prep.targetVmid,
      online: prep.online,
      deleteSource: prep.deleteSource,
      bwlimitKiB: prep.bwlimitKiB,
    });
    const externalId = typeof res.data?.external_id === "string" ? res.data.external_id : null;
    if (res.ok) {
      ctx.db.prepare("UPDATE vms SET host_id = ?, external_id = COALESCE(?, external_id) WHERE id = ?").run(prep.targetHost.id, externalId, vmId);
    }
    return {
      ok: res.ok,
      detail: res.detail,
      data: { vm_id: vmId, from_host_id: prep.sourceHost.id, to_host_id: prep.targetHost.id, upid: res.data?.upid ?? null, external_id: externalId, commands: res.commands },
    };
  });
  return { task_id: taskId, status: "running", vm_id: vmId, from_endpoint_id: prep.sourceRow.id, to_endpoint_id: prep.targetRow.id };
}

// ---------------------------------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------------------------------

const ENDPOINT_PROPS = {
  name: { ...SAFE_ID_PROP, description: "Name for the endpoint and its inventory host." },
  cluster_id: { ...SAFE_ID_PROP, description: "OpenSphere cluster the PVE host row joins." },
  api_url: { type: "string", minLength: 9, maxLength: 256, pattern: "^https://[A-Za-z0-9.:\\[\\]-]+$", description: "https://pve.example:8006 (no path)." },
  token_id: { type: "string", minLength: 5, maxLength: 194, pattern: "^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$", description: "PVE API token id: user@realm!tokenname." },
  secret_ref: { type: "string", minLength: 9, maxLength: 135, pattern: "^env:(OPENSPHERE_)?PVE_[A-Za-z0-9_]+$", description: "Where the token secret lives: env:PVE_NAME or env:OPENSPHERE_PVE_NAME (only variables with that prefix can be used). The secret itself is never sent to or stored by OpenSphere." },
  tls_fingerprint: { type: "string", minLength: 64, maxLength: 95, pattern: "^[0-9A-Fa-f:]+$", description: "Pinned SHA-256 certificate fingerprint (AA:BB:...). Omit to use the system trust store." },
  default_node: { type: "string", minLength: 1, maxLength: 63, pattern: "^[A-Za-z0-9][A-Za-z0-9-]*$", description: "Node used for node-scoped reads (PBS status)." },
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_proxmox_enroll",
    title: "Enroll Proxmox VE endpoint",
    description:
      "Connect a Proxmox VE cluster or node over /api2/json with an API token (secret read from secret_ref, e.g. env:PVE_TOKEN; never stored), with optional TLS fingerprint pinning. Adds a driver 'proxmox' host and imports its QEMU VMs and LXC containers. dry_run=true validates without contacting PVE.",
    minRole: "Administrator",
    mutating: true,
    destructive: false,
    openWorld: true,
    tags: ["proxmox", "host", "enroll"],
    inputSchema: {
      type: "object",
      required: ["name", "cluster_id", "api_url", "token_id", "secret_ref"],
      properties: { ...ENDPOINT_PROPS, dry_run: DRY_RUN_PROP },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_proxmox_list",
    title: "List Proxmox VE endpoints",
    description: "Enrolled Proxmox VE endpoints with connection status. include_storage=true also reads each endpoint's Proxmox Backup Server (PBS) datastores with usage.",
    minRole: "ReadOnly",
    mutating: false,
    idempotent: true,
    openWorld: true,
    tags: ["proxmox", "read", "backup"],
    inputSchema: {
      type: "object",
      properties: { include_storage: { type: "boolean", description: "Also read PBS datastore status live from each endpoint." } },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_proxmox_sync",
    title: "Sync Proxmox VE inventory",
    description: "Re-read QEMU VMs and LXC containers of one enrolled endpoint (by endpoint_id or host_id) into the inventory: imports new guests, refreshes power state and size, drops guests that are gone. Reads PVE only.",
    minRole: "Operator",
    mutating: false,
    idempotent: true,
    openWorld: true,
    tags: ["proxmox", "vm", "read"],
    inputSchema: {
      type: "object",
      properties: { endpoint_id: { ...SAFE_ID_PROP }, host_id: { ...SAFE_ID_PROP } },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_proxmox_remote_migrate",
    title: "Remote-migrate between Proxmox VE clusters",
    description:
      "Move a QEMU VM (live when running) or an LXC container (restart mode) to another enrolled Proxmox VE endpoint with PVE remote_migrate, as a tracked task that finishes when PVE's migration task (UPID) does. target_storage/target_bridge take a name, src:dst pairs, or 1 for same-name. delete_source=true removes the source copy afterwards. dry_run=true returns the plan with the target token redacted.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["proxmox", "vm", "migration"],
    inputSchema: {
      type: "object",
      required: ["vm_id", "target_endpoint_id", "target_storage", "target_bridge"],
      properties: {
        vm_id: { ...SAFE_ID_PROP },
        target_endpoint_id: { ...SAFE_ID_PROP },
        target_storage: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9][A-Za-z0-9_.:=,-]*$" },
        target_bridge: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9][A-Za-z0-9_.:=,-]*$" },
        target_vmid: { type: "integer", minimum: 100, maximum: 999999999, description: "VMID on the target (default: keep the source VMID)." },
        online: { type: "boolean", description: "Live-migrate (QEMU) / restart (LXC). Default: true when the guest is running." },
        delete_source: { type: "boolean", description: "Remove the source guest after success (default false)." },
        bandwidth_limit_mbps: { type: "integer", minimum: 1, maximum: 100000, description: "Transfer cap in Mbit/s." },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const proxmoxMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun: (name, args, ctx) => {
    if (name === "opensphere_proxmox_enroll") return planEnroll(ctx, args);
    if (name === "opensphere_proxmox_remote_migrate") {
      const { errors, warnings, plan } = prepareMigrate(ctx, args);
      return { valid: errors.length === 0, errors, warnings, plan };
    }
    return undefined;
  },
  execute: (name, args, ctx, principal) => {
    const actor = `agent:${principal.username}`;
    switch (name) {
      case "opensphere_proxmox_enroll":
        return enrollProxmoxEndpoint(ctx, args, actor);
      case "opensphere_proxmox_list":
        return listWithStorage(ctx, args.include_storage === true);
      case "opensphere_proxmox_sync":
        return startSync(ctx, args, actor);
      case "opensphere_proxmox_remote_migrate":
        return startProxmoxRemoteMigrate(ctx, args, actor);
      default:
        return undefined;
    }
  },
};

// ---------------------------------------------------------------------------------------------------------------
// REST: /api/v1/proxmox/*
// ---------------------------------------------------------------------------------------------------------------

/** REST routes under /api/v1/proxmox/*. Returns true when it handled (and answered) the request. */
export const proxmoxRestHandler: ParityRestHandler = async (ctx, http) => {
  const p = http.pathname;
  if (!p.startsWith("/api/v1/proxmox/")) return false;
  const m = http.method;
  const idRoute = /^\/api\/v1\/proxmox\/endpoints\/([^/]+)\/(sync|storage|migrate-node|sdn|firewall|vzdump|restore)$/.exec(p);
  const epCrud = /^\/api\/v1\/proxmox\/endpoints\/([^/]+)$/.exec(p);
  const isList = p === "/api/v1/proxmox/endpoints";
  const isMigrate = p === "/api/v1/proxmox/remote-migrate";
  if (!isList && !idRoute && !epCrud && !isMigrate) return false;
  const role = m === "GET" ? "ReadOnly" : idRoute?.[2] && ["sync", "migrate-node", "vzdump", "restore"].includes(idRoute[2]) ? "Operator" : "Administrator";
  const principal = http.requireAuth(role);
  if (!principal) return true;
  try {
    if (isList && m === "GET") {
      http.sendJson(200, { items: listProxmoxEndpoints(ctx.db) });
    } else if (isList && m === "POST") {
      const body = await http.readJsonBody();
      if (body.dry_run === true) http.sendJson(200, { dry_run: true, ...planEnroll(ctx, body) });
      else http.replyIdem(201, await enrollProxmoxEndpoint(ctx, body, principal.username));
    } else if (epCrud && m === "PATCH") {
      const id = decodeURIComponent(epCrud[1]!);
      const existing = endpointById(ctx.db, id);
      if (!existing) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      const body = await http.readJsonBody();
      const nextUrl = body.api_url ? assertApiUrl(String(body.api_url)) : existing.api_url;
      const nextToken = body.token_id ? assertTokenId(String(body.token_id)) : existing.token_id;
      const nextSecretRef = body.secret_ref ? (resolveSecretRef(String(body.secret_ref)), String(body.secret_ref)) : existing.secret_ref;
      const nextFp = body.tls_fingerprint !== undefined ? normalizeFingerprint(body.tls_fingerprint ? String(body.tls_fingerprint) : null) : existing.tls_fingerprint;
      const nextNode = body.default_node !== undefined ? (body.default_node ? assertNodeName(String(body.default_node)) : null) : existing.default_node;
      ctx.db.prepare("UPDATE proxmox_endpoints SET api_url = ?, token_id = ?, secret_ref = ?, tls_fingerprint = ?, default_node = ? WHERE id = ?")
        .run(nextUrl, nextToken, nextSecretRef, nextFp, nextNode, id);
      ctx.sso.recordAudit(principal.username, "proxmox.endpoint.update", id, "success", { api_url: nextUrl, default_node: nextNode });
      http.sendJson(200, publicEndpoint(endpointById(ctx.db, id)!));
    } else if (epCrud && m === "DELETE") {
      const id = decodeURIComponent(epCrud[1]!);
      const existing = endpointById(ctx.db, id);
      if (!existing) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      ctx.db.prepare("DELETE FROM proxmox_endpoints WHERE id = ?").run(id);
      if (existing.host_id) ctx.db.prepare("DELETE FROM hosts WHERE id = ?").run(existing.host_id);
      ctx.sso.recordAudit(principal.username, "proxmox.endpoint.delete", id, "success", { name: existing.name });
      http.sendJson(200, { deleted: true, id });
    } else if (idRoute && m === "GET" && idRoute[2] === "storage") {
      const id = decodeURIComponent(idRoute[1]!);
      if (!SAFE_ID_RE.test(id)) throw new ProxmoxRequestError(400, "Invalid endpoint id");
      http.sendJson(200, await proxmoxPbsStatus(ctx, id));
    } else if (idRoute && m === "POST" && idRoute[2] === "sync") {
      const id = decodeURIComponent(idRoute[1]!);
      if (!SAFE_ID_RE.test(id)) throw new ProxmoxRequestError(400, "Invalid endpoint id");
      http.replyIdem(202, startSync(ctx, { endpoint_id: id }, principal.username));
    } else if (idRoute && m === "POST" && idRoute[2] === "migrate-node") {
      const id = decodeURIComponent(idRoute[1]!);
      const row = endpointById(ctx.db, id);
      if (!row) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      const body = await http.readJsonBody();
      const sourceNode = assertNodeName(String(body.source_node ?? ""));
      const targetNode = assertNodeName(String(body.target_node ?? ""));
      const guestType: ProxmoxGuestType = body.type === "lxc" ? "lxc" : "qemu";
      const vmid = assertVmid(Number(body.vmid));
      const client = adapterOf(ctx).clientForConfig(resolveRow(row));
      const upid = await client.migrateIntraCluster(sourceNode, guestType, vmid, targetNode, {
        online: body.online !== false,
        withLocalDisks: body.with_local_disks === true,
        targetStorage: body.target_storage ? String(body.target_storage) : undefined,
      });
      const st = await client.waitForTask(sourceNode, upid);
      const oldExternalId = guestExternalId({ type: guestType, vmid, node: sourceNode });
      const newExternalId = guestExternalId({ type: guestType, vmid, node: targetNode });
      if (st.exitstatus !== "OK") {
        const cause = await client.taskError(sourceNode, upid).catch(() => null);
        ctx.sso.recordAudit(principal.username, "proxmox.migrate_node", id, "error", {
          source_node: sourceNode,
          target_node: targetNode,
          type: guestType,
          vmid,
          upid,
          exitstatus: st.exitstatus,
          cause,
        });
        throw new ProxmoxRequestError(
          502,
          `Intra-cluster migration failed: ${st.exitstatus ?? "unknown"}${cause && cause !== st.exitstatus ? ` (${cause})` : ""}`,
        );
      }
      if (row.host_id) {
        ctx.db.prepare("UPDATE vms SET external_id = ? WHERE host_id = ? AND external_id = ?").run(newExternalId, row.host_id, oldExternalId);
      }
      if (typeof body.vm_id === "string" && SAFE_ID_RE.test(body.vm_id)) {
        ctx.db.prepare("UPDATE vms SET external_id = ? WHERE id = ?").run(newExternalId, body.vm_id);
      }
      ctx.sso.recordAudit(principal.username, "proxmox.migrate_node", id, "success", {
        source_node: sourceNode,
        target_node: targetNode,
        type: guestType,
        vmid,
        upid,
        external_id: newExternalId,
      });
      http.sendJson(200, { endpoint_id: id, upid, status: st.status, exitstatus: st.exitstatus, external_id: newExternalId, target_node: targetNode });
    } else if (idRoute && idRoute[2] === "sdn") {
      const id = decodeURIComponent(idRoute[1]!);
      const row = endpointById(ctx.db, id);
      if (!row) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      if (m !== "GET" && m !== "POST" && m !== "PUT") {
        http.sendProblem(405, "Method Not Allowed", `Method ${m} is not allowed on ${p}; use GET, POST, or PUT`);
        return true;
      }
      const client = adapterOf(ctx).clientForConfig(resolveRow(row));
      if (m === "GET") {
        http.sendJson(200, await client.listSdn());
      } else {
        const upid = await client.applySdn();
        ctx.sso.recordAudit(principal.username, "proxmox.sdn.apply", id, "success", { upid });
        http.sendJson(200, { upid });
      }
    } else if (idRoute && idRoute[2] === "firewall") {
      const id = decodeURIComponent(idRoute[1]!);
      const row = endpointById(ctx.db, id);
      if (!row) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      if (m !== "GET" && m !== "POST" && m !== "PUT") {
        http.sendProblem(405, "Method Not Allowed", `Method ${m} is not allowed on ${p}; use GET, POST, or PUT`);
        return true;
      }
      const client = adapterOf(ctx).clientForConfig(resolveRow(row));
      if (m === "GET") {
        http.sendJson(200, { items: await client.listFirewallRules("cluster") });
      } else {
        const ruleBody = (await http.readJsonBody()) as Record<string, string | number | boolean>;
        const result = await client.addFirewallRule("cluster", ruleBody);
        ctx.sso.recordAudit(principal.username, "proxmox.firewall.rule.add", id, "success", {
          action: ruleBody.action,
          proto: ruleBody.proto,
          dport: ruleBody.dport,
        });
        http.sendJson(201, { result });
      }
    } else if (idRoute && m === "POST" && idRoute[2] === "vzdump") {
      const id = decodeURIComponent(idRoute[1]!);
      const row = endpointById(ctx.db, id);
      if (!row) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      const body = await http.readJsonBody();
      const client = adapterOf(ctx).clientForConfig(resolveRow(row));
      const upid = await client.vzdump(String(body.node || row.default_node), { vmid: Number(body.vmid), storage: String(body.storage), mode: body.mode as "snapshot" | "suspend" | "stop" | undefined });
      ctx.sso.recordAudit(principal.username, "proxmox.vzdump", id, "success", { vmid: Number(body.vmid), storage: String(body.storage), upid });
      http.sendJson(202, { endpoint_id: id, upid });
    } else if (idRoute && m === "POST" && idRoute[2] === "restore") {
      const id = decodeURIComponent(idRoute[1]!);
      const row = endpointById(ctx.db, id);
      if (!row) throw new ProxmoxRequestError(404, `Proxmox endpoint ${id} not found`);
      const body = await http.readJsonBody();
      const client = adapterOf(ctx).clientForConfig(resolveRow(row));
      const upid = await client.restoreArchive(String(body.node || row.default_node), body.type === "lxc" ? "lxc" : "qemu", { vmid: Number(body.vmid), archive: String(body.archive), storage: body.storage ? String(body.storage) : undefined, force: body.force === true, start: body.start === true });
      ctx.sso.recordAudit(principal.username, "proxmox.restore", id, "success", { vmid: Number(body.vmid), archive: String(body.archive), upid });
      http.sendJson(202, { endpoint_id: id, upid });
    } else if (isMigrate && m === "POST") {
      const body = await http.readJsonBody();
      if (body.dry_run === true) {
        const { errors, warnings, plan } = prepareMigrate(ctx, body);
        http.sendJson(200, { dry_run: true, valid: errors.length === 0, errors, warnings, plan });
      } else http.replyIdem(202, startProxmoxRemoteMigrate(ctx, body, principal.username));
    } else return false;
  } catch (err) {
    const status = err instanceof ProxmoxRequestError ? err.status : 400;
    http.sendProblem(status, status === 404 ? "Not found" : "Proxmox VE request failed", sanitizeParityError(err));
  }
  return true;
};
