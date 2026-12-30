import type { HypervisorHost } from "../drivers/index.js";
import { assertVcenterSafeAddr } from "../drivers/vcenter/transport.js";
import {
  inspectVcenterTopology,
  manageReplicationAgreement,
  type ApplianceType,
  type LinkedModeAction,
  type LinkedModeNode,
  type LinkedModeTopology,
  type ReplicationStatusEntry,
  type VcenterTopologyNodeInfo,
} from "../drivers/vcenter/linked-mode.js";
import {
  sanitizeParityError,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

export type FederatedSearchKind = "vm" | "host" | "datastore" | "network";

export interface FederatedSearchMatch {
  id: string;
  name: string;
  kind: FederatedSearchKind;
  host_id: string | null;
  host_name: string | null;
  summary: Record<string, unknown>;
}

export interface FederatedSearchResult {
  query: string;
  total: number;
  vms: FederatedSearchMatch[];
  hosts: FederatedSearchMatch[];
  datastores: FederatedSearchMatch[];
  networks: FederatedSearchMatch[];
}

export interface NodeSyncOutcome {
  host_id: string;
  name: string;
  ok: boolean;
  imported?: number;
  updated?: number;
  removed?: number;
  total?: number;
  error?: string;
}

export interface SyncAllNodesResult {
  total: number;
  succeeded: number;
  failed: number;
  results: NodeSyncOutcome[];
}

export type LinkedModeActionInput =
  | { action: "federated_search"; query: string; kinds?: FederatedSearchKind[] }
  | { action: "sync_all_nodes" }
  | { action: "create_replication_agreement"; host_id: string; partner_hostname: string }
  | { action: "delete_replication_agreement"; host_id: string; partner_hostname: string };

const DEFAULT_SSO_DOMAIN = "vsphere.local";
const ALL_SEARCH_KINDS: readonly FederatedSearchKind[] = ["vm", "host", "datastore", "network"];
const VALID_SEARCH_KINDS: Record<FederatedSearchKind, true> = {
  vm: true,
  host: true,
  datastore: true,
  network: true,
};
const VALID_ACTIONS: Record<LinkedModeAction, true> = {
  federated_search: true,
  sync_all_nodes: true,
  create_replication_agreement: true,
  delete_replication_agreement: true,
};

interface HostRow {
  id: string;
  name: string;
  address: string;
  driver: HypervisorHost["driver"];
  external_id: string | null;
  cpu_cores: number;
  memory_mb: number;
  status: string;
  hypervisor_version: string;
}

function toHostRow(raw: Record<string, unknown>): HostRow {
  return {
    id: String(raw.id),
    name: String(raw.name),
    address: String(raw.address),
    driver: String(raw.driver) as HypervisorHost["driver"],
    external_id: typeof raw.external_id === "string" && raw.external_id.length > 0 ? raw.external_id : null,
    cpu_cores: Number(raw.cpu_cores ?? 0),
    memory_mb: Number(raw.memory_mb ?? 0),
    status: String(raw.status ?? "connected"),
    hypervisor_version: String(raw.hypervisor_version ?? ""),
  };
}

function toHypervisorHost(row: HostRow): HypervisorHost {
  return {
    id: row.id,
    name: row.name,
    address: row.address,
    driver: row.driver,
    cpu_cores: row.cpu_cores,
    memory_mb: row.memory_mb,
    hypervisor_version: row.hypervisor_version,
  };
}

export function selectFederatedHostRows(ctx: ParityServerContext, hostId?: string): HostRow[] {
  if (hostId !== undefined) {
    const raw = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as
      | Record<string, unknown>
      | undefined;
    if (!raw) throw new Error(`Host ${hostId} not found`);
    return [toHostRow(raw)];
  }
  const bridgeRows = ctx.db
    .prepare("SELECT * FROM hosts WHERE driver = 'esxi-bridge' ORDER BY name ASC")
    .all() as Record<string, unknown>[];
  if (bridgeRows.length > 0) {
    return bridgeRows.map(toHostRow);
  }
  const simRows = ctx.db
    .prepare("SELECT * FROM hosts WHERE driver = 'simulator' ORDER BY name ASC")
    .all() as Record<string, unknown>[];
  return simRows.map(toHostRow);
}

function countTableForHost(ctx: ParityServerContext, table: "vms" | "datastores" | "networks", hostId: string): number {
  const row = ctx.db
    .prepare(`SELECT COUNT(*) AS cnt FROM ${table} WHERE host_id = ?`)
    .get(hostId) as { cnt?: number } | undefined;
  return Number(row?.cnt ?? 0);
}

function matchTopologyNode(host: HostRow, nodes: VcenterTopologyNodeInfo[]): VcenterTopologyNodeInfo | null {
  if (nodes.length === 0) return null;
  const hostTokens = new Set<string>([host.name.toLowerCase(), host.address.toLowerCase()]);
  try {
    const parsed = new URL(
      host.address.startsWith("http://") || host.address.startsWith("https://")
        ? host.address
        : `https://${host.address}`,
    );
    hostTokens.add(parsed.hostname.toLowerCase());
  } catch {
    // Non-URL addresses are already matched directly.
  }
  return (
    nodes.find((entry) => hostTokens.has(entry.node.toLowerCase())) ??
    (nodes.length === 1 ? nodes[0]! : null)
  );
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

export function parseLinkedModeActionInput(raw: Record<string, unknown>): LinkedModeActionInput {
  const action = raw.action;
  if (typeof action !== "string" || !Object.hasOwn(VALID_ACTIONS, action)) {
    throw new Error(
      "Invalid action: must be one of federated_search, sync_all_nodes, create_replication_agreement, delete_replication_agreement",
    );
  }

  switch (action as LinkedModeAction) {
    case "federated_search": {
      const query = typeof raw.query === "string" ? raw.query.trim() : "";
      if (!query) {
        throw new Error("query is required for federated_search");
      }
      let kinds: FederatedSearchKind[] | undefined;
      if (raw.kinds !== undefined) {
        if (!Array.isArray(raw.kinds) || raw.kinds.some((k) => typeof k !== "string" || !Object.hasOwn(VALID_SEARCH_KINDS, k))) {
          throw new Error("Invalid kinds: each entry must be vm, host, datastore, or network");
        }
        kinds = raw.kinds as FederatedSearchKind[];
      }
      return { action: "federated_search", query, ...(kinds ? { kinds } : {}) };
    }
    case "sync_all_nodes":
      return { action: "sync_all_nodes" };
    case "create_replication_agreement":
    case "delete_replication_agreement": {
      const hostId = typeof raw.host_id === "string" ? raw.host_id.trim() : "";
      if (!hostId) {
        throw new Error(`host_id is required for ${action}`);
      }
      const partnerHostname = typeof raw.partner_hostname === "string" ? raw.partner_hostname.trim() : "";
      if (!partnerHostname) {
        throw new Error(`partner_hostname is required for ${action}`);
      }
      const safePartner = assertVcenterSafeAddr(partnerHostname, "partner hostname");
      return { action: action as "create_replication_agreement" | "delete_replication_agreement", host_id: hostId, partner_hostname: safePartner };
    }
  }
}

export async function getLinkedModeTopology(
  ctx: ParityServerContext,
  hostId?: string,
): Promise<LinkedModeTopology> {
  const rows = selectFederatedHostRows(ctx, hostId);
  const nodes: LinkedModeNode[] = [];
  const replicationStatus: ReplicationStatusEntry[] = [];

  const inspected = await Promise.all(
    rows.map(async (row) => {
      const vmCount = countTableForHost(ctx, "vms", row.id);
      const datastoreCount = countTableForHost(ctx, "datastores", row.id);
      const networkCount = countTableForHost(ctx, "networks", row.id);
      const baseApplianceType: ApplianceType =
        row.driver === "esxi-bridge" ? "VCSA_EMBEDDED" : "OPENSPHERE_FEDERATED";

      const node: LinkedModeNode = {
        host_id: row.id,
        name: row.name,
        address: row.address,
        driver: row.driver,
        instance_uuid: row.external_id,
        version: row.hypervisor_version || null,
        appliance_type: baseApplianceType,
        sso_domain: DEFAULT_SSO_DOMAIN,
        replication_partners: [],
        reachable: row.status === "connected",
        vm_count: vmCount,
        datastore_count: datastoreCount,
        network_count: networkCount,
      };
      let repStatus: typeof replicationStatus = [];
      if (row.driver === "esxi-bridge") {
        const host = toHypervisorHost(row);
        const transport = ctx.vcenterFor(host);
        if (transport.canExecuteLiveHttp()) {
          try {
            const inspection = await inspectVcenterTopology(transport, host);
            if (inspection.instance_uuid) node.instance_uuid = inspection.instance_uuid;
            if (inspection.version) node.version = inspection.version;
            if (inspection.sso_domain) node.sso_domain = inspection.sso_domain;
            const matched = matchTopologyNode(row, inspection.nodes);
            if (matched) {
              node.appliance_type = matched.type;
              node.replication_partners = matched.replication_partners;
            }
            repStatus = inspection.replication_status;
            node.reachable = true;
          } catch (err: unknown) {
            node.reachable = false;
            node.error = sanitizeParityError(err);
          }
        }
      }
      return { node, repStatus };
    }),
  );
  for (const item of inspected) {
    nodes.push(item.node);
    replicationStatus.push(...item.repStatus);
  }
  const domainCounts = new Map<string, number>();
  const domainSet = new Set<string>();
  for (const node of nodes) {
    if (node.sso_domain) {
      domainSet.add(node.sso_domain);
      domainCounts.set(node.sso_domain, (domainCounts.get(node.sso_domain) ?? 0) + 1);
    }
  }
  for (const entry of replicationStatus) {
    if (entry.domain) domainSet.add(entry.domain);
  }

  const sharedDomain = Array.from(domainCounts.values()).some((count) => count >= 2);
  const hasPartners = nodes.some((node) => node.replication_partners.length > 0);
  const linkedModeActive = sharedDomain || hasPartners || replicationStatus.length > 0;

  return {
    federated_count: nodes.length,
    linked_mode_active: linkedModeActive,
    sso_domains: Array.from(domainSet).sort(),
    nodes,
    replication_status: replicationStatus,
  };
}

export function runFederatedSearch(
  ctx: ParityServerContext,
  query: string,
  kinds?: FederatedSearchKind[],
): FederatedSearchResult {
  const trimmed = query.trim();
  if (!trimmed) {
    throw new Error("query is required for federated_search");
  }
  const activeKinds = new Set<FederatedSearchKind>(
    kinds && kinds.length > 0 ? kinds : ALL_SEARCH_KINDS,
  );
  const pattern = `%${escapeLike(trimmed.toLowerCase())}%`;

  const hostRows = ctx.db.prepare("SELECT id, name FROM hosts").all() as Array<{
    id: string;
    name: string;
  }>;
  const hostNameById = new Map<string, string>(hostRows.map((h) => [String(h.id), String(h.name)]));

  const vms: FederatedSearchMatch[] = [];
  if (activeKinds.has("vm")) {
    const rows = ctx.db
      .prepare(
        "SELECT id, name, host_id, power_state, guest_os, ip_address, vcpus, memory_mb FROM vms WHERE LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(guest_os, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(ip_address, '')) LIKE ? ESCAPE '\\' ORDER BY name ASC",
      )
      .all(pattern, pattern, pattern) as Record<string, unknown>[];
    for (const row of rows) {
      const hostId = typeof row.host_id === "string" ? row.host_id : null;
      vms.push({
        id: String(row.id),
        name: String(row.name),
        kind: "vm",
        host_id: hostId,
        host_name: hostId ? (hostNameById.get(hostId) ?? null) : null,
        summary: {
          power_state: row.power_state,
          guest_os: row.guest_os,
          ip_address: row.ip_address ?? null,
          vcpus: Number(row.vcpus ?? 0),
          memory_mb: Number(row.memory_mb ?? 0),
        },
      });
    }
  }

  const hosts: FederatedSearchMatch[] = [];
  if (activeKinds.has("host")) {
    const rows = ctx.db
      .prepare(
        "SELECT id, name, address, driver, status, hypervisor_version FROM hosts WHERE LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(address) LIKE ? ESCAPE '\\' ORDER BY name ASC",
      )
      .all(pattern, pattern) as Record<string, unknown>[];
    for (const row of rows) {
      const id = String(row.id);
      const name = String(row.name);
      hosts.push({
        id,
        name,
        kind: "host",
        host_id: id,
        host_name: name,
        summary: {
          address: row.address,
          driver: row.driver,
          status: row.status,
          hypervisor_version: row.hypervisor_version,
        },
      });
    }
  }

  const datastores: FederatedSearchMatch[] = [];
  if (activeKinds.has("datastore")) {
    const rows = ctx.db
      .prepare(
        "SELECT id, name, host_id, ds_type, capacity_gb, free_gb, mount_path FROM datastores WHERE LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(mount_path, '')) LIKE ? ESCAPE '\\' ORDER BY name ASC",
      )
      .all(pattern, pattern) as Record<string, unknown>[];
    for (const row of rows) {
      const hostId = typeof row.host_id === "string" ? row.host_id : null;
      datastores.push({
        id: String(row.id),
        name: String(row.name),
        kind: "datastore",
        host_id: hostId,
        host_name: hostId ? (hostNameById.get(hostId) ?? null) : null,
        summary: {
          ds_type: row.ds_type,
          capacity_gb: Number(row.capacity_gb ?? 0),
          free_gb: Number(row.free_gb ?? 0),
          mount_path: row.mount_path,
        },
      });
    }
  }

  const networks: FederatedSearchMatch[] = [];
  if (activeKinds.has("network")) {
    const rows = ctx.db
      .prepare(
        "SELECT id, name, host_id, switch_name, vlan_id, cidr, network_type FROM networks WHERE LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(switch_name, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(cidr, '')) LIKE ? ESCAPE '\\' ORDER BY name ASC",
      )
      .all(pattern, pattern, pattern) as Record<string, unknown>[];
    for (const row of rows) {
      const hostId = typeof row.host_id === "string" ? row.host_id : null;
      networks.push({
        id: String(row.id),
        name: String(row.name),
        kind: "network",
        host_id: hostId,
        host_name: hostId ? (hostNameById.get(hostId) ?? null) : null,
        summary: {
          switch_name: row.switch_name,
          vlan_id: Number(row.vlan_id ?? 0),
          cidr: row.cidr,
          network_type: row.network_type,
        },
      });
    }
  }

  return {
    query: trimmed,
    total: vms.length + hosts.length + datastores.length + networks.length,
    vms,
    hosts,
    datastores,
    networks,
  };
}

export async function syncAllLinkedNodes(
  ctx: ParityServerContext,
  actor: string,
  clientIp = "127.0.0.1",
): Promise<SyncAllNodesResult> {
  const rows = selectFederatedHostRows(ctx);
  const results: NodeSyncOutcome[] = [];
  let succeeded = 0;
  let failed = 0;

  const outcomes = await Promise.all(
    rows.map(async (row): Promise<NodeSyncOutcome> => {
      try {
        const synced = await ctx.fleet.syncHostInventory(row.id, actor);
        return {
          host_id: row.id,
          name: row.name,
          ok: true,
          imported: synced.imported,
          updated: synced.updated,
          removed: synced.removed,
          total: synced.total,
        };
      } catch (err: unknown) {
        return {
          host_id: row.id,
          name: row.name,
          ok: false,
          error: sanitizeParityError(err),
        };
      }
    }),
  );
  for (const o of outcomes) {
    results.push(o);
    if (o.ok) succeeded += 1;
    else failed += 1;
  }

  ctx.sso.recordAudit(
    actor,
    "vcenter.linked_mode.sync_all_nodes",
    "linked-mode",
    failed === 0 ? "success" : "error",
    { total: results.length, succeeded, failed },
    clientIp,
  );

  return { total: results.length, succeeded, failed, results };
}

export async function manageLinkedMode(
  ctx: ParityServerContext,
  input: LinkedModeActionInput,
  actor: string,
  clientIp = "127.0.0.1",
): Promise<unknown> {
  switch (input.action) {
    case "federated_search": {
      const result = runFederatedSearch(ctx, input.query, input.kinds);
      ctx.sso.recordAudit(
        actor,
        "vcenter.linked_mode.federated_search",
        "linked-mode",
        "success",
        { query: result.query, total: result.total },
        clientIp,
      );
      return result;
    }
    case "sync_all_nodes":
      return syncAllLinkedNodes(ctx, actor, clientIp);
    case "create_replication_agreement":
    case "delete_replication_agreement": {
      const host = ctx.getHost(input.host_id);
      if (host.driver !== "esxi-bridge") {
        throw new Error(`Host ${host.name} must use driver esxi-bridge for replication agreements`);
      }
      const op = input.action === "create_replication_agreement" ? "create" : "delete";
      const result = await manageReplicationAgreement(
        ctx.vcenterFor(host),
        host,
        op,
        input.partner_hostname,
      );
      if (!result.ok) {
        throw new Error(result.detail);
      }
      ctx.sso.recordAudit(
        actor,
        `vcenter.linked_mode.${input.action}`,
        host.id,
        "success",
        { partner_hostname: input.partner_hostname, driver_execution: result },
        clientIp,
      );
      return {
        host_id: host.id,
        action: input.action,
        partner_hostname: input.partner_hostname,
        driver_execution: result,
      };
    }
  }
}

export const linkedModeRestHandler: ParityRestHandler = async (ctx, http) => {
  if (http.pathname === "/api/v1/vcenter/linked-mode/topology" && http.method === "GET") {
    const principal = http.requireAuth("ReadOnly");
    if (!principal) return true;
    try {
      const hostId = http.url.searchParams.get("host_id") ?? undefined;
      const topology = await getLinkedModeTopology(ctx, hostId);
      http.sendJson(200, topology);
      return true;
    } catch (err: unknown) {
      const message = sanitizeParityError(err);
      http.sendProblem(
        message.includes("not found") ? 404 : 502,
        "Linked Mode topology request failed",
        message,
      );
      return true;
    }
  }

  if (http.pathname === "/api/v1/vcenter/linked-mode/actions" && http.method === "POST") {
    const readPrincipal = http.requireAuth("ReadOnly");
    if (!readPrincipal) return true;
    try {
      const body = await http.readJsonBody();
      const input = parseLinkedModeActionInput(body);
      const principal =
        input.action === "federated_search"
          ? readPrincipal
          : http.requireAuth("Administrator");
      if (!principal) return true;
      const result = await manageLinkedMode(ctx, input, principal.username, http.clientIp);
      http.sendJson(200, result);
      return true;
    } catch (err: unknown) {
      const message = sanitizeParityError(err);
      const status = message.includes("not found")
        ? 404
        : message.includes("Invalid") || message.includes("required") || message.includes("must use")
          ? 400
          : 502;
      http.sendProblem(status, "Linked Mode action failed", message);
      return true;
    }
  }

  return false;
};
