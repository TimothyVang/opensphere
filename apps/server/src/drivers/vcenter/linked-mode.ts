import type { DriverExecutionResult, HypervisorHost } from "./types.js";
import { assertVcenterSafeAddr, VcenterTransport } from "./transport.js";

export type ApplianceType =
  | "VCSA_EMBEDDED"
  | "VCSA_EXTERNAL"
  | "PSC_EXTERNAL"
  | "OPENSPHERE_FEDERATED";

export type ReplicationHealthStatus =
  | "IN_SYNC"
  | "CONVERGING"
  | "DEGRADED"
  | "UNREACHABLE";

export interface LinkedModeNode {
  host_id: string;
  name: string;
  address: string;
  driver: string;
  instance_uuid: string | null;
  version: string | null;
  appliance_type: ApplianceType;
  sso_domain: string;
  replication_partners: string[];
  reachable: boolean;
  vm_count: number;
  datastore_count: number;
  network_count: number;
  error?: string;
}

export interface ReplicationStatusEntry {
  source_host_id: string;
  node: string;
  partner: string;
  domain: string;
  status: ReplicationHealthStatus;
  change_lag: number | null;
}

export interface LinkedModeTopology {
  federated_count: number;
  linked_mode_active: boolean;
  sso_domains: string[];
  nodes: LinkedModeNode[];
  replication_status: ReplicationStatusEntry[];
}

export type LinkedModeAction =
  | "federated_search"
  | "sync_all_nodes"
  | "create_replication_agreement"
  | "delete_replication_agreement";

export interface VcenterTopologyNodeInfo {
  node: string;
  type: ApplianceType;
  replication_partners: string[];
  client_affinity: string | null;
}

export interface VcenterTopologyInspection {
  instance_uuid: string | null;
  version: string | null;
  sso_domain: string | null;
  nodes: VcenterTopologyNodeInfo[];
  replication_status: ReplicationStatusEntry[];
  topology_api_available: boolean;
  warning?: string;
}

function unwrapList(payload: unknown): unknown[] {
  if (Array.isArray(payload)) {
    return payload;
  }
  if (typeof payload === "object" && payload !== null && "value" in payload && Array.isArray(payload.value)) {
    return payload.value;
  }
  return [];
}

function normalizeApplianceType(raw: unknown): ApplianceType {
  if (
    raw === "VCSA_EMBEDDED" ||
    raw === "VCSA_EXTERNAL" ||
    raw === "PSC_EXTERNAL" ||
    raw === "OPENSPHERE_FEDERATED"
  ) {
    return raw;
  }
  return "VCSA_EMBEDDED";
}

function normalizeReplicationStatus(raw: unknown, changeLag: number | null): ReplicationHealthStatus {
  const normalized = typeof raw === "string" ? raw.trim().toUpperCase() : "";
  if (
    normalized === "IN_SYNC" ||
    normalized === "CONVERGING" ||
    normalized === "DEGRADED" ||
    normalized === "UNREACHABLE"
  ) {
    return normalized;
  }
  if (normalized === "OK" || normalized === "HEALTHY" || normalized === "SYNCED") {
    return "IN_SYNC";
  }
  if (normalized === "REPLICATING" || normalized === "PENDING" || normalized === "SYNCING") {
    return "CONVERGING";
  }
  if (normalized === "ERROR" || normalized === "OUT_OF_SYNC" || normalized === "LAGGING") {
    return "DEGRADED";
  }
  if (normalized === "DOWN" || normalized === "OFFLINE" || normalized === "DISCONNECTED") {
    return "UNREACHABLE";
  }
  if (changeLag === 0) return "IN_SYNC";
  if (changeLag !== null && changeLag > 0) return "CONVERGING";
  return "UNREACHABLE";
}

export function parseTopologyNodesPayload(payload: unknown): VcenterTopologyNodeInfo[] {
  return unwrapList(payload)
    .map((row): VcenterTopologyNodeInfo | null => {
      if (typeof row !== "object" || row === null || Array.isArray(row)) return null;
      const rawNode = "node" in row ? row.node : undefined;
      const node = typeof rawNode === "string" ? rawNode.trim() : "";
      if (!node) return null;
      const rawPartners = "replication_partners" in row ? row.replication_partners : undefined;
      const partners = Array.isArray(rawPartners)
        ? rawPartners
            .filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
            .map((entry) => entry.trim())
        : [];
      const rawAffinity = "client_affinity" in row ? row.client_affinity : undefined;
      const affinity =
        typeof rawAffinity === "string" && rawAffinity.trim().length > 0
          ? rawAffinity.trim()
          : null;
      return {
        node,
        type: normalizeApplianceType("type" in row ? row.type : undefined),
        replication_partners: partners,
        client_affinity: affinity,
      };
    })
    .filter((entry): entry is VcenterTopologyNodeInfo => entry !== null);
}

export function parseReplicationStatusPayload(
  payload: unknown,
  sourceHostId: string,
): ReplicationStatusEntry[] {
  return unwrapList(payload)
    .map((row): ReplicationStatusEntry | null => {
      if (typeof row !== "object" || row === null || Array.isArray(row)) return null;
      const rawNode = "node" in row ? row.node : undefined;
      const rawPartner = "partner" in row ? row.partner : undefined;
      const node = typeof rawNode === "string" ? rawNode.trim() : "";
      const partner = typeof rawPartner === "string" ? rawPartner.trim() : "";
      if (!node && !partner) return null;
      const rawDomain = "domain" in row ? row.domain : undefined;
      const domain =
        typeof rawDomain === "string" && rawDomain.trim().length > 0
          ? rawDomain.trim()
          : "vsphere.local";
      const rawLag = "change_lag" in row ? row.change_lag : undefined;
      const changeLag =
        typeof rawLag === "number" && Number.isFinite(rawLag) ? rawLag : null;
      const rawStatus = "status" in row ? row.status : undefined;
      return {
        source_host_id: sourceHostId,
        node: node || sourceHostId,
        partner: partner || "unknown",
        domain,
        status: normalizeReplicationStatus(rawStatus, changeLag),
        change_lag: changeLag,
      };
    })
    .filter((entry): entry is ReplicationStatusEntry => entry !== null);
}

export async function inspectVcenterTopology(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<VcenterTopologyInspection> {
  if (!transport.canExecuteLiveHttp()) {
    return {
      instance_uuid: null,
      version: host.hypervisor_version || null,
      sso_domain: null,
      nodes: [],
      replication_status: [],
      topology_api_available: false,
    };
  }

  let nodes: VcenterTopologyNodeInfo[] = [];
  let replicationStatus: ReplicationStatusEntry[] = [];
  let topologyApiAvailable = true;
  let warning: string | undefined;

  await transport.withRest(host, async (call) => {
    const nodesRes = await call("GET", "/api/vcenter/topology/nodes");
    if (nodesRes.status === 404 || nodesRes.status === 403) {
      topologyApiAvailable = false;
      warning = `Topology nodes API unavailable (HTTP ${nodesRes.status})`;
    } else if (!nodesRes.ok) {
      throw new Error(`vCenter topology nodes query failed: ${await VcenterTransport.errorText(nodesRes)}`);
    } else {
      const payload: unknown = await nodesRes.json().catch(() => []);
      nodes = parseTopologyNodesPayload(payload);
    }

    const replRes = await call("GET", "/api/vcenter/topology/replication-status");
    if (replRes.status === 404 || replRes.status === 403) {
      if (topologyApiAvailable) {
        topologyApiAvailable = false;
        warning = `Topology replication-status API unavailable (HTTP ${replRes.status})`;
      }
    } else if (!replRes.ok) {
      throw new Error(
        `vCenter topology replication-status query failed: ${await VcenterTransport.errorText(replRes)}`,
      );
    } else {
      const payload: unknown = await replRes.json().catch(() => []);
      replicationStatus = parseReplicationStatusPayload(payload, host.id);
    }
  });

  let instanceUuid: string | null = null;
  let version: string | null = host.hypervisor_version || null;

  // Best-effort SOAP ServiceContent fetch so non-ELM vCenters still report identity and version.
  try {
    const soapIdentity = await transport.withSoap(host, async (soap) => ({
      instanceUuid: soap.serviceContent.instanceUuid ?? null,
      version: soap.serviceContent.aboutVersion ?? null,
    }));
    instanceUuid = soapIdentity.instanceUuid;
    if (soapIdentity.version) {
      version = soapIdentity.version;
    }
  } catch {
    // REST-only or restricted SOAP sessions still return topology REST results.
  }

  const ssoDomain = replicationStatus.find((entry) => entry.domain.length > 0)?.domain ?? null;

  return {
    instance_uuid: instanceUuid,
    version,
    sso_domain: ssoDomain,
    nodes,
    replication_status: replicationStatus,
    topology_api_available: topologyApiAvailable,
    ...(warning ? { warning } : {}),
  };
}

export async function manageReplicationAgreement(
  transport: VcenterTransport,
  host: HypervisorHost,
  action: "create" | "delete",
  partnerHostname: string,
): Promise<DriverExecutionResult> {
  const safePartner = assertVcenterSafeAddr(partnerHostname, "partner hostname");
  const base = transport.baseUrl(host);
  const endpoint = `/api/vcenter/topology/replication-agreement?action=${action}`;
  const operation = `vcenter.topology.replication_agreement.${action}`;
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "HTTPS POST", args: [`${base}${endpoint}`, safePartner] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      operation,
      commands,
      `vCenter replication agreement ${action} with ${safePartner} prepared`,
      { host_id: host.id, action, partner_hostname: safePartner },
    );
  }

  try {
    await transport.withRest(host, async (call) => {
      const res = await call("POST", endpoint, { partner_hostname: safePartner });
      if (!res.ok) {
        throw new Error(
          `vCenter replication agreement ${action} failed: ${await VcenterTransport.errorText(res)}`,
        );
      }
    });
    return transport.okResult(
      operation,
      commands,
      `vCenter replication agreement ${action}d with ${safePartner}`,
      { host_id: host.id, action, partner_hostname: safePartner },
    );
  } catch (err: unknown) {
    return transport.failResult(operation, commands, err);
  }
}
