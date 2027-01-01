/**
 * Control-Plane REST + MCP Parity Module for Hostd Enterprise Storage (SAN/Ceph/ZFS),
 * Enterprise Networking (VLAN/LACP/OVS DFW/EVPN/SR-IOV/QoS/SPAN), Fencing, PCIe & Capabilities (SPEC-01..SPEC-05).
 */
import crypto from "node:crypto";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { isLiveDriversEnabled } from "../drivers/index.js";
import { hostdBaseUrl, scrubSecrets } from "./host-services.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

async function proxyToHostd(
  ctx: ParityServerContext,
  hostId: string,
  method: string,
  hostPath: string,
  body?: unknown,
  dryRun = false,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const host = ctx.db.prepare("SELECT id, name, address, driver FROM hosts WHERE id = ?").get(hostId) as
    | { id: string; name: string; address: string; driver: string }
    | undefined;
  if (!host) return { status: 404, body: { error: `Host ${hostId} not found` } };
  if (host.driver !== "hostd") return { status: 400, body: { error: `Host ${host.name} uses driver '${host.driver}'; requires 'hostd'` } };
  const url = `${hostdBaseUrl(host.address)}${hostPath}`;
  if (dryRun || !isLiveDriversEnabled()) {
    return {
      status: 200,
      body: {
        dry_run: true,
        live_executed: false,
        host_id: host.id,
        host_name: host.name,
        planned_call: { method, url, ...(body !== undefined ? { body: scrubSecrets(body) } : {}) },
      },
    };
  }
  const token = process.env.OPENSPHERE_HOSTD_TOKEN || "";
  const r = await fetch(url, {
    method,
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(30_000),
  });
  const text = await r.text();
  let parsed: unknown = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // non-JSON body
  }
  return {
    status: r.ok ? 200 : r.status || 502,
    body: {
      live_executed: true,
      host_id: host.id,
      host_name: host.name,
      result: scrubSecrets(parsed),
    },
  };
}

export const hostEnterpriseRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;

  // ---- SPEC-02: Control-Plane SAN Endpoints ----
  const sanMatch = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/storage\/san\/(iscsi\/discover|iscsi\/login|iscsi\/logout|iscsi\/sessions|fc|fc\/rescan|nvme\/discover|nvme\/connect|nvme\/disconnect|lvm-shared|targets)$/);
  if (sanMatch) {
    const hostId = decodeURIComponent(sanMatch[1]);
    const sub = sanMatch[2];
    const isRead = method === "GET" && (sub === "iscsi/sessions" || sub === "fc" || sub === "targets");
    const auth = http.requireAuth(isRead ? "ReadOnly" : "Administrator");
    if (!auth) return true;
    if (sub === "targets" && method === "GET") {
      const rows = ctx.db.prepare("SELECT * FROM san_targets WHERE host_id = ? ORDER BY created_at DESC").all(hostId);
      http.sendJson(200, { host_id: hostId, items: rows });
      return true;
    }
    const body = method === "GET" ? undefined : await http.readJsonBody();
    const out = await proxyToHostd(ctx, hostId, method, `/host/v1/storage/san/${sub}`, body, body?.dry_run === true);
    if ((sub === "iscsi/login" || sub === "nvme/connect") && body && method === "POST" && out.body.live_executed === true && out.status < 300) {
      const id = `san-${crypto.randomUUID().slice(0, 8)}`;
      const protocol = sub.startsWith("iscsi") ? "iscsi" : "nvmeof";
      const portal = String(body.portal || body.addr || "");
      const targetName = String(body.iqn || body.nqn || "");
      if (portal && targetName) {
        ctx.db.prepare(
          "INSERT INTO san_targets (id, host_id, protocol, portal_or_wwpn, iqn_or_nqn, chap_user, multipath_wwid, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'connected', ?)",
        ).run(id, hostId, protocol, portal, targetName, body.chap_username ? String(body.chap_username) : null, body.multipath_wwid ? String(body.multipath_wwid) : (body.multipath_alias ? String(body.multipath_alias) : null), new Date().toISOString());
      }
    }
    if (!isRead) ctx.sso.recordAudit(auth.username, `san.${sub.replace(/\//g, ".")}`, hostId, out.status < 300 ? "success" : "error", { status: out.status });
    http.sendJson(out.status, out.body);
    return true;
  }

  const mpMatch = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/storage\/multipath(\/reload)?$/);
  if (mpMatch) {
    const hostId = decodeURIComponent(mpMatch[1]);
    const isReload = !!mpMatch[2];
    const auth = http.requireAuth(isReload ? "Administrator" : "ReadOnly");
    if (!auth) return true;
    const out = await proxyToHostd(ctx, hostId, isReload ? "POST" : "GET", `/host/v1/storage/multipath${isReload ? "/reload" : ""}`);
    http.sendJson(out.status, out.body);
    return true;
  }

  // ---- SPEC-04: Control-Plane Ceph & ZFS REST Endpoints ----
  const cephCluster = pathname.match(/^\/api\/v1\/clusters\/([^/]+)\/ceph\/(status|mon\/add|mon\/remove|mgr\/add|ec-pool|fs)$/);
  if (cephCluster) {
    const clusterId = decodeURIComponent(cephCluster[1]);
    const op = cephCluster[2];
    const auth = http.requireAuth(op === "status" ? "ReadOnly" : "Administrator");
    if (!auth) return true;
    const hosts = ctx.db.prepare("SELECT id, name, address FROM hosts WHERE cluster_id = ? AND driver = 'hostd' ORDER BY name").all(clusterId) as Array<{ id: string; name: string; address: string }>;
    if (!hosts.length) {
      http.sendJson(404, { error: `No hostd hosts found in cluster ${clusterId}` });
      return true;
    }
    const body = method === "GET" ? undefined : await http.readJsonBody();
    const targetHostId = typeof body?.host_id === "string" ? body.host_id : hosts[0].id;
    const out = await proxyToHostd(ctx, targetHostId, op === "status" ? "GET" : "POST", `/host/v1/storage/ceph/${op}`, body);
    http.sendJson(out.status, { cluster_id: clusterId, ...out.body });
    return true;
  }

  const zfsHost = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/storage\/zfs\/(pools|pools\/([^/]+)\/(scrub|health))$/);
  if (zfsHost) {
    const hostId = decodeURIComponent(zfsHost[1]);
    const tail = zfsHost[2];
    const isRead = method === "GET";
    const auth = http.requireAuth(isRead ? "ReadOnly" : "Administrator");
    if (!auth) return true;
    const body = isRead ? undefined : await http.readJsonBody();
    const out = await proxyToHostd(ctx, hostId, method, `/host/v1/storage/zfs/${tail}`, body);
    http.sendJson(out.status, out.body);
    return true;
  }

  // ---- SPEC-03: Control-Plane Enterprise Host Networking + OVS DFW ----
  const netHost = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/network\/(bonds|vlans|evpn|anti-spoof|qos|sriov|span)$/);
  if (netHost) {
    const hostId = decodeURIComponent(netHost[1]);
    const sub = netHost[2];
    const isRead = method === "GET" && sub === "bonds";
    const auth = http.requireAuth(isRead ? "ReadOnly" : "Administrator");
    if (!auth) return true;
    const body = isRead ? undefined : await http.readJsonBody();
    const out = await proxyToHostd(ctx, hostId, method, `/host/v1/network/${sub}`, body);
    http.sendJson(out.status, out.body);
    return true;
  }

  const ovsDfwCluster = pathname.match(/^\/api\/v1\/clusters\/([^/]+)\/dfw\/ovs$/);
  if (ovsDfwCluster && method === "POST") {
    const auth = http.requireAuth("Administrator");
    if (!auth) return true;
    const clusterId = decodeURIComponent(ovsDfwCluster[1]);
    const body = await http.readJsonBody();
    const compiled = ctx.sdn.compileOvsFlows();
    const bridge = typeof body.bridge === "string" && body.bridge ? body.bridge : compiled.bridges[0] || "br-opensphere";
    const flows = compiled.flows
      .filter((f) => f.bridge === bridge || !body.bridge)
      .map((f) => ({ table: f.table, priority: f.priority, match: f.match, actions: f.actions }));
    const hosts = ctx.db.prepare("SELECT id, name FROM hosts WHERE cluster_id = ? AND driver = 'hostd' ORDER BY name").all(clusterId) as Array<{ id: string; name: string }>;
    const results = await Promise.all(hosts.map((h) => proxyToHostd(ctx, h.id, "POST", "/host/v1/network/dfw/ovs", { bridge, flows })));
    ctx.sso.recordAudit(auth.username, "dfw.ovs.apply", clusterId, "success", { bridge, flows_count: flows.length, hosts: hosts.length });
    http.sendJson(200, { cluster_id: clusterId, bridge, sha256: compiled.sha256, flows_count: flows.length, hosts: results.map((r) => r.body) });
    return true;
  }

  // ---- SPEC-01: Host Capabilities & PCIe Devices ----
  const hostCap = pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/(capabilities|hardware\/pci)$/);
  if (hostCap && method === "GET") {
    const auth = http.requireAuth("ReadOnly");
    if (!auth) return true;
    const out = await proxyToHostd(ctx, decodeURIComponent(hostCap[1]), "GET", `/host/v1/${hostCap[2]}`);
    http.sendJson(out.status, out.body);
    return true;
  }

  return false;
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_manage_host_san",
    title: "Manage Host SAN Storage",
    description: "Connect an OpenSphere bare-metal host to shared storage: iSCSI, Fibre Channel, NVMe-oF, or a shared LVM datastore. Check the paths afterwards with opensphere_list_san_multipath. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    tags: ["storage", "san", "hostd"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["host_id", "operation"],
      properties: {
        host_id: SAFE_ID_PROP,
        operation: { type: "string", enum: ["iscsi_discover", "iscsi_login", "iscsi_logout", "fc_rescan", "nvme_discover", "nvme_connect", "nvme_disconnect", "create_lvm_shared"] },
        portal: { type: "string", maxLength: 256 },
        addr: { type: "string", maxLength: 256 },
        port: { type: "integer", minimum: 1, maximum: 65535 },
        transport: { type: "string", enum: ["tcp", "rdma"] },
        iqn: { type: "string", maxLength: 256 },
        nqn: { type: "string", maxLength: 256 },
        chap_username: { type: "string", maxLength: 128 },
        chap_password: { type: "string", maxLength: 256 },
        mutual_chap_username: { type: "string", maxLength: 128 },
        mutual_chap_password: { type: "string", maxLength: 256 },
        multipath_alias: { type: "string", maxLength: 64 },
        vg_name: { type: "string", maxLength: 64 },
        lock_type: { type: "string", enum: ["sanlock", "dlm"] },
        devices: { type: "array", maxItems: 16, items: { type: "string", maxLength: 128 } },
        datastore: { type: "string", maxLength: 64 },
        dry_run: DRY_RUN_PROP,
      },
    },
  },
  {
    name: "opensphere_list_san_multipath",
    title: "List Host SAN Multipath LUNs",
    description: "List the multipath block devices of an OpenSphere bare-metal host, with active and failed path counts, and its Fibre Channel adapters. Use it after opensphere_manage_host_san to check the result. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    tags: ["storage", "san", "multipath"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["host_id"],
      properties: { host_id: SAFE_ID_PROP },
    },
  },
  {
    name: "opensphere_manage_host_network_enterprise",
    title: "Manage Host Enterprise Networking",
    description: "Configure advanced networking on an OpenSphere bare-metal host: LACP bonds, VLAN and QinQ trunks, BGP-EVPN, port QoS, SR-IOV or Open vSwitch firewall rules. A wrong change can cut the host off, so use dry_run=true first.",
    minRole: "Administrator",
    mutating: true,
    tags: ["network", "sdn", "hostd"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["host_id", "operation"],
      properties: {
        host_id: SAFE_ID_PROP,
        operation: { type: "string", enum: ["configure_bond", "configure_vlan", "generate_evpn", "apply_ovs_dfw", "apply_qos", "configure_sriov"] },
        bridge: { type: "string", maxLength: 64 },
        name: { type: "string", maxLength: 64 },
        mode: { type: "string", maxLength: 32 },
        slaves: { type: "array", maxItems: 8, items: { type: "string", maxLength: 32 } },
        lacp_rate: { type: "string", enum: ["fast", "slow"] },
        xmit_hash_policy: { type: "string", enum: ["layer2", "layer2+3", "layer3+4"] },
        mtu: { type: "integer", minimum: 1280, maximum: 9216 },
        datapath: { type: "string", enum: ["linux", "ovs"] },
        ovs_bridge: { type: "string", maxLength: 64 },
        port: { type: "string", maxLength: 64 },
        access_vlan: { type: "integer", minimum: 1, maximum: 4094 },
        trunks: { type: "array", maxItems: 128, items: { type: "integer", minimum: 1, maximum: 4094 } },
        qinq_outer_vlan: { type: "integer", minimum: 1, maximum: 4094 },
        asn: { type: "integer", minimum: 1, maximum: 4294967295 },
        router_id: { type: "string", maxLength: 64 },
        neighbors: {
          type: "array",
          maxItems: 64,
          items: {
            type: "object",
            additionalProperties: false,
            required: ["ip", "remote_asn"],
            properties: {
              ip: { type: "string", maxLength: 64 },
              remote_asn: { type: "integer", minimum: 1, maximum: 4294967295 },
            },
          },
        },
        vnis: {
          type: "array",
          maxItems: 256,
          items: {
            type: "object",
            additionalProperties: false,
            required: ["vni"],
            properties: {
              vni: { type: "integer", minimum: 1, maximum: 16777215 },
              vrf: { type: "string", maxLength: 64 },
              anycast_gateway_cidr: { type: "string", maxLength: 64 },
            },
          },
        },
        ifname: { type: "string", maxLength: 64 },
        egress_mbps: { type: "number", minimum: 1, maximum: 400000 },
        ingress_mbps: { type: "number", minimum: 1, maximum: 400000 },
        burst_kb: { type: "integer", minimum: 16, maximum: 65536 },
        pci_address: { type: "string", maxLength: 32 },
        num_vfs: { type: "integer", minimum: 0, maximum: 256 },
        dry_run: DRY_RUN_PROP,
      },
    },
  },
];

/** SAN operations: the hostd route each one calls and the arguments it cannot run without. */
const SAN_OPS: Record<string, { path: string; needs: string[] }> = {
  iscsi_discover: { path: "/host/v1/storage/san/iscsi/discover", needs: ["portal"] },
  iscsi_login: { path: "/host/v1/storage/san/iscsi/login", needs: ["portal", "iqn"] },
  iscsi_logout: { path: "/host/v1/storage/san/iscsi/logout", needs: ["portal", "iqn"] },
  fc_rescan: { path: "/host/v1/storage/san/fc/rescan", needs: [] },
  nvme_discover: { path: "/host/v1/storage/san/nvme/discover", needs: ["addr"] },
  nvme_connect: { path: "/host/v1/storage/san/nvme/connect", needs: ["addr", "nqn"] },
  nvme_disconnect: { path: "/host/v1/storage/san/nvme/disconnect", needs: ["nqn"] },
  create_lvm_shared: { path: "/host/v1/storage/san/lvm-shared", needs: ["vg_name", "devices"] },
};

const NETWORK_OPS: Record<string, string> = {
  configure_bond: "/host/v1/network/bonds",
  configure_vlan: "/host/v1/network/vlans",
  generate_evpn: "/host/v1/network/evpn",
  apply_ovs_dfw: "/host/v1/network/dfw/ovs",
  apply_qos: "/host/v1/network/qos",
  configure_sriov: "/host/v1/network/sriov",
};

/** The hostd call a SAN or enterprise-network tool request maps to; throws when the request cannot run. */
function hostdCallFor(name: string, args: Record<string, unknown>, ctx: ParityServerContext): { path: string; body: unknown } {
  const op = String(args.operation);
  if (name === "opensphere_manage_host_san") {
    const def = SAN_OPS[op];
    if (!def) throw new Error(`Unknown SAN operation ${op}`);
    const missing = def.needs.filter((k) => args[k] === undefined || args[k] === "" || (Array.isArray(args[k]) && (args[k] as unknown[]).length === 0));
    if (missing.length) throw new Error(`${op} needs ${missing.join(", ")}`);
    return { path: def.path, body: args };
  }
  const path = NETWORK_OPS[op];
  if (!path) throw new Error(`Unknown network operation ${op}`);
  const body = op === "apply_ovs_dfw"
    ? {
        bridge: String(args.bridge || "br-opensphere"),
        flows: ctx.sdn.compileOvsFlows().flows.map((f) => ({ table: f.table, priority: f.priority, match: f.match, actions: f.actions })),
      }
    : args;
  return { path, body };
}

/** dry_run: the exact hostd call the request would make, or why it cannot run. */
async function planHostdCall(name: string, args: Record<string, unknown>, ctx: ParityServerContext): Promise<DryRunEnvelope> {
  const fail = (error: string): DryRunEnvelope => ({ valid: false, errors: [error], warnings: [], plan: {} });
  try {
    const call = hostdCallFor(name, args, ctx);
    const out = await proxyToHostd(ctx, String(args.host_id), "POST", call.path, call.body, true);
    return out.status >= 400 ? fail(String(out.body.error)) : { valid: true, errors: [], warnings: [], plan: out.body };
  } catch (err) {
    return fail(err instanceof Error ? err.message : String(err));
  }
}

/** A refused or failed hostd call becomes a tool error, so a caller cannot read it as success. */
function assertHostdOk(out: { status: number; body: Record<string, unknown> }): void {
  if (out.status < 400) return;
  const result = out.body.result;
  const detail = out.body.error ?? (result && typeof result === "object" && "error" in result ? result.error : result);
  throw new Error(`hostd call failed (HTTP ${out.status}): ${String(detail).trim()}`);
}

export const hostEnterpriseMcpModule: ParityMcpModule = {
  tools: TOOLS,

  planDryRun(name, args, ctx, _principal) {
    if (name !== "opensphere_manage_host_san" && name !== "opensphere_manage_host_network_enterprise") return undefined;
    return planHostdCall(name, args, ctx);
  },

  async execute(name, args, ctx, principal) {
    if (name === "opensphere_list_san_multipath") {
      const hostId = String(args.host_id);
      const [mp, fc] = await Promise.all([
        proxyToHostd(ctx, hostId, "GET", "/host/v1/storage/multipath"),
        proxyToHostd(ctx, hostId, "GET", "/host/v1/storage/san/fc"),
      ]);
      return {
        ...mp.body,
        multipath: mp.body.result ?? mp.body.planned_call ?? null,
        fc_hbas: fc.body.result ?? fc.body.planned_call ?? null,
      };
    }
    if (name === "opensphere_manage_host_san") {
      const hostId = String(args.host_id);
      const op = String(args.operation);
      const call = hostdCallFor(name, args, ctx);
      const out = await proxyToHostd(ctx, hostId, "POST", call.path, call.body, args.dry_run === true);
      if ((op === "iscsi_login" || op === "nvme_connect") && out.body.live_executed === true && out.status < 300) {
        const id = `san-${crypto.randomUUID().slice(0, 8)}`;
        const protocol = op === "iscsi_login" ? "iscsi" : "nvmeof";
        const portal = String(args.portal || args.addr || "");
        const targetName = String(args.iqn || args.nqn || "");
        if (portal && targetName) {
          ctx.db.prepare(
            "INSERT INTO san_targets (id, host_id, protocol, portal_or_wwpn, iqn_or_nqn, chap_user, multipath_wwid, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'connected', ?)",
          ).run(id, hostId, protocol, portal, targetName, args.chap_username ? String(args.chap_username) : null, args.multipath_alias ? String(args.multipath_alias) : null, new Date().toISOString());
        }
      }
      ctx.sso.recordAudit(principal.username, `mcp.san.${op}`, hostId, out.status < 300 ? "success" : "error", { dry_run: args.dry_run === true });
      assertHostdOk(out);
      return out.body;
    }
    if (name === "opensphere_manage_host_network_enterprise") {
      const hostId = String(args.host_id);
      const op = String(args.operation);
      const call = hostdCallFor(name, args, ctx);
      const out = await proxyToHostd(ctx, hostId, "POST", call.path, call.body, args.dry_run === true);
      ctx.sso.recordAudit(principal.username, `mcp.network.${op}`, hostId, out.status < 300 ? "success" : "error", { dry_run: args.dry_run === true });
      assertHostdOk(out);
      return out.body;
    }
    return undefined;
  },
};
