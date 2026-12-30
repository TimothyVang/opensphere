import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import {
  inspectVcenterTopology,
  manageReplicationAgreement,
} from "../apps/server/src/drivers/vcenter/linked-mode.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import type { FetchLike, HypervisorHost } from "../apps/server/src/drivers/vcenter/types.js";
import {
  getLinkedModeTopology,
  linkedModeRestHandler,
  manageLinkedMode,
  runFederatedSearch,
  syncAllLinkedNodes,
  type FederatedSearchResult,
} from "../apps/server/src/virtualization/vcenter-linked-mode.js";
import { linkedModeMcpModule } from "../apps/server/src/mcp/tools-linked-mode.js";
import type { ParityHttpHelpers, ParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

function createTestDb(): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE hosts (
      id TEXT PRIMARY KEY,
      cluster_id TEXT NOT NULL,
      name TEXT UNIQUE NOT NULL,
      address TEXT NOT NULL,
      driver TEXT NOT NULL,
      external_id TEXT,
      cpu_cores INTEGER NOT NULL,
      memory_mb INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'connected',
      hypervisor_version TEXT NOT NULL DEFAULT '8.0.3'
    );
    CREATE TABLE datastores (
      id TEXT PRIMARY KEY,
      datacenter_id TEXT NOT NULL,
      name TEXT UNIQUE NOT NULL,
      ds_type TEXT NOT NULL,
      capacity_gb INTEGER NOT NULL,
      free_gb INTEGER NOT NULL,
      mount_path TEXT NOT NULL,
      host_id TEXT
    );
    CREATE TABLE networks (
      id TEXT PRIMARY KEY,
      datacenter_id TEXT NOT NULL,
      name TEXT UNIQUE NOT NULL,
      switch_name TEXT NOT NULL,
      vlan_id INTEGER NOT NULL DEFAULT 0,
      cidr TEXT NOT NULL,
      host_id TEXT,
      network_type TEXT NOT NULL DEFAULT 'STANDARD_PORTGROUP'
    );
    CREATE TABLE vms (
      id TEXT PRIMARY KEY,
      host_id TEXT NOT NULL,
      name TEXT NOT NULL,
      guest_os TEXT NOT NULL,
      vcpus INTEGER NOT NULL,
      memory_mb INTEGER NOT NULL,
      power_state TEXT NOT NULL,
      ip_address TEXT
    );
  `);
  return db;
}

function seedFederatedHosts(db: DatabaseSync): void {
  db.exec(`
    INSERT INTO hosts (id, cluster_id, name, address, driver, external_id, cpu_cores, memory_mb, status, hypervisor_version)
    VALUES
      ('vc-east', 'c1', 'vc-east.lab', 'https://vc-east.lab', 'esxi-bridge', 'uuid-east', 64, 262144, 'connected', '8.0.3'),
      ('vc-west', 'c2', 'vc-west.lab', 'https://vc-west.lab', 'esxi-bridge', 'uuid-west', 64, 262144, 'connected', '8.0.3');

    INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path, host_id)
    VALUES
      ('ds-1', 'dc1', 'vsan-east-prod', 'VSAN', 10000, 6200, '/vmfs/volumes/vsan-east', 'vc-east'),
      ('ds-2', 'dc2', 'nfs-west-archive', 'NFS', 8000, 4100, '/vmfs/volumes/nfs-west', 'vc-west');

    INSERT INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, host_id, network_type)
    VALUES
      ('net-1', 'dc1', 'Prod-App-VLAN100', 'dvs-east', 100, '10.10.100.0/24', 'vc-east', 'DISTRIBUTED_PORTGROUP'),
      ('net-2', 'dc2', 'Prod-DB-VLAN200', 'dvs-west', 200, '10.20.200.0/24', 'vc-west', 'DISTRIBUTED_PORTGROUP');

    INSERT INTO vms (id, host_id, name, guest_os, vcpus, memory_mb, power_state, ip_address)
    VALUES
      ('vm-1', 'vc-east', 'prod-web-01', 'ubuntu64Guest', 4, 8192, 'poweredOn', '10.10.100.11'),
      ('vm-2', 'vc-east', 'prod-api-02', 'ubuntu64Guest', 4, 8192, 'poweredOn', '10.10.100.12'),
      ('vm-3', 'vc-west', 'prod-db-01', 'rhel9_64Guest', 8, 32768, 'poweredOn', '10.20.200.21');
  `);
}

function buildContext(
  db: DatabaseSync,
  opts?: {
    transportFactory?: (host: HypervisorHost) => VcenterTransport;
    syncHostInventory?: (hostId: string, actor: string) => Promise<{ host_id: string; imported: number; updated: number; removed: number; total: number }>;
    audits?: Array<{ actor: string; action: string; target: string; status: string }>;
  },
): ParityServerContext {
  const audits = opts?.audits ?? [];
  const defaultTransport = new VcenterTransport();
  return {
    db,
    sso: {
      recordAudit(actor: string, action: string, target: string, status: string) {
        audits.push({ actor, action, target, status });
      },
    } as unknown as ParityServerContext["sso"],
    fleet: {
      async syncHostInventory(hostId: string, actor: string) {
        if (opts?.syncHostInventory) return opts.syncHostInventory(hostId, actor);
        return { host_id: hostId, imported: 1, updated: 2, removed: 0, total: 3 };
      },
    } as unknown as ParityServerContext["fleet"],
    sdn: {} as ParityServerContext["sdn"],
    drivers: {} as ParityServerContext["drivers"],
    dataDir: "",
    vcenterFor: (host) => (opts?.transportFactory ? opts.transportFactory(host) : defaultTransport),
    getHost(hostId: string): HypervisorHost {
      const row = db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
      if (!row) throw new Error(`Host ${hostId} not found`);
      return {
        id: String(row.id),
        name: String(row.name),
        address: String(row.address),
        driver: String(row.driver) as HypervisorHost["driver"],
        cpu_cores: Number(row.cpu_cores),
        memory_mb: Number(row.memory_mb),
        hypervisor_version: String(row.hypervisor_version ?? ""),
      };
    },
    getVmAndHost: () => {
      throw new Error("not used");
    },
  };
}

function mockHttp(opts: {
  method: string;
  pathname: string;
  search?: string;
  body?: Record<string, unknown>;
  role?: "ReadOnly" | "Operator" | "Administrator";
}): {
  http: ParityHttpHelpers;
  result: { status: number; payload: unknown; requiredRoles: string[] };
} {
  const result = { status: 0, payload: null as unknown, requiredRoles: [] as string[] };
  const roleRank = { ReadOnly: 1, Operator: 2, Administrator: 3 };
  const activeRole = opts.role ?? "Administrator";

  const http = {
    req: {},
    res: {},
    url: new URL(`http://localhost${opts.pathname}${opts.search ?? ""}`),
    pathname: opts.pathname,
    method: opts.method,
    clientIp: "127.0.0.1",
    requireAuth(minRole: "ReadOnly" | "Operator" | "Administrator") {
      result.requiredRoles.push(minRole);
      if (roleRank[activeRole] < roleRank[minRole]) {
        result.status = 403;
        result.payload = { title: "Forbidden" };
        return null;
      }
      return { username: "tester", role: activeRole };
    },
    readJsonBody: async () => opts.body ?? {},
    readRawBuffer: async () => Buffer.alloc(0),
    sendJson(status: number, payload: unknown) {
      result.status = status;
      result.payload = payload;
    },
    sendProblem(status: number, title: string, detail: string) {
      result.status = status;
      result.payload = { title, detail };
    },
    replyIdem(status: number, payload: unknown) {
      result.status = status;
      result.payload = payload;
    },
  } as unknown as ParityHttpHelpers;

  return { http, result };
}

test("multi-host topology aggregates inventory counts and activates Linked Mode for shared domain", async () => {
  const db = createTestDb();
  seedFederatedHosts(db);
  const ctx = buildContext(db);

  const topology = await getLinkedModeTopology(ctx);
  assert.equal(topology.federated_count, 2);
  assert.equal(topology.linked_mode_active, true);
  assert.deepEqual(topology.sso_domains, ["vsphere.local"]);

  const east = topology.nodes.find((n) => n.host_id === "vc-east");
  const west = topology.nodes.find((n) => n.host_id === "vc-west");
  assert.ok(east && west);
  assert.equal(east.vm_count, 2);
  assert.equal(east.datastore_count, 1);
  assert.equal(east.network_count, 1);
  assert.equal(west.vm_count, 1);
  assert.equal(west.datastore_count, 1);
  assert.equal(west.network_count, 1);

  const single = await getLinkedModeTopology(ctx, "vc-east");
  assert.equal(single.federated_count, 1);
  assert.equal(single.linked_mode_active, false);
});

test("federated_search finds VMs, hosts, datastores, and networks with host provenance", () => {
  const db = createTestDb();
  seedFederatedHosts(db);
  const ctx = buildContext(db);

  const prod = runFederatedSearch(ctx, "PROD");
  assert.equal(prod.vms.length, 3);
  assert.equal(prod.datastores.length, 1);
  assert.equal(prod.networks.length, 2);
  assert.equal(prod.hosts.length, 0);
  assert.equal(prod.total, 6);
  assert.equal(prod.vms.find((v) => v.id === "vm-3")?.host_name, "vc-west.lab");

  const westOnly = runFederatedSearch(ctx, "west", ["host", "datastore"]);
  assert.equal(westOnly.hosts.length, 1);
  assert.equal(westOnly.datastores.length, 1);
  assert.equal(westOnly.vms.length, 0);
  assert.equal(westOnly.networks.length, 0);
});

test("sync_all_nodes continues across failures and records audit trail", async () => {
  const db = createTestDb();
  seedFederatedHosts(db);
  const audits: Array<{ actor: string; action: string; target: string; status: string }> = [];
  const ctx = buildContext(db, {
    audits,
    syncHostInventory: async (hostId) => {
      if (hostId === "vc-west") throw new Error("vCenter west unreachable");
      return { host_id: hostId, imported: 2, updated: 1, removed: 0, total: 3 };
    },
  });

  const sync = await syncAllLinkedNodes(ctx, "admin");
  assert.equal(sync.total, 2);
  assert.equal(sync.succeeded, 1);
  assert.equal(sync.failed, 1);
  assert.equal(sync.results.find((r) => r.host_id === "vc-east")?.ok, true);
  assert.equal(sync.results.find((r) => r.host_id === "vc-west")?.ok, false);
  assert.match(sync.results.find((r) => r.host_id === "vc-west")?.error ?? "", /unreachable/);
  assert.equal(audits.length, 1);
  assert.equal(audits[0]?.action, "vcenter.linked_mode.sync_all_nodes");
  assert.equal(audits[0]?.status, "error");
});

test("REST handler enforces ReadOnly vs Administrator RBAC and validates actions", async () => {
  const db = createTestDb();
  seedFederatedHosts(db);
  const ctx = buildContext(db);

  const topoReq = mockHttp({
    method: "GET",
    pathname: "/api/v1/vcenter/linked-mode/topology",
    role: "ReadOnly",
  });
  assert.equal(await linkedModeRestHandler(ctx, topoReq.http), true);
  assert.equal(topoReq.result.status, 200);

  const searchReq = mockHttp({
    method: "POST",
    pathname: "/api/v1/vcenter/linked-mode/actions",
    body: { action: "federated_search", query: "prod-web" },
    role: "ReadOnly",
  });
  assert.equal(await linkedModeRestHandler(ctx, searchReq.http), true);
  assert.equal(searchReq.result.status, 200);
  const searchPayload = searchReq.result.payload as FederatedSearchResult;
  assert.equal(searchPayload.vms.length, 1);

  const deniedSync = mockHttp({
    method: "POST",
    pathname: "/api/v1/vcenter/linked-mode/actions",
    body: { action: "sync_all_nodes" },
    role: "ReadOnly",
  });
  assert.equal(await linkedModeRestHandler(ctx, deniedSync.http), true);
  assert.equal(deniedSync.result.status, 403);
  assert.ok(deniedSync.result.requiredRoles.includes("Administrator"));

  const badAction = mockHttp({
    method: "POST",
    pathname: "/api/v1/vcenter/linked-mode/actions",
    body: { action: "drop_domain" },
    role: "Administrator",
  });
  assert.equal(await linkedModeRestHandler(ctx, badAction.http), true);
  assert.equal(badAction.result.status, 400);
});

test("MCP linked mode tools enforce schema strictness, dry_run planning, and partner validation", async () => {
  const db = createTestDb();
  seedFederatedHosts(db);
  const ctx = buildContext(db);
  const principal = { username: "admin", role: "Administrator" } as never;

  const readTool = linkedModeMcpModule.tools.find((t) => t.name === "opensphere_get_linked_mode_topology");
  const manageTool = linkedModeMcpModule.tools.find((t) => t.name === "opensphere_manage_linked_mode");
  assert.equal(readTool?.minRole, "ReadOnly");
  assert.equal(manageTool?.minRole, "Administrator");
  assert.equal(manageTool?.mutating, true);
  assert.equal(manageTool?.inputSchema.additionalProperties, false);

  const missingQuery = await linkedModeMcpModule.planDryRun?.(
    "opensphere_manage_linked_mode",
    { action: "federated_search" },
    ctx,
    principal,
  );
  assert.equal(missingQuery?.valid, false);
  assert.match(missingQuery?.errors.join(" ") ?? "", /query is required/);

  const badPartner = await linkedModeMcpModule.planDryRun?.(
    "opensphere_manage_linked_mode",
    { action: "create_replication_agreement", host_id: "vc-east", partner_hostname: "vc-west.lab;rm -rf /" },
    ctx,
    principal,
  );
  assert.equal(badPartner?.valid, false);

  const validDelete = await linkedModeMcpModule.planDryRun?.(
    "opensphere_manage_linked_mode",
    { action: "delete_replication_agreement", host_id: "vc-east", partner_hostname: "vc-west.lab" },
    ctx,
    principal,
  );
  assert.equal(validDelete?.valid, true);
  assert.equal(validDelete?.warnings.length, 1);

  const syncPlan = await linkedModeMcpModule.planDryRun?.(
    "opensphere_manage_linked_mode",
    { action: "sync_all_nodes" },
    ctx,
    principal,
  );
  assert.equal(syncPlan?.valid, true);
  assert.equal(syncPlan?.plan.target_count, 2);
});

test("live REST driver parses topologysvc nodes, replication-status, and manages replication agreements", async () => {
  const host: HypervisorHost = {
    id: "vc-east",
    name: "vc-east.lab",
    address: "https://vc-east.lab",
    driver: "esxi-bridge",
    cpu_cores: 64,
    memory_mb: 262144,
    hypervisor_version: "8.0.2",
  };
  const calls: Array<{ method: string; url: string; body?: string }> = [];
  const fetchMock: FetchLike = async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? init.body : undefined;
    calls.push({ method, url, body });

    if (url.endsWith("/api/session") && method === "POST") {
      return new Response(JSON.stringify("sess-token-123"), { status: 200 });
    }
    if (url.endsWith("/api/session") && method === "DELETE") {
      return new Response(null, { status: 204 });
    }
    if (url.endsWith("/api/vcenter/topology/nodes")) {
      return new Response(
        JSON.stringify([
          {
            node: "vc-east.lab",
            type: "VCSA_EMBEDDED",
            replication_partners: ["vc-west.lab"],
            client_affinity: null,
          },
          {
            node: "vc-west.lab",
            type: "VCSA_EMBEDDED",
            replication_partners: ["vc-east.lab"],
            client_affinity: null,
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/api/vcenter/topology/replication-status")) {
      return new Response(
        JSON.stringify([
          {
            node: "vc-east.lab",
            domain: "corp.local",
            partner: "vc-west.lab",
            status: "IN_SYNC",
            change_lag: 0,
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/vcenter/topology/replication-agreement?action=create")) {
      return new Response(null, { status: 204 });
    }
    if (url.includes("/api/vcenter/topology/replication-agreement?action=delete")) {
      return new Response(null, { status: 204 });
    }
    if (url.endsWith("/sdk")) {
      return new Response(
        `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><sessionManager>SessionManager</sessionManager><propertyCollector>propertyCollector</propertyCollector><rootFolder>group-d1</rootFolder><viewManager>ViewManager</viewManager><taskManager>TaskManager</taskManager><eventManager>EventManager</eventManager><perfManager>PerfMgr</perfManager><fileManager>FileManager</fileManager><ovfManager>OvfManager</ovfManager><customizationSpecManager>CustomizationSpecManager</customizationSpecManager><about><instanceUuid>11111111-2222-3333-4444-555555555555</instanceUuid><version>8.0.3</version></about></returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>`,
        { status: 200, headers: { "Content-Type": "text/xml" } },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const transport = new VcenterTransport(fetchMock, true);
  const inspected = await inspectVcenterTopology(transport, host);
  assert.equal(inspected.topology_api_available, true);
  assert.equal(inspected.instance_uuid, "11111111-2222-3333-4444-555555555555");
  assert.equal(inspected.version, "8.0.3");
  assert.equal(inspected.sso_domain, "corp.local");
  assert.equal(inspected.nodes.length, 2);
  assert.deepEqual(inspected.nodes[0]?.replication_partners, ["vc-west.lab"]);
  assert.equal(inspected.replication_status.length, 1);
  assert.equal(inspected.replication_status[0]?.status, "IN_SYNC");
  assert.equal(inspected.replication_status[0]?.change_lag, 0);

  const created = await manageReplicationAgreement(transport, host, "create", "vc-west.lab");
  assert.equal(created.ok, true);
  assert.equal(created.live_executed, true);
  const createCall = calls.find((c) => c.url.includes("replication-agreement?action=create"));
  assert.ok(createCall);
  assert.deepEqual(JSON.parse(createCall.body ?? "{}"), { partner_hostname: "vc-west.lab" });

  const deleted = await manageReplicationAgreement(transport, host, "delete", "vc-west.lab");
  assert.equal(deleted.ok, true);
  assert.ok(calls.some((c) => c.url.includes("replication-agreement?action=delete")));

  const db = createTestDb();
  seedFederatedHosts(db);
  const ctx = buildContext(db, { transportFactory: () => transport });
  const enriched = await getLinkedModeTopology(ctx, "vc-east");
  assert.equal(enriched.linked_mode_active, true);
  assert.deepEqual(enriched.sso_domains, ["corp.local"]);
  assert.equal(enriched.nodes[0]?.instance_uuid, "11111111-2222-3333-4444-555555555555");
  assert.deepEqual(enriched.nodes[0]?.replication_partners, ["vc-west.lab"]);

  const managed = await manageLinkedMode(
    ctx,
    { action: "create_replication_agreement", host_id: "vc-east", partner_hostname: "vc-west.lab" },
    "admin",
  );
  assert.ok(managed !== null && typeof managed === "object" && "host_id" in managed);
  assert.equal(managed.host_id, "vc-east");
});

test("inspectVcenterTopology degrades gracefully on 404/403 non-ELM vCenters while preserving SOAP identity", async () => {
  const host: HypervisorHost = {
    id: "vc-standalone",
    name: "vc-standalone.lab",
    address: "https://vc-standalone.lab",
    driver: "esxi-bridge",
    cpu_cores: 16,
    memory_mb: 65536,
    hypervisor_version: "8.0.1",
  };
  const fetchMock: FetchLike = async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    if (url.endsWith("/api/session") && method === "POST") {
      return new Response(JSON.stringify("sess-standalone"), { status: 200 });
    }
    if (url.endsWith("/api/session") && method === "DELETE") {
      return new Response(null, { status: 204 });
    }
    if (url.includes("/api/vcenter/topology/")) {
      return new Response(JSON.stringify({ error_type: "NOT_FOUND" }), { status: 404 });
    }
    if (url.endsWith("/sdk")) {
      return new Response(
        `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><sessionManager>SessionManager</sessionManager><propertyCollector>propertyCollector</propertyCollector><rootFolder>group-d1</rootFolder><viewManager>ViewManager</viewManager><taskManager>TaskManager</taskManager><eventManager>EventManager</eventManager><perfManager>PerfMgr</perfManager><fileManager>FileManager</fileManager><ovfManager>OvfManager</ovfManager><customizationSpecManager>CustomizationSpecManager</customizationSpecManager><about><instanceUuid>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</instanceUuid><version>8.0.3</version></about></returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>`,
        { status: 200, headers: { "Content-Type": "text/xml" } },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const transport = new VcenterTransport(fetchMock, true);
  const inspected = await inspectVcenterTopology(transport, host);
  assert.equal(inspected.topology_api_available, false);
  assert.equal(inspected.instance_uuid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
  assert.equal(inspected.version, "8.0.3");
  assert.equal(inspected.nodes.length, 0);
  assert.equal(inspected.replication_status.length, 0);
  assert.match(inspected.warning ?? "", /404/);
});
