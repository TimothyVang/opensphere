import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import {
  EsxiBridgeAdapter,
  HypervisorDriverRegistry,
  type HypervisorHost,
  type HypervisorVmSpec,
} from "../apps/server/src/drivers/index.js";
import {
  listVcenterRelocateTargets,
  relocateVcenterVm,
} from "../apps/server/src/drivers/vcenter/relocate.js";
import { VcenterTransport } from "../apps/server/src/drivers/vcenter/transport.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { relocateMcpModule } from "../apps/server/src/mcp/tools-relocate.js";
import {
  PARITY_MCP_MODULES,
  PARITY_REST_HANDLERS,
} from "../apps/server/src/virtualization/parity-registry.js";
import { relocateRestHandler } from "../apps/server/src/virtualization/vcenter-relocate.js";

if (!PARITY_REST_HANDLERS.includes(relocateRestHandler)) {
  PARITY_REST_HANDLERS.push(relocateRestHandler);
}
if (!PARITY_MCP_MODULES.includes(relocateMcpModule)) {
  PARITY_MCP_MODULES.push(relocateMcpModule);
  for (const tool of relocateMcpModule.tools) {
    if (!MCP_TOOLS.some((existing) => existing.name === tool.name)) {
      MCP_TOOLS.push(tool);
    }
  }
}

interface FakeVmState {
  vm: string;
  name: string;
  power_state: string;
  cpu_count: number;
  memory_size_MiB: number;
  host: string;
  datastore: string;
  resource_pool: string;
  disks: Record<string, { capacity: number; datastore: string }>;
}

interface FakeRelocateOptions {
  esxiHosts?: Array<{
    host: string;
    name: string;
    connection_state: string;
    power_state: string;
  }>;
  datastores?: Array<{
    datastore: string;
    name: string;
    type: string;
    free_space: number;
    capacity: number;
  }>;
  resourcePools?: Array<{
    resource_pool: string;
    name: string;
  }>;
  restRelocateStatus?: number;
  refuseReason?: string;
  soapTaskError?: string;
  onBeforeRelocate?: (vmRef: string, payload: unknown) => void;
}

function createFakeRelocateVcenter(initialVms: FakeVmState[], opts: FakeRelocateOptions = {}) {
  const vms = new Map<string, FakeVmState>(initialVms.map((v) => [v.vm, { ...v, disks: { ...v.disks } }]));
  const esxiHosts = opts.esxiHosts ?? [
    {
      host: "host-10",
      name: "192.0.2.25",
      connection_state: "CONNECTED",
      power_state: "POWERED_ON",
    },
  ];
  const datastores = opts.datastores ?? [
    {
      datastore: "datastore-11",
      name: "nvme-ds1",
      type: "VMFS",
      free_space: 400 * 1024 ** 3,
      capacity: 1000 * 1024 ** 3,
    },
    {
      datastore: "datastore-12",
      name: "nvme-ds2",
      type: "VMFS",
      free_space: 900 * 1024 ** 3,
      capacity: 2000 * 1024 ** 3,
    },
  ];
  const resourcePools = opts.resourcePools ?? [{ resource_pool: "resgroup-1", name: "Resources" }];

  const calls: string[] = [];
  const relocateBodies: Array<{ vmRef: string; body: unknown }> = [];
  const soapRelocateXmls: string[] = [];
  const soapOps: string[] = [];
  let restSessions = 0;
  let soapSessions = 0;

  let dynamicRefuseReason = opts.refuseReason ?? "";
  let dynamicRestStatus = opts.restRelocateStatus ?? 204;
  let dynamicSoapError = opts.soapTaskError ?? "";
  let beforeHook = opts.onBeforeRelocate;

  const soapEnvelope = (inner: string, cookie?: string): Response =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
      {
        status: 200,
        headers: {
          "content-type": "text/xml; charset=utf-8",
          ...(cookie ? { "set-cookie": cookie } : {}),
        },
      },
    );

  const handleSoap = (bodyXml: string, cookieHeader?: string): Response => {
    const op = /<vim25:(\w+)>/.exec(bodyXml)?.[1] ?? "unknown";
    soapOps.push(op);

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        "<RetrieveServiceContentResponse><returnval><sessionManager type=\"SessionManager\">SessionManager</sessionManager><propertyCollector type=\"PropertyCollector\">propertyCollector</propertyCollector></returnval></RetrieveServiceContentResponse>",
      );
    }
    if (op === "Login") {
      soapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="reloc-soap-1"; Path=/; HttpOnly');
    }
    if (!cookieHeader?.startsWith("vmware_soap_session")) {
      return new Response("<faultstring>NotAuthenticated</faultstring>", { status: 500 });
    }
    if (op === "Logout") {
      soapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }
    if (op === "RelocateVM_Task") {
      soapRelocateXmls.push(bodyXml);
      const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)</.exec(bodyXml)?.[1] ?? "";
      if (beforeHook) {
        beforeHook(vmRef, bodyXml);
      }
      const specXml = /<vim25:spec>([\s\S]*?)<\/vim25:spec>/.exec(bodyXml)?.[1] ?? "";
      const dsIdx = specXml.indexOf("<vim25:datastore");
      const poolIdx = specXml.indexOf("<vim25:pool");
      const hostIdx = specXml.indexOf("<vim25:host");
      if (dsIdx >= 0 && poolIdx >= 0 && dsIdx > poolIdx) {
        return new Response("<faultstring>Invalid vim25 sequence: datastore after pool</faultstring>", {
          status: 500,
        });
      }
      if (poolIdx >= 0 && hostIdx >= 0 && poolIdx > hostIdx) {
        return new Response("<faultstring>Invalid vim25 sequence: pool after host</faultstring>", {
          status: 500,
        });
      }
      if (dsIdx >= 0 && hostIdx >= 0 && dsIdx > hostIdx) {
        return new Response("<faultstring>Invalid vim25 sequence: datastore after host</faultstring>", {
          status: 500,
        });
      }

      if (!dynamicSoapError) {
        const vm = vms.get(vmRef);
        if (vm) {
          const nextDs = /<vim25:datastore[^>]*>([^<]+)</.exec(specXml)?.[1];
          const nextHost = /<vim25:host[^>]*>([^<]+)</.exec(specXml)?.[1];
          const nextPool = /<vim25:pool[^>]*>([^<]+)</.exec(specXml)?.[1];
          if (nextDs) vm.datastore = nextDs;
          if (nextHost) vm.host = nextHost;
          if (nextPool) vm.resource_pool = nextPool;
        }
      }

      return soapEnvelope(
        `<RelocateVM_TaskResponse><returnval type="Task">${dynamicSoapError ? "task-reloc-err" : "task-reloc-ok"}</returnval></RelocateVM_TaskResponse>`,
      );
    }
    if (op === "RetrievePropertiesEx" && bodyXml.includes("<vim25:type>Task</vim25:type>")) {
      if (dynamicSoapError) {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">task-reloc-err</obj><propSet><name>info.state</name><val>error</val></propSet><propSet><name>info.error</name><val><localizedMessage>${dynamicSoapError}</localizedMessage></val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      return soapEnvelope(
        "<RetrievePropertiesExResponse><returnval><objects><obj type=\"Task\">task-reloc-ok</obj><propSet><name>info.state</name><val>success</val></propSet></objects></returnval></RetrievePropertiesExResponse>",
      );
    }

    return new Response(`<faultstring>Unsupported SOAP op ${op}</faultstring>`, { status: 500 });
  };

  const json = (status: number, body: unknown): Response =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input.toString();
    const u = new URL(rawUrl);
    const method = (init?.method ?? "GET").toUpperCase();
    const fullPath = `${u.pathname}${u.search}`;
    calls.push(`${method} ${fullPath}`);

    if (fullPath === "/api/session" && method === "POST") {
      restSessions += 1;
      return json(201, "vc-session-1");
    }
    if (fullPath === "/api/session" && method === "DELETE") {
      restSessions -= 1;
      return new Response(null, { status: 204 });
    }
    if (fullPath === "/sdk" && method === "POST") {
      const hdrs = init?.headers as Record<string, string> | undefined;
      return handleSoap(String(init?.body ?? ""), hdrs?.Cookie ?? hdrs?.cookie);
    }
    if (fullPath === "/api/vcenter/vm" && method === "GET") {
      return json(
        200,
        [...vms.values()].map((v) => ({
          vm: v.vm,
          name: v.name,
          power_state: v.power_state,
          cpu_count: v.cpu_count,
          memory_size_MiB: v.memory_size_MiB,
        })),
      );
    }
    if (fullPath === "/api/vcenter/host" && method === "GET") {
      return json(200, esxiHosts);
    }
    if (fullPath === "/api/vcenter/datastore" && method === "GET") {
      return json(200, datastores);
    }
    if (fullPath === "/api/vcenter/resource-pool" && method === "GET") {
      return json(200, resourcePools);
    }

    const vmDetailMatch = /^\/api\/vcenter\/vm\/([^/?]+)$/.exec(fullPath);
    if (vmDetailMatch && method === "GET") {
      const found = vms.get(vmDetailMatch[1]);
      if (!found) {
        return json(404, { error_type: "NOT_FOUND" });
      }
      return json(200, {
        name: found.name,
        power_state: found.power_state,
        cpu: { count: found.cpu_count },
        memory: { size_MiB: found.memory_size_MiB },
        disks: found.disks,
      });
    }

    const relocateMatch = /^\/api\/vcenter\/vm\/([^/?]+)\?action=relocate$/.exec(fullPath);
    if (relocateMatch && method === "POST") {
      const vmRef = relocateMatch[1];
      const parsedBody: unknown = init?.body ? JSON.parse(String(init.body)) : {};
      relocateBodies.push({ vmRef, body: parsedBody });
      if (beforeHook) {
        beforeHook(vmRef, parsedBody);
      }

      if (dynamicRestStatus === 404 || dynamicRestStatus === 501) {
        return json(dynamicRestStatus, {
          error_type: "OPERATION_NOT_SUPPORTED",
          messages: [{ default_message: "REST relocate not implemented on this endpoint" }],
        });
      }

      if (dynamicRefuseReason) {
        return json(400, {
          error_type: "INVALID_ARGUMENT",
          messages: [{ default_message: dynamicRefuseReason }],
        });
      }

      const found = vms.get(vmRef);
      if (!found) {
        return json(404, { error_type: "NOT_FOUND" });
      }

      if (
        parsedBody !== null &&
        typeof parsedBody === "object" &&
        "spec" in parsedBody &&
        parsedBody.spec !== null &&
        typeof parsedBody.spec === "object" &&
        "placement" in parsedBody.spec &&
        parsedBody.spec.placement !== null &&
        typeof parsedBody.spec.placement === "object"
      ) {
        const placement = parsedBody.spec.placement as Record<string, unknown>;
        if (typeof placement.host === "string") {
          if (!esxiHosts.some((h) => h.host === placement.host)) {
            return json(400, {
              error_type: "NOT_FOUND",
              messages: [{ default_message: `HostSystem ${placement.host} does not exist in cluster` }],
            });
          }
          found.host = placement.host;
        }
        if (typeof placement.datastore === "string") {
          found.datastore = placement.datastore;
          for (const dKey of Object.keys(found.disks)) {
            found.disks[dKey] = { ...found.disks[dKey], datastore: placement.datastore };
          }
        }
        if (typeof placement.resource_pool === "string") {
          found.resource_pool = placement.resource_pool;
        }
      }

      return new Response(null, { status: 204 });
    }

    return json(404, { error_type: "NOT_FOUND" });
  };

  return {
    fetchFn,
    vms,
    calls,
    relocateBodies,
    soapRelocateXmls,
    soapOps,
    openRestSessions: () => restSessions,
    openSoapSessions: () => soapSessions,
    setRefuseReason: (reason: string) => {
      dynamicRefuseReason = reason;
    },
    setRestRelocateStatus: (status: number) => {
      dynamicRestStatus = status;
    },
    setSoapTaskError: (errMsg: string) => {
      dynamicSoapError = errMsg;
    },
    setBeforeHook: (fn: ((vmRef: string, payload: unknown) => void) | undefined) => {
      beforeHook = fn;
    },
  };
}

const SAMPLE_VMS: FakeVmState[] = [
  {
    vm: "vm-101",
    name: "app-worker-01",
    power_state: "POWERED_ON",
    cpu_count: 4,
    memory_size_MiB: 8192,
    host: "host-10",
    datastore: "datastore-11",
    resource_pool: "resgroup-1",
    disks: {
      "2000": { capacity: 40 * 1024 ** 3, datastore: "datastore-11" },
      "2001": { capacity: 20 * 1024 ** 3, datastore: "datastore-11" },
    },
  },
  {
    vm: "vm-102",
    name: "prod-core-db",
    power_state: "POWERED_ON",
    cpu_count: 8,
    memory_size_MiB: 16384,
    host: "host-10",
    datastore: "datastore-11",
    resource_pool: "resgroup-1",
    disks: {
      "2000": { capacity: 100 * 1024 ** 3, datastore: "datastore-11" },
    },
  },
];

async function loginAdmin(base: string): Promise<string> {
  const res = await fetch(`${base}/api/v1/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
  });
  const data = (await res.json()) as { access_token: string };
  return data.access_token;
}

test("Driver unit: dry-run without live HTTP, MoRef validation, and parallel relocate-targets listing", async () => {
  const host: HypervisorHost = {
    id: "h-vc",
    name: "vc-01",
    address: "192.0.2.25",
    driver: "esxi-bridge",
  };
  const vmSpec: HypervisorVmSpec = {
    id: "vm-local-1",
    external_id: "vm-101",
    name: "app-worker-01",
    guest_os: "Ubuntu 24.04",
    vcpus: 4,
    memory_mb: 8192,
    disk_gb: 60,
  };

  const offlineTransport = new VcenterTransport(undefined, false);
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  try {
    const offlineTargets = await listVcenterRelocateTargets(offlineTransport, host);
    assert.deepEqual(offlineTargets, { hosts: [], datastores: [], resource_pools: [] });

    const dry = await relocateVcenterVm(offlineTransport, host, vmSpec, {
      target_datastore_external_id: "datastore-12",
    });
    assert.equal(dry.ok, true);
    assert.equal(dry.dry_run, true);
    assert.equal(dry.live_executed, false);

    const emptySpec = await relocateVcenterVm(offlineTransport, host, vmSpec, {});
    assert.equal(emptySpec.ok, false);
    assert.match(emptySpec.detail, /at least one/i);

    await assert.rejects(
      () =>
        relocateVcenterVm(offlineTransport, host, vmSpec, {
          target_host_external_id: "host-10; rm -rf /",
        }),
      /Invalid target host MoRef/,
    );
  } finally {
    if (prevLive !== undefined) process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
  }
});

test("Single-host vCenter Storage vMotion: relocates disks via ?action=relocate, updates vms.datastore_id, preserves simulator fallback", async () => {
  const vc = createFakeRelocateVcenter(SAMPLE_VMS);
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    drivers: registry,
  });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const token = await loginAdmin(base);
    const api = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };
    const mcpCall = async (name: string, args: Record<string, unknown>) => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      const rpc = (await res.json()) as { result: Record<string, unknown> };
      return rpc.result;
    };

    const inv0 = (await api("GET", "/api/v1/inventory")).json;
    const clusters = inv0.clusters as Array<{ id: string; datacenter_id: string }>;
    const hostRes = await api("POST", "/api/v1/hosts", {
      cluster_id: clusters[0].id,
      name: "single-node-vcenter",
      address: "192.0.2.25",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 131072,
    });
    assert.equal(hostRes.status, 201);
    const vcHostId = String(hostRes.json.id);

    await api("POST", `/api/v1/hosts/${vcHostId}/sync`);

    const targetsRes = await api("GET", `/api/v1/hosts/${vcHostId}/relocate-targets`);
    assert.equal(targetsRes.status, 200);
    assert.equal(targetsRes.json.vcenter, true);
    assert.equal(targetsRes.json.single_esxi_host, true);
    const targetDatastores = targetsRes.json.datastores as Array<{ datastore: string; name: string }>;
    assert.equal(targetDatastores.length, 2);

    const mcpTargets = await mcpCall("opensphere_list_relocate_targets", { host_id: vcHostId });
    assert.notEqual(mcpTargets.isError, true);
    const mcpTargetsStruct = mcpTargets.structuredContent as { single_esxi_host: boolean };
    assert.equal(mcpTargetsStruct.single_esxi_host, true);

    const inv1 = (await api("GET", "/api/v1/inventory")).json;
    const vms = inv1.vms as Array<Record<string, unknown>>;
    const workerVm = vms.find((v) => v.host_id === vcHostId && v.name === "app-worker-01");
    assert.ok(workerVm, "synced app-worker-01 VM found");
    const workerVmId = String(workerVm.id);

    const smRes = await api("POST", `/api/v1/vms/${workerVmId}/storage-migrate`, {
      datastore_id: "nvme-ds2",
      target_datastore_external_id: "datastore-12",
    });
    assert.equal(smRes.status, 200, JSON.stringify(smRes.json));
    assert.equal(vc.relocateBodies.length, 1);
    assert.equal(vc.relocateBodies[0].vmRef, "vm-101");
    assert.deepEqual(vc.relocateBodies[0].body, {
      spec: {
        placement: { datastore: "datastore-12" },
        disks: {
          "2000": { datastore: "datastore-12" },
          "2001": { datastore: "datastore-12" },
        },
      },
    });
    assert.equal(vc.vms.get("vm-101")?.datastore, "datastore-12");

    const movedDsRow = app.db.sqlite
      .prepare("SELECT d.external_id FROM vms v JOIN datastores d ON d.id = v.datastore_id WHERE v.id = ?")
      .get(workerVmId) as { external_id: string };
    assert.equal(movedDsRow.external_id, "datastore-12");

    const mcpSm = await mcpCall("opensphere_storage_migrate_vm", {
      vm_id: workerVmId,
      datastore_id: "datastore-11",
    });
    assert.notEqual(mcpSm.isError, true, JSON.stringify(mcpSm.content));
    assert.equal(vc.vms.get("vm-101")?.datastore, "datastore-11");

    const simVm = vms.find((v) => v.host_id !== vcHostId);
    const simDatastores = (inv1.datastores as Array<Record<string, unknown>>).filter(
      (d) => d.id !== simVm?.datastore_id && Number(d.free_gb) >= Number(simVm?.disk_gb ?? 0),
    );
    if (simVm && simDatastores.length > 0) {
      const callsBeforeSim = vc.calls.length;
      const simRes = await api("POST", `/api/v1/vms/${String(simVm.id)}/storage-migrate`, {
        datastore_id: String(simDatastores[0].id),
      });
      assert.equal(simRes.status, 200);
      assert.equal(simRes.json.datastore_id, simDatastores[0].id);
      assert.equal(vc.calls.length, callsBeforeSim, "simulator Storage vMotion does not contact vCenter");
    }

    assert.equal(vc.openRestSessions(), 0, "all REST sessions closed");
  } finally {
    await app.close();
  }
});

test("Multi-host vCenter Compute vMotion, combined XvMotion, and OpenSphere host-to-host migrate", async () => {
  const vc = createFakeRelocateVcenter(SAMPLE_VMS, {
    esxiHosts: [
      {
        host: "host-10",
        name: "192.0.2.25",
        connection_state: "CONNECTED",
        power_state: "POWERED_ON",
      },
      {
        host: "host-20",
        name: "192.0.2.26",
        connection_state: "CONNECTED",
        power_state: "POWERED_ON",
      },
    ],
  });

  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    drivers: registry,
  });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const token = await loginAdmin(base);
    const api = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };
    const mcpCall = async (name: string, args: Record<string, unknown>) => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      return ((await res.json()) as { result: Record<string, unknown> }).result;
    };

    const inv0 = (await api("GET", "/api/v1/inventory")).json;
    const clusterId = String((inv0.clusters as Array<{ id: string }>)[0].id);

    const esxiA = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "esxi-node-01",
        address: "192.0.2.25",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).json;
    const esxiB = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "esxi-node-02",
        address: "192.0.2.26",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).json;

    await api("POST", `/api/v1/hosts/${String(esxiA.id)}/sync`);
    const vms = ((await api("GET", "/api/v1/inventory")).json.vms as Array<Record<string, unknown>>).filter(
      (v) => v.host_id === esxiA.id,
    );
    const workerVm = vms.find((v) => v.name === "app-worker-01")!;
    const workerId = String(workerVm.id);

    const targets = await api("GET", `/api/v1/hosts/${String(esxiA.id)}/relocate-targets`);
    assert.equal(targets.json.single_esxi_host, false);

    const computeReloc = await api("POST", `/api/v1/vms/${workerId}/relocate`, {
      target_esxi_host_ref: "host-20",
    });
    assert.equal(computeReloc.status, 200, JSON.stringify(computeReloc.json));
    assert.equal(vc.vms.get("vm-101")?.host, "host-20");

    const xvmotionMcp = await mcpCall("opensphere_relocate_vm", {
      vm_id: workerId,
      target_esxi_host_ref: "host-10",
      target_datastore_external_id: "datastore-12",
      target_pool_ref: "resgroup-1",
    });
    assert.notEqual(xvmotionMcp.isError, true, JSON.stringify(xvmotionMcp.content));
    assert.equal(vc.vms.get("vm-101")?.host, "host-10");
    assert.equal(vc.vms.get("vm-101")?.datastore, "datastore-12");
    assert.deepEqual(vc.relocateBodies.at(-1)?.body, {
      spec: {
        placement: {
          host: "host-10",
          datastore: "datastore-12",
          resource_pool: "resgroup-1",
        },
        disks: {
          "2000": { datastore: "datastore-12" },
          "2001": { datastore: "datastore-12" },
        },
      },
    });

    const hostToHost = await api("POST", `/api/v1/vms/${workerId}/migrate`, {
      host_id: String(esxiB.id),
    });
    assert.equal(hostToHost.status, 200, JSON.stringify(hostToHost.json));
    assert.equal(hostToHost.json.host_id, esxiB.id);
    assert.equal(vc.vms.get("vm-101")?.host, "host-20", "resolved esxiB address 192.0.2.26 -> host-20");

    assert.equal(vc.openRestSessions(), 0);
  } finally {
    await app.close();
  }
});

test("SOAP RelocateVM_Task fallback when REST ?action=relocate returns 501", async () => {
  const vc = createFakeRelocateVcenter(SAMPLE_VMS, {
    esxiHosts: [
      { host: "host-10", name: "192.0.2.25", connection_state: "CONNECTED", power_state: "POWERED_ON" },
      { host: "host-20", name: "192.0.2.26", connection_state: "CONNECTED", power_state: "POWERED_ON" },
    ],
    restRelocateStatus: 501,
  });

  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    drivers: registry,
  });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const token = await loginAdmin(base);
    const api = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };

    const inv0 = (await api("GET", "/api/v1/inventory")).json;
    const clusterId = String((inv0.clusters as Array<{ id: string }>)[0].id);
    const host = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "legacy-vcenter",
        address: "192.0.2.25",
        driver: "esxi-bridge",
        cpu_cores: 16,
        memory_mb: 65536,
      })
    ).json;

    await api("POST", `/api/v1/hosts/${String(host.id)}/sync`);
    const vms = ((await api("GET", "/api/v1/inventory")).json.vms as Array<Record<string, unknown>>).filter(
      (v) => v.host_id === host.id,
    );
    const workerId = String(vms.find((v) => v.name === "app-worker-01")!.id);

    const reloc = await api("POST", `/api/v1/vms/${workerId}/relocate`, {
      target_esxi_host_ref: "host-20",
      target_datastore_external_id: "datastore-12",
      target_pool_ref: "resgroup-1",
    });
    assert.equal(reloc.status, 200, JSON.stringify(reloc.json));
    assert.ok(vc.soapOps.includes("RelocateVM_Task"), "fell back to SOAP RelocateVM_Task");
    assert.equal(vc.soapRelocateXmls.length, 1);
    assert.match(
      vc.soapRelocateXmls[0],
      /<vim25:datastore type="Datastore">datastore-12<\/vim25:datastore><vim25:pool type="ResourcePool">resgroup-1<\/vim25:pool><vim25:host type="HostSystem">host-20<\/vim25:host>/,
    );
    assert.equal(vc.vms.get("vm-101")?.host, "host-20");
    assert.equal(vc.vms.get("vm-101")?.datastore, "datastore-12");
    assert.equal(vc.openRestSessions(), 0, "REST session logged out");
    assert.equal(vc.openSoapSessions(), 0, "SOAP session logged out");
  } finally {
    await app.close();
  }
});

test("Optimistic DB update rolls back cleanly when vCenter refuses REST or SOAP relocate", async () => {
  const vc = createFakeRelocateVcenter(SAMPLE_VMS, {
    esxiHosts: [
      { host: "host-10", name: "192.0.2.25", connection_state: "CONNECTED", power_state: "POWERED_ON" },
      { host: "host-20", name: "192.0.2.26", connection_state: "CONNECTED", power_state: "POWERED_ON" },
    ],
  });

  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    drivers: registry,
  });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const token = await loginAdmin(base);
    const api = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };

    const inv0 = (await api("GET", "/api/v1/inventory")).json;
    const clusterId = String((inv0.clusters as Array<{ id: string }>)[0].id);

    const hostA = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "vc-host-a",
        address: "192.0.2.25",
        driver: "esxi-bridge",
        cpu_cores: 16,
        memory_mb: 65536,
      })
    ).json;
    const hostB = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "vc-host-b",
        address: "192.0.2.26",
        driver: "esxi-bridge",
        cpu_cores: 16,
        memory_mb: 65536,
      })
    ).json;

    await api("POST", `/api/v1/hosts/${String(hostA.id)}/sync`);
    const vms = ((await api("GET", "/api/v1/inventory")).json.vms as Array<Record<string, unknown>>).filter(
      (v) => v.host_id === hostA.id,
    );
    const workerVm = vms.find((v) => v.name === "app-worker-01")!;
    const workerId = String(workerVm.id);
    const origHostId = String(workerVm.host_id);
    const origDatastoreId = String(workerVm.datastore_id);

    let sawOptimisticDatastoreChange = false;
    vc.setBeforeHook(() => {
      const midFlight = app.db.sqlite
        .prepare("SELECT datastore_id FROM vms WHERE id = ?")
        .get(workerId) as { datastore_id: string };
      if (midFlight.datastore_id !== origDatastoreId) {
        sawOptimisticDatastoreChange = true;
      }
    });
    vc.setRefuseReason("Insufficient disk space on datastore nvme-ds2");

    const failedSm = await api("POST", `/api/v1/vms/${workerId}/storage-migrate`, {
      datastore_id: "datastore-12",
    });
    assert.equal(failedSm.status, 400);
    assert.match(String(failedSm.json.detail), /Insufficient disk space on datastore nvme-ds2/);
    assert.equal(sawOptimisticDatastoreChange, true, "datastore_id was updated optimistically before HTTP returned");

    const afterSmRollback = app.db.sqlite
      .prepare("SELECT host_id, datastore_id FROM vms WHERE id = ?")
      .get(workerId) as { host_id: string; datastore_id: string };
    assert.equal(afterSmRollback.datastore_id, origDatastoreId, "datastore_id rolled back after refusal");

    let sawOptimisticHostChange = false;
    vc.setBeforeHook(() => {
      const midFlight = app.db.sqlite
        .prepare("SELECT host_id FROM vms WHERE id = ?")
        .get(workerId) as { host_id: string };
      if (midFlight.host_id === String(hostB.id)) {
        sawOptimisticHostChange = true;
      }
    });
    vc.setRefuseReason("vMotion vmkernel adapter is not enabled on host-20");

    const failedMig = await api("POST", `/api/v1/vms/${workerId}/migrate`, {
      host_id: String(hostB.id),
    });
    assert.equal(failedMig.status, 400);
    assert.match(String(failedMig.json.detail), /vMotion vmkernel adapter is not enabled/);
    assert.equal(sawOptimisticHostChange, true, "host_id was updated optimistically before HTTP returned");

    const afterMigRollback = app.db.sqlite
      .prepare("SELECT host_id, datastore_id FROM vms WHERE id = ?")
      .get(workerId) as { host_id: string; datastore_id: string };
    assert.equal(afterMigRollback.host_id, origHostId, "host_id rolled back after refusal");
    assert.equal(afterMigRollback.datastore_id, origDatastoreId);

    vc.setBeforeHook(undefined);
    vc.setRefuseReason("");
    vc.setRestRelocateStatus(501);
    vc.setSoapTaskError("Host is in a single-host cluster with no vMotion peer");

    const failedSoap = await api("POST", `/api/v1/vms/${workerId}/relocate`, {
      target_esxi_host_ref: "host-20",
      target_datastore_external_id: "datastore-12",
    });
    assert.equal(failedSoap.status, 400);
    assert.match(String(failedSoap.json.detail), /single-host cluster/);

    const afterSoapRollback = app.db.sqlite
      .prepare("SELECT host_id, datastore_id FROM vms WHERE id = ?")
      .get(workerId) as { host_id: string; datastore_id: string };
    assert.equal(afterSoapRollback.host_id, origHostId);
    assert.equal(afterSoapRollback.datastore_id, origDatastoreId);
    assert.equal(vc.openRestSessions(), 0);
    assert.equal(vc.openSoapSessions(), 0);
  } finally {
    await app.close();
  }
});

test("Protected VMs, Terraform managed_by guards, and offline MCP dry_run plans", async () => {
  const vc = createFakeRelocateVcenter(SAMPLE_VMS, {
    esxiHosts: [
      { host: "host-10", name: "192.0.2.25", connection_state: "CONNECTED", power_state: "POWERED_ON" },
      { host: "host-20", name: "192.0.2.26", connection_state: "CONNECTED", power_state: "POWERED_ON" },
    ],
  });

  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const prevProt = process.env.OPENSPHERE_PROTECTED_VMS;
  const prevAllow = process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;
  process.env.OPENSPHERE_PROTECTED_VMS = "prod-core-db";
  delete process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;

  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    drivers: registry,
  });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const token = await loginAdmin(base);
    const api = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };
    const mcpCall = async (name: string, args: Record<string, unknown>) => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      return ((await res.json()) as { result: Record<string, unknown> }).result;
    };

    const inv0 = (await api("GET", "/api/v1/inventory")).json;
    const clusterId = String((inv0.clusters as Array<{ id: string }>)[0].id);
    const host = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "guarded-vcenter",
        address: "192.0.2.25",
        driver: "esxi-bridge",
        cpu_cores: 16,
        memory_mb: 65536,
      })
    ).json;

    await api("POST", `/api/v1/hosts/${String(host.id)}/sync`);
    const vms = ((await api("GET", "/api/v1/inventory")).json.vms as Array<Record<string, unknown>>).filter(
      (v) => v.host_id === host.id,
    );
    const protectedVm = vms.find((v) => v.name === "prod-core-db")!;
    const managedVm = vms.find((v) => v.name === "app-worker-01")!;

    app.db.sqlite
      .prepare("UPDATE vms SET managed_by = ?, disk_gb = 60 WHERE id = ?")
      .run("terraform:prod/cluster", String(managedVm.id));

    const callsBeforeGuards = vc.calls.length;

    const protSm = await api("POST", `/api/v1/vms/${String(protectedVm.id)}/storage-migrate`, {
      datastore_id: "datastore-12",
    });
    assert.equal(protSm.status, 403);
    assert.match(String(protSm.json.detail), /ERR_PROTECTED_VM/);

    const protReloc = await api("POST", `/api/v1/vms/${String(protectedVm.id)}/relocate`, {
      target_esxi_host_ref: "host-20",
    });
    assert.equal(protReloc.status, 403);
    assert.match(String(protReloc.json.detail), /ERR_PROTECTED_VM/);

    const managedReloc = await api("POST", `/api/v1/vms/${String(managedVm.id)}/relocate`, {
      target_esxi_host_ref: "host-20",
    });
    assert.equal(managedReloc.status, 403);
    assert.match(String(managedReloc.json.detail), /ERR_MANAGED_VM.*terraform:prod\/cluster/);

    const protPlan = (
      await mcpCall("opensphere_relocate_vm", {
        vm_id: String(protectedVm.id),
        target_esxi_host_ref: "host-20",
        dry_run: true,
      })
    ).structuredContent as { valid: boolean; errors: string[] };
    assert.equal(protPlan.valid, false);
    assert.match(protPlan.errors.join(" "), /ERR_PROTECTED_VM/);

    const managedPlan = (
      await mcpCall("opensphere_storage_migrate_vm", {
        vm_id: String(managedVm.id),
        datastore_id: "datastore-12",
        dry_run: true,
      })
    ).structuredContent as { valid: boolean; errors: string[] };
    assert.equal(managedPlan.valid, false);
    assert.match(managedPlan.errors.join(" "), /ERR_MANAGED_VM/);

    process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES = "1";
    const allowedPlan = (
      await mcpCall("opensphere_relocate_vm", {
        vm_id: String(managedVm.id),
        target_esxi_host_ref: "host-20",
        target_datastore_external_id: "datastore-12",
        dry_run: true,
      })
    ).structuredContent as {
      valid: boolean;
      errors: string[];
      warnings: string[];
      plan: { relocate_type: string };
    };
    assert.equal(allowedPlan.valid, true, JSON.stringify(allowedPlan.errors));
    assert.equal(allowedPlan.plan.relocate_type, "xvmotion");
    assert.match(allowedPlan.warnings.join(" "), /terraform:prod\/cluster/);

    assert.equal(
      vc.calls.length,
      callsBeforeGuards,
      "neither guard refusals nor dry_run plans make network calls to vCenter",
    );
  } finally {
    if (prevProt === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = prevProt;
    if (prevAllow === undefined) delete process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;
    else process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES = prevAllow;
    await app.close();
  }
});
