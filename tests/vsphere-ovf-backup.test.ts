import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter, once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry, type HypervisorHost } from "../apps/server/src/drivers/index.js";
import {
  buildStreamOptimizedVmdkFromCapacity,
  exportVmViaHttpNfc,
  importVmViaHttpNfc,
  validateTrustedNfcUrl,
} from "../apps/server/src/drivers/vcenter/ovf-nfc.js";
import { xmlEscape } from "../apps/server/src/drivers/vcenter/transport.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { ovfBackupMcpModule } from "../apps/server/src/mcp/tools-ovf-backup.js";
import { buildUstarTarArchive, parseUstarTarArchive } from "../apps/server/src/virtualization/engine.js";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { ovfBackupRestHandler } from "../apps/server/src/virtualization/vcenter-ovf-backup.js";

if (!PARITY_REST_HANDLERS.includes(ovfBackupRestHandler)) {
  PARITY_REST_HANDLERS.push(ovfBackupRestHandler);
}
if (!PARITY_MCP_MODULES.includes(ovfBackupMcpModule)) {
  PARITY_MCP_MODULES.push(ovfBackupMcpModule);
  for (const tool of ovfBackupMcpModule.tools) {
    if (!MCP_TOOLS.some((t) => t.name === tool.name)) {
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
  vmdk: Buffer;
}

interface FakeLeaseState {
  id: string;
  mode: "export" | "import";
  vmId: string;
  polls: number;
  state: "initializing" | "ready" | "done" | "aborted" | "error";
  progress: number[];
}

function soapEnvelope(inner: string, cookie?: string): Response {
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
    {
      status: 200,
      headers: {
        "content-type": "text/xml; charset=utf-8",
        ...(cookie ? { "set-cookie": cookie } : {}),
      },
    },
  );
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function readHeader(headers: HeadersInit | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  if (Array.isArray(headers)) {
    const hit = headers.find(([k]) => k.toLowerCase() === target);
    return hit?.[1];
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return String(v);
  }
  return undefined;
}

function createFakeNfcVcenter(
  opts: {
    failDownload?: boolean;
    omitCreateDescriptor?: boolean;
    customDeviceUrl?: string;
    esxiHostNames?: string[];
    awaitHeartbeatOnRead?: boolean;
  } = {},
) {
  const seedVmdk = buildStreamOptimizedVmdkFromCapacity(4 * 1_073_741_824, "seed-vm-disk1.vmdk", "ubuntu64Guest");
  const vms = new Map<string, FakeVmState>();
  vms.set("vm-101", {
    vm: "vm-101",
    name: "prod-db-01",
    power_state: "POWERED_OFF",
    cpu_count: 4,
    memory_size_MiB: 8192,
    vmdk: seedVmdk,
  });

  const leases = new Map<string, FakeLeaseState>();
  const uploadedDisks = new Map<string, { bytes: Buffer; contentType: string; overwrite: string }>();
  const soapOps: string[] = [];
  const httpCalls: string[] = [];
  let lastCreateImportSpecXml = "";
  let lastImportVAppXml = "";
  let restSessions = 0;
  let soapSessions = 0;
  let leaseSeq = 1;
  let vmSeq = 500;
  const heartbeatEmitter = new EventEmitter();
  let heartbeatSignaled = false;

  const handleSoap = (body: string, cookie?: string): Response => {
    const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "unknown";
    soapOps.push(op);

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        `<RetrieveServiceContentResponse><returnval><sessionManager type="SessionManager">SessionManager</sessionManager><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><rootFolder type="Folder">group-d1</rootFolder><viewManager type="ViewManager">ViewManager</viewManager><ovfManager type="OvfManager">OvfManager</ovfManager></returnval></RetrieveServiceContentResponse>`,
      );
    }

    if (op === "Login") {
      soapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="nfc-session-token"; Path=/; HttpOnly');
    }

    if (!cookie || !cookie.includes("vmware_soap_session=")) {
      return new Response("<faultstring>NotAuthenticated</faultstring>", { status: 500 });
    }

    if (op === "Logout") {
      soapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }

    if (op === "ExportVm") {
      const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)</.exec(body)?.[1] ?? "";
      if (!vms.has(vmRef)) {
        return new Response(`<faultstring>ManagedObjectNotFound: ${vmRef}</faultstring>`, { status: 500 });
      }
      const leaseId = `lease-export-${leaseSeq++}`;
      leases.set(leaseId, {
        id: leaseId,
        mode: "export",
        vmId: vmRef,
        polls: 0,
        state: "initializing",
        progress: [],
      });
      return soapEnvelope(`<ExportVmResponse><returnval type="HttpNfcLease">${leaseId}</returnval></ExportVmResponse>`);
    }

    if (op === "RetrievePropertiesEx" && body.includes("<vim25:type>HttpNfcLease</vim25:type>")) {
      const leaseId = /<vim25:obj type="HttpNfcLease">([^<]+)</.exec(body)?.[1] ?? "";
      const lease = leases.get(leaseId);
      if (!lease) {
        return new Response(`<faultstring>Lease not found: ${leaseId}</faultstring>`, { status: 500 });
      }
      lease.polls += 1;
      if (lease.polls === 1 && lease.state === "initializing") {
        lease.state = "ready";
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="HttpNfcLease">${leaseId}</obj><propSet><name>state</name><val>initializing</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      const targetVm = vms.get(lease.vmId);
      const byteLen = targetVm ? targetVm.vmdk.length : 2048;
      const deviceUrlTemplate = opts.customDeviceUrl ?? `https://*/nfc/${leaseId}/disk-0.vmdk`;
      const resolvedTemplate = deviceUrlTemplate.replace(/\{leaseId\}/g, leaseId);
      const infoXml = `<entity type="VirtualMachine">${lease.vmId}</entity><deviceUrl><key>/vm-${lease.vmId}/VirtualLsiLogicController0:0</key><importKey>/disk-0</importKey><url>${xmlEscape(resolvedTemplate)}</url><sslThumbprint>AA:BB:CC</sslThumbprint><disk>true</disk><targetId>file1</targetId><fileSize>${4 * 1_073_741_824}</fileSize></deviceUrl><totalDiskCapacityInKB>${4 * 1024 * 1024}</totalDiskCapacityInKB><leaseTimeout>${byteLen}</leaseTimeout>`;
      return soapEnvelope(
        `<RetrievePropertiesExResponse><returnval><objects><obj type="HttpNfcLease">${leaseId}</obj><propSet><name>state</name><val>${lease.state}</val></propSet><propSet><name>info</name><val xsi:type="HttpNfcLeaseInfo">${infoXml}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
      );
    }

    if (op === "HttpNfcLeaseProgress") {
      const leaseId = /<vim25:_this type="HttpNfcLease">([^<]+)</.exec(body)?.[1] ?? "";
      const pct = Number(/<vim25:percent>(\d+)</.exec(body)?.[1] ?? "0");
      const progressList = leases.get(leaseId)?.progress;
      progressList?.push(pct);
      if (opts.awaitHeartbeatOnRead && (progressList?.length ?? 0) >= 2) {
        heartbeatSignaled = true;
        heartbeatEmitter.emit("beat");
      }
      return soapEnvelope("<HttpNfcLeaseProgressResponse/>");
    }

    if (op === "HttpNfcLeaseComplete") {
      const leaseId = /<vim25:_this type="HttpNfcLease">([^<]+)</.exec(body)?.[1] ?? "";
      const lease = leases.get(leaseId);
      if (lease) lease.state = "done";
      return soapEnvelope("<HttpNfcLeaseCompleteResponse/>");
    }

    if (op === "HttpNfcLeaseAbort") {
      const leaseId = /<vim25:_this type="HttpNfcLease">([^<]+)</.exec(body)?.[1] ?? "";
      const lease = leases.get(leaseId);
      if (lease) lease.state = "aborted";
      return soapEnvelope("<HttpNfcLeaseAbortResponse/>");
    }

    if (op === "CreateDescriptor") {
      if (opts.omitCreateDescriptor) {
        return soapEnvelope("<CreateDescriptorResponse><returnval><ovfDescriptor></ovfDescriptor></returnval></CreateDescriptorResponse>");
      }
      const vmRef = /<vim25:obj type="VirtualMachine">([^<]+)</.exec(body)?.[1] ?? "vm-101";
      const pathMatch = /<vim25:path>([^<]+)</.exec(body)?.[1] ?? "disk-0.vmdk";
      const sizeMatch = /<vim25:size>(\d+)</.exec(body)?.[1] ?? String(seedVmdk.length);
      const vmObj = vms.get(vmRef);
      const vmName = vmObj?.name ?? "exported-vm";
      const descriptor = `<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/2" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/2" xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData" ovf:version="2.0">
  <References>
    <File ovf:href="${pathMatch}" ovf:id="file1" ovf:size="${sizeMatch}"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="4" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk1" ovf:fileRef="file1"/>
  </DiskSection>
  <NetworkSection>
    <Info>Logical networks</Info>
    <Network ovf:name="VM Network"/>
  </NetworkSection>
  <VirtualSystem ovf:id="${vmName}">
    <Name>${vmName}</Name>
    <OperatingSystemSection ovf:id="94">
      <Description>Ubuntu Linux (64-bit)</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Item><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>${vmObj?.cpu_count ?? 4}</rasd:VirtualQuantity></Item>
      <Item><rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>${vmObj?.memory_size_MiB ?? 8192}</rasd:VirtualQuantity></Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>`;
      return soapEnvelope(
        `<CreateDescriptorResponse><returnval><ovfDescriptor>${xmlEscape(descriptor)}</ovfDescriptor></returnval></CreateDescriptorResponse>`,
      );
    }

    if (op === "CreateImportSpec") {
      lastCreateImportSpecXml = body;
      const entityName = /<vim25:entityName>([^<]+)</.exec(body)?.[1] ?? "imported-vm";
      return soapEnvelope(
        `<CreateImportSpecResponse><returnval><importSpec xsi:type="VirtualMachineImportSpec"><configSpec><name>${entityName}</name><numCPUs>4</numCPUs><memoryMB>8192</memoryMB></configSpec></importSpec><fileItem><deviceId>/disk-0</deviceId><path>disk-0.vmdk</path><compressionMethod>gzip</compressionMethod><size>${seedVmdk.length}</size><cimType>17</cimType><create>true</create></fileItem></returnval></CreateImportSpecResponse>`,
      );
    }

    if (op === "ImportVApp") {
      lastImportVAppXml = body;
      const entityName = /<name>([^<]+)</.exec(body)?.[1] ?? "imported-vm";
      const newVmId = `vm-${vmSeq++}`;
      vms.set(newVmId, {
        vm: newVmId,
        name: entityName,
        power_state: "POWERED_OFF",
        cpu_count: 4,
        memory_size_MiB: 8192,
        vmdk: Buffer.alloc(0),
      });
      const leaseId = `lease-import-${leaseSeq++}`;
      leases.set(leaseId, {
        id: leaseId,
        mode: "import",
        vmId: newVmId,
        polls: 1,
        state: "ready",
        progress: [],
      });
      return soapEnvelope(`<ImportVAppResponse><returnval type="HttpNfcLease">${leaseId}</returnval></ImportVAppResponse>`);
    }

    if (op === "RetrievePropertiesEx" && body.includes("<vim25:type>VirtualMachine</vim25:type>")) {
      return soapEnvelope("<RetrievePropertiesExResponse><returnval/></RetrievePropertiesExResponse>");
    }

    return new Response(`<faultstring>Unhandled SOAP operation ${op}</faultstring>`, { status: 500 });
  };

  const fetchFn: (input: string | URL, init?: RequestInit) => Promise<Response> = async (
    input: string | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const urlStr = typeof input === "string" ? input : input.toString();
    const url = new URL(urlStr);
    const method = (init?.method ?? "GET").toUpperCase();
    const fullPath = `${url.pathname}${url.search}`;
    httpCalls.push(`${method} ${url.host}${fullPath}`);

    if (url.pathname === "/api/session" && method === "POST") {
      restSessions += 1;
      return jsonResponse(201, "rest-session-1");
    }
    if (url.pathname === "/api/session" && method === "DELETE") {
      restSessions -= 1;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === "/sdk" && method === "POST") {
      const cookie = readHeader(init?.headers, "cookie");
      return handleSoap(String(init?.body ?? ""), cookie);
    }

    const nfcMatch = /^\/nfc\/([^/]+)\/([^/]+)$/.exec(url.pathname);
    if (nfcMatch) {
      const leaseId = nfcMatch[1]!;
      const cookie = readHeader(init?.headers, "cookie") ?? "";
      if (url.hostname === "vcenter.lab.internal" && !cookie.includes("vmware_soap_session=")) {
        return jsonResponse(401, { error_type: "UNAUTHENTICATED" });
      }
      const lease = leases.get(leaseId);
      if (!lease) {
        return jsonResponse(404, { error_type: "NOT_FOUND" });
      }
      if (method === "GET") {
        if (opts.failDownload) {
          return jsonResponse(502, {
            error_type: "SERVICE_UNAVAILABLE",
            messages: [{ default_message: "Simulated ESXi NFC stream read error" }],
          });
        }
        const vm = vms.get(lease.vmId);
        const bytes = vm?.vmdk ?? seedVmdk;
        if (opts.awaitHeartbeatOnRead) {
          const half = Math.floor(bytes.length / 2);
          const stream = new ReadableStream<Uint8Array>({
            async start(controller) {
              controller.enqueue(new Uint8Array(bytes.subarray(0, half)));
              if (!heartbeatSignaled) await once(heartbeatEmitter, "beat");
              controller.enqueue(new Uint8Array(bytes.subarray(half)));
              controller.close();
            },
          });
          return new Response(stream, {
            status: 200,
            headers: {
              "content-type": "application/x-vnd.vmware-streamVmdk",
              "content-length": String(bytes.length),
            },
          });
        }
        return new Response(new Uint8Array(bytes), {
          status: 200,
          headers: {
            "content-type": "application/x-vnd.vmware-streamVmdk",
            "content-length": String(bytes.length),
          },
        });
      }
      if (method === "PUT") {
        const rawBody = init?.body;
        let buf = Buffer.alloc(0);
        if (rawBody instanceof Uint8Array) {
          buf = Buffer.from(rawBody);
        } else if (rawBody instanceof ArrayBuffer) {
          buf = Buffer.from(rawBody);
        } else if (typeof rawBody === "string") {
          buf = Buffer.from(rawBody);
        }
        uploadedDisks.set(leaseId, {
          bytes: buf,
          contentType: readHeader(init?.headers, "content-type") ?? "",
          overwrite: readHeader(init?.headers, "overwrite") ?? "",
        });
        const vm = vms.get(lease.vmId);
        if (vm) vm.vmdk = buf;
        return new Response(null, { status: 201 });
      }
    }

    if (url.pathname === "/api/vcenter/vm" && method === "GET") {
      return jsonResponse(
        200,
        [...vms.values()].map(({ vmdk: _ignored, ...summary }) => summary),
      );
    }
    if (url.pathname.startsWith("/api/vcenter/folder") && method === "GET") {
      return jsonResponse(200, [{ folder: "group-v4", name: "vm" }]);
    }
    if (url.pathname === "/api/vcenter/resource-pool" && method === "GET") {
      return jsonResponse(200, [{ resource_pool: "resgroup-10", name: "Resources" }]);
    }
    if (url.pathname === "/api/vcenter/datastore" && method === "GET") {
      return jsonResponse(200, [
        { datastore: "datastore-21", name: "nvme-ds-01", free_space: 900_000_000_000 },
      ]);
    }
    if (url.pathname === "/api/vcenter/network" && method === "GET") {
      return jsonResponse(200, [
        { network: "network-31", name: "VM Network", type: "STANDARD_PORTGROUP" },
      ]);
    }
    if (url.pathname === "/api/vcenter/host" && method === "GET") {
      const names = opts.esxiHostNames ?? ["esxi-01.lab.internal"];
      return jsonResponse(
        200,
        names.map((name, idx) => ({ host: `host-${idx + 10}`, name })),
      );
    }
    const powerMatch = /^\/api\/vcenter\/vm\/([^/]+)\/power$/.exec(url.pathname);
    if (powerMatch && method === "POST") {
      const target = vms.get(powerMatch[1]!);
      if (!target) return jsonResponse(404, { error_type: "NOT_FOUND" });
      if (url.searchParams.get("action") === "start") {
        target.power_state = "POWERED_ON";
      }
      return new Response(null, { status: 204 });
    }
    if (/^\/api\/vcenter\/vm\/[^/]+$/.test(url.pathname) && method === "GET") {
      return jsonResponse(200, { guest_OS: "UBUNTU_64", disks: {}, nics: {} });
    }

    return jsonResponse(404, { error_type: "NOT_FOUND" });
  };

  return {
    fetchFn,
    seedVmdk,
    vms,
    leases,
    uploadedDisks,
    soapOps,
    httpCalls,
    getLastCreateImportSpecXml: () => lastCreateImportSpecXml,
    getLastImportVAppXml: () => lastImportVAppXml,
    openRestSessions: () => restSessions,
    openSoapSessions: () => soapSessions,
  };
}

test("HttpNfcLease export resolves wildcard host, streams real VMDK, builds verified USTAR OVA, and falls back when CreateDescriptor is empty", async () => {
  const vc = createFakeNfcVcenter();
  const registry = new HypervisorDriverRegistry();
  const adapter = new EsxiBridgeAdapter(undefined, vc.fetchFn);
  registry.register(adapter);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-nfc-export-"));
  const prevAdminPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";
  try {
    const app = createOpenSphereApp({
      dbPath: path.join(tmpDir, "opensphere.db"),
      enableTelemetryTimer: false,
      drivers: registry,
    });
    const port = await app.listen(0, "127.0.0.1");
    const base = `http://127.0.0.1:${port}`;

    try {
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as Record<string, unknown>;
    const token = String(loginJson.access_token);

    const api = async (method: string, route: string, body?: unknown): Promise<Record<string, unknown>> => {
      const res = await fetch(`${base}${route}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return (await res.json()) as Record<string, unknown>;
    };

    const inv0 = await api("GET", "/api/v1/inventory");
    const clusters = inv0.clusters as Array<Record<string, unknown>>;
    const host = await api("POST", "/api/v1/hosts", {
      cluster_id: clusters[0]!.id,
      name: "vc-prod-01",
      address: "vcenter.lab.internal",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 131072,
    });
    await api("POST", `/api/v1/hosts/${String(host.id)}/sync`);

    const inv1 = await api("GET", "/api/v1/inventory");
    const syncedVm = (inv1.vms as Array<Record<string, unknown>>).find((v) => v.external_id === "vm-101");
    assert.ok(syncedVm, "vm-101 synced from fake vCenter");

    const ovaRes = await fetch(`${base}/api/v1/vms/${String(syncedVm.id)}/ova`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(ovaRes.status, 200);
    assert.equal(ovaRes.headers.get("content-type"), "application/x-tar");

    const ovaBytes = Buffer.from(await ovaRes.arrayBuffer());
    const archiveShaHeader = ovaRes.headers.get("x-opensphere-archive-sha256");
    const manifestShaHeader = ovaRes.headers.get("x-opensphere-manifest-sha256");
    assert.equal(archiveShaHeader, crypto.createHash("sha256").update(ovaBytes).digest("hex"));

    const entries = parseUstarTarArchive(ovaBytes);
    assert.equal(entries.length, 3);
    assert.ok(entries.every((e) => e.checksumValid));
    assert.match(entries[0]!.name, /\.ovf$/);
    assert.equal(entries[1]!.name, "disk-0.vmdk");
    assert.deepEqual(entries[1]!.content, vc.seedVmdk);
    assert.match(entries[2]!.name, /\.mf$/);
    assert.equal(manifestShaHeader, crypto.createHash("sha256").update(entries[2]!.content).digest("hex"));

    assert.ok(
      vc.httpCalls.includes("GET vcenter.lab.internal/nfc/lease-export-1/disk-0.vmdk"),
      "wildcard https://*/nfc/... resolved to vCenter host authority",
    );
    assert.ok(vc.soapOps.includes("ExportVm"));
    assert.ok(vc.soapOps.includes("HttpNfcLeaseProgress"));
    assert.ok(vc.soapOps.includes("CreateDescriptor"));
    assert.ok(vc.soapOps.includes("HttpNfcLeaseComplete"));
    assert.equal(vc.leases.get("lease-export-1")?.state, "done");
    assert.equal(vc.openSoapSessions(), 0);
    assert.equal(vc.openRestSessions(), 0);

    const vcFallback = createFakeNfcVcenter({ omitCreateDescriptor: true });
    const fallbackAdapter = new EsxiBridgeAdapter(undefined, vcFallback.fetchFn);
    const hostSpec: HypervisorHost = {
      id: "h-fb",
      name: "vc-fb",
      address: "vcenter.lab.internal",
      driver: "esxi-bridge",
      cpu_cores: 16,
      memory_mb: 65536,
      hypervisor_version: "8.0.3",
    };
    const fallbackExport = await exportVmViaHttpNfc(fallbackAdapter.transport, hostSpec, {
      id: "vm-local",
      external_id: "vm-101",
      name: "prod-db-01",
      guest_os: "Ubuntu 24.04",
      vcpus: 4,
      memory_mb: 8192,
      disk_gb: 4,
      power_state: "poweredOff",
    });
    assert.match(fallbackExport.ovf_xml, /<Envelope[\s\S]*ovf:version="2\.0"/);
    assert.match(fallbackExport.ovf_xml, new RegExp(`ovf:size="${vcFallback.seedVmdk.length}"`));
    } finally {
      await app.close();
    }
  } finally {
    if (prevAdminPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevAdminPass;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("HttpNfcLeaseAbort is called when VMDK download fails mid-lease", async () => {
  const vc = createFakeNfcVcenter({ failDownload: true });
  const adapter = new EsxiBridgeAdapter(undefined, vc.fetchFn);
  const hostSpec: HypervisorHost = {
    id: "h-abort",
    name: "vc-abort",
    address: "vcenter.lab.internal",
    driver: "esxi-bridge",
    cpu_cores: 16,
    memory_mb: 65536,
    hypervisor_version: "8.0.3",
  };

  await assert.rejects(
    () =>
      exportVmViaHttpNfc(adapter.transport, hostSpec, {
        id: "vm-local",
        external_id: "vm-101",
        name: "prod-db-01",
        guest_os: "Ubuntu 24.04",
        vcpus: 4,
        memory_mb: 8192,
        disk_gb: 4,
        power_state: "poweredOff",
      }),
    /HttpNfcLease VMDK download failed/,
  );

  assert.ok(vc.soapOps.includes("HttpNfcLeaseAbort"), "HttpNfcLeaseAbort invoked in catch");
  assert.ok(!vc.soapOps.includes("HttpNfcLeaseComplete"), "HttpNfcLeaseComplete not called on failure");
  assert.equal(vc.leases.get("lease-export-1")?.state, "aborted");
  assert.equal(vc.openSoapSessions(), 0, "SOAP session logged out cleanly");
});

test("OVA deploy via CreateImportSpec + ImportVApp uploads VMDK stream and rejects tampered .mf SHA-256 archives", async () => {
  const vc = createFakeNfcVcenter();
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-nfc-import-"));
  const prevAdminPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";
  try {
    const app = createOpenSphereApp({
      dbPath: path.join(tmpDir, "opensphere.db"),
      enableTelemetryTimer: false,
      drivers: registry,
    });
    const port = await app.listen(0, "127.0.0.1");
    const base = `http://127.0.0.1:${port}`;

    try {
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
    });
    assert.equal(loginRes.status, 200);
    const token = String(((await loginRes.json()) as Record<string, unknown>).access_token);

    const api = async (method: string, route: string, body?: unknown): Promise<Record<string, unknown>> => {
      const res = await fetch(`${base}${route}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return (await res.json()) as Record<string, unknown>;
    };

    const inv0 = await api("GET", "/api/v1/inventory");
    const clusters = inv0.clusters as Array<Record<string, unknown>>;
    const host = await api("POST", "/api/v1/hosts", {
      cluster_id: clusters[0]!.id,
      name: "vc-import-01",
      address: "vcenter.lab.internal",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 131072,
    });
    await api("POST", `/api/v1/hosts/${String(host.id)}/sync`);

    const inv1 = await api("GET", "/api/v1/inventory");
    const srcVm = (inv1.vms as Array<Record<string, unknown>>).find((v) => v.external_id === "vm-101")!;

    const exportedRes = await fetch(`${base}/api/v1/vms/${String(srcVm.id)}/ova`, {
      headers: { authorization: `Bearer ${token}` },
    });
    const validOva = Buffer.from(await exportedRes.arrayBuffer());

    const deployRes = await fetch(
      `${base}/api/v1/ova/deploy?name=imported-appliance-01&host_id=${encodeURIComponent(String(host.id))}&power_on=1`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/x-tar",
        },
        body: new Uint8Array(validOva),
      },
    );
    assert.equal(deployRes.status, 201);
    const deployedVm = (await deployRes.json()) as Record<string, unknown>;
    assert.equal(deployedVm.name, "imported-appliance-01");
    assert.equal(deployedVm.external_id, "vm-500");
    assert.equal(deployedVm.power_state, "poweredOn");

    const cispXml = vc.getLastCreateImportSpecXml();
    assert.match(
      cispXml,
      /<vim25:networkMapping><vim25:name>VM Network<\/vim25:name><vim25:network type="Network">network-31<\/vim25:network><\/vim25:networkMapping>/,
    );
    const netMapPos = cispXml.indexOf("<vim25:networkMapping>");
    const diskProvPos = cispXml.indexOf("<vim25:diskProvisioning>thin</vim25:diskProvisioning>");
    assert.ok(
      netMapPos > 0 && diskProvPos > netMapPos,
      "CreateImportSpec <cisp> places networkMapping before diskProvisioning per OvfCreateImportSpecParams WSDL sequence",
    );
    assert.match(
      vc.getLastImportVAppXml(),
      /<vim25:ImportVApp><vim25:_this type="ResourcePool">resgroup-10<\/vim25:_this><vim25:spec xmlns="urn:vim25" xsi:type="VirtualMachineImportSpec">/,
    );
    const upload = vc.uploadedDisks.get("lease-import-2");
    assert.ok(upload, "VMDK uploaded via PUT /nfc/lease-import-2/disk-0.vmdk");
    assert.equal(upload.contentType, "application/x-vnd.vmware-streamVmdk");
    assert.equal(upload.overwrite, "t");
    assert.deepEqual(upload.bytes, vc.seedVmdk);
    assert.equal(vc.vms.get("vm-500")?.power_state, "POWERED_ON");

    const parsedEntries = parseUstarTarArchive(validOva);
    const corruptedDisk = Buffer.from(parsedEntries[1]!.content);
    corruptedDisk[corruptedDisk.length - 16] = (corruptedDisk[corruptedDisk.length - 16]! ^ 0xff) & 0xff;
    const tamperedOva = buildUstarTarArchive([
      { name: parsedEntries[0]!.name, content: parsedEntries[0]!.content },
      { name: parsedEntries[1]!.name, content: corruptedDisk },
      { name: parsedEntries[2]!.name, content: parsedEntries[2]!.content },
    ]);

    const tamperedRes = await fetch(
      `${base}/api/v1/ova/deploy?name=tampered-vm&host_id=${encodeURIComponent(String(host.id))}`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/x-tar",
        },
        body: new Uint8Array(tamperedOva),
      },
    );
    assert.equal(tamperedRes.status, 400);
    const tamperedErr = (await tamperedRes.json()) as Record<string, unknown>;
    assert.match(String(tamperedErr.detail), /OVA manifest verification failed: SHA-256 mismatch/);

    const descriptorOnlyXml = parsedEntries[0]!.content.toString("utf8");
    const missingDiskRes = await fetch(`${base}/api/v1/ova/deploy`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        name: "missing-disk-rejected-vm",
        host_id: String(host.id),
        ovf_xml: descriptorOnlyXml,
        power_on: false,
      }),
    });
    assert.equal(missingDiskRes.status, 400);
    const missingDiskErr = (await missingDiskRes.json()) as Record<string, unknown>;
    assert.match(
      String(missingDiskErr.detail),
      /OVF descriptor references external disk file "disk-0\.vmdk" which was not provided; upload a complete \.ova archive or set allow_empty_disks=true/,
    );

    const allowEmptyRes = await fetch(`${base}/api/v1/ova/deploy`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        name: "descriptor-allow-empty-vm",
        host_id: String(host.id),
        ovf_xml: descriptorOnlyXml,
        allow_empty_disks: true,
        power_on: false,
      }),
    });
    assert.equal(allowEmptyRes.status, 201);
    const allowEmptyVm = (await allowEmptyRes.json()) as Record<string, unknown>;
    assert.equal(allowEmptyVm.external_id, "vm-501");
    const synthesizedUpload = vc.uploadedDisks.get("lease-import-3");
    assert.ok(synthesizedUpload, "synthesized KDMV streamOptimized VMDK uploaded when allow_empty_disks=true");
    assert.equal(synthesizedUpload.bytes.readUInt32LE(0), 0x564d444b);

    const blankDiskOvfXml = `<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/2" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/2" xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData" ovf:version="2.0">
  <References/>
  <DiskSection>
    <Info>Blank virtual disk declaration</Info>
    <Disk ovf:capacity="4" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk1"/>
  </DiskSection>
  <NetworkSection>
    <Info>Logical networks</Info>
    <Network ovf:name="VM Network"/>
  </NetworkSection>
  <VirtualSystem ovf:id="blank-disk-vm">
    <Name>blank-disk-vm</Name>
    <VirtualHardwareSection>
      <Item><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>2</rasd:VirtualQuantity></Item>
      <Item><rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>2048</rasd:VirtualQuantity></Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>`;
    const blankDiskRes = await fetch(`${base}/api/v1/ova/deploy`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        name: "blank-disk-vm",
        host_id: String(host.id),
        ovf_xml: blankDiskOvfXml,
        power_on: false,
      }),
    });
    assert.equal(blankDiskRes.status, 201);
    const blankDiskVm = (await blankDiskRes.json()) as Record<string, unknown>;
    assert.equal(blankDiskVm.external_id, "vm-502");
    const blankUpload = vc.uploadedDisks.get("lease-import-4");
    assert.ok(blankUpload, "synthesized KDMV streamOptimized VMDK uploaded for blank <Disk> without ovf:fileRef");
    assert.equal(blankUpload.bytes.readUInt32LE(0), 0x564d444b);
    } finally {
      await app.close();
    }
  } finally {
    if (prevAdminPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevAdminPass;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Real disk-backed backups persist verified .ova on disk, restore via HttpNfcLease, detect tampering, prune .ova files, and expose MCP dry_run + execute", async () => {
  const vc = createFakeNfcVcenter();
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-nfc-backups-"));
  const prevAdminPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";
  try {
    const app = createOpenSphereApp({
      dbPath: path.join(tmpDir, "opensphere.db"),
      enableTelemetryTimer: false,
      drivers: registry,
    });
    const port = await app.listen(0, "127.0.0.1");
    const base = `http://127.0.0.1:${port}`;

    try {
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
    });
    assert.equal(loginRes.status, 200);
    const token = String(((await loginRes.json()) as Record<string, unknown>).access_token);

    const api = async (
      method: string,
      route: string,
      body?: unknown,
    ): Promise<{ status: number; json: Record<string, unknown> }> => {
      const res = await fetch(`${base}${route}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };

    const mcpCall = async (name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      const rpc = (await res.json()) as Record<string, unknown>;
      assert.equal(rpc.error, undefined, JSON.stringify(rpc.error));
      const result = rpc.result as Record<string, unknown>;
      assert.notEqual(result.isError, true, JSON.stringify(result));
      return result.structuredContent as Record<string, unknown>;
    };

    const inv0 = (await api("GET", "/api/v1/inventory")).json;
    const clusters = inv0.clusters as Array<Record<string, unknown>>;
    const host = (
      await api("POST", "/api/v1/hosts", {
        cluster_id: clusters[0]!.id,
        name: "vc-bkp-01",
        address: "vcenter.lab.internal",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).json;
    await api("POST", `/api/v1/hosts/${String(host.id)}/sync`);

    const inv1 = (await api("GET", "/api/v1/inventory")).json;
    const vm = (inv1.vms as Array<Record<string, unknown>>).find((v) => v.external_id === "vm-101")!;

    const callsBeforeDryRun = vc.httpCalls.length;
    const dryPlan = await mcpCall("opensphere_backup_vm_real", {
      vm_id: String(vm.id),
      policy: "nightly",
      dry_run: true,
    });
    assert.equal(dryPlan.valid, true);
    assert.equal(vc.httpCalls.length, callsBeforeDryRun, "dry_run makes zero live vCenter calls");

    const bkp1Res = await api("POST", "/api/v1/backups", { vm_id: vm.id, policy: "nightly" });
    assert.equal(bkp1Res.status, 201);
    const bkp1 = bkp1Res.json;
    const bkp1Path = String(bkp1.archive_path);
    assert.ok(bkp1Path.endsWith(`${String(bkp1.id)}.ova`));
    assert.ok(fs.existsSync(bkp1Path), "first backup .ova persisted on disk");
    assert.equal(
      crypto.createHash("sha256").update(fs.readFileSync(bkp1Path)).digest("hex"),
      String(bkp1.sha256),
    );

    const bkp2Mcp = await mcpCall("opensphere_backup_vm_real", { vm_id: String(vm.id), policy: "hourly" });
    const bkp2 = bkp2Mcp.backup as Record<string, unknown>;
    const bkp2Path = String(bkp2.archive_path);
    assert.ok(fs.existsSync(bkp2Path), "second backup .ova persisted on disk");

    const restoreRes = await api("POST", `/api/v1/backups/${String(bkp2.id)}/restore`, {
      name: "prod-db-01-restored",
    });
    assert.equal(restoreRes.status, 201);
    assert.equal(restoreRes.json.name, "prod-db-01-restored");
    assert.equal(restoreRes.json.external_id, "vm-500");

    const origBkp1Bytes = fs.readFileSync(bkp1Path);
    const tamperedBkp1Bytes = Buffer.from(origBkp1Bytes);
    tamperedBkp1Bytes[0] = (tamperedBkp1Bytes[0]! ^ 0xff) & 0xff;
    fs.writeFileSync(bkp1Path, tamperedBkp1Bytes);

    const badRestore = await api("POST", `/api/v1/backups/${String(bkp1.id)}/restore`, {
      name: "should-refuse-tampered",
    });
    assert.equal(badRestore.status, 400);
    assert.match(String(badRestore.json.detail), /Backup integrity check failed/);
    fs.writeFileSync(bkp1Path, origBkp1Bytes);

    const pruneRes = await api("POST", "/api/v1/backups/prune", {
      vm_id: vm.id,
      retention_count: 1,
    });
    assert.equal(pruneRes.status, 200);
    assert.equal(pruneRes.json.deleted_count, 1);
    assert.deepEqual(pruneRes.json.deleted_ids, [bkp1.id]);
    assert.equal(fs.existsSync(bkp1Path), false, "pruned backup .ova file deleted from disk");
    assert.equal(fs.existsSync(bkp2Path), true, "retained backup .ova file preserved on disk");

    const mcpOvaInfo = await mcpCall("opensphere_export_vm_ova", { vm_id: String(vm.id) });
    assert.equal(mcpOvaInfo.filename, "prod-db-01.ova");
    assert.ok(Number(mcpOvaInfo.size_bytes) > 2048);

    assert.equal(vc.openSoapSessions(), 0);
    assert.equal(vc.openRestSessions(), 0);
    } finally {
      await app.close();
    }
  } finally {
    if (prevAdminPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevAdminPass;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SSRF guard rejects untrusted HttpNfcLease deviceUrls with HttpNfcLeaseAbort, allows discovered ESXi hosts, enforces stream cap, and sends lease heartbeats", async () => {
  const trustedSet = new Set(["vcenter.lab.internal", "esxi-01.lab.internal"]);
  assert.throws(
    () =>
      validateTrustedNfcUrl(
        "http://vcenter.lab.internal/nfc/lease-1/disk-0.vmdk",
        "https://vcenter.lab.internal",
        trustedSet,
      ),
    /Untrusted HttpNfcLease deviceUrl protocol/,
  );
  assert.throws(
    () =>
      validateTrustedNfcUrl(
        "https://vcenter.lab.internal/api/session",
        "https://vcenter.lab.internal",
        trustedSet,
      ),
    /Untrusted HttpNfcLease deviceUrl path/,
  );
  assert.throws(
    () =>
      validateTrustedNfcUrl(
        "https://evil.internal/nfc/lease-1/disk-0.vmdk",
        "https://vcenter.lab.internal",
        trustedSet,
      ),
    /Untrusted HttpNfcLease deviceUrl host/,
  );

  const hostSpec: HypervisorHost = {
    id: "h-ssrf",
    name: "vc-ssrf",
    address: "vcenter.lab.internal",
    driver: "esxi-bridge",
    cpu_cores: 16,
    memory_mb: 65536,
    hypervisor_version: "8.0.3",
  };
  const vmSpec = {
    id: "vm-local",
    external_id: "vm-101",
    name: "prod-db-01",
    guest_os: "Ubuntu 24.04",
    vcpus: 4,
    memory_mb: 8192,
    disk_gb: 4,
    power_state: "poweredOff" as const,
  };

  const vcMetadataSsrf = createFakeNfcVcenter({
    customDeviceUrl: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
  });
  const ssrfExportAdapter = new EsxiBridgeAdapter(undefined, vcMetadataSsrf.fetchFn);
  await assert.rejects(
    () => exportVmViaHttpNfc(ssrfExportAdapter.transport, hostSpec, vmSpec),
    /Untrusted HttpNfcLease deviceUrl/,
  );
  assert.ok(
    !vcMetadataSsrf.httpCalls.some((c) => c.includes("169.254.169.254")),
    "zero HTTP requests sent to untrusted metadata IP",
  );
  assert.ok(vcMetadataSsrf.soapOps.includes("HttpNfcLeaseAbort"), "HttpNfcLeaseAbort called on export SSRF rejection");
  assert.equal(vcMetadataSsrf.leases.get("lease-export-1")?.state, "aborted");

  const vcEvilImportSsrf = createFakeNfcVcenter({
    customDeviceUrl: "https://evil.internal/nfc/{leaseId}/disk-0.vmdk",
  });
  const ssrfImportAdapter = new EsxiBridgeAdapter(undefined, vcEvilImportSsrf.fetchFn);
  const blankOvf = `<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/2" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/2">
  <References/>
  <DiskSection><Disk ovf:capacity="1" ovf:diskId="vmdisk1"/></DiskSection>
  <VirtualSystem ovf:id="ssrf-test"><Name>ssrf-test</Name></VirtualSystem>
</Envelope>`;
  await assert.rejects(
    () =>
      importVmViaHttpNfc(ssrfImportAdapter.transport, hostSpec, {
        name: "ssrf-import-vm",
        ovf_xml: blankOvf,
        disks: [],
      }),
    /Untrusted HttpNfcLease deviceUrl host "evil\.internal"/,
  );
  assert.ok(
    !vcEvilImportSsrf.httpCalls.some((c) => c.includes("evil.internal")),
    "zero HTTP requests sent to evil.internal",
  );
  assert.ok(vcEvilImportSsrf.soapOps.includes("HttpNfcLeaseAbort"), "HttpNfcLeaseAbort called on import SSRF rejection");
  assert.equal(vcEvilImportSsrf.leases.get("lease-import-1")?.state, "aborted");

  const prevCap = process.env.OPENSPHERE_MAX_NFC_DISK_BYTES;
  process.env.OPENSPHERE_MAX_NFC_DISK_BYTES = "512";
  try {
    const vcOversize = createFakeNfcVcenter();
    const oversizeAdapter = new EsxiBridgeAdapter(undefined, vcOversize.fetchFn);
    await assert.rejects(
      () => exportVmViaHttpNfc(oversizeAdapter.transport, hostSpec, vmSpec),
      /exceeds maximum allowed size of 512 bytes/,
    );
    assert.ok(vcOversize.soapOps.includes("HttpNfcLeaseAbort"));
  } finally {
    if (prevCap === undefined) delete process.env.OPENSPHERE_MAX_NFC_DISK_BYTES;
    else process.env.OPENSPHERE_MAX_NFC_DISK_BYTES = prevCap;
  }

  const prevHb = process.env.OPENSPHERE_NFC_HEARTBEAT_MS;
  process.env.OPENSPHERE_NFC_HEARTBEAT_MS = "50";
  try {
    const vcEsxiDirect = createFakeNfcVcenter({
      customDeviceUrl: "https://esxi-node-07.lab.internal/nfc/{leaseId}/disk-0.vmdk",
      esxiHostNames: ["esxi-node-07.lab.internal"],
      awaitHeartbeatOnRead: true,
    });
    const esxiAdapter = new EsxiBridgeAdapter(undefined, vcEsxiDirect.fetchFn);
    const exported = await exportVmViaHttpNfc(esxiAdapter.transport, hostSpec, vmSpec);
    assert.equal(exported.disks.length, 1);
    assert.ok(
      vcEsxiDirect.httpCalls.includes("GET esxi-node-07.lab.internal/nfc/lease-export-1/disk-0.vmdk"),
      "discovered ESXi host accepted by SSRF guard",
    );
    const progressUpdates = vcEsxiDirect.leases.get("lease-export-1")?.progress ?? [];
    assert.ok(
      progressUpdates.length >= 3,
      `expected active heartbeat progress updates during transfer, got ${JSON.stringify(progressUpdates)}`,
    );
  } finally {
    if (prevHb === undefined) delete process.env.OPENSPHERE_NFC_HEARTBEAT_MS;
    else process.env.OPENSPHERE_NFC_HEARTBEAT_MS = prevHb;
  }
});
