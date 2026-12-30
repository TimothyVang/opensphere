import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import {
  EsxiBridgeAdapter,
  HypervisorDriverRegistry,
  type HypervisorHost,
} from "../apps/server/src/drivers/index.js";
import { VcenterTransport, xmlTag, xmlUnescape } from "../apps/server/src/drivers/vcenter/transport.js";
import {
  cloneVmToTemplate,
  deployContentLibraryItem,
  deployVmFromTemplate,
  listRemoteContentLibraries,
  markTemplateAsVm,
  markVmAsTemplate,
} from "../apps/server/src/drivers/vcenter/templates-library.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { templatesLibraryMcpModule } from "../apps/server/src/mcp/tools-templates-library.js";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { templatesLibraryRestHandler } from "../apps/server/src/virtualization/vcenter-templates-library.js";

if (!PARITY_REST_HANDLERS.includes(templatesLibraryRestHandler)) {
  PARITY_REST_HANDLERS.push(templatesLibraryRestHandler);
}
if (!PARITY_MCP_MODULES.includes(templatesLibraryMcpModule)) {
  PARITY_MCP_MODULES.push(templatesLibraryMcpModule);
}
for (const toolDef of templatesLibraryMcpModule.tools) {
  if (!MCP_TOOLS.some((t) => t.name === toolDef.name)) {
    MCP_TOOLS.push(toolDef);
  }
}

interface FakeVmState {
  vm: string;
  name: string;
  power_state: "POWERED_ON" | "POWERED_OFF" | "SUSPENDED";
  cpu_count: number;
  memory_size_MiB: number;
  is_template: boolean;
  annotation?: string;
  guest_hostname?: string;
  nics?: Record<string, { backing: { type: string; network: string } }>;
}

interface FakeLibraryItem {
  id: string;
  library_id: string;
  name: string;
  type: string;
  size: number;
  description: string;
  creation_time: string;
}

function createFakeTemplatesVcenter() {
  const defaultNics = () => ({
    "4000": { backing: { type: "STANDARD_PORTGROUP", network: "network-10" } },
  });

  const vms = new Map<string, FakeVmState>([
    [
      "vm-10",
      {
        vm: "vm-10",
        name: "ubuntu-golden-src",
        power_state: "POWERED_OFF",
        cpu_count: 2,
        memory_size_MiB: 4096,
        is_template: false,
        nics: defaultNics(),
      },
    ],
    [
      "vm-11",
      {
        vm: "vm-11",
        name: "prod-running-db",
        power_state: "POWERED_ON",
        cpu_count: 4,
        memory_size_MiB: 8192,
        is_template: false,
        nics: defaultNics(),
      },
    ],
    [
      "vm-99",
      {
        vm: "vm-99",
        name: "vcenter-appliance",
        power_state: "POWERED_OFF",
        cpu_count: 4,
        memory_size_MiB: 16384,
        is_template: false,
        nics: defaultNics(),
      },
    ],
  ]);

  const libraries: Record<string, { id: string; name: string; type: string; description: string }> = {
    "lib-01": {
      id: "lib-01",
      name: "Corp-Golden-Library",
      type: "LOCAL",
      description: "Primary vCenter 8 Content Library",
    },
    "lib-02": {
      id: "lib-02",
      name: "Fallback-Route-Library",
      type: "SUBSCRIBED",
      description: "Uses plain /{id} path instead of /id:{id}",
    },
  };

  const libraryItems = new Map<string, FakeLibraryItem>([
    [
      "item-ovf-1",
      {
        id: "item-ovf-1",
        library_id: "lib-01",
        name: "ubuntu-2404-cloud.ovf",
        type: "ovf",
        size: 1024 * 1024 * 640,
        description: "Ubuntu 24.04 OVF image",
        creation_time: "2026-10-01T12:00:00.000Z",
      },
    ],
    [
      "item-tpl-1",
      {
        id: "item-tpl-1",
        library_id: "lib-01",
        name: "rhel9-hardened-tpl",
        type: "vm-template",
        size: 1024 * 1024 * 1536,
        description: "Hardened RHEL 9 library VM template",
        creation_time: "2026-10-05T08:30:00.000Z",
      },
    ],
    [
      "item-iso-1",
      {
        id: "item-iso-1",
        library_id: "lib-02",
        name: "debian-12-netinst.iso",
        type: "iso",
        size: 1024 * 1024 * 620,
        description: "Debian 12 installer ISO",
        creation_time: "2026-10-10T09:00:00.000Z",
      },
    ],
  ]);

  const restCalls: Array<{ method: string; path: string; body: unknown }> = [];
  const soapCalls: Array<{ op: string; xml: string }> = [];
  const nicRebindEvents: Array<{
    vm: string;
    nic: string;
    backing: { type: string; network: string };
    powerStateAtRebind: FakeVmState["power_state"];
  }> = [];
  const tasks = new Map<string, { state: "success" | "error"; resultVmId?: string; errorMessage?: string }>();

  let openRestSessions = 0;
  let openSoapSessions = 0;
  let nextVmNum = 500;
  let nextTaskNum = 1;

  const faults = {
    markAsTemplate: false,
    markAsVm: false,
    cloneTaskError: false,
    ovfDeployNotSucceeded: false,
    wrapLibraryListInValue: false,
  };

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

  const soapFault = (message: string): Response =>
    new Response(`<soapenv:Envelope><soapenv:Body><soapenv:Fault><faultstring>${message}</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`, {
      status: 500,
      headers: { "content-type": "text/xml; charset=utf-8" },
    });

  const handleSoap = (bodyXml: string, cookie?: string): Response => {
    const opMatch = /<vim25:([A-Za-z0-9_]+)>/.exec(bodyXml);
    const op = opMatch?.[1] ?? "Unknown";
    soapCalls.push({ op, xml: bodyXml });

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        `<RetrieveServiceContentResponse><returnval><sessionManager type="SessionManager">SessionManager</sessionManager><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><rootFolder type="Folder">group-d1</rootFolder></returnval></RetrieveServiceContentResponse>`,
      );
    }
    if (op === "Login") {
      openSoapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="soap-tok-1"; Path=/; HttpOnly');
    }
    if (!cookie?.includes("vmware_soap_session=")) {
      return soapFault("NotAuthenticated");
    }
    if (op === "Logout") {
      openSoapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }

    if (op === "MarkAsTemplate") {
      if (faults.markAsTemplate) {
        return soapFault("Cannot mark VM as template: host disconnected");
      }
      const vmRef = xmlUnescape(xmlTag(bodyXml, "_this") ?? "").trim();
      const target = vms.get(vmRef);
      if (!target) return soapFault(`ManagedObjectNotFound: ${vmRef}`);
      target.is_template = true;
      return soapEnvelope("<MarkAsTemplateResponse/>");
    }

    if (op === "MarkAsVirtualMachine") {
      if (faults.markAsVm) {
        return soapFault("ResourcePool admission check failed");
      }
      const vmRef = xmlUnescape(xmlTag(bodyXml, "_this") ?? "").trim();
      const poolRef = xmlUnescape(xmlTag(bodyXml, "pool") ?? "").trim();
      if (!poolRef) {
        return soapFault("Missing required parameter pool");
      }
      const target = vms.get(vmRef);
      if (!target) return soapFault(`ManagedObjectNotFound: ${vmRef}`);
      target.is_template = false;
      return soapEnvelope("<MarkAsVirtualMachineResponse/>");
    }

    if (op === "CloneVM_Task") {
      const srcRef = xmlUnescape(xmlTag(bodyXml, "_this") ?? "").trim();
      const src = vms.get(srcRef);
      if (!src) return soapFault(`ManagedObjectNotFound: ${srcRef}`);

      const specBlock = xmlTag(bodyXml, "spec") ?? "";
      const isTemplate = (xmlTag(specBlock, "template") ?? "").trim() === "true";
      const powerOn = (xmlTag(specBlock, "powerOn") ?? "").trim() === "true";
      const configBlock = xmlTag(specBlock, "config") ?? "";
      const annotation = configBlock ? xmlUnescape(xmlTag(configBlock, "annotation") ?? "") : undefined;

      const custBlock = xmlTag(specBlock, "customization") ?? "";
      const hostNameBlock = custBlock ? xmlTag(custBlock, "hostName") ?? "" : "";
      const guestHostname = hostNameBlock ? xmlUnescape(xmlTag(hostNameBlock, "name") ?? "").trim() : undefined;

      const topCloneName = /<vim25:folder[^>]*>[\s\S]*?<\/vim25:folder><vim25:name>([\s\S]*?)<\/vim25:name>/.exec(bodyXml)?.[1];
      const cloneName = xmlUnescape(topCloneName ?? "cloned").trim();

      const taskId = `task-${nextTaskNum++}`;
      if (faults.cloneTaskError) {
        tasks.set(taskId, { state: "error", errorMessage: "Insufficient free space on target datastore" });
        return soapEnvelope(`<CloneVM_TaskResponse><returnval type="Task">${taskId}</returnval></CloneVM_TaskResponse>`);
      }

      const createdId = `vm-${nextVmNum++}`;
      vms.set(createdId, {
        vm: createdId,
        name: cloneName,
        power_state: !isTemplate && powerOn ? "POWERED_ON" : "POWERED_OFF",
        cpu_count: src.cpu_count,
        memory_size_MiB: src.memory_size_MiB,
        is_template: isTemplate,
        nics: src.nics ? structuredClone(src.nics) : undefined,
        ...(annotation !== undefined ? { annotation } : {}),
        ...(guestHostname ? { guest_hostname: guestHostname } : {}),
      });
      tasks.set(taskId, { state: "success", resultVmId: createdId });
      return soapEnvelope(`<CloneVM_TaskResponse><returnval type="Task">${taskId}</returnval></CloneVM_TaskResponse>`);
    }

    if (op === "RetrievePropertiesEx" && bodyXml.includes("<vim25:type>Task</vim25:type>")) {
      const taskId = xmlUnescape(xmlTag(bodyXml, "obj") ?? "").trim();
      const task = tasks.get(taskId);
      if (!task) return soapFault(`Unknown task ${taskId}`);
      if (task.state === "error") {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">${taskId}</obj><propSet><name>info.state</name><val>error</val></propSet><propSet><name>info.error</name><val><localizedMessage>${task.errorMessage ?? "Task failed"}</localizedMessage></val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      return soapEnvelope(
        `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">${taskId}</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val type="VirtualMachine">${task.resultVmId ?? ""}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
      );
    }

    return soapFault(`Unsupported SOAP operation: ${op}`);
  };

  const jsonResp = (status: number, payload: unknown): Response =>
    new Response(JSON.stringify(payload), {
      status,
      headers: { "content-type": "application/json" },
    });

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input.toString();
    const url = new URL(rawUrl);
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname + url.search;

    if (path === "/sdk") {
      let cookieHeader: string | undefined;
      if (init?.headers && typeof init.headers === "object" && !Array.isArray(init.headers) && !(init.headers instanceof Headers)) {
        const hdrs = init.headers as Record<string, string>;
        cookieHeader = hdrs.Cookie ?? hdrs.cookie;
      }
      return handleSoap(String(init?.body ?? ""), cookieHeader);
    }

    const parsedBody =
      typeof init?.body === "string" && init.body.trim().length > 0
        ? (JSON.parse(init.body) as unknown)
        : undefined;
    restCalls.push({ method, path, body: parsedBody });

    if (path === "/api/session" && method === "POST") {
      openRestSessions += 1;
      return jsonResp(201, "rest-session-1");
    }
    if (path === "/api/session" && method === "DELETE") {
      openRestSessions -= 1;
      return new Response(null, { status: 204 });
    }
    if (path === "/api/vcenter/vm" && method === "GET") {
      return jsonResp(
        200,
        [...vms.values()].filter((v) => !v.is_template),
      );
    }
    const vmDetailMatch = /^\/api\/vcenter\/vm\/([^/?]+)$/.exec(path);
    if (vmDetailMatch && method === "GET") {
      const v = vms.get(decodeURIComponent(vmDetailMatch[1] ?? ""));
      if (!v) return jsonResp(404, { error_type: "NOT_FOUND" });
      return jsonResp(200, {
        guest_OS: "UBUNTU_64",
        disks: { "2000": { capacity: 40 * 1024 ** 3 } },
        nics: { "4000": { mac_address: "00:50:56:aa:bb:cc" } },
      });
    }
    const powerMatch = /^\/api\/vcenter\/vm\/([^/]+)\/power\?action=(\w+)$/.exec(path);
    if (powerMatch && method === "POST") {
      const v = vms.get(decodeURIComponent(powerMatch[1] ?? ""));
      if (!v) return jsonResp(404, { error_type: "NOT_FOUND" });
      v.power_state = powerMatch[2] === "start" ? "POWERED_ON" : "POWERED_OFF";
      return new Response(null, { status: 204 });
    }
    const ethListMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/ethernet$/.exec(path);
    if (ethListMatch && method === "GET") {
      const v = vms.get(decodeURIComponent(ethListMatch[1] ?? ""));
      if (!v) {
        return jsonResp(404, { error_type: "NOT_FOUND" });
      }
      const nicKeys = v.nics ? Object.keys(v.nics) : [];
      return jsonResp(200, nicKeys.map((nic) => ({ nic })));
    }
    const ethPatchMatch = /^\/api\/vcenter\/vm\/([^/?]+)\/hardware\/ethernet\/([^/?]+)$/.exec(path);
    if (ethPatchMatch && method === "PATCH") {
      const vmId = decodeURIComponent(ethPatchMatch[1] ?? "");
      const nicId = decodeURIComponent(ethPatchMatch[2] ?? "");
      const v = vms.get(vmId);
      if (!v || !v.nics?.[nicId]) return jsonResp(404, { error_type: "NOT_FOUND" });
      const bodyObj = (parsedBody ?? {}) as Record<string, unknown>;
      if ("spec" in bodyObj) {
        return jsonResp(400, { error_type: "INVALID_ARGUMENT", message: "Unexpected legacy spec wrapper" });
      }
      const backing = bodyObj.backing as { type?: string; network?: string } | undefined;
      if (!backing?.type || !backing.network) {
        return jsonResp(400, { error_type: "INVALID_ARGUMENT", message: "Missing backing" });
      }
      v.nics[nicId] = { backing: { type: backing.type, network: backing.network } };
      nicRebindEvents.push({
        vm: vmId,
        nic: nicId,
        backing: { type: backing.type, network: backing.network },
        powerStateAtRebind: v.power_state,
      });
      return new Response(null, { status: 204 });
    }
    if (path === "/api/vcenter/network" && method === "GET") {
      return jsonResp(200, [
        { network: "network-10", name: "VM Network", type: "STANDARD_PORTGROUP" },
        { network: "dvportgroup-55", name: "DVS-App-Prod", type: "DISTRIBUTED_PORTGROUP" },
      ]);
    }

    if (path.startsWith("/api/vcenter/folder")) {
      return jsonResp(200, [{ folder: "group-v22", name: "vm" }]);
    }
    if (path === "/api/vcenter/resource-pool") {
      return jsonResp(200, [{ resource_pool: "resgroup-10", name: "Resources" }]);
    }
    if (path === "/api/vcenter/datastore") {
      return jsonResp(200, [
        { datastore: "datastore-20", name: "nvme-ds-01", free_space: 9e12 },
        { datastore: "datastore-21", name: "archive-ds", free_space: 2e12 },
      ]);
    }
    if (path === "/api/vcenter/host") {
      return jsonResp(200, [{ host: "host-31", name: "esxi-01.corp.local" }]);
    }

    if (path === "/api/content/library" && method === "GET") {
      const ids = Object.keys(libraries);
      return jsonResp(200, faults.wrapLibraryListInValue ? { value: ids } : ids);
    }
    const libIdColon = /^\/api\/content\/library\/id:([^/?]+)$/.exec(path);
    if (libIdColon && method === "GET") {
      const id = decodeURIComponent(libIdColon[1] ?? "");
      if (id === "lib-02") {
        return jsonResp(404, { error_type: "NOT_FOUND" });
      }
      const lib = libraries[id];
      return lib ? jsonResp(200, lib) : jsonResp(404, { error_type: "NOT_FOUND" });
    }
    const libPlain = /^\/api\/content\/library\/([^/?:]+)$/.exec(path);
    if (libPlain && method === "GET" && libPlain[1] !== "item") {
      const id = decodeURIComponent(libPlain[1] ?? "");
      const lib = libraries[id];
      return lib ? jsonResp(200, { value: lib }) : jsonResp(404, { error_type: "NOT_FOUND" });
    }
    const libItemsList = /^\/api\/content\/library\/item\?library_id=([^&]+)$/.exec(path);
    if (libItemsList && method === "GET") {
      const libId = decodeURIComponent(libItemsList[1] ?? "");
      const ids = [...libraryItems.values()].filter((it) => it.library_id === libId).map((it) => it.id);
      return jsonResp(200, ids);
    }
    const itemIdColon = /^\/api\/content\/library\/item\/id:([^/?]+)$/.exec(path);
    if (itemIdColon && method === "GET") {
      const id = decodeURIComponent(itemIdColon[1] ?? "");
      if (id === "item-iso-1") {
        return jsonResp(404, { error_type: "NOT_FOUND" });
      }
      const it = libraryItems.get(id);
      return it ? jsonResp(200, it) : jsonResp(404, { error_type: "NOT_FOUND" });
    }
    const itemPlain = /^\/api\/content\/library\/item\/([^/?:]+)$/.exec(path);
    if (itemPlain && method === "GET") {
      const id = decodeURIComponent(itemPlain[1] ?? "");
      const it = libraryItems.get(id);
      return it ? jsonResp(200, { value: it }) : jsonResp(404, { error_type: "NOT_FOUND" });
    }

    const tplLibDeploy = /^\/api\/vcenter\/vm-template\/library-items\/([^/?]+)\?action=deploy$/.exec(path);
    if (tplLibDeploy && method === "POST") {
      const itemId = decodeURIComponent(tplLibDeploy[1] ?? "");
      if (!libraryItems.has(itemId)) return jsonResp(404, { error_type: "NOT_FOUND" });
      const reqBody = (parsedBody ?? {}) as Record<string, unknown>;
      const newVmId = `vm-${nextVmNum++}`;
      vms.set(newVmId, {
        vm: newVmId,
        name: String(reqBody.name ?? "deployed-tpl"),
        power_state: reqBody.powered_on ? "POWERED_ON" : "POWERED_OFF",
        cpu_count: 2,
        memory_size_MiB: 4096,
        is_template: false,
        nics: defaultNics(),
      });
      return jsonResp(200, { value: newVmId });
    }

    const ovfLibDeploy = /^\/api\/vcenter\/ovf\/library-item\/([^/?]+)\?action=deploy$/.exec(path);
    if (ovfLibDeploy && method === "POST") {
      const itemId = decodeURIComponent(ovfLibDeploy[1] ?? "");
      if (!libraryItems.has(itemId)) return jsonResp(404, { error_type: "NOT_FOUND" });
      if (faults.ovfDeployNotSucceeded) {
        return jsonResp(200, {
          value: {
            succeeded: false,
            error: {
              errors: [{ message: { default_message: "OVF package manifest digest mismatch" } }],
            },
          },
        });
      }
      const reqBody = (parsedBody ?? {}) as { deployment_spec?: { name?: string } };
      const newVmId = `vm-${nextVmNum++}`;
      vms.set(newVmId, {
        vm: newVmId,
        name: String(reqBody.deployment_spec?.name ?? "deployed-ovf"),
        power_state: "POWERED_OFF",
        cpu_count: 2,
        memory_size_MiB: 4096,
        is_template: false,
        nics: defaultNics(),
      });
      return jsonResp(200, {
        value: {
          succeeded: true,
          resource_id: { type: "VirtualMachine", id: newVmId },
        },
      });
    }

    return jsonResp(404, { error_type: "NOT_FOUND", path });
  };

  return {
    fetchFn,
    vms,
    libraries,
    libraryItems,
    restCalls,
    soapCalls,
    nicRebindEvents,
    faults,
    openRestSessions: () => openRestSessions,
    openSoapSessions: () => openSoapSessions,
  };
}

const TEST_HOST: HypervisorHost = {
  id: "host-vc-1",
  name: "vc01.corp.local",
  address: "10.20.30.40",
  driver: "esxi-bridge",
};

test("vCenter templates & Content Library driver: SOAP MarkAsTemplate/MarkAsVirtualMachine/CloneVM_Task and Content Library REST", async () => {
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  try {
    const dryTransport = new VcenterTransport();
    const dryRes = await markVmAsTemplate(dryTransport, TEST_HOST, {
      id: "vm-local",
      external_id: "vm-10",
      name: "ubuntu-golden-src",
      guest_os: "Ubuntu",
      vcpus: 2,
      memory_mb: 4096,
      disk_gb: 40,
    });
    assert.equal(dryRes.dry_run, true);
    assert.equal(dryRes.live_executed, false);
  } finally {
    if (prevLive !== undefined) process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
  }

  const vc = createFakeTemplatesVcenter();
  const transport = new VcenterTransport(vc.fetchFn, true);

  const vmSpec = {
    id: "vm-local-10",
    external_id: "vm-10",
    name: "ubuntu-golden-src",
    guest_os: "Ubuntu 24.04 LTS (64-bit)",
    vcpus: 2,
    memory_mb: 4096,
    disk_gb: 40,
  };

  const marked = await markVmAsTemplate(transport, TEST_HOST, vmSpec);
  assert.equal(marked.ok, true);
  assert.equal(vc.vms.get("vm-10")?.is_template, true);

  const unmarked = await markTemplateAsVm(transport, TEST_HOST, vmSpec);
  assert.equal(unmarked.ok, true);
  assert.equal(vc.vms.get("vm-10")?.is_template, false);
  const markVmSoap = vc.soapCalls.find((c) => c.op === "MarkAsVirtualMachine")?.xml ?? "";
  assert.match(markVmSoap, /<vim25:pool type="ResourcePool">resgroup-10<\/vim25:pool>/);
  assert.match(markVmSoap, /<vim25:host type="HostSystem">host-31<\/vim25:host>/);

  const clonedTpl = await cloneVmToTemplate(transport, TEST_HOST, vmSpec, "ubuntu-2404-base-tpl");
  assert.equal(clonedTpl.ok, true);
  const tplExtId = String(clonedTpl.data?.external_id ?? "");
  assert.ok(tplExtId.startsWith("vm-"));
  assert.equal(vc.vms.get(tplExtId)?.is_template, true);
  assert.equal(vc.vms.get(tplExtId)?.power_state, "POWERED_OFF");

  const deployedFromTpl = await deployVmFromTemplate(
    transport,
    TEST_HOST,
    { ...vmSpec, external_id: tplExtId, name: "ubuntu-2404-base-tpl" },
    {
      name: "app-worker-01",
      power_on: true,
      guest_hostname: "app-worker-01",
      notes: "Provisioned from golden template",
    },
  );
  assert.equal(deployedFromTpl.ok, true);
  const deployedExtId = String(deployedFromTpl.data?.external_id ?? "");
  const deployedRemote = vc.vms.get(deployedExtId);
  assert.ok(deployedRemote);
  assert.equal(deployedRemote.is_template, false);
  assert.equal(deployedRemote.power_state, "POWERED_ON");
  assert.equal(deployedRemote.guest_hostname, "app-worker-01");
  assert.equal(deployedRemote.annotation, "Provisioned from golden template");

  const lastCloneXml = [...vc.soapCalls].reverse().find((c) => c.op === "CloneVM_Task")?.xml ?? "";
  assert.match(lastCloneXml, /CustomizationLinuxPrep/);
  assert.match(lastCloneXml, /CustomizationFixedName/);
  assert.match(lastCloneXml, /<vim25:name>app-worker-01<\/vim25:name>/);
  assert.match(lastCloneXml, /<vim25:domain>local<\/vim25:domain>/);
  assert.match(lastCloneXml, /<vim25:globalIPSettings\/>/);

  const deployedWithNet = await deployVmFromTemplate(
    transport,
    TEST_HOST,
    { ...vmSpec, external_id: tplExtId, name: "ubuntu-2404-base-tpl" },
    {
      name: "app-worker-dvs",
      network_external_id: "dvportgroup-55",
      power_on: true,
    },
  );
  assert.equal(deployedWithNet.ok, true);
  const dvsVmExtId = String(deployedWithNet.data?.external_id ?? "");
  const cloneDvsXml = [...vc.soapCalls].reverse().find((c) => c.op === "CloneVM_Task")?.xml ?? "";
  assert.match(cloneDvsXml, /<vim25:powerOn>false<\/vim25:powerOn>/, "cloned poweredOff first so VM never boots on template network");
  const tplRebind = vc.nicRebindEvents.find((e) => e.vm === dvsVmExtId);
  assert.ok(tplRebind, "rebound NIC on cloned VM");
  assert.equal(tplRebind.powerStateAtRebind, "POWERED_OFF", "NIC rebound while VM was still powered off");
  assert.deepEqual(tplRebind.backing, { type: "DISTRIBUTED_PORTGROUP", network: "dvportgroup-55" });
  assert.equal(vc.vms.get(dvsVmExtId)?.power_state, "POWERED_ON", "powered on after NIC rebind");

  vc.faults.wrapLibraryListInValue = true;
  const catalog = await listRemoteContentLibraries(transport, TEST_HOST);
  assert.equal(catalog.libraries.length, 2);
  assert.equal(catalog.items.length, 3);
  assert.deepEqual(
    catalog.items.map((i) => ({ id: i.external_id, type: i.item_type, lib: i.library_name })),
    [
      { id: "item-ovf-1", type: "ovf", lib: "Corp-Golden-Library" },
      { id: "item-tpl-1", type: "template", lib: "Corp-Golden-Library" },
      { id: "item-iso-1", type: "iso", lib: "Fallback-Route-Library" },
    ],
  );

  const tplItemDeploy = await deployContentLibraryItem(transport, TEST_HOST, {
    item_external_id: "item-tpl-1",
    item_type: "template",
    name: "rhel9-from-lib",
    network_external_id: "dvportgroup-55",
    power_on: true,
  });
  assert.equal(tplItemDeploy.ok, true);
  const tplItemVmId = String(tplItemDeploy.data?.external_id ?? "");
  const tplLibDeployCall = [...vc.restCalls]
    .reverse()
    .find((c) => c.method === "POST" && c.path.includes("/api/vcenter/vm-template/library-items/item-tpl-1?action=deploy"));
  assert.equal((tplLibDeployCall?.body as Record<string, unknown>)?.powered_on, false);
  const tplLibRebind = vc.nicRebindEvents.find((e) => e.vm === tplItemVmId);
  assert.ok(tplLibRebind);
  assert.equal(tplLibRebind.powerStateAtRebind, "POWERED_OFF");
  assert.deepEqual(tplLibRebind.backing, { type: "DISTRIBUTED_PORTGROUP", network: "dvportgroup-55" });
  assert.equal(vc.vms.get(tplItemVmId)?.power_state, "POWERED_ON");

  const ovfItemDeploy = await deployContentLibraryItem(transport, TEST_HOST, {
    item_external_id: "item-ovf-1",
    item_type: "ovf",
    name: "ubuntu-from-ovf-lib",
    network_external_id: "network-25",
    power_on: true,
  });
  assert.equal(ovfItemDeploy.ok, true);
  const ovfItemVmId = String(ovfItemDeploy.data?.external_id ?? "");
  const ovfLibRebind = vc.nicRebindEvents.find((e) => e.vm === ovfItemVmId);
  assert.ok(ovfLibRebind);
  assert.equal(ovfLibRebind.powerStateAtRebind, "POWERED_OFF");
  assert.deepEqual(ovfLibRebind.backing, { type: "STANDARD_PORTGROUP", network: "network-25" });
  assert.equal(vc.vms.get(ovfItemVmId)?.power_state, "POWERED_ON");
  const ovfPatchIdx = vc.restCalls.findIndex(
    (c) => c.method === "PATCH" && c.path === `/api/vcenter/vm/${ovfItemVmId}/hardware/ethernet/4000`,
  );
  const ovfStartIdx = vc.restCalls.findIndex(
    (c) => c.method === "POST" && c.path === `/api/vcenter/vm/${ovfItemVmId}/power?action=start`,
  );
  assert.ok(ovfPatchIdx >= 0 && ovfStartIdx > ovfPatchIdx, "OVF NIC rebound before power?action=start");
  vc.faults.ovfDeployNotSucceeded = true;
  const failedOvf = await deployContentLibraryItem(transport, TEST_HOST, {
    item_external_id: "item-ovf-1",
    item_type: "ovf",
    name: "bad-ovf-vm",
  });
  assert.equal(failedOvf.ok, false);
  assert.match(failedOvf.detail, /OVF package manifest digest mismatch/);

  assert.equal(vc.openRestSessions(), 0, "all REST sessions logged out");
  assert.equal(vc.openSoapSessions(), 0, "all SOAP sessions logged out");
});

test("REST & MCP integration: template lifecycle, Content Library sync/deploy, rollback on failure, protected VM & dry_run invariants", async () => {
  for (const tool of templatesLibraryMcpModule.tools) {
    assert.match(tool.name, /^opensphere_[a-z0-9_]+$/);
    assert.equal(tool.mutating, true);
    assert.equal(tool.openWorld, true);
    assert.ok(!tool.tags.includes("hostd"), `${tool.name} must never carry the hostd tag`);
    assert.equal(tool.inputSchema.type, "object");
    assert.equal(tool.inputSchema.additionalProperties, false);
    const props = tool.inputSchema.properties as Record<string, Record<string, unknown>>;
    assert.ok("dry_run" in props, `${tool.name} must include dry_run`);
    for (const [propName, propSchema] of Object.entries(props)) {
      if (propSchema.type === "string") {
        assert.equal(typeof propSchema.maxLength, "number", `${tool.name}.${propName} must bound maxLength`);
      }
    }
  }

  const vc = createFakeTemplatesVcenter();
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const prevProtected = process.env.OPENSPHERE_PROTECTED_VMS;
  const prevAllowManaged = process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;
  process.env.OPENSPHERE_PROTECTED_VMS = "vcenter-appliance";
  delete process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
    });
    const loginJson = (await loginRes.json()) as { access_token: string };
    const token = loginJson.access_token;

    const rest = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const json = (await res.json()) as Record<string, unknown>;
      return { status: res.status, json };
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
      const rpc = (await res.json()) as { result: { isError?: boolean; structuredContent?: Record<string, unknown>; content?: unknown } };
      return rpc.result;
    };

    const inv0 = (await rest("GET", "/api/v1/inventory")).json;
    const clusters = Array.isArray(inv0.clusters) ? (inv0.clusters as Array<{ id: string }>) : [];
    const hosts0 = Array.isArray(inv0.hosts) ? (inv0.hosts as Array<{ id: string; driver: string }>) : [];
    const simHosts = hosts0.filter((h) => h.driver === "simulator");
    assert.ok(simHosts.length > 0);

    const localOvf = await rest("POST", "/api/v1/ovf/import", {
      xml: `<Envelope><VirtualSystem><Name>local-custom-app</Name><OperatingSystemSection><Description>Ubuntu 24.04</Description></OperatingSystemSection></VirtualSystem></Envelope>`,
    });
    assert.equal(localOvf.status, 201);
    const localOvfId = String(localOvf.json.id);

    const vcHostResp = await rest("POST", "/api/v1/hosts", {
      cluster_id: clusters[0]?.id,
      name: "vc01-prod",
      address: "10.20.30.40",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 131072,
    });
    assert.equal(vcHostResp.status, 201);
    const vcHostId = String(vcHostResp.json.id);

    const syncVmsResp = await rest("POST", `/api/v1/hosts/${vcHostId}/sync`);
    assert.equal(syncVmsResp.status, 200);

    const invAfterSync = (await rest("GET", "/api/v1/inventory")).json;
    const syncedVmList = Array.isArray(invAfterSync.vms) ? (invAfterSync.vms as Array<Record<string, unknown>>) : [];
    const hostVms = syncedVmList.filter((v) => v.host_id === vcHostId);
    const goldenSrc = hostVms.find((v) => v.name === "ubuntu-golden-src");
    const runningVm = hostVms.find((v) => v.name === "prod-running-db");
    const protectedVm = hostVms.find((v) => v.name === "vcenter-appliance");
    assert.ok(goldenSrc && runningVm && protectedVm);

    const markRunning = await rest("POST", `/api/v1/vms/${String(runningVm.id)}/mark-template`, {});
    assert.equal(markRunning.status, 400, "poweredOn VM cannot be marked as template");

    const soapCountBeforeProtected = vc.soapCalls.length;
    const markProtected = await rest("POST", `/api/v1/vms/${String(protectedVm.id)}/mark-template`, {});
    assert.equal(markProtected.status, 403, "protected VM refused with 403");
    assert.match(String(markProtected.json.detail), /ERR_PROTECTED_VM/);
    assert.equal(vc.soapCalls.length, soapCountBeforeProtected, "protected VM blocked before SOAP call");

    app.db.sqlite.prepare("UPDATE vms SET managed_by = 'terraform:prod' WHERE id = ?").run(String(goldenSrc.id));
    const markManagedDenied = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-template`, {});
    assert.equal(markManagedDenied.status, 403, "managed VM refused when OPENSPHERE_ALLOW_MANAGED_VM_CHANGES is unset");
    assert.match(String(markManagedDenied.json.detail), /ERR_MANAGED_VM/);
    const dryManagedDenied = await mcpCall("opensphere_mark_vm_template", {
      vm_id: String(goldenSrc.id),
      as_template: true,
      dry_run: true,
    });
    assert.equal(dryManagedDenied.structuredContent?.valid, false);

    process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES = "1";
    const dryManagedAllowed = await mcpCall("opensphere_mark_vm_template", {
      vm_id: String(goldenSrc.id),
      as_template: true,
      dry_run: true,
    });
    assert.equal(dryManagedAllowed.structuredContent?.valid, true);
    const markManagedAllowed = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-template`, {});
    assert.equal(markManagedAllowed.status, 200, "OPENSPHERE_ALLOW_MANAGED_VM_CHANGES=1 allows converting managed VM");
    const unmarkManagedAllowed = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-vm`, {});
    assert.equal(unmarkManagedAllowed.status, 200);
    delete process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;
    app.db.sqlite.prepare("UPDATE vms SET managed_by = NULL WHERE id = ?").run(String(goldenSrc.id));

    vc.faults.markAsTemplate = true;
    const markFail = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-template`, {});
    assert.equal(markFail.status, 400);
    const rollbackInv = (await rest("GET", "/api/v1/inventory")).json;
    const rollbackVms = Array.isArray(rollbackInv.vms) ? (rollbackInv.vms as Array<Record<string, unknown>>) : [];
    const afterRollbackVm = rollbackVms.find((v) => v.id === goldenSrc.id);
    assert.equal(Number(afterRollbackVm?.is_template), 0, "is_template rolled back to 0 on SOAP fault");
    vc.faults.markAsTemplate = false;

    const markOk = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-template`, {});
    assert.equal(markOk.status, 200);
    assert.equal(Number(markOk.json.is_template), 1);

    vc.faults.markAsVm = true;
    const unmarkFail = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-vm`, {});
    assert.equal(unmarkFail.status, 400);
    const stillInv = (await rest("GET", "/api/v1/inventory")).json;
    const stillVms = Array.isArray(stillInv.vms) ? (stillInv.vms as Array<Record<string, unknown>>) : [];
    const stillTemplate = stillVms.find((v) => v.id === goldenSrc.id);
    assert.equal(Number(stillTemplate?.is_template), 1, "is_template rolled back to 1 when MarkAsVirtualMachine fails");
    vc.faults.markAsVm = false;

    const unmarkOk = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/mark-vm`, {});
    assert.equal(unmarkOk.status, 200);
    assert.equal(Number(unmarkOk.json.is_template), 0);

    vc.faults.cloneTaskError = true;
    const beforeCloneInv = (await rest("GET", "/api/v1/inventory")).json;
    const vmsBeforeFailedClone = Array.isArray(beforeCloneInv.vms) ? beforeCloneInv.vms.length : 0;
    const failedClone = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/clone-template`, {
      name: "broken-tpl",
    });
    assert.equal(failedClone.status, 400);
    const afterCloneInv = (await rest("GET", "/api/v1/inventory")).json;
    assert.equal(
      Array.isArray(afterCloneInv.vms) ? afterCloneInv.vms.length : 0,
      vmsBeforeFailedClone,
      "failed CloneVM_Task leaves no orphan template row",
    );
    vc.faults.cloneTaskError = false;

    const clonedTpl = await rest("POST", `/api/v1/vms/${String(goldenSrc.id)}/clone-template`, {
      name: "ubuntu-2404-prod-tpl",
    });
    assert.equal(clonedTpl.status, 201);
    assert.equal(Number(clonedTpl.json.is_template), 1);
    const tplId = String(clonedTpl.json.id);

    const syncedNets = (invAfterSync.networks as Array<Record<string, unknown>>) ?? [];
    const dvsNetRow = syncedNets.find((n) => n.external_id === "dvportgroup-55");
    assert.ok(dvsNetRow, "DVS portgroup synced from vCenter");

    const deployedFromTpl = await rest("POST", `/api/v1/vms/${tplId}/deploy-template`, {
      name: "k8s-node-01",
      network_id: String(dvsNetRow.id),
      power_on: true,
      guest_hostname: "k8s-node-01",
      notes: "Worker node",
    });
    assert.equal(deployedFromTpl.status, 201);
    assert.equal(Number(deployedFromTpl.json.is_template), 0);
    assert.equal(deployedFromTpl.json.power_state, "poweredOn");
    const deployedTplExt = String(deployedFromTpl.json.external_id ?? "");
    assert.ok(deployedTplExt.startsWith("vm-"));
    assert.deepEqual(vc.vms.get(deployedTplExt)?.nics?.["4000"]?.backing, {
      type: "DISTRIBUTED_PORTGROUP",
      network: "dvportgroup-55",
    });
    const itemsAfterHostSync = (await rest("GET", "/api/v1/inventory")).json.content_items as Array<Record<string, unknown>>;
    assert.ok(itemsAfterHostSync.some((i) => i.id === localOvfId), "manually imported local OVF item (host_id IS NULL) is preserved");
    assert.ok(
      itemsAfterHostSync.some((i) => i.external_id === "item-ovf-1") &&
        itemsAfterHostSync.some((i) => i.external_id === "item-tpl-1") &&
        itemsAfterHostSync.some((i) => i.external_id === "item-iso-1"),
      "host inventory sync automatically synced initial Content Library items",
    );

    vc.libraryItems.set("item-ovf-2", {
      id: "item-ovf-2",
      library_id: "lib-01",
      name: "alpine-320-minimal.ovf",
      type: "ovf",
      size: 1024 * 1024 * 128,
      description: "Alpine 3.20 minimal OVF image",
      creation_time: "2026-10-12T10:00:00.000Z",
    });

    const syncLib1 = await rest("POST", "/api/v1/content-library/sync", { host_id: vcHostId });
    assert.equal(syncLib1.status, 200);
    assert.equal(syncLib1.json.imported, 1);
    assert.equal(syncLib1.json.total, 4);

    const itemsAfterSync1 = (await rest("GET", "/api/v1/inventory")).json.content_items as Array<Record<string, unknown>>;
    assert.ok(itemsAfterSync1.some((i) => i.id === localOvfId), "manually imported local OVF item (host_id IS NULL) is preserved");
    const remoteOvfRow = itemsAfterSync1.find((i) => i.external_id === "item-ovf-1");
    const remoteTplRow = itemsAfterSync1.find((i) => i.external_id === "item-tpl-1");
    const remoteIsoRow = itemsAfterSync1.find((i) => i.external_id === "item-iso-1");
    const remoteOvf2Row = itemsAfterSync1.find((i) => i.external_id === "item-ovf-2");
    assert.ok(remoteOvfRow && remoteTplRow && remoteIsoRow && remoteOvf2Row);
    vc.libraryItems.delete("item-iso-1");
    const syncLib2 = await rest("POST", "/api/v1/content-library/sync", {});
    assert.equal(syncLib2.status, 200);
    assert.equal(syncLib2.json.removed, 1);
    const itemsAfterSync2 = (await rest("GET", "/api/v1/inventory")).json.content_items as Array<Record<string, unknown>>;
    assert.ok(!itemsAfterSync2.some((i) => i.external_id === "item-iso-1"), "stale remote item removed on re-sync");
    assert.ok(itemsAfterSync2.some((i) => i.id === localOvfId), "local OVF item still preserved");
    assert.ok(itemsAfterSync2.some((i) => i.external_id === "item-ovf-2"), "newly synced remote OVF item retained");

    const deployRemoteOvf = await rest("POST", "/api/v1/content-library/deploy", {
      item_id: remoteOvfRow.id,
      name: "vc-ovf-instance",
      host_id: vcHostId,
      power_on: true,
    });
    assert.equal(deployRemoteOvf.status, 201);
    assert.equal(deployRemoteOvf.json.power_state, "poweredOn");
    assert.ok(String(deployRemoteOvf.json.external_id ?? "").startsWith("vm-"));

    vc.faults.ovfDeployNotSucceeded = true;
    const beforeOvfInv = (await rest("GET", "/api/v1/inventory")).json;
    const vmsBeforeFailedOvf = Array.isArray(beforeOvfInv.vms) ? beforeOvfInv.vms.length : 0;
    const failedRemoteOvf = await rest("POST", "/api/v1/content-library/deploy", {
      item_id: remoteOvfRow.id,
      name: "vc-ovf-broken",
      host_id: vcHostId,
    });
    assert.equal(failedRemoteOvf.status, 400);
    const afterOvfInv = (await rest("GET", "/api/v1/inventory")).json;
    assert.equal(
      Array.isArray(afterOvfInv.vms) ? afterOvfInv.vms.length : 0,
      vmsBeforeFailedOvf,
      "failed OVF library deploy rolls back DB row",
    );
    vc.faults.ovfDeployNotSucceeded = false;

    const simDeploy = await rest("POST", "/api/v1/content-library/deploy", {
      item_id: localOvfId,
      name: "sim-ovf-instance",
      host_id: simHosts[0]!.id,
    });
    assert.equal(simDeploy.status, 201, "simulator Content Library deploy continues to work via passthrough");
    assert.equal(simDeploy.json.name, "sim-ovf-instance");

    const restCallsBeforeDryRun = vc.restCalls.length;
    const soapCallsBeforeDryRun = vc.soapCalls.length;

    const dryMark = await mcpCall("opensphere_mark_vm_template", {
      vm_id: String(goldenSrc.id),
      as_template: true,
      dry_run: true,
    });
    assert.notEqual(dryMark.isError, true);
    assert.equal(dryMark.structuredContent?.valid, true);

    const dryProtected = await mcpCall("opensphere_mark_vm_template", {
      vm_id: String(protectedVm.id),
      as_template: true,
      dry_run: true,
    });
    assert.equal(dryProtected.structuredContent?.valid, false);

    const dryClone = await mcpCall("opensphere_clone_to_template", {
      vm_id: String(goldenSrc.id),
      name: "mcp-planned-tpl",
      dry_run: true,
    });
    assert.equal(dryClone.structuredContent?.valid, true);

    const dryDeployTpl = await mcpCall("opensphere_deploy_from_template", {
      template_vm_id: tplId,
      name: "mcp-planned-vm",
      guest_hostname: "mcp-vm-01",
      dry_run: true,
    });
    assert.equal(dryDeployTpl.structuredContent?.valid, true);

    const drySyncLib = await mcpCall("opensphere_sync_content_library", {
      host_id: vcHostId,
      dry_run: true,
    });
    assert.equal(drySyncLib.structuredContent?.valid, true);

    const dryDeployLib = await mcpCall("opensphere_deploy_library_item", {
      item_id: String(remoteTplRow.id),
      name: "mcp-lib-vm",
      host_id: vcHostId,
      dry_run: true,
    });
    assert.equal(dryDeployLib.structuredContent?.valid, true);

    assert.equal(vc.restCalls.length, restCallsBeforeDryRun, "MCP dry_run made zero vCenter REST calls");
    assert.equal(vc.soapCalls.length, soapCallsBeforeDryRun, "MCP dry_run made zero vCenter SOAP calls");

    const mcpDeployLibExec = await mcpCall("opensphere_deploy_library_item", {
      item_id: String(remoteTplRow.id),
      name: "mcp-rhel9-live",
      host_id: vcHostId,
      power_on: true,
    });
    assert.notEqual(mcpDeployLibExec.isError, true, JSON.stringify(mcpDeployLibExec.content));
    assert.equal(mcpDeployLibExec.structuredContent?.name, "mcp-rhel9-live");

    const auditResp = await rest("GET", "/api/v1/audit");
    const chain = auditResp.json.chain;
    assert.equal(chain !== null && typeof chain === "object" && "valid" in chain ? chain.valid : false, true);
    assert.equal(vc.openRestSessions(), 0);
    assert.equal(vc.openSoapSessions(), 0);
  } finally {
    if (prevProtected === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = prevProtected;
    if (prevAllowManaged === undefined) delete process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES;
    else process.env.OPENSPHERE_ALLOW_MANAGED_VM_CHANGES = prevAllowManaged;
    await app.close();
  }
});
