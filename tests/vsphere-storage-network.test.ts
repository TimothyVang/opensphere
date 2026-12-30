import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import {
  EsxiBridgeAdapter,
  HypervisorDriverRegistry,
  type HypervisorHost,
} from "../apps/server/src/drivers/index.js";
import { VcenterTransport, xmlEscape, xmlTag, xmlUnescape } from "../apps/server/src/drivers/vcenter/transport.js";
import {
  browseDatastoreFolder,
  deleteDatastoreFile,
  downloadDatastoreFile,
  listRemoteDatastores,
  listRemoteNetworks,
  listVmPlacementBindings,
  uploadDatastoreFile,
} from "../apps/server/src/drivers/vcenter/storage-network.js";
import {
  storageNetworkRestHandler,
  syncHostStorageAndNetworks,
} from "../apps/server/src/virtualization/vcenter-storage-network.js";
import { storageNetworkMcpModule } from "../apps/server/src/mcp/tools-storage-network.js";
import {
  PARITY_MCP_MODULES,
  PARITY_REST_HANDLERS,
} from "../apps/server/src/virtualization/parity-registry.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";

if (!PARITY_MCP_MODULES.includes(storageNetworkMcpModule)) {
  PARITY_MCP_MODULES.push(storageNetworkMcpModule);
  for (const toolDef of storageNetworkMcpModule.tools) {
    if (!MCP_TOOLS.some((existing) => existing.name === toolDef.name)) {
      MCP_TOOLS.push(toolDef);
    }
  }
}
if (!PARITY_REST_HANDLERS.includes(storageNetworkRestHandler)) {
  PARITY_REST_HANDLERS.push(storageNetworkRestHandler);
}

const GIB = 1_073_741_824;

interface FakeStoredFile {
  bytes: Buffer;
  contentType: string;
  modified: string;
}

interface FakeVmRecord {
  vm: string;
  name: string;
  power_state: string;
  cpu_count: number;
  memory_size_MiB: number;
  datastoreName: string;
  datastoreRef: string;
  networkRef: string;
  networkName: string;
  isTemplate?: boolean;
  consolidationNeeded?: boolean;
}

function createFakeStorageVcenter(opts?: { disableSoap?: boolean }) {
  const calls: string[] = [];
  const soapOps: string[] = [];
  let restSessions = 0;
  let soapSessions = 0;
  let taskCounter = 100;

  const datastores = [
    {
      datastore: "datastore-10",
      name: "datastore1",
      type: "VMFS",
      capacity: 500 * GIB,
      free_space: 320 * GIB,
      url: "ds:///vmfs/volumes/65a1b2c3-00000001/",
      accessible: true,
    },
    {
      datastore: "datastore-20",
      name: "nfs-iso",
      type: "NFS41",
      capacity: 2048 * GIB,
      free_space: 1500 * GIB,
      url: "ds:///vmfs/volumes/nfs-iso-01/",
      accessible: true,
    },
  ];

  const networks = [
    { network: "network-12", name: "VM Network", type: "STANDARD_PORTGROUP" },
    { network: "dvportgroup-42", name: "DPortGroup-Prod-120", type: "DISTRIBUTED_PORTGROUP" },
    { network: "network-o99", name: "nsx-segment-app", type: "OPAQUE_NETWORK" },
  ];

  const vms: FakeVmRecord[] = [
    {
      vm: "vm-101",
      name: "web-prod-01",
      power_state: "POWERED_ON",
      cpu_count: 4,
      memory_size_MiB: 8192,
      datastoreName: "datastore1",
      datastoreRef: "datastore-10",
      networkRef: "dvportgroup-42",
      networkName: "DPortGroup-Prod-120",
      isTemplate: false,
      consolidationNeeded: true,
    },
    {
      vm: "vm-102",
      name: "golden-ubuntu-tmpl",
      power_state: "POWERED_OFF",
      cpu_count: 2,
      memory_size_MiB: 4096,
      datastoreName: "nfs-iso",
      datastoreRef: "datastore-20",
      networkRef: "network-12",
      networkName: "VM Network",
      isTemplate: true,
      consolidationNeeded: false,
    },
    {
      vm: "vm-103",
      name: "protected-db",
      power_state: "POWERED_ON",
      cpu_count: 8,
      memory_size_MiB: 16384,
      datastoreName: "datastore1",
      datastoreRef: "datastore-10",
      networkRef: "dvportgroup-42",
      networkName: "DPortGroup-Prod-120",
    },
    {
      vm: "vm-104",
      name: "batch-worker-04",
      power_state: "POWERED_OFF",
      cpu_count: 2,
      memory_size_MiB: 2048,
      datastoreName: "datastore1",
      datastoreRef: "datastore-10",
      networkRef: "network-12",
      networkName: "VM Network",
    },
    {
      vm: "vm-105",
      name: "batch-worker-05",
      power_state: "POWERED_OFF",
      cpu_count: 2,
      memory_size_MiB: 2048,
      datastoreName: "datastore1",
      datastoreRef: "datastore-10",
      networkRef: "network-12",
      networkName: "VM Network",
    },
    {
      vm: "vm-106",
      name: "batch-worker-06",
      power_state: "POWERED_OFF",
      cpu_count: 2,
      memory_size_MiB: 2048,
      datastoreName: "datastore1",
      datastoreRef: "datastore-10",
      networkRef: "network-12",
      networkName: "VM Network",
    },
    {
      vm: "vm-107",
      name: "batch-worker-07",
      power_state: "POWERED_OFF",
      cpu_count: 2,
      memory_size_MiB: 2048,
      datastoreName: "nfs-iso",
      datastoreRef: "datastore-20",
      networkRef: "network-o99",
      networkName: "nsx-segment-app",
    },
  ];

  const files = new Map<string, FakeStoredFile>([
    [
      "nfs-iso:ISOs/ubuntu-24.04.iso",
      {
        bytes: Buffer.from("ISO9660-UBUNTU-2404-SEED", "utf8"),
        contentType: "application/x-iso9660-image",
        modified: "2026-09-01T12:00:00Z",
      },
    ],
    [
      "nfs-iso:README.txt",
      {
        bytes: Buffer.from("Datastore root readme\n", "utf8"),
        contentType: "text/plain; charset=utf-8",
        modified: "2026-09-02T08:30:00Z",
      },
    ],
    [
      "datastore1:protected-db/protected-db.vmdk",
      {
        bytes: Buffer.from("KDMV-PROTECTED-DISK", "utf8"),
        contentType: "application/octet-stream",
        modified: "2026-09-03T10:00:00Z",
      },
    ],
  ]);

  const taskResults = new Map<string, string>();
  const deletedPaths: string[] = [];

  const jsonRes = (status: number, payload: unknown): Response =>
    new Response(JSON.stringify(payload), {
      status,
      headers: { "content-type": "application/json" },
    });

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

  const readHeader = (headers: RequestInit["headers"], targetLower: string): string => {
    if (!headers) return "";
    if (headers instanceof Headers) {
      return headers.get(targetLower) ?? "";
    }
    if (Array.isArray(headers)) {
      const pair = headers.find(([k]) => k.toLowerCase() === targetLower);
      return pair ? pair[1] : "";
    }
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === targetLower && typeof v === "string") {
        return v;
      }
    }
    return "";
  };

  const buildBrowseXml = (dsName: string, folder: string): string => {
    const cleanFolder = folder.replace(/^\/+|\/+$/g, "");
    const prefix = cleanFolder ? `${cleanFolder}/` : "";
    const directSubfolders = new Set<string>();
    const directFiles: Array<{ name: string; entry: FakeStoredFile }> = [];

    for (const [key, entry] of files.entries()) {
      const sep = key.indexOf(":");
      const keyDs = key.slice(0, sep);
      const keyPath = key.slice(sep + 1);
      if (keyDs !== dsName) continue;
      if (cleanFolder && !keyPath.startsWith(prefix)) continue;
      const rest = cleanFolder ? keyPath.slice(prefix.length) : keyPath;
      if (!rest) continue;
      const slashIdx = rest.indexOf("/");
      if (slashIdx >= 0) {
        directSubfolders.add(rest.slice(0, slashIdx));
      } else {
        directFiles.push({ name: rest, entry });
      }
    }

    const folderItemsXml = [...directSubfolders]
      .sort()
      .map(
        (sub) =>
          `<file xsi:type="FolderFileInfo"><path>${xmlEscape(sub)}</path><modification>2026-09-01T00:00:00Z</modification></file>`,
      )
      .join("");

    const fileItemsXml = directFiles
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(({ name, entry }) => {
        const xsiType = name.toLowerCase().endsWith(".iso")
          ? "IsoImageFileInfo"
          : name.toLowerCase().endsWith(".vmdk")
            ? "VmDiskFileInfo"
            : "FileInfo";
        return `<file xsi:type="${xsiType}"><path>${xmlEscape(name)}</path><fileSize>${entry.bytes.length}</fileSize><modification>${xmlEscape(entry.modified)}</modification></file>`;
      })
      .join("");

    const dsObj = datastores.find((d) => d.name === dsName);
    const dsRef = dsObj?.datastore ?? "datastore-10";
    const folderHeader = cleanFolder ? `[${dsName}] ${cleanFolder}/` : `[${dsName}]`;

    return `<HostDatastoreBrowserSearchResults><datastore type="Datastore">${dsRef}</datastore><folderPath>${xmlEscape(folderHeader)}</folderPath>${folderItemsXml}${fileItemsXml}</HostDatastoreBrowserSearchResults>`;
  };

  const handleSoap = (body: string, cookieHeader: string): Response => {
    if (opts?.disableSoap) {
      return new Response("<faultstring>SOAP disabled in mock</faultstring>", { status: 500 });
    }
    const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "unknown";
    soapOps.push(op);

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        `<RetrieveServiceContentResponse><returnval><rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><viewManager type="ViewManager">ViewManager</viewManager><sessionManager type="SessionManager">SessionManager</sessionManager><fileManager type="FileManager">FileManager</fileManager></returnval></RetrieveServiceContentResponse>`,
      );
    }
    if (op === "Login") {
      soapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="soap-token-1"; Path=/; HttpOnly');
    }
    if (!cookieHeader.includes("vmware_soap_session=")) {
      return new Response("<faultstring>NotAuthenticated</faultstring>", { status: 500 });
    }
    if (op === "Logout") {
      soapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }
    if (op === "CreateContainerView") {
      return soapEnvelope(
        `<CreateContainerViewResponse><returnval type="ContainerView">sessionView-dc-1</returnval></CreateContainerViewResponse>`,
      );
    }
    if (op === "DestroyView") {
      return soapEnvelope("<DestroyViewResponse/>");
    }
    if (op === "SearchDatastore_Task") {
      const rawDsPath = xmlUnescape(xmlTag(body, "datastorePath") ?? "");
      const parsedPath = /^\[([^\]]+)\]\s*(.*?)\/*$/.exec(rawDsPath);
      const dsName = parsedPath?.[1] ?? "";
      const subFolder = parsedPath?.[2]?.trim() ?? "";
      const taskId = `task-${++taskCounter}`;
      taskResults.set(taskId, buildBrowseXml(dsName, subFolder));
      return soapEnvelope(`<SearchDatastore_TaskResponse><returnval type="Task">${taskId}</returnval></SearchDatastore_TaskResponse>`);
    }
    if (op === "DeleteDatastoreFile_Task") {
      const rawTarget = xmlUnescape(xmlTag(body, "name") ?? "");
      const dcText = xmlUnescape(xmlTag(body, "datacenter") ?? "").trim();
      assert.equal(dcText, "datacenter-21", "DeleteDatastoreFile_Task passes resolved Datacenter MoRef");
      const parsedTarget = /^\[([^\]]+)\]\s*(.+)$/.exec(rawTarget);
      if (!parsedTarget) {
        return new Response("<faultstring>InvalidDatastorePath</faultstring>", { status: 500 });
      }
      const key = `${parsedTarget[1]}:${parsedTarget[2].trim()}`;
      if (!files.has(key)) {
        return new Response("<faultstring>FileNotFound</faultstring>", { status: 500 });
      }
      files.delete(key);
      deletedPaths.push(rawTarget);
      const taskId = `task-${++taskCounter}`;
      taskResults.set(taskId, "");
      return soapEnvelope(`<DeleteDatastoreFile_TaskResponse><returnval type="Task">${taskId}</returnval></DeleteDatastoreFile_TaskResponse>`);
    }
    if (op === "RetrievePropertiesEx") {
      const propType = xmlTag(body, "type")?.trim() ?? "";
      if (propType === "ContainerView") {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">sessionView-dc-1</obj><propSet><name>view</name><val><ManagedObjectReference type="Datacenter">datacenter-21</ManagedObjectReference></val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      if (propType === "Task") {
        const taskRef = xmlUnescape(xmlTag(body, "obj") ?? "").trim();
        const resultInner = taskResults.get(taskRef) ?? "";
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">${taskRef}</obj><propSet><name>info.state</name><val>success</val></propSet><propSet><name>info.result</name><val>${resultInner}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      if (propType === "Datastore") {
        const requestedRefs = [...body.matchAll(/<vim25:obj type="Datastore">([^<]+)</g)].map((m) => m[1]);
        const wantsBrowser = body.includes("<vim25:pathSet>browser</vim25:pathSet>");
        const objectsXml = requestedRefs
          .map((ref) => {
            const ds = datastores.find((d) => d.datastore === ref);
            if (!ds) return "";
            if (wantsBrowser) {
              return `<objects><obj type="Datastore">${ref}</obj><propSet><name>browser</name><val type="HostDatastoreBrowser">datastoreBrowser-${ref}</val></propSet></objects>`;
            }
            return `<objects><obj type="Datastore">${ref}</obj><propSet><name>summary.accessible</name><val>${ds.accessible}</val></propSet><propSet><name>summary.url</name><val>${xmlEscape(ds.url)}</val></propSet><propSet><name>summary.type</name><val>${ds.type}</val></propSet><propSet><name>summary.capacity</name><val>${ds.capacity}</val></propSet><propSet><name>summary.freeSpace</name><val>${ds.free_space}</val></propSet></objects>`;
          })
          .join("");
        return soapEnvelope(`<RetrievePropertiesExResponse><returnval>${objectsXml}</returnval></RetrievePropertiesExResponse>`);
      }
      if (propType === "DistributedVirtualPortgroup") {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="DistributedVirtualPortgroup">dvportgroup-42</obj><propSet><name>config.distributedVirtualSwitch</name><val type="VmwareDistributedVirtualSwitch">dvs-7</val></propSet><propSet><name>config.defaultPortConfig</name><val xsi:type="VMwareDVSPortSetting"><vlan xsi:type="VmwareDistributedVirtualSwitchVlanIdSpec"><vlanId>120</vlanId></vlan></val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      if (propType === "VmwareDistributedVirtualSwitch") {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="VmwareDistributedVirtualSwitch">dvs-7</obj><propSet><name>name</name><val>DSwitch-Core</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      if (propType === "Network") {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Network">network-12</obj><propSet><name>summary.accessible</name><val>true</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      if (propType === "VirtualMachine") {
        const requestedVms = [...body.matchAll(/<vim25:obj type="VirtualMachine">([^<]+)</g)].map((m) => m[1]);
        const objectsXml = requestedVms
          .map((vmRef) => {
            const vmObj = vms.find((v) => v.vm === vmRef);
            if (!vmObj) return "";
            return `<objects><obj type="VirtualMachine">${vmRef}</obj><propSet><name>config.template</name><val>${Boolean(vmObj.isTemplate)}</val></propSet><propSet><name>runtime.consolidationNeeded</name><val>${Boolean(vmObj.consolidationNeeded)}</val></propSet></objects>`;
          })
          .join("");
        return soapEnvelope(`<RetrievePropertiesExResponse><returnval>${objectsXml}</returnval></RetrievePropertiesExResponse>`);
      }
    }

    return new Response(`<faultstring>Unsupported SOAP op ${op}</faultstring>`, { status: 500 });
  };

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input.toString();
    const parsedUrl = new URL(rawUrl);
    const method = (init?.method ?? "GET").toUpperCase();
    const pathWithQuery = `${parsedUrl.pathname}${parsedUrl.search}`;
    calls.push(`${method} ${pathWithQuery}`);

    if (parsedUrl.pathname === "/api/session" && method === "POST") {
      restSessions += 1;
      return jsonRes(201, "rest-sid-1");
    }
    if (parsedUrl.pathname === "/api/session" && method === "DELETE") {
      restSessions -= 1;
      return new Response(null, { status: 204 });
    }
    if (parsedUrl.pathname === "/sdk" && method === "POST") {
      const cookie = readHeader(init?.headers, "cookie");
      const rawBody = typeof init?.body === "string" ? init.body : "";
      return handleSoap(rawBody, cookie);
    }
    if (parsedUrl.pathname === "/api/vcenter/datacenter" && method === "GET") {
      return jsonRes(200, [{ datacenter: "datacenter-21", name: "dc-lab" }]);
    }
    if (parsedUrl.pathname === "/api/vcenter/datastore" && method === "GET") {
      return jsonRes(
        200,
        datastores.map((d) => ({
          datastore: d.datastore,
          name: d.name,
          type: d.type,
          capacity: d.capacity,
          free_space: d.free_space,
        })),
      );
    }
    if (parsedUrl.pathname === "/api/vcenter/network" && method === "GET") {
      return jsonRes(200, networks);
    }
    if (parsedUrl.pathname === "/api/vcenter/vm" && method === "GET") {
      return jsonRes(
        200,
        vms.map((v) => ({
          vm: v.vm,
          name: v.name,
          power_state: v.power_state,
          cpu_count: v.cpu_count,
          memory_size_MiB: v.memory_size_MiB,
        })),
      );
    }

    const vmDetailMatch = /^\/api\/vcenter\/vm\/([^/]+)$/.exec(parsedUrl.pathname);
    if (vmDetailMatch && method === "GET") {
      const found = vms.find((v) => v.vm === vmDetailMatch[1]);
      if (!found) return jsonRes(404, { error_type: "NOT_FOUND" });
      return jsonRes(200, {
        guest_OS: "UBUNTU_64",
        disks: {
          "2000": {
            capacity: 40 * GIB,
            backing: {
              type: "VMDK_FILE",
              vmdk_file: `[${found.datastoreName}] ${found.name}/${found.name}.vmdk`,
            },
          },
        },
        nics: {
          "4000": {
            mac_address: "00:50:56:aa:bb:01",
            backing: {
              type: found.networkRef.startsWith("dvportgroup-")
                ? "DISTRIBUTED_PORTGROUP"
                : "STANDARD_PORTGROUP",
              network: found.networkRef,
              network_name: found.networkName,
            },
          },
        },
      });
    }

    if (parsedUrl.pathname.startsWith("/folder/")) {
      const cookie = readHeader(init?.headers, "cookie");
      if (!cookie.includes("vmware_soap_session=")) {
        return new Response("Unauthorized: missing SOAP session cookie", { status: 401 });
      }
      const dcPath = parsedUrl.searchParams.get("dcPath") ?? "";
      const dsName = parsedUrl.searchParams.get("dsName") ?? "";
      assert.equal(dcPath, "dc-lab");
      const relPath = parsedUrl.pathname
        .slice("/folder/".length)
        .split("/")
        .map((seg) => decodeURIComponent(seg))
        .join("/");
      const key = `${dsName}:${relPath}`;

      if (method === "PUT") {
        let rawBytes: Buffer;
        if (init?.body instanceof Uint8Array) {
          rawBytes = Buffer.from(init.body);
        } else if (init?.body instanceof ArrayBuffer) {
          rawBytes = Buffer.from(init.body);
        } else {
          rawBytes = Buffer.from(String(init?.body ?? ""), "utf8");
        }
        const ct = readHeader(init?.headers, "content-type") || "application/octet-stream";
        files.set(key, {
          bytes: rawBytes,
          contentType: ct,
          modified: "2026-11-23T12:00:00Z",
        });
        return new Response(null, { status: 201 });
      }

      if (method === "GET") {
        const stored = files.get(key);
        if (!stored) {
          return new Response("Not Found", { status: 404 });
        }
        return new Response(new Uint8Array(stored.bytes), {
          status: 200,
          headers: {
            "content-type": stored.contentType,
            "content-length": String(stored.bytes.length),
          },
        });
      }
    }

    return jsonRes(404, { error_type: "NOT_FOUND" });
  };

  return {
    fetchFn,
    datastores,
    calls,
    soapOps,
    files,
    deletedPaths,
    openRestSessions: () => restSessions,
    openSoapSessions: () => soapSessions,
  };
}

const TEST_HOST: HypervisorHost = {
  id: "host-vc-lab",
  name: "vc-lab-01",
  address: "vcenter-lab.internal",
  driver: "esxi-bridge",
  cpu_cores: 32,
  memory_mb: 131072,
  hypervisor_version: "8.0.3",
};

test("vCenter storage-network driver: datastores, networks, 6-VM batched bindings, browse/upload/download/delete, and path traversal guards", async () => {
  const vc = createFakeStorageVcenter();
  const transport = new VcenterTransport(vc.fetchFn);

  const stores = await listRemoteDatastores(transport, TEST_HOST);
  assert.equal(stores.length, 2);
  assert.deepEqual(stores[0], {
    external_id: "datastore-10",
    name: "datastore1",
    ds_type: "VMFS",
    capacity_gb: 500,
    free_gb: 320,
    mount_path: "ds:///vmfs/volumes/65a1b2c3-00000001/",
    accessible: true,
  });
  assert.equal(stores[1]?.ds_type, "NFS41");

  const restOnlyVc = createFakeStorageVcenter({ disableSoap: true });
  const restOnlyStores = await listRemoteDatastores(new VcenterTransport(restOnlyVc.fetchFn), TEST_HOST);
  assert.equal(restOnlyStores.length, 2);
  assert.equal(restOnlyStores[0]?.capacity_gb, 500);
  assert.equal(restOnlyStores[0]?.mount_path, "/vmfs/volumes/datastore1");

  const nets = await listRemoteNetworks(transport, TEST_HOST);
  assert.deepEqual(nets, [
    {
      external_id: "network-12",
      name: "VM Network",
      network_type: "STANDARD_PORTGROUP",
      switch_name: "vSwitch0",
      vlan_id: 0,
    },
    {
      external_id: "dvportgroup-42",
      name: "DPortGroup-Prod-120",
      network_type: "DISTRIBUTED_PORTGROUP",
      switch_name: "DSwitch-Core",
      vlan_id: 120,
    },
    {
      external_id: "network-o99",
      name: "nsx-segment-app",
      network_type: "OPAQUE_NETWORK",
      switch_name: "nsx-tz",
      vlan_id: 0,
    },
  ]);

  const vmIds = ["vm-101", "vm-102", "vm-103", "vm-104", "vm-105", "vm-106", "vm-107"];
  const restSessionsBeforeBindings = vc.calls.filter((c) => c === "POST /api/session").length;
  const bindings = await listVmPlacementBindings(transport, TEST_HOST, vmIds);
  const restSessionsAfterBindings = vc.calls.filter((c) => c === "POST /api/session").length;
  assert.equal(
    restSessionsAfterBindings - restSessionsBeforeBindings,
    1,
    "batches all 7 VM detail reads inside a single REST session",
  );
  assert.equal(bindings.length, 7);
  assert.deepEqual(bindings[0], {
    vm_external_id: "vm-101",
    datastore_external_id: null,
    datastore_name: "datastore1",
    network_external_id: "dvportgroup-42",
    network_name: "DPortGroup-Prod-120",
    is_template: false,
    consolidation_needed: true,
  });
  assert.equal(bindings[1]?.datastore_name, "nfs-iso");
  assert.equal(bindings[1]?.is_template, true);
  assert.equal(bindings[6]?.network_external_id, "network-o99");

  const rootBrowse = await browseDatastoreFolder(transport, TEST_HOST, "nfs-iso", "");
  assert.equal(rootBrowse.datastore, "nfs-iso");
  assert.equal(rootBrowse.entries.length, 2);
  assert.equal(rootBrowse.entries[0]?.name, "ISOs");
  assert.equal(rootBrowse.entries[0]?.is_folder, true);
  assert.equal(rootBrowse.entries[0]?.file_type, "FolderFileInfo");
  assert.equal(rootBrowse.entries[1]?.name, "README.txt");
  assert.equal(rootBrowse.entries[1]?.is_folder, false);

  const isoBrowse = await browseDatastoreFolder(transport, TEST_HOST, "nfs-iso", "ISOs");
  assert.equal(isoBrowse.entries.length, 1);
  assert.equal(isoBrowse.entries[0]?.path, "[nfs-iso] ISOs/ubuntu-24.04.iso");
  assert.equal(isoBrowse.entries[0]?.file_type, "IsoImageFileInfo");

  const payload = crypto.randomBytes(12_288);
  const expectedSha = crypto.createHash("sha256").update(payload).digest("hex");
  const uploaded = await uploadDatastoreFile(
    transport,
    TEST_HOST,
    "nfs-iso",
    "ISOs/custom- rescue.iso",
    payload,
    "application/x-iso9660-image",
  );
  assert.equal(uploaded.sha256, expectedSha);
  assert.equal(uploaded.size_bytes, payload.length);
  assert.equal(uploaded.live_executed, true);

  const downloaded = await downloadDatastoreFile(
    transport,
    TEST_HOST,
    "nfs-iso",
    "ISOs/custom- rescue.iso",
  );
  assert.equal(downloaded.sha256, expectedSha);
  assert.ok(downloaded.bytes && Buffer.compare(downloaded.bytes, payload) === 0);

  await assert.rejects(
    () => downloadDatastoreFile(transport, TEST_HOST, "nfs-iso", "ISOs/custom- rescue.iso", 1024),
    /exceeds 1024 bytes limit/,
  );

  const delRes = await deleteDatastoreFile(
    transport,
    TEST_HOST,
    "nfs-iso",
    "ISOs/custom- rescue.iso",
  );
  assert.equal(delRes.ok, true);
  assert.ok(vc.deletedPaths.includes("[nfs-iso] ISOs/custom- rescue.iso"));

  await assert.rejects(
    () => browseDatastoreFolder(transport, TEST_HOST, "nfs-iso", "../etc"),
    /path traversal/,
  );
  await assert.rejects(
    () => uploadDatastoreFile(transport, TEST_HOST, "nfs-iso", "ISOs/../../evil.bin", Buffer.from("x")),
    /path traversal/,
  );
  await assert.rejects(
    () => downloadDatastoreFile(transport, TEST_HOST, "nfs-iso", "a\\b.iso"),
    /forbidden characters/,
  );
  await assert.rejects(
    () => deleteDatastoreFile(transport, TEST_HOST, "nfs-iso", "   "),
    /must not be empty/,
  );

  assert.equal(vc.openRestSessions(), 0, "zero leaked REST sessions");
  assert.equal(vc.openSoapSessions(), 0, "zero leaked SOAP sessions");
});

test("REST + MCP end-to-end: storage/network sync, UNIQUE(name) qualification, placeholder cleanup, binary round-trip, RBAC, and dry_run", async () => {
  const vc = createFakeStorageVcenter();
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const prevProtected = process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_PROTECTED_VMS = "protected-db";

  const app = createOpenSphereApp({
    dbPath: ":memory:",
    enableTelemetryTimer: false,
    drivers: registry,
  });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  const login = async (username: string, password: string): Promise<string> => {
    const res = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const body = (await res.json()) as { access_token: string };
    return body.access_token;
  };

  try {
    const [adminToken, operatorToken, auditorToken] = await Promise.all([
      login("admin", "OpenSphere!2026"),
      login("operator", "Operator!2026"),
      login("auditor", "Auditor!2026"),
    ]);

    const apiJson = async (
      token: string,
      method: string,
      path: string,
      body?: unknown,
    ): Promise<{ status: number; json: Record<string, unknown> }> => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      return { status: res.status, json };
    };

    const mcpCall = async (
      token: string,
      name: string,
      args: Record<string, unknown>,
    ): Promise<{ rpcError?: Record<string, unknown>; result?: Record<string, unknown> }> => {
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
      const rpc = (await res.json()) as {
        error?: Record<string, unknown>;
        result?: Record<string, unknown>;
      };
      return { rpcError: rpc.error, result: rpc.result };
    };

    const inv0 = (await apiJson(adminToken, "GET", "/api/v1/inventory")).json;
    const clusters = inv0.clusters as Array<{ id: string }>;
    const clusterId = clusters[0]!.id;

    const host1 = (
      await apiJson(adminToken, "POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "vcenter-site-a",
        address: "vc-a.example.test",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).json as { id: string; name: string };

    const host2 = (
      await apiJson(adminToken, "POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "vcenter-site-b",
        address: "vc-b.example.test",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).json as { id: string; name: string };

    await apiJson(operatorToken, "POST", `/api/v1/hosts/${host1.id}/sync`);
    const dsAfterHostSync = (await apiJson(auditorToken, "GET", "/api/v1/datastores")).json
      .items as Array<Record<string, unknown>>;
    assert.ok(
      !dsAfterHostSync.some((d) => String(d.id).startsWith("ds-import-")),
      "host inventory sync automatically replaces ds-import-* placeholders with real datastores",
    );
    const host1DsInitial = dsAfterHostSync.filter((d) => d.host_id === host1.id);
    assert.equal(host1DsInitial.length, 2);

    const netAfterHostSync = (await apiJson(auditorToken, "GET", "/api/v1/networks")).json
      .items as Array<Record<string, unknown>>;
    assert.ok(
      !netAfterHostSync.some((n) => String(n.id).startsWith("net-import-")),
      "host inventory sync automatically replaces net-import-* placeholders with real networks",
    );
    const host1NetsInitial = netAfterHostSync.filter((n) => n.host_id === host1.id);
    assert.equal(host1NetsInitial.length, 3);

    const invAfterHostSync = (await apiJson(auditorToken, "GET", "/api/v1/inventory")).json;
    const initialHost1Vms = (invAfterHostSync.vms as Array<Record<string, unknown>>).filter(
      (v) => v.host_id === host1.id,
    );
    assert.equal(initialHost1Vms.length, 7);
    assert.equal(
      initialHost1Vms.find((v) => v.external_id === "vm-101")!.datastore_id,
      host1DsInitial.find((d) => d.external_id === "datastore-10")!.id,
    );
    assert.equal(
      initialHost1Vms.find((v) => v.external_id === "vm-101")!.network_id,
      host1NetsInitial.find((n) => n.external_id === "dvportgroup-42")!.id,
    );

    const host1DcId = String(host1DsInitial[0]!.datacenter_id);
    app.db.sqlite
      .prepare(
        "INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES (?, ?, ?, 'remote', 1000, 1000, '/vmfs/volumes/import')",
      )
      .run("ds-import-vcenter-site-a", host1DcId, "imported (vcenter-site-a)");
    app.db.sqlite
      .prepare(
        "INSERT INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated) VALUES (?, ?, ?, 'remote', 0, '0.0.0.0/0', 0)",
      )
      .run("net-import-vcenter-site-a", host1DcId, "imported-net (vcenter-site-a)");
    app.db.sqlite
      .prepare(
        "UPDATE vms SET datastore_id = 'ds-import-vcenter-site-a', network_id = 'net-import-vcenter-site-a' WHERE host_id = ?",
      )
      .run(host1.id);
    vc.datastores[0]!.free_space = 295 * GIB;

    const sync1 = await apiJson(
      operatorToken,
      "POST",
      `/api/v1/hosts/${host1.id}/storage-network/sync`,
    );
    assert.equal(sync1.status, 200);
    assert.equal(sync1.json.datastores_synced, 2);
    assert.equal(sync1.json.networks_synced, 3);
    assert.equal(sync1.json.vms_rebound, 7);
    assert.equal(sync1.json.placeholders_pruned, 2);

    const dsAfterSync1 = (await apiJson(auditorToken, "GET", "/api/v1/datastores")).json
      .items as Array<Record<string, unknown>>;
    assert.ok(
      !dsAfterSync1.some((d) => String(d.id).startsWith("ds-import-")),
      "ds-import-* placeholder pruned once all VMs rebound",
    );

    const netAfterSync1 = (await apiJson(auditorToken, "GET", "/api/v1/networks")).json
      .items as Array<Record<string, unknown>>;
    assert.ok(
      !netAfterSync1.some((n) => String(n.id).startsWith("net-import-")),
      "net-import-* placeholder pruned once all VMs rebound",
    );

    const invAfterSync1 = (await apiJson(auditorToken, "GET", "/api/v1/inventory")).json;
    const syncedVms = (invAfterSync1.vms as Array<Record<string, unknown>>).filter(
      (v) => v.host_id === host1.id,
    );
    const webVm = syncedVms.find((v) => v.external_id === "vm-101")!;
    const tmplVm = syncedVms.find((v) => v.external_id === "vm-102")!;
    const host1Ds = dsAfterSync1.filter((d) => d.host_id === host1.id);
    const host1Nets = netAfterSync1.filter((n) => n.host_id === host1.id);
    assert.equal(
      webVm.datastore_id,
      host1Ds.find((d) => d.external_id === "datastore-10")!.id,
    );
    assert.equal(
      webVm.network_id,
      host1Nets.find((n) => n.external_id === "dvportgroup-42")!.id,
    );
    assert.equal(webVm.consolidation_needed, 1);
    assert.equal(tmplVm.is_template, 1);
    assert.equal(host1Ds.find((d) => d.external_id === "datastore-10")!.free_gb, 295);

    const sync2 = await apiJson(
      operatorToken,
      "POST",
      `/api/v1/hosts/${host2.id}/storage-network/sync`,
    );
    assert.equal(sync2.status, 200);
    const host2Ds = (
      await apiJson(auditorToken, "GET", `/api/v1/datastores?host_id=${host2.id}`)
    ).json.items as Array<Record<string, unknown>>;
    assert.ok(
      host2Ds.some((d) => d.name === "datastore1 (vcenter-site-b)"),
      "qualifies colliding datastore name on second host cleanly",
    );

    const simSync = await syncHostStorageAndNetworks(
      {
        db: app.db.sqlite,
        sso: app.sso,
        fleet: app.fleet,
        sdn: app.sdn,
        drivers: registry,
        dataDir: ".scratch/tmp",
        vcenterFor: () => registry.getEsxiAdapter().transport,
        getHost: (id) => {
          const r = app.db.sqlite.prepare("SELECT * FROM hosts WHERE id = ?").get(id) as Record<string, unknown>;
          return {
            id: String(r.id),
            name: String(r.name),
            address: String(r.address),
            driver: String(r.driver) as HypervisorHost["driver"],
            cpu_cores: Number(r.cpu_cores),
            memory_mb: Number(r.memory_mb),
            hypervisor_version: String(r.hypervisor_version),
          };
        },
        getVmAndHost: () => {
          throw new Error("unused");
        },
      },
      "host-01",
      "test",
    );
    assert.equal(simSync.skipped, true);

    const traversalBrowse = await apiJson(
      auditorToken,
      "GET",
      `/api/v1/hosts/${host1.id}/datastores/nfs-iso/files?folder=../etc`,
    );
    assert.equal(traversalBrowse.status, 400);

    const binaryPayload = crypto.randomBytes(6144);
    const binarySha = crypto.createHash("sha256").update(binaryPayload).digest("hex");

    const operatorUploadAttempt = await fetch(
      `${base}/api/v1/hosts/${host1.id}/datastores/nfs-iso/upload?path=ISOs/alpine.iso`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${operatorToken}`,
          "content-type": "application/x-iso9660-image",
        },
        body: new Uint8Array(binaryPayload),
      },
    );
    assert.equal(operatorUploadAttempt.status, 403, "Upload requires Administrator role");

    const adminUploadRes = await fetch(
      `${base}/api/v1/hosts/${host1.id}/datastores/nfs-iso/upload?path=ISOs/alpine.iso`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/x-iso9660-image",
        },
        body: new Uint8Array(binaryPayload),
      },
    );
    assert.equal(adminUploadRes.status, 201);
    const uploadedMeta = (await adminUploadRes.json()) as Record<string, unknown>;
    assert.equal(uploadedMeta.sha256, binarySha);
    assert.equal(uploadedMeta.size_bytes, binaryPayload.length);

    const browseIsos = await apiJson(
      auditorToken,
      "GET",
      `/api/v1/hosts/${host1.id}/datastores/nfs-iso/files?folder=ISOs`,
    );
    assert.equal(browseIsos.status, 200);
    const isoEntries = browseIsos.json.entries as Array<Record<string, unknown>>;
    assert.ok(isoEntries.some((e) => e.name === "alpine.iso" && e.file_type === "IsoImageFileInfo"));

    const auditorDownload = await fetch(
      `${base}/api/v1/hosts/${host1.id}/datastores/nfs-iso/download?path=ISOs/alpine.iso`,
      { headers: { authorization: `Bearer ${auditorToken}` } },
    );
    assert.equal(auditorDownload.status, 403, "Download requires Operator role");

    const operatorDownload = await fetch(
      `${base}/api/v1/hosts/${host1.id}/datastores/nfs-iso/download?path=ISOs/alpine.iso`,
      { headers: { authorization: `Bearer ${operatorToken}` } },
    );
    assert.equal(operatorDownload.status, 200);
    assert.equal(operatorDownload.headers.get("x-opensphere-sha256"), binarySha);
    assert.match(operatorDownload.headers.get("content-disposition") ?? "", /attachment; filename="alpine\.iso"/);
    const downloadedBuf = Buffer.from(await operatorDownload.arrayBuffer());
    assert.equal(Buffer.compare(downloadedBuf, binaryPayload), 0);

    const protectedDel = await apiJson(
      adminToken,
      "DELETE",
      `/api/v1/hosts/${host1.id}/datastores/datastore1/files?path=protected-db/protected-db.vmdk`,
    );
    assert.equal(protectedDel.status, 403, "Protected VM disk file delete is refused");

    const mcpDsList = await mcpCall(auditorToken, "opensphere_list_datastores", {
      host_id: host1.id,
    });
    const mcpDsStructured = mcpDsList.result?.structuredContent as { total: number };
    assert.equal(mcpDsStructured.total, 2);

    const mcpNetList = await mcpCall(auditorToken, "opensphere_list_networks", {
      host_id: host1.id,
      network_type: "DISTRIBUTED_PORTGROUP",
    });
    const mcpNetStructured = mcpNetList.result?.structuredContent as {
      items: Array<Record<string, unknown>>;
    };
    assert.equal(mcpNetStructured.items.length, 1);
    assert.equal(mcpNetStructured.items[0]?.vlan_id, 120);

    const mcpBrowse = await mcpCall(auditorToken, "opensphere_browse_datastore", {
      host_id: host1.id,
      datastore: "nfs-iso",
      folder: "ISOs",
    });
    const mcpBrowseStructured = mcpBrowse.result?.structuredContent as {
      entries: Array<Record<string, unknown>>;
    };
    assert.equal(mcpBrowseStructured.entries.length, 2);

    const callsBeforeDryRun = vc.calls.length;
    const mcpUploadPlan = await mcpCall(adminToken, "opensphere_upload_datastore_file", {
      host_id: host1.id,
      datastore: "nfs-iso",
      path: "ISOs/cloud-init.iso",
      content_text: "cloud-init-seed-payload",
      dry_run: true,
    });
    assert.equal(vc.calls.length, callsBeforeDryRun, "dry_run makes zero network calls");
    const uploadPlanContent = mcpUploadPlan.result?.structuredContent as {
      valid: boolean;
      plan: Record<string, unknown>;
    };
    assert.equal(uploadPlanContent.valid, true);
    assert.equal(uploadPlanContent.plan.target, "[nfs-iso] ISOs/cloud-init.iso");

    const mcpUploadLive = await mcpCall(adminToken, "opensphere_upload_datastore_file", {
      host_id: host1.id,
      datastore: "nfs-iso",
      path: "ISOs/cloud-init.iso",
      content_base64: Buffer.from("cloud-init-binary-seed", "utf8").toString("base64"),
    });
    const uploadLiveContent = mcpUploadLive.result?.structuredContent as { size_bytes: number };
    assert.equal(uploadLiveContent.size_bytes, 22);

    const mcpDownload = await mcpCall(operatorToken, "opensphere_download_datastore_file", {
      host_id: host1.id,
      datastore: "nfs-iso",
      path: "ISOs/cloud-init.iso",
    });
    const downloadContent = mcpDownload.result?.structuredContent as {
      inline: boolean;
      content_base64: string;
    };
    assert.equal(downloadContent.inline, true);
    assert.equal(
      Buffer.from(downloadContent.content_base64, "base64").toString("utf8"),
      "cloud-init-binary-seed",
    );

    const callsBeforeDeletePlan = vc.calls.length;
    const mcpDeleteProtectedPlan = await mcpCall(adminToken, "opensphere_delete_datastore_file", {
      host_id: host1.id,
      datastore: "datastore1",
      path: "protected-db/protected-db.vmdk",
      dry_run: true,
    });
    assert.equal(vc.calls.length, callsBeforeDeletePlan);
    const badDeletePlan = mcpDeleteProtectedPlan.result?.structuredContent as {
      valid: boolean;
      errors: string[];
    };
    assert.equal(badDeletePlan.valid, false);
    assert.match(badDeletePlan.errors[0] ?? "", /ERR_PROTECTED_VM/);

    const mcpDeleteValidPlan = await mcpCall(adminToken, "opensphere_delete_datastore_file", {
      host_id: host1.id,
      datastore: "nfs-iso",
      path: "ISOs/cloud-init.iso",
      dry_run: true,
    });
    assert.equal(
      (mcpDeleteValidPlan.result?.structuredContent as { valid: boolean }).valid,
      true,
    );

    const mcpDeleteLive = await mcpCall(adminToken, "opensphere_delete_datastore_file", {
      host_id: host1.id,
      datastore: "nfs-iso",
      path: "ISOs/cloud-init.iso",
    });
    assert.equal(
      (mcpDeleteLive.result?.structuredContent as { deleted: string }).deleted,
      "[nfs-iso] ISOs/cloud-init.iso",
    );

    const restDeleteIso = await apiJson(
      adminToken,
      "DELETE",
      `/api/v1/hosts/${host1.id}/datastores/nfs-iso/files?path=ISOs/alpine.iso`,
    );
    assert.equal(restDeleteIso.status, 200);

    const auditVerify = await apiJson(adminToken, "GET", "/api/v1/audit");
    const auditChain = auditVerify.json.chain;
    assert.equal(
      auditChain !== null && typeof auditChain === "object" && "valid" in auditChain ? auditChain.valid : false,
      true,
      "SHA-256 audit hash chain remains intact",
    );

    assert.equal(vc.openRestSessions(), 0, "zero leaked REST sessions");
    assert.equal(vc.openSoapSessions(), 0, "zero leaked SOAP sessions");
  } finally {
    if (prevProtected === undefined) {
      delete process.env.OPENSPHERE_PROTECTED_VMS;
    } else {
      process.env.OPENSPHERE_PROTECTED_VMS = prevProtected;
    }
    await app.close();
  }
});
