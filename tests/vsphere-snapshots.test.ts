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
import { VcenterTransport, xmlEscape, xmlTag, xmlUnescape } from "../apps/server/src/drivers/vcenter/transport.js";
import {
  consolidateVmDisks,
  createVmSnapshotWithOptions,
  deleteAllVmSnapshots,
  deleteVmSnapshotWithOptions,
  getVmSnapshotTree,
  revertVmSnapshot,
} from "../apps/server/src/drivers/vcenter/snapshots.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { snapshotsMcpModule } from "../apps/server/src/mcp/tools-snapshots.js";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import {
  snapshotsRestHandler,
  type SnapshotRecord,
  type VmSnapshotsTreeResult,
} from "../apps/server/src/virtualization/vcenter-snapshots.js";

if (!PARITY_REST_HANDLERS.includes(snapshotsRestHandler)) {
  PARITY_REST_HANDLERS.push(snapshotsRestHandler);
}
if (!PARITY_MCP_MODULES.includes(snapshotsMcpModule)) {
  PARITY_MCP_MODULES.push(snapshotsMcpModule);
  for (const tool of snapshotsMcpModule.tools) {
    if (!MCP_TOOLS.some((existing) => existing.name === tool.name)) {
      MCP_TOOLS.push(tool);
    }
  }
}

interface FakeSnapNode {
  ref: string;
  parentRef: string | null;
  name: string;
  description: string;
  createTime: string;
  state: "poweredOn" | "poweredOff" | "suspended";
  quiesced: boolean;
  replaySupported: boolean;
}

interface FakeVmState {
  vm: string;
  name: string;
  power_state: "POWERED_ON" | "POWERED_OFF" | "SUSPENDED";
  cpu_count: number;
  memory_size_MiB: number;
  consolidationNeeded: boolean;
  currentSnapshot: string | null;
  snapshots: FakeSnapNode[];
}

interface InventoryPayload {
  clusters: Array<{ id: string; name: string }>;
  vms: Array<{ id: string; name: string; host_id: string; power_state: string }>;
}

interface McpToolResultPayload {
  isError?: boolean;
  content?: Array<{ type: string; text: string }>;
  structuredContent?: Record<string, unknown>;
}

function seedBranchingSnapshots(): FakeSnapNode[] {
  return [
    {
      ref: "snapshot-101",
      parentRef: null,
      name: "clean-os",
      description: "",
      createTime: "2026-11-20T08:00:00.000Z",
      state: "poweredOff",
      quiesced: false,
      replaySupported: false,
    },
    {
      ref: "snapshot-102",
      parentRef: "snapshot-101",
      name: "after-postgres",
      description: "PostgreSQL 17 configured",
      createTime: "2026-11-21T09:30:00.000Z",
      state: "poweredOn",
      quiesced: true,
      replaySupported: false,
    },
    {
      ref: "snapshot-103",
      parentRef: "snapshot-102",
      name: "schema-v2",
      description: "Applied migration v2",
      createTime: "2026-11-22T11:15:00.000Z",
      state: "poweredOn",
      quiesced: true,
      replaySupported: false,
    },
    {
      ref: "snapshot-104",
      parentRef: "snapshot-101",
      name: "alt-redis-branch",
      description: "Experimental Redis cache",
      createTime: "2026-11-21T14:00:00.000Z",
      state: "poweredOff",
      quiesced: false,
      replaySupported: false,
    },
  ];
}

function createFakeSnapshotVcenter() {
  const initialVms: FakeVmState[] = [
    {
      vm: "vm-44",
      name: "app-db-01",
      power_state: "POWERED_ON",
      cpu_count: 4,
      memory_size_MiB: 8192,
      consolidationNeeded: true,
      currentSnapshot: "snapshot-103",
      snapshots: seedBranchingSnapshots(),
    },
    {
      vm: "vm-72",
      name: "vcenter-core",
      power_state: "POWERED_ON",
      cpu_count: 2,
      memory_size_MiB: 16384,
      consolidationNeeded: false,
      currentSnapshot: "snapshot-201",
      snapshots: [
        {
          ref: "snapshot-201",
          parentRef: null,
          name: "appliance-baseline",
          description: "Protected vCenter snapshot",
          createTime: "2026-11-19T00:00:00.000Z",
          state: "poweredOn",
          quiesced: true,
          replaySupported: false,
        },
      ],
    },
  ];
  const vms = new Map<string, FakeVmState>(initialVms.map((entry) => [entry.vm, entry]));

  const soapBodies: string[] = [];
  const soapOps: string[] = [];
  const restCalls: string[] = [];
  const tasks = new Map<string, { state: "success" | "error"; resultXml: string; errorMsg?: string }>();
  let restSessions = 0;
  let soapSessions = 0;
  let nextSnapNum = 105;
  let nextTaskNum = 1;
  let failNextSoapOp: { op: string; mode: "fault" | "task"; message: string } | null = null;

  const renderTreeNodeXml = (
    vmId: string,
    node: FakeSnapNode,
    allNodes: FakeSnapNode[],
    tagName: "rootSnapshotList" | "childSnapshotList",
  ): string => {
    const children = allNodes.filter((n) => n.parentRef === node.ref);
    const childrenXml = children
      .map((child) => renderTreeNodeXml(vmId, child, allNodes, "childSnapshotList"))
      .join("");
    const descXml = node.description
      ? `<description>${xmlEscape(node.description)}</description>`
      : "";
    return `<${tagName}><snapshot type="VirtualMachineSnapshot">${xmlEscape(node.ref)}</snapshot><vm type="VirtualMachine">${xmlEscape(vmId)}</vm><name>${xmlEscape(node.name)}</name><id>${node.ref.replace(/\D+/g, "") || "1"}</id>${descXml}<createTime>${xmlEscape(node.createTime)}</createTime><state>${node.state}</state><quiesced>${node.quiesced}</quiesced>${childrenXml}<replaySupported>${node.replaySupported}</replaySupported></${tagName}>`;
  };

  const renderSnapshotPropXml = (vmState: FakeVmState): string => {
    if (vmState.snapshots.length === 0) return "";
    const roots = vmState.snapshots.filter((s) => s.parentRef === null);
    const currentXml = vmState.currentSnapshot
      ? `<currentSnapshot type="VirtualMachineSnapshot">${xmlEscape(vmState.currentSnapshot)}</currentSnapshot>`
      : "";
    const rootsXml = roots
      .map((root) => renderTreeNodeXml(vmState.vm, root, vmState.snapshots, "rootSnapshotList"))
      .join("");
    return `${currentXml}${rootsXml}`;
  };

  const soapEnvelope = (inner: string, cookie?: string): Response =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
      {
        status: 200,
        headers: {
          "content-type": "text/xml; charset=utf-8",
          ...(cookie ? { "set-cookie": cookie } : {}),
        },
      },
    );

  const soapFault = (faultString: string): Response =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>${xmlEscape(faultString)}</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`,
      { status: 500, headers: { "content-type": "text/xml; charset=utf-8" } },
    );

  const findVmBySnapshotRef = (snapRef: string): FakeVmState | undefined => {
    for (const vmState of vms.values()) {
      if (vmState.snapshots.some((s) => s.ref === snapRef)) {
        return vmState;
      }
    }
    return undefined;
  };

  const collectSubtreeRefs = (list: FakeSnapNode[], rootRef: string): Set<string> => {
    const out = new Set<string>([rootRef]);
    let changed = true;
    while (changed) {
      changed = false;
      for (const item of list) {
        if (item.parentRef && out.has(item.parentRef) && !out.has(item.ref)) {
          out.add(item.ref);
          changed = true;
        }
      }
    }
    return out;
  };

  const handleSoap = (body: string, cookie?: string): Response => {
    soapBodies.push(body);
    const op = /<vim25:([A-Za-z0-9_]+)(?:\s|>|\/)/.exec(body)?.[1] ?? "unknown";
    soapOps.push(op);

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        `<RetrieveServiceContentResponse><returnval><sessionManager type="SessionManager">SessionManager</sessionManager><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><rootFolder type="Folder">group-d1</rootFolder><viewManager type="ViewManager">ViewManager</viewManager><taskManager type="TaskManager">TaskManager</taskManager></returnval></RetrieveServiceContentResponse>`,
      );
    }
    if (op === "Login") {
      soapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="snap-sess-1"; Path=/; HttpOnly');
    }
    if (!cookie?.startsWith("vmware_soap_session")) {
      return soapFault("The session is not authenticated.");
    }
    if (op === "Logout") {
      soapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }

    if (failNextSoapOp && failNextSoapOp.op === op) {
      const injected = failNextSoapOp;
      failNextSoapOp = null;
      if (injected.mode === "fault") {
        return soapFault(injected.message);
      }
      const errTaskId = `task-err-${nextTaskNum++}`;
      tasks.set(errTaskId, { state: "error", resultXml: "", errorMsg: injected.message });
      return soapEnvelope(
        `<${op}Response><returnval type="Task">${errTaskId}</returnval></${op}Response>`,
      );
    }

    if (op === "RetrievePropertiesEx") {
      const propType = xmlUnescape(xmlTag(body, "type") ?? "").trim();
      if (propType === "Task") {
        const taskRef = xmlUnescape(xmlTag(body, "obj") ?? "").trim();
        const taskInfo = tasks.get(taskRef) ?? { state: "success", resultXml: "" };
        if (taskInfo.state === "error") {
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">${xmlEscape(taskRef)}</obj><propSet><name>info.state</name><val xsi:type="TaskInfoState">error</val></propSet><propSet><name>info.error</name><val><localizedMessage>${xmlEscape(taskInfo.errorMsg ?? "Task failed")}</localizedMessage></val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
          );
        }
        const resultProp = taskInfo.resultXml
          ? `<propSet><name>info.result</name><val type="VirtualMachineSnapshot">${xmlEscape(taskInfo.resultXml)}</val></propSet>`
          : "";
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">${xmlEscape(taskRef)}</obj><propSet><name>info.state</name><val xsi:type="TaskInfoState">success</val></propSet>${resultProp}</objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (propType === "VirtualMachine") {
        const vmRef = xmlUnescape(xmlTag(body, "obj") ?? "").trim();
        const vmState = vms.get(vmRef);
        if (!vmState) return soapFault(`ManagedObjectNotFound: ${vmRef}`);
        const snapXml = renderSnapshotPropXml(vmState);
        const snapProp = snapXml ? `<propSet><name>snapshot</name><val>${snapXml}</val></propSet>` : "";
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="VirtualMachine">${xmlEscape(vmRef)}</obj>${snapProp}<propSet><name>runtime.consolidationNeeded</name><val xsi:type="xsd:boolean">${vmState.consolidationNeeded}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
    }

    if (op === "CreateSnapshot_Task") {
      const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)<\/vim25:_this>/.exec(body)?.[1] ?? "";
      const vmState = vms.get(vmRef);
      if (!vmState) return soapFault(`ManagedObjectNotFound: ${vmRef}`);
      const name = xmlUnescape(xmlTag(body, "name") ?? "snap");
      const description = xmlUnescape(xmlTag(body, "description") ?? "");
      const memory = (xmlTag(body, "memory") ?? "").trim() === "true";
      const quiesce = (xmlTag(body, "quiesce") ?? "").trim() === "true";
      const newRef = `snapshot-${nextSnapNum++}`;
      const snapPowerState: FakeSnapNode["state"] =
        vmState.power_state === "POWERED_ON"
          ? memory
            ? "poweredOn"
            : "poweredOff"
          : vmState.power_state === "SUSPENDED"
            ? "suspended"
            : "poweredOff";
      vmState.snapshots.push({
        ref: newRef,
        parentRef: vmState.currentSnapshot,
        name,
        description,
        createTime: "2026-11-23T12:00:00.000Z",
        state: snapPowerState,
        quiesced: quiesce,
        replaySupported: false,
      });
      vmState.currentSnapshot = newRef;
      const taskId = `task-${nextTaskNum++}`;
      tasks.set(taskId, { state: "success", resultXml: newRef });
      return soapEnvelope(
        `<CreateSnapshot_TaskResponse><returnval type="Task">${taskId}</returnval></CreateSnapshot_TaskResponse>`,
      );
    }

    if (op === "RevertToSnapshot_Task") {
      const snapRef =
        /<vim25:_this type="VirtualMachineSnapshot">([^<]+)<\/vim25:_this>/.exec(body)?.[1] ?? "";
      const vmState = findVmBySnapshotRef(snapRef);
      if (!vmState) return soapFault(`Snapshot not found: ${snapRef}`);
      const snapNode = vmState.snapshots.find((s) => s.ref === snapRef)!;
      vmState.currentSnapshot = snapRef;
      vmState.power_state =
        snapNode.state === "poweredOn"
          ? "POWERED_ON"
          : snapNode.state === "suspended"
            ? "SUSPENDED"
            : "POWERED_OFF";
      const taskId = `task-${nextTaskNum++}`;
      tasks.set(taskId, { state: "success", resultXml: "" });
      return soapEnvelope(
        `<RevertToSnapshot_TaskResponse><returnval type="Task">${taskId}</returnval></RevertToSnapshot_TaskResponse>`,
      );
    }

    if (op === "RemoveSnapshot_Task") {
      const snapRef =
        /<vim25:_this type="VirtualMachineSnapshot">([^<]+)<\/vim25:_this>/.exec(body)?.[1] ?? "";
      const vmState = findVmBySnapshotRef(snapRef);
      if (!vmState) return soapFault(`Snapshot not found: ${snapRef}`);
      const removeChildren = (xmlTag(body, "removeChildren") ?? "").trim() === "true";
      const target = vmState.snapshots.find((s) => s.ref === snapRef)!;

      if (removeChildren) {
        const drop = collectSubtreeRefs(vmState.snapshots, snapRef);
        if (vmState.currentSnapshot && drop.has(vmState.currentSnapshot)) {
          vmState.currentSnapshot = target.parentRef;
        }
        vmState.snapshots = vmState.snapshots.filter((s) => !drop.has(s.ref));
      } else {
        for (const child of vmState.snapshots) {
          if (child.parentRef === snapRef) {
            child.parentRef = target.parentRef;
          }
        }
        if (vmState.currentSnapshot === snapRef) {
          vmState.currentSnapshot = target.parentRef;
        }
        vmState.snapshots = vmState.snapshots.filter((s) => s.ref !== snapRef);
      }

      const taskId = `task-${nextTaskNum++}`;
      tasks.set(taskId, { state: "success", resultXml: "" });
      return soapEnvelope(
        `<RemoveSnapshot_TaskResponse><returnval type="Task">${taskId}</returnval></RemoveSnapshot_TaskResponse>`,
      );
    }

    if (op === "RemoveAllSnapshots_Task") {
      const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)<\/vim25:_this>/.exec(body)?.[1] ?? "";
      const vmState = vms.get(vmRef);
      if (!vmState) return soapFault(`ManagedObjectNotFound: ${vmRef}`);
      const consolidate = (xmlTag(body, "consolidate") ?? "true").trim() === "true";
      vmState.snapshots = [];
      vmState.currentSnapshot = null;
      if (consolidate) {
        vmState.consolidationNeeded = false;
      }
      const taskId = `task-${nextTaskNum++}`;
      tasks.set(taskId, { state: "success", resultXml: "" });
      return soapEnvelope(
        `<RemoveAllSnapshots_TaskResponse><returnval type="Task">${taskId}</returnval></RemoveAllSnapshots_TaskResponse>`,
      );
    }

    if (op === "ConsolidateVMDisks_Task") {
      const vmRef = /<vim25:_this type="VirtualMachine">([^<]+)<\/vim25:_this>/.exec(body)?.[1] ?? "";
      const vmState = vms.get(vmRef);
      if (!vmState) return soapFault(`ManagedObjectNotFound: ${vmRef}`);
      vmState.consolidationNeeded = false;
      const taskId = `task-${nextTaskNum++}`;
      tasks.set(taskId, { state: "success", resultXml: "" });
      return soapEnvelope(
        `<ConsolidateVMDisks_TaskResponse><returnval type="Task">${taskId}</returnval></ConsolidateVMDisks_TaskResponse>`,
      );
    }

    return soapFault(`Unsupported SOAP operation: ${op}`);
  };

  const jsonRes = (status: number, payload: unknown): Response =>
    new Response(JSON.stringify(payload), {
      status,
      headers: { "content-type": "application/json" },
    });

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input.toString();
    const url = new URL(rawUrl);
    const method = (init?.method ?? "GET").toUpperCase();
    const fullPath = `${url.pathname}${url.search}`;
    restCalls.push(`${method} ${fullPath}`);

    if (url.pathname === "/sdk" && method === "POST") {
      let cookieHeader: string | undefined;
      if (
        init?.headers &&
        typeof init.headers === "object" &&
        !Array.isArray(init.headers) &&
        !(init.headers instanceof Headers)
      ) {
        const record: Record<string, string> = init.headers;
        cookieHeader = record.Cookie ?? record.cookie;
      }
      return handleSoap(String(init?.body ?? ""), cookieHeader);
    }

    if (url.pathname === "/api/session" && method === "POST") {
      restSessions += 1;
      return jsonRes(201, "rest-session-1");
    }
    if (url.pathname === "/api/session" && method === "DELETE") {
      restSessions -= 1;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === "/api/vcenter/vm" && method === "GET") {
      return jsonRes(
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
    const vmDetailMatch = /^\/api\/vcenter\/vm\/([^/]+)$/.exec(url.pathname);
    if (vmDetailMatch && method === "GET") {
      const state = vms.get(vmDetailMatch[1]!);
      if (!state) return jsonRes(404, { error_type: "NOT_FOUND" });
      return jsonRes(200, {
        guest_OS: "UBUNTU_64",
        disks: { "2000": { capacity: 40 * 1024 ** 3 } },
        nics: { "4000": { mac_address: "00:50:56:aa:bb:01" } },
      });
    }
    const guestIdentityMatch = /^\/api\/vcenter\/vm\/([^/]+)\/guest\/identity$/.exec(url.pathname);
    if (guestIdentityMatch && method === "GET") {
      return jsonRes(200, {
        full_name: { default_message: "Ubuntu 24.04 LTS (64-bit)" },
        ip_address: "10.20.30.44",
      });
    }

    return jsonRes(404, { error_type: "NOT_FOUND" });
  };

  return {
    fetchFn,
    vms,
    soapBodies,
    soapOps,
    restCalls,
    injectFailure(op: string, mode: "fault" | "task", message: string): void {
      failNextSoapOp = { op, mode, message };
    },
    openRestSessions: (): number => restSessions,
    openSoapSessions: (): number => soapSessions,
  };
}

const TEST_HOST: HypervisorHost = {
  id: "host-vc-snap",
  name: "vc-snap.lab.local",
  address: "192.0.2.25",
  driver: "esxi-bridge",
  cpu_cores: 32,
  memory_mb: 262144,
};

const TEST_VM_SPEC: HypervisorVmSpec = {
  id: "vm-local-44",
  external_id: "vm-44",
  name: "app-db-01",
  guest_os: "Ubuntu 24.04 LTS (64-bit)",
  vcpus: 4,
  memory_mb: 8192,
  disk_gb: 40,
  power_state: "poweredOn",
};

test("vCenter snapshots driver: 3-level branching tree, memory/quiesce XML, removeChildren, deleteAll, consolidate, dryRun", async () => {
  const vc = createFakeSnapshotVcenter();
  const transport = new VcenterTransport(vc.fetchFn);

  const tree = await getVmSnapshotTree(transport, TEST_HOST, TEST_VM_SPEC);
  assert.equal(tree.vm_external_id, "vm-44");
  assert.equal(tree.current_snapshot_external_id, "snapshot-103");
  assert.equal(tree.consolidation_needed, true);
  assert.equal(tree.snapshots.length, 4);

  const byExt = new Map(tree.snapshots.map((s) => [s.external_id, s]));
  const root = byExt.get("snapshot-101")!;
  const childA = byExt.get("snapshot-102")!;
  const grandchildA1 = byExt.get("snapshot-103")!;
  const childB = byExt.get("snapshot-104")!;

  assert.equal(root.parent_external_id, null);
  assert.equal(root.description, "", "empty root description does not inherit child description");
  assert.equal(root.include_memory, false);
  assert.equal(root.quiesced, false);
  assert.equal(root.is_current, false);

  assert.equal(childA.parent_external_id, "snapshot-101");
  assert.equal(childA.include_memory, true);
  assert.equal(childA.quiesced, true);
  assert.equal(childA.is_current, false);

  assert.equal(grandchildA1.parent_external_id, "snapshot-102");
  assert.equal(grandchildA1.is_current, true);
  assert.equal(grandchildA1.include_memory, true);
  assert.equal(grandchildA1.quiesced, true);

  assert.equal(childB.parent_external_id, "snapshot-101");
  assert.equal(childB.power_state, "poweredOff");
  assert.equal(childB.include_memory, false);
  assert.equal(childB.quiesced, false);

  const created = await createVmSnapshotWithOptions(
    transport,
    TEST_HOST,
    TEST_VM_SPEC,
    "live-mem-quiesced",
    { description: "Pre-release checkpoint", memory: true, quiesce: true },
  );
  assert.equal(created.ok, true, created.detail);
  assert.equal(created.data?.external_id, "snapshot-105");
  const createXml = vc.soapBodies.find((b) => b.includes("<vim25:CreateSnapshot_Task>"))!;
  assert.ok(createXml.includes("<vim25:memory>true</vim25:memory>"));
  assert.ok(createXml.includes("<vim25:quiesce>true</vim25:quiesce>"));

  const reverted = await revertVmSnapshot(transport, TEST_HOST, TEST_VM_SPEC, "snapshot-104");
  assert.equal(reverted.ok, true, reverted.detail);
  assert.equal(vc.vms.get("vm-44")?.currentSnapshot, "snapshot-104");

  const delSingle = await deleteVmSnapshotWithOptions(
    transport,
    TEST_HOST,
    TEST_VM_SPEC,
    "snapshot-103",
    { remove_children: false },
  );
  assert.equal(delSingle.ok, true, delSingle.detail);
  const removeSingleXml = vc.soapBodies.find((b) => b.includes("<vim25:RemoveSnapshot_Task>"))!;
  assert.ok(
    removeSingleXml.includes(
      "<vim25:removeChildren>false</vim25:removeChildren><vim25:consolidate>true</vim25:consolidate>",
    ),
  );
  assert.equal(
    vc.vms.get("vm-44")?.snapshots.find((s) => s.ref === "snapshot-105")?.parentRef,
    "snapshot-102",
    "grandchild child reparented when single snapshot removed",
  );

  const delSubtree = await deleteVmSnapshotWithOptions(
    transport,
    TEST_HOST,
    TEST_VM_SPEC,
    { name: "after-postgres" },
    { remove_children: true },
  );
  assert.equal(delSubtree.ok, true, delSubtree.detail);
  assert.deepEqual(
    vc.vms.get("vm-44")?.snapshots.map((s) => s.ref),
    ["snapshot-101", "snapshot-104"],
    "after-postgres and descendant snapshot-105 both removed",
  );

  const consolidated = await consolidateVmDisks(transport, TEST_HOST, TEST_VM_SPEC);
  assert.equal(consolidated.ok, true, consolidated.detail);
  assert.equal(vc.vms.get("vm-44")?.consolidationNeeded, false);

  const deletedAll = await deleteAllVmSnapshots(transport, TEST_HOST, TEST_VM_SPEC, true);
  assert.equal(deletedAll.ok, true, deletedAll.detail);
  assert.equal(vc.vms.get("vm-44")?.snapshots.length, 0);
  assert.equal(vc.openSoapSessions(), 0, "every SOAP session logged out");

  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  try {
    const dryTransport = new VcenterTransport(undefined, false);
    const dryCreate = await createVmSnapshotWithOptions(
      dryTransport,
      TEST_HOST,
      TEST_VM_SPEC,
      "dry-snap",
      {
        memory: true,
        quiesce: false,
      },
    );
    assert.equal(dryCreate.dry_run, true);
    assert.equal(dryCreate.live_executed, false);
    const dryTree = await getVmSnapshotTree(dryTransport, TEST_HOST, TEST_VM_SPEC);
    assert.deepEqual(dryTree.snapshots, []);
  } finally {
    if (prevLive !== undefined) process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
  }
});

test("REST snapshot tree sync, stable OpenSphere IDs, memory/quiesce create, subtree delete, consolidate, and delete all", async () => {
  const vc = createFakeSnapshotVcenter();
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
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }),
    });
    const loginBody = (await loginRes.json()) as { access_token: string };
    const token = loginBody.access_token;

    const api = async <T = Record<string, unknown>>(
      method: string,
      path: string,
      body?: Record<string, unknown>,
    ): Promise<{ status: number; json: T }> => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          ...(method !== "GET" ? { "idempotency-key": crypto.randomUUID() } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const json = (await res.json()) as T;
      return { status: res.status, json };
    };

    const inv0 = (await api<InventoryPayload>("GET", "/api/v1/inventory")).json;
    const hostRes = await api<{ id: string }>("POST", "/api/v1/hosts", {
      cluster_id: inv0.clusters[0]!.id,
      name: "vc-snap-host",
      address: "192.0.2.25",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 262144,
    });
    assert.equal(hostRes.status, 201);
    const hostId = hostRes.json.id;

    await api("POST", `/api/v1/hosts/${hostId}/sync`);
    const inv1 = (await api<InventoryPayload>("GET", "/api/v1/inventory")).json;
    const appVm = inv1.vms.find((v) => v.name === "app-db-01")!;
    const vmId = appVm.id;

    const sync1 = await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${vmId}/snapshots?sync=1`);
    assert.equal(sync1.status, 200);
    assert.equal(sync1.json.consolidation_needed, true);
    assert.equal(sync1.json.items.length, 4);

    assert.equal(sync1.json.tree.length, 1);
    const rootNode = sync1.json.tree[0]!;
    assert.equal(rootNode.name, "clean-os");
    assert.equal(rootNode.depth, 0);
    assert.equal(rootNode.children.length, 2);
    const branchA = rootNode.children.find((c) => c.name === "after-postgres")!;
    const branchB = rootNode.children.find((c) => c.name === "alt-redis-branch")!;
    assert.equal(branchA.depth, 1);
    assert.equal(branchB.depth, 1);
    assert.equal(branchA.children.length, 1);
    const grandChild = branchA.children[0]!;
    assert.equal(grandChild.name, "schema-v2");
    assert.equal(grandChild.depth, 2);
    assert.equal(grandChild.is_current, true);

    const sync2 = await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${vmId}/snapshots?sync=1`);
    assert.deepEqual(
      sync2.json.items.map((s) => [s.id, s.parent_id, s.external_id]),
      sync1.json.items.map((s) => [s.id, s.parent_id, s.external_id]),
      "OpenSphere snapshot IDs and parent links stay stable across re-syncs",
    );

    const consRes = await api<{ consolidation_needed: boolean }>(
      "POST",
      `/api/v1/vms/${vmId}/snapshots/consolidate`,
    );
    assert.equal(consRes.status, 200);
    assert.equal(consRes.json.consolidation_needed, false);
    const afterCons = await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${vmId}/snapshots`);
    assert.equal(afterCons.json.consolidation_needed, false);

    const createRes = await api<SnapshotRecord>("POST", `/api/v1/vms/${vmId}/snapshots`, {
      name: "before-patch",
      description: "Memory + quiesced checkpoint",
      memory: true,
      quiesce: true,
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.json.external_id, "snapshot-105");
    assert.equal(createRes.json.include_memory, true);
    assert.equal(createRes.json.quiesced, true);
    assert.equal(createRes.json.is_current, true);
    assert.equal(createRes.json.parent_id, grandChild.id);

    const delSingleRes = await api(
      "DELETE",
      `/api/v1/vms/${vmId}/snapshots/${grandChild.id}?remove_children=0`,
    );
    assert.equal(delSingleRes.status, 200);
    const afterSingle = (await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${vmId}/snapshots`))
      .json.items;
    assert.equal(afterSingle.length, 4);
    assert.equal(
      afterSingle.find((s) => s.name === "before-patch")?.parent_id,
      branchA.id,
      "child reparented to grandparent when middle snapshot deleted with remove_children=false",
    );

    const delSubtreeRes = await api<{ deleted_ids: string[] }>(
      "DELETE",
      `/api/v1/vms/${vmId}/snapshots/${branchA.id}?remove_children=1`,
    );
    assert.equal(delSubtreeRes.status, 200);
    assert.equal(delSubtreeRes.json.deleted_ids.length, 2, "deleted branchA and its child before-patch");

    const afterSubtree = (await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${vmId}/snapshots`))
      .json.items;
    assert.deepEqual(
      afterSubtree.map((s) => s.name),
      ["clean-os", "alt-redis-branch"],
    );
    assert.equal(afterSubtree.find((s) => s.name === "clean-os")?.is_current, true);

    const delAllRes = await api<{ deleted_count: number }>("DELETE", `/api/v1/vms/${vmId}/snapshots`);
    assert.equal(delAllRes.status, 200);
    assert.equal(delAllRes.json.deleted_count, 2);
    const afterAll = (await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${vmId}/snapshots`)).json
      .items;
    assert.equal(afterAll.length, 0);
    assert.equal(vc.vms.get("vm-44")?.snapshots.length, 0);
    assert.equal(vc.openSoapSessions(), 0);
    assert.equal(vc.openRestSessions(), 0);
  } finally {
    await app.close();
  }
});

test("SOAP fault rollbacks, OPENSPHERE_PROTECTED_VMS refusal, and MCP snapshot tools + dry_run plans", async () => {
  const vc = createFakeSnapshotVcenter();
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));

  const prevProtected = process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_PROTECTED_VMS = "vcenter-core";

  const app = createOpenSphereApp({
    dbPath: ":memory:",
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
    const loginJson = (await loginRes.json()) as { access_token: string };
    const token = loginJson.access_token;

    const api = async <T = Record<string, unknown>>(
      method: string,
      path: string,
      body?: Record<string, unknown>,
    ): Promise<{ status: number; json: T }> => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          ...(method !== "GET" ? { "idempotency-key": crypto.randomUUID() } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const json = (await res.json()) as T;
      return { status: res.status, json };
    };

    const mcpCall = async (
      name: string,
      args: Record<string, unknown>,
    ): Promise<McpToolResultPayload> => {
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
      const rpc = (await res.json()) as { result?: McpToolResultPayload };
      return rpc.result ?? {};
    };

    const inv0 = (await api<InventoryPayload>("GET", "/api/v1/inventory")).json;
    const hostRes = await api<{ id: string }>("POST", "/api/v1/hosts", {
      cluster_id: inv0.clusters[0]!.id,
      name: "vc-guard-host",
      address: "192.0.2.25",
      driver: "esxi-bridge",
      cpu_cores: 32,
      memory_mb: 262144,
    });
    const hostId = hostRes.json.id;
    await api("POST", `/api/v1/hosts/${hostId}/sync`);

    const vms = (await api<InventoryPayload>("GET", "/api/v1/inventory")).json.vms;
    const appVmId = vms.find((v) => v.name === "app-db-01")!.id;
    const protectedVmId = vms.find((v) => v.name === "vcenter-core")!.id;

    const protSynced = await mcpCall("opensphere_list_vm_snapshots", {
      vm_id: protectedVmId,
      sync: true,
    });
    assert.notEqual(protSynced.isError, true);
    const protItems = Array.isArray(protSynced.structuredContent?.items)
      ? (protSynced.structuredContent.items as SnapshotRecord[])
      : [];
    const protSnapId = protItems[0]!.id;

    const soapCountBeforeGuard = vc.soapOps.length;
    const restProtRevert = await api<{ detail?: string }>(
      "POST",
      `/api/v1/vms/${protectedVmId}/snapshots/${protSnapId}/revert`,
    );
    assert.equal(restProtRevert.status, 403);
    assert.match(String(restProtRevert.json.detail), /ERR_PROTECTED_VM/);

    const restProtDel = await api<{ detail?: string }>(
      "DELETE",
      `/api/v1/vms/${protectedVmId}/snapshots/${protSnapId}`,
    );
    assert.equal(restProtDel.status, 403);
    assert.match(String(restProtDel.json.detail), /ERR_PROTECTED_VM/);

    const restProtDelAll = await api<{ detail?: string }>(
      "DELETE",
      `/api/v1/vms/${protectedVmId}/snapshots`,
    );
    assert.equal(restProtDelAll.status, 403);
    assert.match(String(restProtDelAll.json.detail), /ERR_PROTECTED_VM/);
    assert.equal(vc.soapOps.length, soapCountBeforeGuard, "protected VM refusals never contact vCenter");

    for (const [toolName, extraArgs] of [
      ["opensphere_revert_vm_snapshot", { snapshot_id: protSnapId }],
      ["opensphere_delete_vm_snapshot", { snapshot_id: protSnapId, remove_children: true }],
      ["opensphere_delete_all_snapshots", {}],
    ] as const) {
      const dryProt = await mcpCall(toolName, { vm_id: protectedVmId, ...extraArgs, dry_run: true });
      const sc = dryProt.structuredContent ?? {};
      assert.equal(sc.valid, false, `${toolName} dry_run must be invalid for protected VM`);
      const errs = Array.isArray(sc.errors) ? sc.errors.map(String).join(" ") : "";
      assert.match(errs, /ERR_PROTECTED_VM/);
    }

    const appSynced = await mcpCall("opensphere_list_vm_snapshots", { vm_id: appVmId, sync: true });
    const baselineItems = Array.isArray(appSynced.structuredContent?.items)
      ? (appSynced.structuredContent.items as SnapshotRecord[])
      : [];
    assert.equal(baselineItems.length, 4);
    const childASnap = baselineItems.find((s) => s.name === "after-postgres")!;
    const childBSnap = baselineItems.find((s) => s.name === "alt-redis-branch")!;

    const soapBeforeDryRuns = vc.soapOps.length;
    const createPlan = await mcpCall("opensphere_create_vm_snapshot", {
      vm_id: appVmId,
      name: "planned-snap",
      memory: true,
      quiesce: true,
      dry_run: true,
    });
    assert.equal(createPlan.structuredContent?.valid, true);

    const deletePlan = await mcpCall("opensphere_delete_vm_snapshot", {
      vm_id: appVmId,
      snapshot_id: childASnap.id,
      remove_children: true,
      dry_run: true,
    });
    assert.equal(deletePlan.structuredContent?.valid, true);
    const planObj = deletePlan.structuredContent?.plan;
    const wouldDelete =
      planObj && typeof planObj === "object" && "would_delete" in planObj && planObj.would_delete && typeof planObj.would_delete === "object"
        ? (planObj.would_delete as { affected_snapshot_ids?: string[] })
        : {};
    assert.equal(wouldDelete.affected_snapshot_ids?.length, 2);

    const consPlan = await mcpCall("opensphere_consolidate_vm_disks", {
      vm_id: appVmId,
      dry_run: true,
    });
    assert.equal(consPlan.structuredContent?.valid, true);
    assert.equal(vc.soapOps.length, soapBeforeDryRuns, "dry_run plans never contact vCenter");

    vc.injectFailure("CreateSnapshot_Task", "fault", "Insufficient disk space on datastore");
    const failedCreate = await api("POST", `/api/v1/vms/${appVmId}/snapshots`, {
      name: "doomed-snap",
      memory: true,
      quiesce: true,
    });
    assert.equal(failedCreate.status, 400);
    const afterFailedCreate = (
      await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${appVmId}/snapshots`)
    ).json.items;
    assert.equal(afterFailedCreate.length, 4, "optimistic snapshot row rolled back after SOAP fault");
    assert.equal(afterFailedCreate.find((s) => s.name === "schema-v2")?.is_current, true);

    vc.injectFailure("RevertToSnapshot_Task", "task", "Snapshot file locked");
    const failedRevert = await mcpCall("opensphere_revert_vm_snapshot", {
      vm_id: appVmId,
      snapshot_id: childBSnap.id,
    });
    assert.equal(failedRevert.isError, true);
    const vmAfterFailedRevert = (await api<{ power_state: string }>("GET", `/api/v1/vms/${appVmId}`))
      .json;
    assert.equal(vmAfterFailedRevert.power_state, "poweredOn", "VM power_state rolled back after failed revert");

    vc.injectFailure("RemoveSnapshot_Task", "fault", "Snapshot hierarchy busy");
    const failedDelete = await api(
      "DELETE",
      `/api/v1/vms/${appVmId}/snapshots/${childASnap.id}?remove_children=1`,
    );
    assert.equal(failedDelete.status, 400);
    const afterFailedDelete = (
      await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${appVmId}/snapshots`)
    ).json.items;
    assert.equal(afterFailedDelete.length, 4, "subtree rows restored after RemoveSnapshot_Task fault");

    vc.injectFailure("RemoveAllSnapshots_Task", "task", "Redo log lock contention");
    const failedDelAll = await mcpCall("opensphere_delete_all_snapshots", { vm_id: appVmId });
    assert.equal(failedDelAll.isError, true);
    const afterFailedDelAll = (
      await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${appVmId}/snapshots`)
    ).json;
    assert.equal(afterFailedDelAll.items.length, 4, "all snapshots restored after RemoveAllSnapshots_Task error");
    assert.equal(afterFailedDelAll.consolidation_needed, true, "consolidation_needed restored after RemoveAllSnapshots_Task error");

    vc.injectFailure("ConsolidateVMDisks_Task", "fault", "Disk chain busy");
    const failedCons = await mcpCall("opensphere_consolidate_vm_disks", { vm_id: appVmId });
    assert.equal(failedCons.isError, true);
    assert.equal(
      (await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${appVmId}/snapshots`)).json
        .consolidation_needed,
      true,
      "consolidation_needed rolled back to true after ConsolidateVMDisks_Task fault",
    );

    const mcpCreated = await mcpCall("opensphere_create_vm_snapshot", {
      vm_id: appVmId,
      name: "mcp-checkpoint",
      description: "Created via MCP",
      memory: true,
      quiesce: true,
    });
    assert.notEqual(mcpCreated.isError, true);
    assert.equal(mcpCreated.structuredContent?.external_id, "snapshot-105");

    const mcpReverted = await mcpCall("opensphere_revert_vm_snapshot", {
      vm_id: appVmId,
      snapshot_id: childBSnap.id,
    });
    assert.notEqual(mcpReverted.isError, true);
    assert.equal((await api<{ power_state: string }>("GET", `/api/v1/vms/${appVmId}`)).json.power_state, "poweredOff");

    const mcpCons = await mcpCall("opensphere_consolidate_vm_disks", { vm_id: appVmId });
    assert.notEqual(mcpCons.isError, true);
    assert.equal(
      (await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${appVmId}/snapshots`)).json
        .consolidation_needed,
      false,
    );

    const mcpDelAll = await mcpCall("opensphere_delete_all_snapshots", {
      vm_id: appVmId,
      consolidate: true,
    });
    assert.notEqual(mcpDelAll.isError, true);
    assert.equal(
      (await api<VmSnapshotsTreeResult>("GET", `/api/v1/vms/${appVmId}/snapshots`)).json.items.length,
      0,
    );
    assert.equal(vc.openSoapSessions(), 0);
    assert.equal(vc.openRestSessions(), 0);
  } finally {
    if (prevProtected === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = prevProtected;
    await app.close();
  }
});
