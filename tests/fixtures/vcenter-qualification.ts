import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { createServer } from "node:https";
import type { ServerResponse } from "node:http";
import { once } from "node:events";
import { SaxesParser } from "saxes";
import { createRootCaCertificate, issueInternalCertificate } from "../../apps/server/src/sso/pki.js";

export const instanceUuid = "19138713-198c-4f44-a824-41ad57aaa1a5";
export const vmUuid = "063e05f4-caf5-4bbc-a80b-3aa9eafcb55e";
export const principal = "fixture@vsphere.local";
export const placement = { host: "host-11", datastore: "datastore-12", pool: "resgroup-13", folder: "group-v14", datacenter: "datacenter-15", guestId: "otherGuest64", hardwareVersion: "vmx-19", minFreeBytes: 1_073_741_824 };
const vmId = "vm-24";
const sessionKey = "qualification-fixture-key";
const SOAP = "http://schemas.xmlsoap.org/soap/envelope/";
const VIM = "urn:vim25";
const timestamp = "2027-01-01T00:00:00Z";
const envelope = (inner: string) => `<s:Envelope xmlns:s="${SOAP}" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:v="${VIM}"><s:Body>${inner}</s:Body></s:Envelope>`;
const v = (tag: string, value: string) => `<${tag}>${value}</${tag}>`;
const ref = (tag: string, type: string, id: string) => `<${tag} type="${type}">${id}</${tag}>`;
const typed = (tag: string, type: string, value: string) => `<${tag} xsi:type="${type}">${value}</${tag}>`;
const val = (type: string, value: string) => typed("val", type, value);
const morVal = (type: string, id: string) => `<val xsi:type="v:ManagedObjectReference" type="${type}">${id}</val>`;
const str = (value: string) => val("xsd:string", value);
const bool = (value: boolean) => val("xsd:boolean", String(value));
const num = (value: number, type = "int") => val(`xsd:${type}`, String(value));
const refs = (...items: string[]) => val("v:ArrayOfManagedObjectReference", items.join(""));
const item = (type: string, id: string) => ref("ManagedObjectReference", type, id);
const fields = (record: Record<string, string>) => Object.entries(record).map(([name, value]) => v(name, value)).join("");

type Element = { name: string; ns: string; type?: string; text: string; children: Element[]; start: number; end: number };

function requestElement(xml: string) {
  const parser = new SaxesParser({ xmlns: true, position: true });
  const stack: Element[] = [];
  let root: Element | undefined;
  parser.on("opentag", tag => {
    const attrs = Object.values(tag.attributes).filter(attr => attr.uri !== "http://www.w3.org/2000/xmlns/");
    assert.ok(attrs.length === 0 || (attrs.length === 1 && attrs[0].name === "type" && !attrs[0].uri), `unexpected attributes on ${tag.local}`);
    const node: Element = { name: tag.local, ns: tag.uri, type: attrs[0]?.value, text: "", children: [], start: parser.position, end: parser.position };
    const parent = stack.at(-1);
    if (parent) parent.children.push(node);
    else root = node;
    stack.push(node);
  });
  parser.on("text", text => {
    const parent = stack.at(-1);
    if (parent) parent.text += text;
  });
  parser.on("doctype", () => assert.fail("unexpected request DOCTYPE"));
  parser.on("closetag", tag => {
    const node = stack.pop()!;
    if (!tag.isSelfClosing) node.end = xml.lastIndexOf("<", parser.position - 1);
  });
  parser.write(xml).close();
  assert.ok(root);
  assert.equal(root.name, "Envelope");
  assert.equal(root.ns, SOAP);
  const [body] = children(root, "Body", SOAP);
  assert.equal(body.text.trim(), "");
  assert.equal(body.type, undefined);
  assert.equal(body.children.length, 1);
  const [request] = body.children;
  assert.equal(request.ns, VIM);
  return request;
}

function children(node: Element, shape: string, ns = VIM) {
  assert.equal(node.type, undefined, `${node.name} is not a reference`);
  assert.equal(node.text.trim(), "", `${node.name} is not a scalar`);
  const names = shape ? shape.split(" ") : [];
  const repeated = names.at(-1)?.endsWith("+");
  if (repeated) {
    const last = names.pop()!.slice(0, -1);
    assert.ok(node.children.length > names.length, `missing ${last} in ${node.name}`);
    names.push(...Array<string>(node.children.length - names.length).fill(last));
  }
  assert.deepEqual(node.children.map(child => [child.ns, child.name]), names.map(name => [ns, name]), `unexpected children of ${node.name}`);
  return node.children;
}

function leafText(node: Element, type?: string, value?: string) {
  assert.equal(node.children.length, 0, `unexpected children of ${node.name}`);
  assert.equal(node.type, type, `incorrect type for ${node.name}`);
  if (value !== undefined) assert.equal(node.text, value, `incorrect value for ${node.name}`);
  else assert.ok(node.text, `empty ${node.name}`);
  return node.text;
}

const mutations = {
  CreateVM_Task: { descriptionId: "Folder.createVm", name: "CreateVm" },
  Destroy_Task: { descriptionId: "VirtualMachine.destroy", name: "Destroy_Task" },
} as const;
type Mutation = keyof typeof mutations;
type Task = { descriptionId: string; name?: string; entity?: string; result?: string; fault?: string };
type FaultAnnotation = "matching" | "conflicting" | undefined;

export type FaultMode = "drop" | "malformed" | "fault" | "wrong_task";
export type Oracle = Awaited<ReturnType<typeof startOracle>>;

export async function startOracle(certIp = "127.0.0.1") {
  const ca = createRootCaCertificate("qualification-fixture-ca.local", [], 1);
  const leaf = issueInternalCertificate("qualification-fixture.local", "service_tls", [certIp], 1, ca.signer);
  const writes: { op: string; args: string }[] = [];
  const calls: string[] = [];
  const faults: string[] = [];
  const modes = {
    connection: "connected", health: "green", principal, instanceUuid, privilege: true,
    duplicateDatastore: false, foreignPool: false, wrongHostRef: false, omitHostProperty: false,
    freeSpace: 20_000_000_000, mount: "readWrite", mounted: "true" as string | undefined,
    mountedType: undefined as string | undefined, defaultDevice: "VirtualPCIController",
    compatibility: "clean", badAbsence: false, bogusFolder: false, nameOccupied: false,
    redirect: false, foreignXml: false, dtd: false, createFault: undefined as FaultMode | undefined,
    destroyFault: undefined as FaultMode | undefined, commitOnDrop: false, changeAnnotation: false,
    poweredOn: false, addNic: false, extraFile: false, retainedDirectory: false, ignoreDestroy: false,
    movedParent: false, synchronousSearchFault: false, logoutFault: false, untypedSearchTaskFault: false,
    absenceAnnotation: undefined as FaultAnnotation, searchAnnotation: undefined as FaultAnnotation,
    externalDirectory: undefined as "snapshotDirectory" | "suspendDirectory" | "logDirectory" | "ftMetadataDirectory" | undefined,
    externalLayout: false, missingLayout: false,
    beforeMutationReply: undefined as ((operation: Mutation) => Promise<void>) | undefined,
    contradictoryTask: false,
    receiptOverride: {} as Partial<Record<Mutation, Pick<Partial<Task>, "descriptionId" | "name" | "entity">>>,
  };
  const { host, datastore, pool, folder, datacenter, guestId, hardwareVersion } = placement;
  const taskMap = new Map<string, Task>();
  const checkedSpecs = new Set<string>();
  let nextTask = 1;
  let vm: { name: string; annotation: string; vmx: string } | undefined;
  let lastDir: string | undefined;
  let nextSession = 1;
  const sessions = new Set<string>();
  const deviceFields = (kind: string) => v("key", "100") +
    (["VirtualPCIController", "VirtualSIOController"].includes(kind) ? v("busNumber", "0") : "");
  const device = (kind: string) => typed("VirtualDevice", `v:${kind}`, deviceFields(kind));
  const scalarOption = fields({ min: "0", max: "1", defaultValue: "0" });
  const hardwareOptions = v("hardwareOptions", fields({ hwVersion: "19",
    virtualDeviceOption: fields({ type: "VirtualPCIController", deprecated: "false", plugAndPlay: "false", hotRemoveSupported: "false", numaSupported: "false" }),
    deviceListReadonly: "false", numCPU: "1", numCpuReadonly: "false",
    memoryMB: fields({ min: "64", max: "512", defaultValue: "128" }),
    numPCIControllers: scalarOption, numIDEControllers: scalarOption, numUSBControllers: scalarOption,
    numSIOControllers: scalarOption, numPS2Controllers: scalarOption,
  }));
  const capabilities = v("capabilities", (
    "snapshotOperationsSupported multipleSnapshotsSupported snapshotConfigSupported poweredOffSnapshotsSupported " +
    "memorySnapshotsSupported revertToSnapshotSupported quiescedSnapshotsSupported disableSnapshotsSupported lockSnapshotsSupported " +
    "consolePreferencesSupported cpuFeatureMaskSupported s1AcpiManagementSupported settingScreenResolutionSupported toolsAutoUpdateSupported " +
    "vmNpivWwnSupported npivWwnOnNonRdmVmSupported swapPlacementSupported toolsSyncTimeSupported virtualMmuUsageSupported " +
    "diskSharesSupported bootOptionsSupported settingVideoRamSizeSupported"
  ).split(" ").map(name => v(name, "false")).join(""));
  const property = (name: string, value: string) => v("propSet", v("name", name) + value);
  const datastores = () => refs(item("Datastore", datastore), ...(modes.duplicateDatastore ? [item("Datastore", "datastore-88")] : []));
  const props = (type: string, id: string): Record<string, string> => {
    if (type === "Task") {
      const task = taskMap.get(id);
      assert.ok(task, `unknown task ${id}`);
      return { info: val("v:TaskInfo", v("key", id) + ref("task", "Task", id) +
        (task.name === undefined ? "" : v("name", task.name)) + v("descriptionId", task.descriptionId) + (task.entity ?? "") +
        fields({ state: task.fault ? "error" : "success", cancelled: "false", cancelable: "false" }) +
        (task.fault ? v("error", task.fault) : task.result ?? "") +
        typed("reason", "v:TaskReasonUser", v("userName", principal)) + fields({ queueTime: timestamp, eventChainId: "1" })) };
    }
    if (id === datacenter) return { vmFolder: morVal("Folder", folder), hostFolder: morVal("Folder", "group-h16"), datastore: datastores() };
    if (id === folder) return { childType: val("v:ArrayOfString", v("string", "Folder") + v("string", "VirtualMachine")), parent: morVal("Datacenter", datacenter) };
    if (id === host) return {
      parent: morVal("ClusterComputeResource", "domain-c17"),
      "runtime.connectionState": val("v:HostSystemConnectionState", modes.connection),
      "runtime.powerState": val("v:HostSystemPowerState", "poweredOn"),
      "runtime.inMaintenanceMode": bool(false), overallStatus: val("v:ManagedEntityStatus", modes.health),
      datastore: refs(item("Datastore", datastore)), datastoreBrowser: morVal("HostDatastoreBrowser", "datastoreBrowser-18"),
    };
    if (id === pool) return { owner: morVal("ClusterComputeResource", modes.foreignPool ? "domain-c98" : "domain-c17") };
    if (id === "domain-c17") return { host: refs(item("HostSystem", host)), parent: morVal("Folder", "group-h16"), environmentBrowser: morVal("EnvironmentBrowser", "envbrowser-19") };
    if (id === datastore || id === "datastore-88") return {
      name: str("qualification-ds"), "summary.accessible": bool(true),
      "summary.maintenanceMode": str("normal"), "summary.capacity": num(30_000_000_000, "long"), "summary.freeSpace": num(modes.freeSpace, "long"),
      host: val("v:ArrayOfDatastoreHostMount", v("DatastoreHostMount", ref("key", "HostSystem", host)
        + v("mountInfo", v("accessMode", modes.mount) + (modes.mounted === undefined ? "" :
          modes.mountedType ? typed("mounted", modes.mountedType, modes.mounted) : v("mounted", modes.mounted)) + v("accessible", "true")))),
    };
    if (id === vmId && vm) return {
      name: str(vm.name), parent: morVal("Folder", folder), resourcePool: morVal("ResourcePool", pool),
      "runtime.host": morVal("HostSystem", host), "runtime.powerState": val("v:VirtualMachinePowerState", modes.poweredOn ? "poweredOn" : "poweredOff"),
      "runtime.connectionState": val("v:VirtualMachineConnectionState", "connected"), datastore: refs(item("Datastore", datastore)),
      "config.name": str(vm.name), "config.instanceUuid": str(vmUuid), "config.annotation": str(modes.changeAnnotation ? "foreign" : vm.annotation),
      "config.files": val("v:VirtualMachineFileInfo", v("vmPathName", vm.vmx) +
        (modes.externalDirectory ? v(modes.externalDirectory, "[qualification-ds] another-vm") : v("logDirectory", `${lastDir}/`))),
      layoutEx: val("v:VirtualMachineFileLayoutEx",
        (modes.missingLayout ? "" : v("file", v("key", "0") + v("name", vm.vmx) + v("type", "config") + v("size", "4096"))) +
        (modes.externalLayout ? v("file", v("key", "1") + v("name", "[qualification-ds] another-vm/vmware.log") + v("type", "log") + v("size", "1024")) : "") +
        v("timestamp", new Date().toISOString())),
      "config.template": bool(false), "config.version": str(hardwareVersion), "config.guestId": str(guestId),
      "config.hardware.numCPU": num(1), "config.hardware.memoryMB": num(128),
      "config.hardware.device": val("v:ArrayOfVirtualDevice", device(modes.addNic ? "VirtualVmxnet3" : "VirtualPCIController")),
    };
    throw new Error(`unimplemented test properties ${type}:${id}`);
  };
  const fault = (res: ServerResponse, name: string, detail: string, annotation?: FaultAnnotation) => {
    const type = annotation ? ` xsi:type="v:${annotation === "matching" ? name : "InvalidState"}"` : "";
    res.writeHead(500, { "content-type": "text/xml" }).end(envelope(`<s:Fault><faultcode>ServerFaultCode</faultcode><faultstring>PRIVATE-UPSTREAM-TEXT</faultstring><detail><${name}Fault xmlns="${VIM}"${type}>${detail}</${name}Fault></detail></s:Fault>`));
  };
  const server = createServer({ key: leaf.private_key_pem, cert: leaf.pem_cert }, async (req, res) => {
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk);
      const xml = Buffer.concat(chunks).toString();
      const request = requestElement(xml);
      const op = request.name;
      const inner = (node: Element) => xml.slice(node.start, node.end);
      const scratch = (node: Element) => {
        const [nameNode, version, guest, annotationNode, files, cpus, memory] =
          children(node, "name version guestId annotation files numCPUs memoryMB");
        const name = leafText(nameNode);
        const annotation = leafText(annotationNode);
        const [vmxNode] = children(files, "vmPathName");
        const vmx = leafText(vmxNode, undefined, `[qualification-ds] ${name}/${name}.vmx`);
        assert.match(name, /^opensphere-qualification-[a-f\d-]+$/);
        leafText(version, undefined, hardwareVersion);
        leafText(guest, undefined, guestId);
        leafText(cpus, undefined, "1");
        leafText(memory, undefined, "128");
        return { name, annotation, vmx };
      };
      calls.push(op);
      assert.equal(req.method, "POST");
      assert.equal(req.url, "/sdk");
      assert.equal(req.headers.soapaction, "urn:vim25/8.0.3.0");
      const respond = (value = "", headers: Record<string, string> = {}) => {
        const ns = modes.foreignXml ? "urn:other" : "urn:vim25";
        res.writeHead(200, { "content-type": "text/xml; charset=utf-8", ...headers })
          .end((modes.dtd ? "<!DOCTYPE ignored>" : "") + envelope(`<${op}Response xmlns="${ns}">${value}</${op}Response>`));
      };
      const startTask = (value: Task) => {
        const id = `task-${nextTask++}`;
        taskMap.set(id, value);
        respond(ref("returnval", "Task", id));
      };
      if (modes.redirect) return res.writeHead(307, { location: "/other" }).end();
      if (op === "RetrieveServiceContent") {
        assert.equal(req.headers.cookie, undefined);
        const [target] = children(request, "_this");
        leafText(target, "ServiceInstance", "ServiceInstance");
        const about = v("about", fields({ name: "Fixture vCenter", fullName: "Fixture vCenter 8.0.3", vendor: "Fixture",
          version: "8.0.3", build: "1", osType: "linux-x64", productLineId: "vpx", apiType: "VirtualCenter",
          apiVersion: "8.0.3.0", instanceUuid: modes.instanceUuid }));
        return respond(v("returnval", ref("rootFolder", "Folder", "group-d1") +
          ref("propertyCollector", "PropertyCollector", "propertyCollector") + about +
          ref("sessionManager", "SessionManager", "SessionManager") +
          ref("authorizationManager", "AuthorizationManager", "AuthorizationManager") +
          ref("searchIndex", "SearchIndex", "SearchIndex") +
          ref("vmCompatibilityChecker", "VirtualMachineCompatibilityChecker", "VmCompatibilityChecker")));
      }
      if (op === "Login") {
        assert.equal(req.headers.cookie, undefined);
        const [target, userName, password] = children(request, "_this userName password");
        leafText(target, "SessionManager", "SessionManager");
        leafText(userName, undefined, principal);
        leafText(password, undefined, "only-fixture-password");
        const session = `vmware_soap_session=fixture-${nextSession++}`;
        sessions.add(session);
        return respond(v("returnval", fields({ key: sessionKey, userName: modes.principal, fullName: "Fixture Operator",
          loginTime: timestamp, lastActiveTime: timestamp, locale: "en", messageLocale: "en" })),
        { "set-cookie": `${session}; Path=/sdk; Secure; HttpOnly` });
      }
      assert.ok(req.headers.cookie && sessions.has(req.headers.cookie), "unverified SOAP session");
      if (op === "Logout") {
        const [target] = children(request, "_this");
        leafText(target, "SessionManager", "SessionManager");
        sessions.delete(req.headers.cookie);
        return modes.logoutFault ? fault(res, "InvalidState", "") : respond();
      }
      if (op === "RetrievePropertiesEx") {
        const [target, specSet, options] = children(request, "_this specSet options");
        leafText(target, "PropertyCollector", "propertyCollector");
        children(options, "");
        const [propSet, objectSet] = children(specSet, "propSet objectSet");
        const [type, all, ...pathSet] = children(propSet, "type all pathSet+");
        const [obj, skip] = children(objectSet, "obj skip");
        const kind = leafText(type);
        const id = leafText(obj, kind);
        leafText(all, undefined, "false");
        leafText(skip, undefined, "false");
        const paths = pathSet.map(path => leafText(path));
        if (id === vmId && !vm) return fault(res, "ManagedObjectNotFound",
          ref("obj", "VirtualMachine", modes.badAbsence ? "vm-98" : vmId), modes.absenceAnnotation);
        const values = props(kind, id);
        const returned = paths.map(name => {
          if ((kind === "VirtualMachine" && name === "snapshot") ||
              (id === host && (name === "runtime.inQuarantineMode" || (name === "runtime.connectionState" && modes.omitHostProperty)))) return "";
          if (id === vmId && paths.length === 1 && name === "parent" && modes.movedParent) {
            return property(name, morVal("Folder", "group-v98"));
          }
          assert.ok(values[name], `unknown property ${kind}.${name}`);
          return property(name, values[name]);
        });
        return respond(v("returnval", v("objects", ref("obj", kind, id === host && modes.wrongHostRef ? "host-98" : id) + returned.join(""))));
      }
      if (op === "HasPrivilegeOnEntity") {
        const [target, entity, session, ...privileges] = children(request, "_this entity sessionId privId+");
        leafText(target, "AuthorizationManager", "AuthorizationManager");
        assert.ok(entity.type);
        leafText(entity, entity.type);
        leafText(session, undefined, sessionKey);
        const ids = privileges.map(privilege => leafText(privilege));
        return respond(ids.map(() => v("returnval", String(modes.privilege))).join(""));
      }
      if (op === "FindChild") {
        const [target, entity, nameNode] = children(request, "_this entity name");
        leafText(target, "SearchIndex", "SearchIndex");
        leafText(entity, "Folder", folder);
        const name = leafText(nameNode);
        return respond((vm && name === vm.name) || modes.nameOccupied ? ref("returnval", "VirtualMachine", vmId) : "");
      }
      if (op === "QueryConfigOptionEx") {
        const [target, spec] = children(request, "_this spec");
        const [key, hostNode, guest] = children(spec, "key host guestId");
        leafText(target, "EnvironmentBrowser", "envbrowser-19");
        leafText(key, undefined, hardwareVersion);
        leafText(hostNode, "HostSystem", host);
        leafText(guest, undefined, guestId);
        return respond(v("returnval", fields({ version: hardwareVersion, description: "Fixture hardware",
          guestOSDescriptor: fields({ id: guestId, family: "otherGuest", fullName: "Other (64-bit)", supportedMaxCPUs: "4",
            supportedMinMemMB: "64", supportedMaxMemMB: "512", recommendedMemMB: "128", recommendedColorDepth: "24",
            supportedDiskControllerList: "lsilogic", recommendedDiskController: "lsilogic", supportedNumDisks: "4",
            recommendedDiskSizeMB: "1024", supportedEthernetCard: "vmxnet3", supportsWakeOnLan: "false", supportedForCreate: "true" }),
          guestOSDefaultIndex: "0",
        }) + hardwareOptions + capabilities + "<datastore/>" +
          typed("defaultDevice", `v:${modes.defaultDevice}`, deviceFields(modes.defaultDevice)) + v("supportedMonitorType", "release")));
      }
      if (op === "CheckVmConfig_Task") {
        const [target, spec, hostNode, poolNode] = children(request, "_this spec host pool");
        leafText(target, "VirtualMachineCompatibilityChecker", "VmCompatibilityChecker");
        leafText(hostNode, "HostSystem", host);
        leafText(poolNode, "ResourcePool", pool);
        scratch(spec);
        if (modes.compatibility === "clean") checkedSpecs.add(inner(spec));
        const result = v("CheckResult", ref("host", "HostSystem", modes.compatibility === "foreign" ? "host-98" : host)
          + (modes.compatibility === "warning" ? v("warning", typed("fault", "v:NotSupported", "") + v("localizedMessage", "PRIVATE-UPSTREAM-TEXT")) : ""));
        return startTask({ descriptionId: "VirtualMachineCompatibilityChecker.checkVmConfig",
          result: typed("result", "v:ArrayOfCheckResult", result + (modes.compatibility === "multiple" ? result : "")) });
      }
      if (op === "SearchDatastore_Task") {
        const [target, pathNode, spec] = children(request, "_this datastorePath searchSpec");
        leafText(target, "HostDatastoreBrowser", "datastoreBrowser-18");
        const path = leafText(pathNode);
        assert.match(path, /^\[qualification-ds\] opensphere-qualification-[a-f\d-]+$/);
        const [details] = children(spec, "details");
        const [fileType, fileSize, modification] = children(details, "fileType fileSize modification");
        leafText(fileType, undefined, "true");
        leafText(fileSize, undefined, "false");
        leafText(modification, undefined, "false");
        if (path !== lastDir || (!vm && !modes.retainedDirectory)) {
          const missing = v("file", modes.bogusFolder ? "[qualification-ds] unrelated" : path);
          return modes.synchronousSearchFault ? fault(res, "FileNotFound", missing, modes.searchAnnotation) :
            startTask({ descriptionId: "HostDatastoreBrowser.searchDatastore",
              fault: modes.untypedSearchTaskFault ? v("fault", missing) : typed("fault", "v:FileNotFound", missing) });
        }
        const name = vm?.name ?? lastDir!.slice("[qualification-ds] ".length);
        return startTask({ descriptionId: "HostDatastoreBrowser.searchDatastore",
          result: typed("result", "v:HostDatastoreBrowserSearchResults", ref("datastore", "Datastore", datastore)
          + v("folderPath", `${path}/`) + typed("file", "v:VmConfigFileInfo", v("path", `${name}.vmx`))
          + (modes.extraFile ? v("file", v("path", "other.vmdk")) : "")) });
      }
      if (op === "CreateVM_Task" || op === "Destroy_Task") {
        let planned: typeof vm;
        let entity: string;
        if (op === "CreateVM_Task") {
          const [target, config, poolNode, hostNode] = children(request, "_this config pool host");
          leafText(target, "Folder", folder);
          leafText(poolNode, "ResourcePool", pool);
          leafText(hostNode, "HostSystem", host);
          planned = scratch(config);
          assert.ok(checkedSpecs.has(inner(config)), "create spec differs from compatibility check");
          entity = ref("entity", "Folder", folder);
        } else {
          const [target] = children(request, "_this");
          leafText(target, "VirtualMachine", vmId);
          entity = ref("entity", "VirtualMachine", vmId);
        }
        writes.push({ op, args: inner(request) });
        const mode = op === "CreateVM_Task" ? modes.createFault : modes.destroyFault;
        if (!mode || (mode === "drop" && modes.commitOnDrop)) {
          if (planned) {
            assert.equal(vm, undefined);
            vm = planned;
            lastDir = planned.vmx.slice(0, planned.vmx.lastIndexOf("/"));
          } else if (!modes.ignoreDestroy) {
            assert.ok(vm);
            vm = undefined;
          }
        }
        if (mode === "drop") return req.socket.destroy();
        if (mode === "fault") return fault(res, "InvalidState", "");
        if (mode === "malformed") return res.writeHead(200, { "content-type": "text/xml" }).end("<bad-response>");
        if (mode === "wrong_task") return respond(ref("returnval", "VirtualMachine", vmId));
        await modes.beforeMutationReply?.(op);
        const metadata = { ...mutations[op], entity, ...modes.receiptOverride[op] };
        if (modes.contradictoryTask) return startTask({ ...metadata, fault: typed("fault", "v:InvalidState", "") });
        return startTask({ ...metadata,
          result: op === "CreateVM_Task" ? `<result xsi:type="v:ManagedObjectReference" type="VirtualMachine">${vmId}</result>` : undefined,
        });
      }
      throw new Error(`unexpected SOAP operation ${op}`);
    } catch (error) {
      faults.push(error instanceof Error ? error.message : String(error));
      res.writeHead(500).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address === "object");
  return {
    endpoint: `https://127.0.0.1:${address.port}/sdk`, fingerprint: new X509Certificate(leaf.pem_cert).fingerprint256.replaceAll(":", ""),
    caPem: ca.record.pem_cert, modes, writes, calls, faults,
    scratchPresence: () => ({ inventory: !!vm, directory: !!vm || (!!lastDir && modes.retainedDirectory) }),
    forgetScratch: () => { vm = undefined; },
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      assert.deepEqual(faults, [], "oracle rejected wire requests");
    },
  };
}
