import tls from "node:tls";
import { assertVcenterSafeId, VcenterTransport, xmlAllBlocks, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { DriverExecutionResult, HypervisorHost, HypervisorVmSpec } from "./types.js";

export interface CrossVcenterInput {
  target_host_id: string;
  target_datastore_ref: string;
  target_pool_ref?: string;
  target_esxi_host_ref?: string;
  target_folder_ref?: string;
  ssl_thumbprint?: string;
  target_username?: string;
  target_password?: string;
}

function ref(value: string, label: string): string {
  return xmlEscape(assertVcenterSafeId(value, label));
}

async function thumbprint(base: string): Promise<string | undefined> {
  const url = new URL(base);
  if (url.protocol !== "https:") return undefined;
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: url.hostname, port: Number(url.port || 443), servername: url.hostname, rejectUnauthorized: false, timeout: 10000 }, () => {
      const fingerprint = socket.getPeerCertificate().fingerprint256;
      socket.end();
      if (!fingerprint) reject(new Error("Target vCenter certificate has no SHA-256 fingerprint"));
      else resolve(fingerprint);
    });
    socket.once("error", () => reject(new Error("Unable to obtain target vCenter certificate")));
    socket.once("timeout", () => { socket.destroy(); reject(new Error("Target vCenter certificate probe timed out")); });
  });
}

export async function crossVcenterRelocate(source: VcenterTransport, target: VcenterTransport, sourceHost: HypervisorHost, targetHost: HypervisorHost, vm: HypervisorVmSpec, input: CrossVcenterInput): Promise<string | null | DriverExecutionResult> {
  if (!source.canExecuteLiveHttp()) return source.dryRun("crossVcenterRelocate", [], "Cross-vCenter relocation prepared");
  const envId = targetHost.id.replace(/[^A-Za-z0-9]/g, "_").toUpperCase();
  const requestCredentials = input.target_username && input.target_password
    ? { username: input.target_username, password: input.target_password } : undefined;
  const hostCredentials = targetHost.credentials?.username && targetHost.credentials?.password
    ? { username: targetHost.credentials.username, password: targetHost.credentials.password } : undefined;
  const envUsername = process.env[`OPENSPHERE_VCENTER_USER_${envId}`];
  const envPassword = process.env[`OPENSPHERE_VCENTER_PASSWORD_${envId}`];
  const credentials = requestCredentials ?? hostCredentials ?? (envUsername && envPassword
    ? { username: envUsername, password: envPassword } : undefined);
  const username = credentials?.username;
  const password = credentials?.password;
  if (!username || !password) throw new Error("Target vCenter credentials (target_username and target_password) are required for cross-vCenter relocation");
  const authenticatedTarget = { ...targetHost, credentials: { ...targetHost.credentials, username, password } };
  try {
    return await target.withSoap(authenticatedTarget, async (targetSoap) => {
      const uuid = targetSoap.serviceContent.instanceUuid;
      if (!uuid) throw new Error("Target vCenter instance UUID is unavailable");
      const view = await targetSoap.createContainerView("HostSystem");
      let hostRef: string;
      try {
        const hosts = await targetSoap.retrieveProps("HostSystem", view.refs, ["name"]);
        if (input.target_esxi_host_ref) {
          hostRef = assertVcenterSafeId(input.target_esxi_host_ref, "target host ref");
          if (!view.refs.includes(hostRef)) throw new Error("Target ESXi host was not found");
        } else {
          const bareAddress = new URL(target.baseUrl(targetHost)).hostname.toLowerCase();
          const matches = hosts.filter((h) => [targetHost.name.toLowerCase(), bareAddress].includes((h.text("name") ?? "").toLowerCase()));
          if (matches.length === 1) hostRef = matches[0].ref;
          else if (view.refs.length === 1) hostRef = view.refs[0];
          else throw new Error("Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly");
        }
      } finally { await view.destroy(); }
      const fingerprint = input.ssl_thumbprint || await thumbprint(targetSoap.baseUrl);
      const service = `<vim25:instanceUuid>${xmlEscape(uuid)}</vim25:instanceUuid><vim25:url>${xmlEscape(`${targetSoap.baseUrl}/sdk`)}</vim25:url><vim25:credential xsi:type="vim25:ServiceLocatorNamePassword"><vim25:username>${xmlEscape(username)}</vim25:username><vim25:password>${xmlEscape(password)}</vim25:password></vim25:credential>${fingerprint ? `<vim25:sslThumbprint>${xmlEscape(fingerprint)}</vim25:sslThumbprint>` : ""}`;
      const spec = `<vim25:service>${service}</vim25:service>${input.target_folder_ref ? `<vim25:folder type="Folder">${ref(input.target_folder_ref, "folder ref")}</vim25:folder>` : ""}<vim25:datastore type="Datastore">${ref(input.target_datastore_ref, "datastore ref")}</vim25:datastore>${input.target_pool_ref ? `<vim25:pool type="ResourcePool">${ref(input.target_pool_ref, "pool ref")}</vim25:pool>` : ""}<vim25:host type="HostSystem">${ref(hostRef, "host ref")}</vim25:host>`;
      const moved = await source.withSoap(sourceHost, async (soap) => {
        const original = await soap.retrieveProps("VirtualMachine", [source.vmRef(vm)], ["config.uuid"]);
        const uuidValue = original[0]?.text("config.uuid");
        if (!uuidValue) throw new Error("Source VM UUID is unavailable");
        const response = await soap.call(`<vim25:RelocateVM_Task><vim25:_this type="VirtualMachine">${ref(source.vmRef(vm), "VM ref")}</vim25:_this><vim25:spec>${spec}</vim25:spec></vim25:RelocateVM_Task>`);
        const task = xmlTag(response, "returnval");
        if (!task) throw new Error("RelocateVM_Task returned no task");
        const completed = await soap.waitTask(xmlUnescape(task));
        const resultRef = xmlTag(completed.resultXml, "ManagedObjectReference") ?? xmlTag(completed.resultXml, "val");
        return { uuid: uuidValue, ref: resultRef ? xmlUnescape(resultRef).trim() : null };
      });
      if (moved.ref) return assertVcenterSafeId(moved.ref, "relocated VM ref");
      try {
        const vmView = await targetSoap.createContainerView("VirtualMachine");
        try {
          const vms = await targetSoap.retrieveProps("VirtualMachine", vmView.refs, ["config.uuid"]);
          const matches = vms.filter((item) => item.text("config.uuid") === moved.uuid);
          return matches.length === 1 ? matches[0].ref : null;
        } finally { await vmView.destroy(); }
      } catch {
        return null;
      }
    });
  } catch (error: unknown) {
    if (error instanceof Error && error.message === "Multiple ESXi HostSystems managed by vCenter; supply esxi_host_ref explicitly") throw error;
    throw new Error("Cross-vCenter relocation failed; inspect vCenter for details");
  }
}

export async function inspectFaultTolerance(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec): Promise<Record<string, unknown>> {
  if (!transport.canExecuteLiveHttp()) throw new Error("Fault tolerance inspection requires live vCenter access");
  return transport.withSoap(host, async (soap) => {
    const objects = await soap.retrieveProps("VirtualMachine", [transport.vmRef(vm)], ["config.ftInfo", "runtime.faultToleranceState", "runtime.host"]);
    const object = objects[0];
    if (!object) throw new Error("VM not found in vCenter");
    const info = object.props.get("config.ftInfo") ?? "";
    const runtimeHost = object.text("runtime.host");
    let hostCount = 0;
    let haEnabled = false;
    if (runtimeHost) {
      const hostObjects = await soap.retrieveProps("HostSystem", [runtimeHost], ["parent"]);
      const parent = hostObjects[0]?.text("parent");
      if (parent?.startsWith("domain-c")) {
        const clusters = await soap.retrieveProps("ClusterComputeResource", [parent], ["host", "configuration.dasConfig.enabled"]);
        const hostXml = clusters[0]?.props.get("host") ?? "";
        hostCount = xmlAllBlocks(hostXml, "ManagedObjectReference").length;
        haEnabled = clusters[0]?.bool("configuration.dasConfig.enabled") === true;
      }
    }
    const reasons: string[] = [];
    if (hostCount < 2 || !haEnabled) reasons.push("Fault tolerance requires at least two ESXi hosts in an HA-enabled cluster");
    reasons.push("An FT-logging VMkernel adapter must be verified");
    return { state: object.text("runtime.faultToleranceState") ?? "notConfigured", role: xmlTag(info, "role"), secondary_vm_ref: xmlTag(info, "secondaryVM"), peer_host_ref: xmlTag(info, "peerHost"), instance_uuids: (info.match(/<(?:\w+:)?instanceUuids>[^<]*<\/(?:\w+:)?instanceUuids>/g) ?? []).map((item) => xmlUnescape(xmlTag(item, "instanceUuids") ?? "")), compatible: false, cluster_compatible: hostCount >= 2 && haEnabled, ft_logging_verified: false, compatibility_reasons: reasons };
  });
}

export async function changeFaultTolerance(transport: VcenterTransport, host: HypervisorHost, vm: HypervisorVmSpec, action: "enable" | "turn_off", secondaryHostRef?: string, datastoreRef?: string): Promise<void | DriverExecutionResult> {
  if (!transport.canExecuteLiveHttp()) return transport.dryRun("changeFaultTolerance", [], "Fault tolerance change prepared");
  if (datastoreRef) assertVcenterSafeId(datastoreRef, "datastore ref");
  await transport.withSoap(host, async (soap) => {
    const method = action === "enable" ? "CreateSecondaryVMEx_Task" : "TurnOffFaultToleranceForVM_Task";
    const options = action === "enable" ? `${secondaryHostRef ? `<vim25:host type="HostSystem">${ref(secondaryHostRef, "secondary host ref")}</vim25:host>` : ""}${datastoreRef ? `<vim25:spec><vim25:metaDataPath><vim25:metaDataDatastore type="Datastore">${ref(datastoreRef, "datastore ref")}</vim25:metaDataDatastore></vim25:metaDataPath><vim25:secondaryVmSpec><vim25:vmConfig type="Datastore">${ref(datastoreRef, "datastore ref")}</vim25:vmConfig></vim25:secondaryVmSpec></vim25:spec>` : ""}` : "";
    const response = await soap.call(`<vim25:${method}><vim25:_this type="VirtualMachine">${ref(transport.vmRef(vm), "VM ref")}</vim25:_this>${options}</vim25:${method}>`);
    const task = xmlTag(response, "returnval");
    if (!task) throw new Error(`${method} returned no task`);
    await soap.waitTask(xmlUnescape(task));
  });
}
