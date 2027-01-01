import crypto from "node:crypto";
import { listHostResources } from "./standalone-esxi.js";
import {
  VcenterTransport,
  assertVcenterSafeId,
  xmlAllBlocks,
  xmlAttr,
  xmlEscape,
  xmlTag,
  xmlUnescape,
} from "./transport.js";
import type {
  DatastoreBrowseEntry,
  DatastoreBrowseResult,
  DatastoreTransferResult,
  DriverExecutionResult,
  HypervisorHost,
  ParsedSoapObject,
  RemoteDatastoreInfo,
  RemoteNetworkInfo,
  VmPlacementBinding,
} from "./types.js";

const GIB_BYTES = 1_073_741_824;
const DEFAULT_MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

export interface DatastoreUploadResult extends DatastoreTransferResult {
  dry_run: boolean;
  live_executed: boolean;
  detail: string;
}

export function validateDatastoreName(rawName: string): string {
  const trimmed = rawName.trim();
  if (!trimmed || trimmed.length > 256) {
    throw new Error("Invalid datastore name: must be 1-256 characters");
  }
  if (
    CONTROL_CHARS_RE.test(trimmed) ||
    trimmed.includes("[") ||
    trimmed.includes("]") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed === "." ||
    trimmed === ".." ||
    trimmed.includes("..")
  ) {
    throw new Error(`Invalid datastore name "${trimmed}"`);
  }
  return trimmed;
}

export function normalizeDatastoreSubpath(
  rawPath: string,
  opts: { allowEmpty: boolean; label?: string },
): string {
  const label = opts.label ?? "datastore path";
  if (CONTROL_CHARS_RE.test(rawPath) || rawPath.includes("\\")) {
    throw new Error(`Invalid ${label}: path contains forbidden characters`);
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    if (opts.allowEmpty) return "";
    throw new Error(`Invalid ${label}: file path must not be empty`);
  }
  const rawSegments = trimmed.split("/");
  const segments: string[] = [];
  for (const seg of rawSegments) {
    if (seg.length === 0) continue;
    if (seg === "." || seg === "..") {
      throw new Error(`Invalid ${label}: path traversal ("${seg}") is not allowed`);
    }
    segments.push(seg);
  }
  if (!opts.allowEmpty && segments.length === 0) {
    throw new Error(`Invalid ${label}: file path must not be empty`);
  }
  return segments.join("/");
}

function unwrapRestArray<T>(payload: unknown): T[] {
  if (Array.isArray(payload)) {
    return payload as T[];
  }
  if (payload !== null && typeof payload === "object" && "value" in payload) {
    const inner = payload.value;
    if (Array.isArray(inner)) {
      return inner as T[];
    }
  }
  return [];
}

function unwrapRestObject(payload: unknown): Record<string, unknown> {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return {};
  }
  const rec = payload as Record<string, unknown>;
  if (
    !("disks" in rec) &&
    !("nics" in rec) &&
    !("guest_OS" in rec) &&
    "value" in rec &&
    rec.value !== null &&
    typeof rec.value === "object" &&
    !Array.isArray(rec.value)
  ) {
    return rec.value as Record<string, unknown>;
  }
  return rec;
}

function orderedEntries(collection: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(collection)) {
    return collection
      .map((item): Record<string, unknown> | null => {
        if (item === null || typeof item !== "object") return null;
        const rec = item as Record<string, unknown>;
        if ("value" in rec && rec.value !== null && typeof rec.value === "object" && !Array.isArray(rec.value)) {
          return rec.value as Record<string, unknown>;
        }
        return rec;
      })
      .filter((item): item is Record<string, unknown> => item !== null);
  }
  if (collection !== null && typeof collection === "object") {
    const mapObj = collection as Record<string, unknown>;
    const keys = Object.keys(mapObj).sort((a, b) => {
      const na = Number(a);
      const nb = Number(b);
      if (Number.isFinite(na) && Number.isFinite(nb)) return na - nb;
      return a.localeCompare(b);
    });
    const out: Array<Record<string, unknown>> = [];
    for (const k of keys) {
      const v = mapObj[k];
      if (v !== null && typeof v === "object" && !Array.isArray(v)) {
        out.push(v as Record<string, unknown>);
      }
    }
    return out;
  }
  return [];
}

interface RestDatastoreSummary {
  datastore?: unknown;
  name?: unknown;
  type?: unknown;
  free_space?: unknown;
  capacity?: unknown;
}

interface RestNetworkSummary {
  network?: unknown;
  name?: unknown;
  type?: unknown;
}

interface RestDatacenterSummary {
  datacenter?: unknown;
  name?: unknown;
}

function normalizeNetworkType(raw: unknown, externalId: string): RemoteNetworkInfo["network_type"] {
  const upper = typeof raw === "string" ? raw.trim().toUpperCase() : "";
  if (upper === "DISTRIBUTED_PORTGROUP") return "DISTRIBUTED_PORTGROUP";
  if (upper === "OPAQUE_NETWORK") return "OPAQUE_NETWORK";
  if (upper === "STANDARD_PORTGROUP") return "STANDARD_PORTGROUP";
  if (externalId.startsWith("dvportgroup-")) return "DISTRIBUTED_PORTGROUP";
  return "STANDARD_PORTGROUP";
}

function extractRefText(rawXmlOrText: string | undefined): string | null {
  if (!rawXmlOrText) return null;
  const morInner = xmlTag(rawXmlOrText, "ManagedObjectReference");
  const candidate = xmlUnescape(morInner ?? rawXmlOrText).replace(/<[^>]+>/g, "").trim();
  return candidate.length > 0 ? candidate : null;
}

async function resolveDatacenterName(transport: VcenterTransport, host: HypervisorHost): Promise<string> {
  try {
    return await transport.withRest(host, async (call) => {
      const res = await call("GET", "/api/vcenter/datacenter");
      if (!res.ok) return "ha-datacenter";
      const parsed: unknown = await res.json();
      const items = unwrapRestArray<RestDatacenterSummary>(parsed);
      const first = items[0];
      const name = first && typeof first.name === "string" ? first.name.trim() : "";
      return name || "ha-datacenter";
    });
  } catch {
    return "ha-datacenter";
  }
}

function buildFolderTransferUrl(datastoreName: string, cleanPath: string, datacenterName: string): string {
  const encodedSegments = cleanPath
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  return `/folder/${encodedSegments}?dcPath=${encodeURIComponent(datacenterName)}&dsName=${encodeURIComponent(datastoreName)}`;
}

function inferContentType(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".iso")) return "application/x-iso9660-image";
  if (lower.endsWith(".ovf") || lower.endsWith(".xml")) return "application/xml";
  if (lower.endsWith(".ova")) return "application/x-tar";
  if (lower.endsWith(".json")) return "application/json";
  if (lower.endsWith(".vmx") || lower.endsWith(".log") || lower.endsWith(".txt") || lower.endsWith(".mf")) {
    return "text/plain; charset=utf-8";
  }
  return "application/octet-stream";
}

async function readResponseBounded(res: Response, maxBytes: number): Promise<Buffer> {
  const headerLen = res.headers.get("content-length");
  if (headerLen !== null && /^\d+$/.test(headerLen.trim())) {
    const declared = Number(headerLen.trim());
    if (declared > maxBytes) {
      throw new Error(`Datastore file size (${declared} bytes) exceeds ${maxBytes} bytes limit`);
    }
  }
  if (!res.body) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new Error(`Datastore file size (${ab.byteLength} bytes) exceeds ${maxBytes} bytes limit`);
    }
    return Buffer.from(ab);
  }
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new Error(`Datastore file size exceeds ${maxBytes} bytes limit`);
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

export async function listRemoteDatastores(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<RemoteDatastoreInfo[]> {
  if (!transport.canExecuteLiveHttp()) {
    return [];
  }

  const restItems = await transport.withRestOr<RestDatastoreSummary[]>(
    host,
    async (call) => unwrapRestArray(await transport.restJson<unknown>(call, "GET", "/api/vcenter/datastore")),
    async () =>
      (await transport.withSoap(host, (soap) => listHostResources(soap, "datastore"))).map(({ ref, name }) => ({
        datastore: ref,
        name,
      })),
  );

  if (restItems.length === 0) {
    return [];
  }

  const safeRefs: string[] = [];
  for (const item of restItems) {
    if (typeof item.datastore === "string" && item.datastore.trim()) {
      try {
        safeRefs.push(assertVcenterSafeId(item.datastore.trim(), "Datastore ref"));
      } catch (err) {
        void err;
      }
    }
  }

  const soapByRef = new Map<string, ParsedSoapObject>();
  if (safeRefs.length > 0) {
    try {
      const props = await transport.withSoap(host, (soap) =>
        soap.retrieveProps("Datastore", safeRefs, [
          "summary.accessible",
          "summary.url",
          "summary.type",
          "summary.capacity",
          "summary.freeSpace",
        ]),
      );
      for (const obj of props) {
        if (obj.ref) {
          soapByRef.set(obj.ref, obj);
        }
      }
    } catch (err) {
      soapByRef.clear();
      void err;
    }
  }

  const results: RemoteDatastoreInfo[] = [];
  for (const item of restItems) {
    const externalId = typeof item.datastore === "string" ? item.datastore.trim() : "";
    if (!externalId) continue;
    const name =
      typeof item.name === "string" && item.name.trim().length > 0 ? item.name.trim() : externalId;
    const soapObj = soapByRef.get(externalId);

    const restType = typeof item.type === "string" ? item.type.trim() : "";
    const soapType = soapObj?.text("summary.type")?.trim() ?? "";
    const dsType = (soapType || restType || "VMFS").toUpperCase();

    const restFree =
      typeof item.free_space === "number" && Number.isFinite(item.free_space) ? item.free_space : null;
    const soapFree = soapObj?.num("summary.freeSpace") ?? null;
    const freeBytes = restFree ?? soapFree ?? 0;

    const restCap =
      typeof item.capacity === "number" && Number.isFinite(item.capacity) ? item.capacity : null;
    const soapCap = soapObj?.num("summary.capacity") ?? null;
    const capacityBytes = restCap ?? soapCap ?? freeBytes;

    const freeGb = Math.max(0, Math.round(freeBytes / GIB_BYTES));
    const capacityGb = Math.max(freeGb, Math.max(0, Math.round(capacityBytes / GIB_BYTES)));

    const soapUrl = soapObj?.text("summary.url")?.trim() ?? "";
    const mountPath = soapUrl || `/vmfs/volumes/${name}`;
    const accessible = soapObj?.bool("summary.accessible") ?? true;

    results.push({
      external_id: externalId,
      name,
      ds_type: dsType,
      capacity_gb: capacityGb,
      free_gb: freeGb,
      mount_path: mountPath,
      accessible,
    });
  }

  return results;
}

export async function listRemoteNetworks(
  transport: VcenterTransport,
  host: HypervisorHost,
): Promise<RemoteNetworkInfo[]> {
  if (!transport.canExecuteLiveHttp()) {
    return [];
  }

  let standalone = false;
  const restItems = await transport.withRestOr<RestNetworkSummary[]>(
    host,
    async (call) => unwrapRestArray(await transport.restJson<unknown>(call, "GET", "/api/vcenter/network")),
    async () => {
      standalone = true;
      const networks = await transport.withSoap(host, (soap) => listHostResources(soap, "network"));
      return networks.map(({ ref, name }) => ({ network: ref, name, type: "STANDARD_PORTGROUP" }));
    },
  );

  if (restItems.length === 0) {
    return [];
  }

  const dvpgRefs: string[] = [];
  const stdRefs: string[] = [];

  for (const item of restItems) {
    const extId = typeof item.network === "string" ? item.network.trim() : "";
    if (!extId) continue;
    try {
      // ESXi builds its network refs from the port group name ("HaNetwork-VM Network"), spaces included.
      const safeRef = standalone ? extId : assertVcenterSafeId(extId, "Network ref");
      const netType = normalizeNetworkType(item.type, safeRef);
      if (netType === "DISTRIBUTED_PORTGROUP") {
        dvpgRefs.push(safeRef);
      } else if (netType === "STANDARD_PORTGROUP") {
        stdRefs.push(safeRef);
      }
    } catch (err) {
      void err;
    }
  }

  const dvpgSoap = new Map<string, ParsedSoapObject>();
  const dvsNames = new Map<string, string>();
  const stdSoap = new Map<string, ParsedSoapObject>();
  const stdPortgroupsByName = new Map<string, { switchName: string; vlanId: number }>();

  if (dvpgRefs.length > 0 || stdRefs.length > 0) {
    try {
      await transport.withSoap(host, async (soap) => {
        if (dvpgRefs.length > 0) {
          try {
            const dvObjs = await soap.retrieveProps("DistributedVirtualPortgroup", dvpgRefs, [
              "config.defaultPortConfig",
              "config.distributedVirtualSwitch",
            ]);
            const switchRefs = new Set<string>();
            for (const obj of dvObjs) {
              if (obj.ref) {
                dvpgSoap.set(obj.ref, obj);
              }
              const swRef = extractRefText(obj.props.get("config.distributedVirtualSwitch"));
              if (swRef) {
                try {
                  switchRefs.add(assertVcenterSafeId(swRef, "DVS ref"));
                } catch (err) {
                  void err;
                }
              }
            }
            if (switchRefs.size > 0) {
              try {
                const swObjs = await soap.retrieveProps(
                  "VmwareDistributedVirtualSwitch",
                  [...switchRefs],
                  ["name"],
                );
                for (const sw of swObjs) {
                  const swName = sw.text("name")?.trim();
                  if (sw.ref && swName) {
                    dvsNames.set(sw.ref, swName);
                  }
                }
              } catch (err) {
                void err;
              }
            }
          } catch (err) {
            void err;
          }
        }
        if (stdRefs.length > 0) {
          try {
            const netObjs = await soap.retrieveProps("Network", stdRefs, ["summary.accessible", "host"]);
            const hostRefs = new Set<string>();
            for (const obj of netObjs) {
              if (obj.ref) {
                stdSoap.set(obj.ref, obj);
              }
              const hRef = extractRefText(obj.props.get("host"));
              if (hRef) {
                try {
                  hostRefs.add(assertVcenterSafeId(hRef, "HostSystem ref"));
                } catch (err) {
                  void err;
                }
              }
            }
            if (hostRefs.size > 0) {
              try {
                const hostObjs = await soap.retrieveProps("HostSystem", [...hostRefs], ["config.network.portgroup"]);
                for (const hObj of hostObjs) {
                  const pgPropXml = hObj.props.get("config.network.portgroup") ?? "";
                  for (const pgBlock of xmlAllBlocks(pgPropXml, "HostPortGroup")) {
                    const specXml = xmlTag(pgBlock, "spec") ?? "";
                    if (!specXml) continue;
                    const pgName = xmlUnescape(xmlTag(specXml, "name") ?? "").trim();
                    const swName = xmlUnescape(xmlTag(specXml, "vswitchName") ?? "").trim();
                    const rawVlan = Number(xmlTag(specXml, "vlanId") ?? 0);
                    const parsedVlan = Number.isInteger(rawVlan) && rawVlan >= 0 && rawVlan <= 4095 ? rawVlan : 0;
                    if (pgName && !stdPortgroupsByName.has(pgName)) {
                      stdPortgroupsByName.set(pgName, { switchName: swName || "vSwitch0", vlanId: parsedVlan });
                    }
                  }
                }
              } catch (err) {
                void err;
              }
            }
          } catch (err) {
            void err;
          }
        }
      });
    } catch (err) {
      dvpgSoap.clear();
      stdSoap.clear();
      stdPortgroupsByName.clear();
      void err;
    }
  }

  const results: RemoteNetworkInfo[] = [];
  for (const item of restItems) {
    const externalId = typeof item.network === "string" ? item.network.trim() : "";
    if (!externalId) continue;
    const name =
      typeof item.name === "string" && item.name.trim().length > 0 ? item.name.trim() : externalId;
    const networkType = normalizeNetworkType(item.type, externalId);

    const stdObj = stdSoap.get(externalId);
    if (stdObj) {
      const hasHost = Boolean(extractRefText(stdObj.props.get("host")));
      if (stdObj.bool("summary.accessible") === false || (stdObj.props.has("host") && !hasHost)) {
        continue;
      }
    }
    let switchName =
      networkType === "DISTRIBUTED_PORTGROUP"
        ? "DSwitch"
        : networkType === "OPAQUE_NETWORK"
          ? "nsx-tz"
          : "vSwitch0";
    let vlanId = 0;

    const dvObj = dvpgSoap.get(externalId);
    if (dvObj) {
      const rawSwRef = extractRefText(dvObj.props.get("config.distributedVirtualSwitch"));
      if (rawSwRef) {
        switchName = dvsNames.get(rawSwRef) ?? rawSwRef;
      }
      const portCfgXml = dvObj.props.get("config.defaultPortConfig") ?? "";
      const vlanMatch = /<(?:[A-Za-z0-9_.-]+:)?vlanId(?:\s[^>]*?)?>\s*(\d+)\s*</.exec(portCfgXml);
      if (vlanMatch?.[1]) {
        const parsedVlan = Number(vlanMatch[1]);
        if (Number.isInteger(parsedVlan) && parsedVlan >= 0 && parsedVlan <= 4095) {
          vlanId = parsedVlan;
        }
      }
    }
    if (networkType === "STANDARD_PORTGROUP") {
      const hostPg = stdPortgroupsByName.get(name);
      if (hostPg) {
        switchName = hostPg.switchName;
        vlanId = hostPg.vlanId;
      }
    }

    results.push({
      external_id: externalId,
      name,
      network_type: networkType,
      switch_name: switchName,
      vlan_id: vlanId,
    });
  }

  return results;
}

/** Where each VM of a standalone ESXi keeps its files, and the first network it is attached to. */
async function standalonePlacementBindings(
  transport: VcenterTransport,
  host: HypervisorHost,
  vmIds: string[],
): Promise<VmPlacementBinding[]> {
  return transport.withSoap(host, async (soap) => {
    const datastores = await listHostResources(soap, "datastore");
    const networks = await listHostResources(soap, "network");
    const vms = await soap.retrieveProps("VirtualMachine", vmIds, ["config.files.vmPathName", "network"]);
    const byRef = new Map(vms.map((vm) => [vm.ref, vm]));
    return vmIds.map((vmId) => {
      const vm = byRef.get(vmId);
      const datastoreName = /^\[([^\]]+)\]/.exec(vm?.text("config.files.vmPathName")?.trim() ?? "")?.[1]?.trim() ?? null;
      const networkRef = extractRefText(vm?.props.get("network"));
      return {
        vm_external_id: vmId,
        datastore_external_id: datastores.find((store) => store.name === datastoreName)?.ref ?? null,
        datastore_name: datastoreName,
        network_external_id: networkRef,
        network_name: networks.find((network) => network.ref === networkRef)?.name ?? null,
      };
    });
  });
}

export async function listVmPlacementBindings(
  transport: VcenterTransport,
  host: HypervisorHost,
  vmExternalIds: string[],
): Promise<VmPlacementBinding[]> {
  if (!transport.canExecuteLiveHttp() || vmExternalIds.length === 0) {
    return [];
  }

  const safeVmIds: string[] = [];
  for (const id of vmExternalIds) {
    const trimmed = id.trim();
    if (!trimmed) continue;
    safeVmIds.push(assertVcenterSafeId(trimmed, "VM external id"));
  }
  if (safeVmIds.length === 0) {
    return [];
  }

  const restBindings = await transport.withRestOr<VmPlacementBinding[]>(host, async (call) => {
    const byVm = new Map<string, VmPlacementBinding>();

    for (let i = 0; i < safeVmIds.length; i += 6) {
      const batch = safeVmIds.slice(i, i + 6);
      const batchResults = await Promise.all(
        batch.map(async (vmId): Promise<VmPlacementBinding> => {
          const empty: VmPlacementBinding = {
            vm_external_id: vmId,
            datastore_external_id: null,
            datastore_name: null,
            network_external_id: null,
            network_name: null,
          };
          const res = await call("GET", `/api/vcenter/vm/${vmId}`).catch(() => null);
          if (!res || !res.ok) {
            return empty;
          }
          const rawJson: unknown = await res.json().catch(() => null);
          const info = unwrapRestObject(rawJson);

          let datastoreExternalId: string | null = null;
          let datastoreName: string | null = null;
          const disks = orderedEntries(info.disks);
          for (const disk of disks) {
            const backing =
              disk.backing !== null && typeof disk.backing === "object" && !Array.isArray(disk.backing)
                ? (disk.backing as Record<string, unknown>)
                : null;
            if (!backing) continue;
            if (typeof backing.datastore === "string" && backing.datastore.trim()) {
              datastoreExternalId = backing.datastore.trim();
            }
            if (typeof backing.vmdk_file === "string" && backing.vmdk_file.trim()) {
              const dsMatch = /^\[([^\]]+)\]/.exec(backing.vmdk_file.trim());
              if (dsMatch?.[1]?.trim()) {
                datastoreName = dsMatch[1].trim();
                break;
              }
            }
          }

          let networkExternalId: string | null = null;
          let networkName: string | null = null;
          const nics = orderedEntries(info.nics);
          for (const nic of nics) {
            const backing =
              nic.backing !== null && typeof nic.backing === "object" && !Array.isArray(nic.backing)
                ? (nic.backing as Record<string, unknown>)
                : null;
            if (!backing) continue;
            if (typeof backing.network === "string" && backing.network.trim()) {
              networkExternalId = backing.network.trim();
            }
            if (typeof backing.network_name === "string" && backing.network_name.trim()) {
              networkName = backing.network_name.trim();
            }
            if (networkExternalId !== null || networkName !== null) {
              break;
            }
          }

          return {
            vm_external_id: vmId,
            datastore_external_id: datastoreExternalId,
            datastore_name: datastoreName,
            network_external_id: networkExternalId,
            network_name: networkName,
          };
        }),
      );

      for (const b of batchResults) {
        byVm.set(b.vm_external_id, b);
      }
    }

    return safeVmIds.map(
      (vmId) =>
        byVm.get(vmId) ?? {
          vm_external_id: vmId,
          datastore_external_id: null,
          datastore_name: null,
          network_external_id: null,
          network_name: null,
        },
    );
  }, () => standalonePlacementBindings(transport, host, safeVmIds));

  try {
    const soapProps = await transport.withSoap(host, (soap) =>
      soap.retrieveProps("VirtualMachine", safeVmIds, [
        "config.template",
        "runtime.consolidationNeeded",
      ]),
    );
    const soapMap = new Map<string, ParsedSoapObject>();
    for (const obj of soapProps) {
      if (obj.ref) {
        soapMap.set(obj.ref, obj);
      }
    }
    for (const binding of restBindings) {
      const soapObj = soapMap.get(binding.vm_external_id);
      if (!soapObj) continue;
      const isTemplate = soapObj.bool("config.template");
      if (isTemplate !== null) {
        binding.is_template = isTemplate;
      }
      const consolidationNeeded = soapObj.bool("runtime.consolidationNeeded");
      if (consolidationNeeded !== null) {
        binding.consolidation_needed = consolidationNeeded;
      }
    }
  } catch (err) {
    void err;
  }

  return restBindings;
}

export async function browseDatastoreFolder(
  transport: VcenterTransport,
  host: HypervisorHost,
  datastoreName: string,
  folder = "",
): Promise<DatastoreBrowseResult> {
  const dsInput = validateDatastoreName(datastoreName);
  const cleanFolder = normalizeDatastoreSubpath(folder, { allowEmpty: true, label: "folder" });

  if (!transport.canExecuteLiveHttp()) {
    return {
      datastore: dsInput,
      folder: cleanFolder,
      entries: [],
    };
  }

  const resolvedDs = await transport.withRestOr(host, async (call) => {
    const raw = await transport.restJson<unknown>(call, "GET", "/api/vcenter/datastore");
    const stores = unwrapRestArray<RestDatastoreSummary>(raw);
    const match = stores.find(
      (s) =>
        (typeof s.name === "string" && s.name.trim() === dsInput) ||
        (typeof s.datastore === "string" && s.datastore.trim() === dsInput),
    );
    if (!match || typeof match.datastore !== "string" || !match.datastore.trim()) {
      throw new Error(`Datastore "${dsInput}" not found on vCenter host ${host.name}`);
    }
    return {
      ref: assertVcenterSafeId(match.datastore.trim(), "Datastore ref"),
      name: typeof match.name === "string" && match.name.trim() ? match.name.trim() : dsInput,
    };
  }, async () => {
    const stores = await transport.withSoap(host, (soap) => listHostResources(soap, "datastore"));
    const match = stores.find((store) => store.name === dsInput || store.ref === dsInput);
    if (!match) throw new Error(`Datastore "${dsInput}" not found on host ${host.name}`);
    return match;
  });

  return transport.withSoap(host, async (soap) => {
    const dsObjs = await soap.retrieveProps("Datastore", [resolvedDs.ref], ["browser"]);
    const rawBrowser = dsObjs[0]?.text("browser")?.trim() ?? "";
    if (!rawBrowser) {
      throw new Error(`Datastore "${resolvedDs.name}" did not expose a HostDatastoreBrowser reference`);
    }
    const browserRef = assertVcenterSafeId(rawBrowser, "HostDatastoreBrowser ref");
    const searchPath = `[${resolvedDs.name}] ${cleanFolder}`;

    // vim25 SearchSpec requires <details> before <matchPattern>/<query>.
    const taskXml = await soap.call(
      `<vim25:SearchDatastore_Task><vim25:_this type="HostDatastoreBrowser">${xmlEscape(browserRef)}</vim25:_this><vim25:datastorePath>${xmlEscape(searchPath)}</vim25:datastorePath><vim25:searchSpec><vim25:details><vim25:fileType>true</vim25:fileType><vim25:fileSize>true</vim25:fileSize><vim25:modification>true</vim25:modification><vim25:fileOwner>false</vim25:fileOwner></vim25:details></vim25:searchSpec></vim25:SearchDatastore_Task>`,
    );
    const rawTaskRef = xmlTag(taskXml, "returnval");
    const taskId = rawTaskRef !== null ? assertVcenterSafeId(xmlUnescape(rawTaskRef).trim(), "Task ref") : "";
    if (!taskId) {
      throw new Error(`vCenter SearchDatastore_Task did not return a task reference for [${resolvedDs.name}]`);
    }

    const { resultXml } = await soap.waitTask(taskId);
    const resultBlocks = xmlAllBlocks(resultXml, "HostDatastoreBrowserSearchResults");
    const blocksToScan = resultBlocks.length > 0 ? resultBlocks : [resultXml];

    const entries: DatastoreBrowseEntry[] = [];
    for (const block of blocksToScan) {
      const rawFolderPath = xmlTag(block, "folderPath");
      const blockFolder =
        rawFolderPath !== null
          ? xmlUnescape(rawFolderPath)
              .replace(/^\[[^\]]*\]\s*/, "")
              .replace(/^\/+|\/+$/g, "")
          : cleanFolder;
      const effectiveFolder = blockFolder || cleanFolder;

      for (const fileBlock of xmlAllBlocks(block, "file")) {
        const xsiType =
          xmlAttr(fileBlock, "file", "xsi:type") ??
          xmlAttr(fileBlock, "file", "type") ??
          "FileInfo";
        const cleanType = xsiType.includes(":") ? xsiType.split(":").pop() ?? xsiType : xsiType;
        const name = xmlUnescape(xmlTag(fileBlock, "path") ?? "")
          .trim()
          .replace(/\/+$/, "");
        if (!name || name === "." || name === "..") continue;

        const isFolder = cleanType === "FolderFileInfo";
        const rawSize = xmlTag(fileBlock, "fileSize")?.trim() ?? "";
        const sizeBytes =
          rawSize.length > 0 && /^\d+$/.test(rawSize)
            ? Number(rawSize)
            : null;
        const rawModified = xmlTag(fileBlock, "modification")?.trim() ?? "";
        const modified = rawModified.length > 0 ? xmlUnescape(rawModified) : null;
        const relativePath = effectiveFolder ? `${effectiveFolder}/${name}` : name;

        entries.push({
          name,
          path: `[${resolvedDs.name}] ${relativePath}`,
          folder: effectiveFolder,
          is_folder: isFolder,
          size_bytes: isFolder && sizeBytes === 0 ? null : sizeBytes,
          modified,
          file_type: cleanType,
        });
      }
    }

    entries.sort((a, b) => {
      if (a.is_folder !== b.is_folder) {
        return a.is_folder ? -1 : 1;
      }
      return a.name.localeCompare(b.name);
    });

    return {
      datastore: resolvedDs.name,
      folder: cleanFolder,
      entries,
    };
  });
}

export async function downloadDatastoreFile(
  transport: VcenterTransport,
  host: HypervisorHost,
  datastoreName: string,
  filePath: string,
  maxBytes = DEFAULT_MAX_DOWNLOAD_BYTES,
): Promise<DatastoreTransferResult> {
  const dsName = validateDatastoreName(datastoreName);
  const cleanPath = normalizeDatastoreSubpath(filePath, { allowEmpty: false, label: "filePath" });
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new Error("Invalid maxBytes limit");
  }
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Datastore file download requires live drivers (OPENSPHERE_ENABLE_LIVE_DRIVERS=1)");
  }

  const dcName = await resolveDatacenterName(transport, host);
  const folderUrl = buildFolderTransferUrl(dsName, cleanPath, dcName);

  return transport.withSoap(host, async (soap) => {
    const res = await soap.fetchWithCookie(folderUrl, { method: "GET" });
    if (!res.ok) {
      throw new Error(`vCenter datastore download [${dsName}] ${cleanPath} failed: ${await VcenterTransport.errorText(res)}`);
    }
    const bytes = await readResponseBounded(res, maxBytes);
    const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
    const contentType = res.headers.get("content-type")?.trim() || inferContentType(cleanPath);

    return {
      datastore: dsName,
      path: cleanPath,
      size_bytes: bytes.length,
      sha256,
      content_type: contentType,
      bytes,
    };
  });
}

export async function uploadDatastoreFile(
  transport: VcenterTransport,
  host: HypervisorHost,
  datastoreName: string,
  filePath: string,
  bytes: Buffer,
  contentType = "application/octet-stream",
): Promise<DatastoreUploadResult> {
  const dsName = validateDatastoreName(datastoreName);
  const cleanPath = normalizeDatastoreSubpath(filePath, { allowEmpty: false, label: "filePath" });
  const effectiveContentType = contentType.trim() || inferContentType(cleanPath);
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");

  const previewUrl = buildFolderTransferUrl(dsName, cleanPath, "ha-datacenter");
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "HTTPS PUT", args: [`${transport.baseUrl(host)}${previewUrl}`] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    const dry = transport.dryRun(
      "uploadDatastoreFile",
      commands,
      `Prepared datastore upload of ${bytes.length} bytes to [${dsName}] ${cleanPath}`,
    );
    return {
      datastore: dsName,
      path: cleanPath,
      size_bytes: bytes.length,
      sha256,
      content_type: effectiveContentType,
      dry_run: true,
      live_executed: false,
      detail: dry.detail,
    };
  }

  const dcName = await resolveDatacenterName(transport, host);
  const folderUrl = buildFolderTransferUrl(dsName, cleanPath, dcName);

  await transport.withSoap(host, async (soap) => {
    const res = await soap.fetchWithCookie(folderUrl, {
      method: "PUT",
      body: new Uint8Array(bytes),
      headers: {
        "Content-Type": effectiveContentType,
        "Content-Length": String(bytes.length),
      },
    });
    if (!res.ok) {
      throw new Error(`vCenter datastore upload [${dsName}] ${cleanPath} failed: ${await VcenterTransport.errorText(res)}`);
    }
    await res.arrayBuffer().catch(() => undefined);
  });

  const ok = transport.okResult(
    "uploadDatastoreFile",
    [{ cmd: "HTTPS PUT", args: [`${transport.baseUrl(host)}${folderUrl}`] }],
    `Uploaded ${bytes.length} bytes to [${dsName}] ${cleanPath}`,
  );

  return {
    datastore: dsName,
    path: cleanPath,
    size_bytes: bytes.length,
    sha256,
    content_type: effectiveContentType,
    dry_run: false,
    live_executed: true,
    detail: ok.detail,
  };
}

export async function deleteDatastoreFile(
  transport: VcenterTransport,
  host: HypervisorHost,
  datastoreName: string,
  filePath: string,
): Promise<DriverExecutionResult> {
  const dsName = validateDatastoreName(datastoreName);
  const cleanPath = normalizeDatastoreSubpath(filePath, { allowEmpty: false, label: "filePath" });
  const fullName = `[${dsName}] ${cleanPath}`;
  const commands: DriverExecutionResult["commands"] = [
    { cmd: "SOAP DeleteDatastoreFile_Task", args: [`${transport.baseUrl(host)}/sdk`, fullName] },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "deleteDatastoreFile",
      commands,
      `Prepared DeleteDatastoreFile_Task for ${fullName}`,
      { datastore: dsName, path: cleanPath, deleted: fullName },
    );
  }

  await transport.withSoap(host, async (soap) => {
    let dcRef = "datacenter-1";
    try {
      const view = await soap.createContainerView("Datacenter");
      try {
        if (view.refs[0]) {
          dcRef = assertVcenterSafeId(view.refs[0], "Datacenter ref");
        }
      } finally {
        await view.destroy();
      }
    } catch {
      dcRef = "datacenter-1";
    }

    const taskXml = await soap.call(
      `<vim25:DeleteDatastoreFile_Task><vim25:_this type="FileManager">${xmlEscape(soap.serviceContent.fileManager)}</vim25:_this><vim25:name>${xmlEscape(fullName)}</vim25:name><vim25:datacenter type="Datacenter">${xmlEscape(dcRef)}</vim25:datacenter></vim25:DeleteDatastoreFile_Task>`,
    );
    const rawTaskRef = xmlTag(taskXml, "returnval");
    const taskId = rawTaskRef !== null ? assertVcenterSafeId(xmlUnescape(rawTaskRef).trim(), "Task ref") : "";
    if (!taskId) {
      throw new Error(`vCenter DeleteDatastoreFile_Task did not return a task reference for ${fullName}`);
    }
    await soap.waitTask(taskId);
  });

  return transport.okResult(
    "deleteDatastoreFile",
    commands,
    `Deleted ${fullName} on ${host.name}`,
    { datastore: dsName, path: cleanPath, deleted: fullName },
  );
}
