import crypto from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { recordDriverOpMetric } from "../../observability/metrics.js";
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
  HypervisorHost,
  HypervisorVmSpec,
  NfcExportResult,
  NfcExportedDisk,
  NfcImportDiskInput,
  NfcImportSpec,
  VcenterSoapSession,
} from "./types.js";

export interface LeaseDeviceUrl {
  key: string;
  importKey: string;
  url: string;
  disk: boolean;
  targetId: string;
  fileSize: number;
}

interface OvfFileItemInfo {
  deviceId: string;
  path: string;
  size: number;
}

export interface OvfDiskDescriptorInfo {
  diskId: string;
  fileRef: string;
  href: string;
  capacityBytes: number;
}

const DEFAULT_LEASE_HEARTBEAT_MS = 15_000;
const DEFAULT_MAX_NFC_DISK_BYTES = 2 * 1024 * 1024 * 1024;

function extractTrustedHostname(raw: string | undefined | null): string | null {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return null;
  try {
    const parsed = trimmed.includes("://") ? new URL(trimmed) : new URL(`https://${trimmed}`);
    return parsed.hostname ? parsed.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

export function validateTrustedNfcUrl(
  resolvedUrl: string,
  baseUrl: string,
  trustedHosts: ReadonlySet<string>,
): string {
  let parsed: URL;
  let baseParsed: URL;
  try {
    parsed = new URL(resolvedUrl);
    baseParsed = new URL(baseUrl);
  } catch {
    throw new Error(`Untrusted HttpNfcLease deviceUrl: malformed URL "${resolvedUrl}"`);
  }

  if (parsed.username || parsed.password) {
    throw new Error(`Untrusted HttpNfcLease deviceUrl: embedded credentials rejected in "${resolvedUrl}"`);
  }

  if (parsed.protocol !== baseParsed.protocol) {
    throw new Error(
      `Untrusted HttpNfcLease deviceUrl protocol "${parsed.protocol}" (expected "${baseParsed.protocol}") in "${resolvedUrl}"`,
    );
  }

  let decodedPathname = parsed.pathname;
  try {
    decodedPathname = decodeURIComponent(parsed.pathname);
  } catch {
    throw new Error(`Untrusted HttpNfcLease deviceUrl: invalid percent-encoding in "${resolvedUrl}"`);
  }

  if (!parsed.pathname.includes("/nfc/") || decodedPathname.includes("..")) {
    throw new Error(`Untrusted HttpNfcLease deviceUrl path "${parsed.pathname}" (must contain "/nfc/")`);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!trustedHosts.has(hostname)) {
    throw new Error(
      `Untrusted HttpNfcLease deviceUrl host "${parsed.hostname}" is not a trusted vCenter or ESXi host`,
    );
  }

  return parsed.toString();
}

async function populateSoapHostSystemNames(soap: VcenterSoapSession, trusted: Set<string>): Promise<void> {
  const view = await soap.createContainerView("HostSystem");
  try {
    if (view.refs.length > 0) {
      const objs = await soap.retrieveProps("HostSystem", view.refs, ["name"]);
      for (const obj of objs) {
        const hn = extractTrustedHostname(obj.text("name"));
        if (hn) trusted.add(hn);
      }
    }
  } finally {
    await view.destroy();
  }
}

export async function buildTrustedNfcHosts(
  transport: VcenterTransport,
  host: HypervisorHost,
  soap: VcenterSoapSession,
  diskUrls: LeaseDeviceUrl[],
  preloadedEsxiNames?: string[],
): Promise<Set<string>> {
  const trusted = new Set<string>();
  trusted.add(new URL(soap.baseUrl).hostname.toLowerCase());
  const hostAddrName = extractTrustedHostname(host.address);
  if (hostAddrName) trusted.add(hostAddrName);

  if (preloadedEsxiNames) {
    for (const name of preloadedEsxiNames) {
      const hn = extractTrustedHostname(name);
      if (hn) trusted.add(hn);
    }
  } else {
    const restHosts = await transport
      .withRest(host, (call) =>
        transport.restJson<Array<{ host?: string; name?: string }>>(call, "GET", "/api/vcenter/host"),
      )
      .catch((): Array<{ host?: string; name?: string }> => []);
    for (const entry of restHosts) {
      const hn = extractTrustedHostname(entry.name);
      if (hn) trusted.add(hn);
    }
  }

  const hasUnresolvedHost = diskUrls.some((u) => {
    const hn = extractTrustedHostname(soap.resolveNfcUrl(u.url));
    return hn !== null && !trusted.has(hn);
  });
  if (hasUnresolvedHost) {
    await populateSoapHostSystemNames(soap, trusted).catch(() => undefined);
  }

  return trusted;
}

async function withLeaseHeartbeat<T>(
  soap: VcenterSoapSession,
  leaseRef: string,
  currentPct: number,
  fn: () => Promise<T>,
): Promise<T> {
  const configuredMs = Number(process.env.OPENSPHERE_NFC_HEARTBEAT_MS || DEFAULT_LEASE_HEARTBEAT_MS);
  const intervalMs =
    Number.isFinite(configuredMs) && configuredMs >= 50 ? configuredMs : DEFAULT_LEASE_HEARTBEAT_MS;
  const timer = setInterval(() => {
    void sendLeaseProgress(soap, leaseRef, currentPct).catch(() => undefined);
  }, intervalMs);
  timer.unref?.();
  try {
    return await fn();
  } finally {
    clearInterval(timer);
  }
}

async function readBoundedNfcStream(
  res: Response,
  maxDiskBytes: number,
  resolvedUrl: string,
): Promise<Buffer> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader !== null && contentLengthHeader.trim() !== "") {
    const declaredBytes = Number(contentLengthHeader);
    if (Number.isFinite(declaredBytes) && declaredBytes > maxDiskBytes) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(
        `HttpNfcLease VMDK stream exceeds maximum allowed size of ${maxDiskBytes} bytes (Content-Length: ${declaredBytes} for ${resolvedUrl})`,
      );
    }
  }

  if (res.body === null) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxDiskBytes) {
      throw new Error(
        `HttpNfcLease VMDK stream exceeds maximum allowed size of ${maxDiskBytes} bytes (${ab.byteLength} bytes for ${resolvedUrl})`,
      );
    }
    return Buffer.from(ab);
  }

  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  try {
    for (;;) {
      const step = await reader.read();
      if (step.done) break;
      const chunk = Buffer.from(step.value.buffer, step.value.byteOffset, step.value.byteLength);
      totalBytes += chunk.length;
      if (totalBytes > maxDiskBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(
          `HttpNfcLease VMDK stream exceeds maximum allowed size of ${maxDiskBytes} bytes (aborted at ${totalBytes} bytes for ${resolvedUrl})`,
        );
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, totalBytes);
}

export function sanitizeArchiveEntryFilename(raw: string, fallback: string): string {
  const base = raw.split(/[\\/]/).pop()?.split("?")[0]?.trim() ?? "";
  const cleaned = base.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^_+|_+$/g, "");
  if (!cleaned) return fallback;
  const withExt = cleaned.toLowerCase().endsWith(".vmdk") ? cleaned : `${cleaned}.vmdk`;
  return withExt.length <= 80 ? withExt : `${withExt.slice(0, 75)}.vmdk`;
}

function parseLeaseDeviceUrls(infoXml: string): LeaseDeviceUrl[] {
  const blocks = xmlAllBlocks(infoXml, "deviceUrl");
  const urls: LeaseDeviceUrl[] = [];
  for (const block of blocks) {
    const rawUrl = xmlTag(block, "url");
    const url = rawUrl !== null ? xmlUnescape(rawUrl).trim() : "";
    if (!url) continue;
    const key = xmlUnescape(xmlTag(block, "key") ?? "").trim();
    const importKey = xmlUnescape(xmlTag(block, "importKey") ?? "").trim();
    const targetId = xmlUnescape(xmlTag(block, "targetId") ?? "").trim();
    const rawDisk = xmlUnescape(xmlTag(block, "disk") ?? "").trim().toLowerCase();
    const urlPath = url.split("?")[0]?.toLowerCase() ?? "";
    const disk = rawDisk === "true" || rawDisk === "1" || urlPath.endsWith(".vmdk");
    const rawFileSize = Number(xmlUnescape(xmlTag(block, "fileSize") ?? "").trim());
    const fileSize = Number.isFinite(rawFileSize) && rawFileSize > 0 ? rawFileSize : 0;
    urls.push({ key, importKey, url, disk, targetId, fileSize });
  }
  return urls;
}

export function parseKdmvCapacityBytes(vmdk: Buffer): number | null {
  if (vmdk.length >= 20 && vmdk.readUInt32LE(0) === 0x564d444b) {
    const sectors = Number(vmdk.readBigUInt64LE(12));
    if (Number.isFinite(sectors) && sectors > 0) {
      return sectors * 512;
    }
  }
  return null;
}

export function buildStreamOptimizedVmdkFromCapacity(
  capacityBytes: number,
  diskFilename: string,
  guestOs = "otherLinux64Guest",
): Buffer {
  const safeBytes = Math.max(512 * 2048, Math.ceil(capacityBytes / 512) * 512);
  const capacitySectors = Math.max(2048, Math.floor(safeBytes / 512));
  const cid = crypto.createHash("sha256").update(`${diskFilename}:${capacitySectors}:${guestOs}`).digest("hex").slice(0, 8);

  const headerSector = Buffer.alloc(512, 0);
  headerSector.writeUInt32LE(0x564d444b, 0);
  headerSector.writeUInt32LE(3, 4);
  headerSector.writeUInt32LE(0x00030001, 8);
  headerSector.writeBigUInt64LE(BigInt(capacitySectors), 12);
  headerSector.writeBigUInt64LE(128n, 20);
  headerSector.writeBigUInt64LE(1n, 28);
  headerSector.writeBigUInt64LE(2n, 36);
  headerSector.writeUInt32LE(512, 44);
  headerSector.writeBigUInt64LE(0n, 48);
  headerSector.writeBigUInt64LE(0n, 56);
  headerSector.writeBigUInt64LE(4n, 64);
  headerSector.writeUInt8(0, 72);
  headerSector.write("\n \r\n", 73, 4, "ascii");
  headerSector.writeUInt16LE(1, 77);

  const safeDiskName = diskFilename.replace(/"/g, "");
  const safeOs = guestOs.replace(/"/g, "'");
  const descriptorText = [
    "# Disk DescriptorFile",
    "version=1",
    `CID=${cid}`,
    "parentCID=ffffffff",
    'createType="streamOptimized"',
    "",
    "# Extent description",
    `RDONLY ${capacitySectors} SPARSE "${safeDiskName}"`,
    "",
    "# The Disk Data Base",
    'ddb.virtualHWVersion = "21"',
    'ddb.adapterType = "lsilogic"',
    'ddb.geometry.cylinders = "16383"',
    'ddb.geometry.heads = "16"',
    'ddb.geometry.sectors = "63"',
    `ddb.guestOs = "${safeOs}"`,
    "",
  ].join("\n");
  const descriptorBuf = Buffer.alloc(1024, 0);
  Buffer.from(descriptorText, "utf8").copy(descriptorBuf, 0, 0, Math.min(1024, Buffer.byteLength(descriptorText, "utf8")));

  const eosMarker = Buffer.alloc(512, 0);
  eosMarker.writeBigUInt64LE(0n, 0);
  eosMarker.writeUInt32LE(0, 8);
  eosMarker.writeUInt32LE(0, 12);

  return Buffer.concat([headerSector, descriptorBuf, eosMarker]);
}

export function buildFallbackOvf2Xml(vm: HypervisorVmSpec, disks: NfcExportedDisk[]): string {
  const safeName = xmlEscape(vm.name);
  const safeOs = xmlEscape(vm.guest_os || "Linux (64-bit)");
  const safeNet = xmlEscape(vm.network_name || "VM Network");
  const vcpus = Math.max(1, Math.round(vm.vcpus || 1));
  const memoryMb = Math.max(128, Math.round(vm.memory_mb || 1024));

  const refsXml = disks
    .map(
      (d) =>
        `    <File ovf:href="${xmlEscape(d.filename)}" ovf:id="${xmlEscape(d.file_id)}" ovf:size="${d.vmdk_bytes.length}"/>`,
    )
    .join("\n");

  const diskSectionXml = disks
    .map((d, idx) => {
      const diskId = `vmdisk${idx + 1}`;
      return `    <Disk ovf:capacity="${d.capacity_bytes}" ovf:capacityAllocationUnits="byte" ovf:diskId="${diskId}" ovf:fileRef="${xmlEscape(d.file_id)}" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>`;
    })
    .join("\n");

  const diskItemsXml = disks
    .map((_, idx) => {
      const diskId = `vmdisk${idx + 1}`;
      const instanceId = 3 + idx;
      return [
        "      <Item>",
        `        <rasd:ElementName>Hard disk ${idx + 1}</rasd:ElementName>`,
        `        <rasd:HostResource>ovf:/disk/${diskId}</rasd:HostResource>`,
        `        <rasd:InstanceID>${instanceId}</rasd:InstanceID>`,
        "        <rasd:ResourceType>17</rasd:ResourceType>",
        "      </Item>",
      ].join("\n");
    })
    .join("\n");

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/2"',
    '          xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/2"',
    '          xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"',
    '          xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"',
    '          ovf:version="2.0">',
    "  <References>",
    refsXml,
    "  </References>",
    "  <DiskSection>",
    "    <Info>Virtual disk information</Info>",
    diskSectionXml,
    "  </DiskSection>",
    "  <NetworkSection>",
    "    <Info>Logical networks used in the package</Info>",
    `    <Network ovf:name="${safeNet}">`,
    `      <Description>Logical network ${safeNet}</Description>`,
    "    </Network>",
    "  </NetworkSection>",
    `  <VirtualSystem ovf:id="${safeName}">`,
    "    <Info>Exported via vSphere HttpNfcLease</Info>",
    `    <Name>${safeName}</Name>`,
    '    <OperatingSystemSection ovf:id="100">',
    `      <Info>${safeOs}</Info>`,
    `      <Description>${safeOs}</Description>`,
    "    </OperatingSystemSection>",
    "    <VirtualHardwareSection>",
    "      <Info>Virtual hardware requirements</Info>",
    "      <System>",
    "        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>",
    "        <vssd:InstanceID>0</vssd:InstanceID>",
    `        <vssd:VirtualSystemIdentifier>${safeName}</vssd:VirtualSystemIdentifier>`,
    "        <vssd:VirtualSystemType>vmx-21</vssd:VirtualSystemType>",
    "      </System>",
    "      <Item>",
    `        <rasd:ElementName>${vcpus} virtual CPU(s)</rasd:ElementName>`,
    "        <rasd:InstanceID>1</rasd:InstanceID>",
    "        <rasd:ResourceType>3</rasd:ResourceType>",
    `        <rasd:VirtualQuantity>${vcpus}</rasd:VirtualQuantity>`,
    "      </Item>",
    "      <Item>",
    "        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>",
    `        <rasd:ElementName>${memoryMb}MB of memory</rasd:ElementName>`,
    "        <rasd:InstanceID>2</rasd:InstanceID>",
    "        <rasd:ResourceType>4</rasd:ResourceType>",
    `        <rasd:VirtualQuantity>${memoryMb}</rasd:VirtualQuantity>`,
    "      </Item>",
    diskItemsXml,
    "    </VirtualHardwareSection>",
    "  </VirtualSystem>",
    "</Envelope>",
    "",
  ].join("\n");
}

function parseAllocationMultiplier(units: string | null): number {
  if (!units) return 1;
  const trimmed = units.trim();
  if (!trimmed || trimmed.toLowerCase() === "byte" || trimmed.toLowerCase() === "bytes") return 1;
  const pow2 = /^byte\s*\*\s*2\s*\^\s*(\d+)$/i.exec(trimmed);
  if (pow2?.[1]) {
    const exp = Number(pow2[1]);
    if (Number.isFinite(exp) && exp >= 0 && exp <= 50) return Math.pow(2, exp);
  }
  const pow10 = /^byte\s*\*\s*10\s*\^\s*(\d+)$/i.exec(trimmed);
  if (pow10?.[1]) {
    const exp = Number(pow10[1]);
    if (Number.isFinite(exp) && exp >= 0 && exp <= 15) return Math.pow(10, exp);
  }
  const upper = trimmed.toUpperCase();
  if (upper === "KB" || upper === "KIB" || upper === "KILOBYTES") return 1024;
  if (upper === "MB" || upper === "MIB" || upper === "MEGABYTES") return 1_048_576;
  if (upper === "GB" || upper === "GIB" || upper === "GIGABYTES") return 1_073_741_824;
  if (upper === "TB" || upper === "TIB" || upper === "TERABYTES") return 1_099_511_627_776;
  return 1_073_741_824;
}

export function parseOvfDiskDescriptors(ovfXml: string): OvfDiskDescriptorInfo[] {
  const fileHrefById = new Map<string, string>();
  for (const fileBlock of xmlAllBlocks(ovfXml, "File")) {
    const fileId = (xmlAttr(fileBlock, "File", "id") ?? "").trim();
    const href = (xmlAttr(fileBlock, "File", "href") ?? "").trim();
    if (fileId) fileHrefById.set(fileId, href);
  }

  const disks: OvfDiskDescriptorInfo[] = [];
  for (const diskBlock of xmlAllBlocks(ovfXml, "Disk")) {
    const diskId = (xmlAttr(diskBlock, "Disk", "diskId") ?? "").trim() || `vmdisk${disks.length + 1}`;
    const fileRef = (xmlAttr(diskBlock, "Disk", "fileRef") ?? "").trim();
    const rawCap = Number(xmlAttr(diskBlock, "Disk", "capacity") ?? "1");
    const units = xmlAttr(diskBlock, "Disk", "capacityAllocationUnits");
    const mult = units === null && rawCap > 0 && rawCap <= 65536 ? 1_073_741_824 : parseAllocationMultiplier(units);
    const capacityBytes =
      Number.isFinite(rawCap) && rawCap > 0 ? Math.max(1_048_576, Math.round(rawCap * mult)) : 1_073_741_824;
    disks.push({
      diskId,
      fileRef,
      href: fileRef ? (fileHrefById.get(fileRef) ?? "") : "",
      capacityBytes,
    });
  }
  return disks;
}

function parseOvfNetworkNames(ovfXml: string): string[] {
  const seen = new Set<string>();
  for (const netBlock of xmlAllBlocks(ovfXml, "Network")) {
    const name = xmlAttr(netBlock, "Network", "name")?.trim();
    if (name) seen.add(name);
  }
  return [...seen];
}

export async function waitForHttpNfcLeaseReady(
  soap: VcenterSoapSession,
  leaseRef: string,
  timeoutMs = 120_000,
): Promise<{ infoXml: string; entityRef: string | null; deviceUrls: LeaseDeviceUrl[] }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() <= deadline) {
    const objs = await soap.retrieveProps("HttpNfcLease", [leaseRef], ["state", "info", "error"]);
    const obj = objs[0];
    const infoXml = obj?.props.get("info") ?? "";
    const state = (obj?.text("state") ?? xmlTag(infoXml, "state") ?? "").trim();

    if (state === "error") {
      const errBlock = obj?.props.get("error") ?? "";
      const localized = xmlTag(errBlock, "localizedMessage");
      const message =
        localized !== null && localized.trim().length > 0
          ? xmlUnescape(localized).trim()
          : `vCenter HttpNfcLease ${leaseRef} entered error state`;
      throw new Error(message);
    }

    if (state === "ready") {
      const rawEntity = xmlTag(infoXml, "entity") ?? obj?.text("info.entity") ?? null;
      const entityRef = rawEntity !== null && rawEntity.trim().length > 0 ? xmlUnescape(rawEntity).trim() : null;
      const deviceUrls = parseLeaseDeviceUrls(infoXml);
      return { infoXml, entityRef, deviceUrls };
    }

    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    await delay(Math.min(20, remaining));
  }

  throw new Error(`Timed out waiting for vCenter HttpNfcLease ${leaseRef} to become ready`);
}

export async function sendLeaseProgress(soap: VcenterSoapSession, leaseRef: string, percent: number): Promise<void> {
  const clamped = Math.max(0, Math.min(99, Math.round(percent)));
  await soap.call(
    `<vim25:HttpNfcLeaseProgress><vim25:_this type="HttpNfcLease">${xmlEscape(leaseRef)}</vim25:_this><vim25:percent>${clamped}</vim25:percent></vim25:HttpNfcLeaseProgress>`,
  );
}

export async function abortLeaseQuietly(soap: VcenterSoapSession, leaseRef: string): Promise<void> {
  await soap
    .call(`<vim25:HttpNfcLeaseAbort><vim25:_this type="HttpNfcLease">${xmlEscape(leaseRef)}</vim25:_this></vim25:HttpNfcLeaseAbort>`)
    .then(
      () => undefined,
      (abortErr: unknown) => {
        void abortErr;
      },
    );
}

export async function exportVmViaHttpNfc(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
): Promise<NfcExportResult> {
  if (!transport.canExecuteLiveHttp()) {
    recordDriverOpMetric("esxi-bridge", "exportVmViaHttpNfc", "dry_run");
    throw new Error(
      "Live hypervisor HTTP is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to export VMs via vCenter HttpNfcLease.",
    );
  }

  const vmRef = transport.vmRef(vm);
  const safeBaseName = vm.name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 48) || vmRef;

  try {
    const result = await transport.withSoap(host, async (soap) => {
      const exportXml = await soap.call(
        `<vim25:ExportVm><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this></vim25:ExportVm>`,
      );
      const rawLease = xmlTag(exportXml, "returnval");
      const leaseRef =
        rawLease !== null && rawLease.trim().length > 0
          ? assertVcenterSafeId(xmlUnescape(rawLease).trim(), "HttpNfcLease ref")
          : "";
      if (!leaseRef) {
        throw new Error(`vCenter ExportVm for ${vmRef} returned no HttpNfcLease reference`);
      }

      try {
        const ready = await waitForHttpNfcLeaseReady(soap, leaseRef);
        const diskUrls = ready.deviceUrls.filter((u) => u.disk);
        if (diskUrls.length === 0) {
          throw new Error(`vCenter HttpNfcLease ${leaseRef} returned no exportable VMDK device URLs`);
        }

        const rawMaxDisk = Number(process.env.OPENSPHERE_MAX_NFC_DISK_BYTES || DEFAULT_MAX_NFC_DISK_BYTES);
        const maxDiskBytes =
          Number.isFinite(rawMaxDisk) && rawMaxDisk > 0 ? rawMaxDisk : DEFAULT_MAX_NFC_DISK_BYTES;
        const trustedHosts = await buildTrustedNfcHosts(transport, host, soap, diskUrls);
        for (const entry of diskUrls) {
          validateTrustedNfcUrl(soap.resolveNfcUrl(entry.url), soap.baseUrl, trustedHosts);
        }

        let currentPct = 5;
        await sendLeaseProgress(soap, leaseRef, currentPct);

        const exportedDisks: Array<NfcExportedDisk & { deviceKey: string }> = [];
        const usedNames = new Set<string>();

        for (let i = 0; i < diskUrls.length; i += 1) {
          const entry = diskUrls[i]!;
          const resolvedUrl = validateTrustedNfcUrl(soap.resolveNfcUrl(entry.url), soap.baseUrl, trustedHosts);
          const fallbackFilename = `${safeBaseName}-disk${i + 1}.vmdk`;
          let filename = sanitizeArchiveEntryFilename(entry.url, fallbackFilename);
          if (usedNames.has(filename)) {
            filename = `${safeBaseName}-disk${i + 1}.vmdk`;
          }
          usedNames.add(filename);

          const vmdkBytes = await withLeaseHeartbeat(soap, leaseRef, currentPct, async () => {
            const res = await soap.fetchWithCookie(resolvedUrl, { method: "GET", redirect: "error", timeoutMs: 300_000 });
            if (!res.ok) {
              throw new Error(
                `HttpNfcLease VMDK download failed (${resolvedUrl}): ${await VcenterTransport.errorText(res)}`,
              );
            }
            return readBoundedNfcStream(res, maxDiskBytes, resolvedUrl);
          });
          const capacityBytes =
            entry.fileSize > 0
              ? entry.fileSize
              : (parseKdmvCapacityBytes(vmdkBytes) ?? Math.max(1, vm.disk_gb || 1) * 1_073_741_824);
          const fileId = entry.targetId || `file${i + 1}`;
          const deviceKey = entry.key || entry.importKey || `/disk-${i}`;

          exportedDisks.push({
            file_id: fileId,
            filename,
            vmdk_bytes: vmdkBytes,
            capacity_bytes: capacityBytes,
            deviceKey,
          });

          currentPct = Math.min(95, Math.max(10, Math.round(((i + 1) / diskUrls.length) * 90)));
          await sendLeaseProgress(soap, leaseRef, currentPct);
        }

        const ovfFilesXml = exportedDisks
          .map(
            (d) =>
              `<vim25:ovfFiles><vim25:deviceId>${xmlEscape(d.deviceKey)}</vim25:deviceId><vim25:path>${xmlEscape(d.filename)}</vim25:path><vim25:size>${d.vmdk_bytes.length}</vim25:size><vim25:capacity>${d.capacity_bytes}</vim25:capacity></vim25:ovfFiles>`,
          )
          .join("");

        let ovfXml = "";
        try {
          const descResp = await soap.call(
            `<vim25:CreateDescriptor><vim25:_this type="OvfManager">${xmlEscape(soap.serviceContent.ovfManager)}</vim25:_this><vim25:obj type="VirtualMachine">${xmlEscape(vmRef)}</vim25:obj><vim25:cdp>${ovfFilesXml}</vim25:cdp></vim25:CreateDescriptor>`,
          );
          const descResult = xmlTag(descResp, "returnval") ?? descResp;
          const rawDescriptor = xmlTag(descResult, "ovfDescriptor");
          if (rawDescriptor !== null && rawDescriptor.trim().length > 0) {
            ovfXml = xmlUnescape(rawDescriptor).trim();
          }
        } catch (descErr: unknown) {
          void descErr;
          ovfXml = "";
        }

        const disks: NfcExportedDisk[] = exportedDisks.map(({ deviceKey: _ignored, ...rest }) => rest);
        if (!ovfXml) {
          ovfXml = buildFallbackOvf2Xml(vm, disks);
        }

        await soap.call(
          `<vim25:HttpNfcLeaseComplete><vim25:_this type="HttpNfcLease">${xmlEscape(leaseRef)}</vim25:_this></vim25:HttpNfcLeaseComplete>`,
        );

        return {
          vm_external_id: vmRef,
          ovf_xml: ovfXml,
          disks,
        };
      } catch (err: unknown) {
        await abortLeaseQuietly(soap, leaseRef);
        throw err;
      }
    });

    recordDriverOpMetric("esxi-bridge", "exportVmViaHttpNfc", "success");
    return result;
  } catch (err: unknown) {
    recordDriverOpMetric("esxi-bridge", "exportVmViaHttpNfc", "error");
    throw err;
  }
}

function matchImportDiskBuffer(
  dev: LeaseDeviceUrl,
  index: number,
  fileItems: OvfFileItemInfo[],
  ovfDisks: OvfDiskDescriptorInfo[],
  providedDisks: NfcImportDiskInput[],
  allowEmptyDisks = false,
): Buffer {
  const norm = (name: string): string => (name.split(/[\\/]/).pop()?.split("?")[0] ?? name).trim().toLowerCase();

  if (providedDisks.length > 0) {
    if (dev.targetId) {
      const byTargetOvf = ovfDisks.find((d) => d.fileRef === dev.targetId || d.diskId === dev.targetId);
      if (byTargetOvf?.href) {
        const hit = providedDisks.find((p) => norm(p.filename) === norm(byTargetOvf.href));
        if (hit) return hit.bytes;
      }
      const directTarget = providedDisks.find((p) => norm(p.filename) === norm(dev.targetId));
      if (directTarget) return directTarget.bytes;
    }

    const matchingItem = fileItems.find(
      (fi) => (dev.importKey && fi.deviceId === dev.importKey) || (dev.key && fi.deviceId === dev.key),
    );
    if (matchingItem?.path) {
      const hit = providedDisks.find((p) => norm(p.filename) === norm(matchingItem.path));
      if (hit) return hit.bytes;
    }

    const urlBase = norm(dev.url);
    if (urlBase) {
      const hit = providedDisks.find((p) => norm(p.filename) === urlBase);
      if (hit) return hit.bytes;
    }

    const positional = providedDisks[index];
    if (positional) return positional.bytes;
    throw new Error(`Missing VMDK payload in OVA package for HttpNfcLease device "${dev.importKey || dev.key || index}"`);
  }

  const byTarget = dev.targetId
    ? ovfDisks.find((d) => d.fileRef === dev.targetId || d.diskId === dev.targetId)
    : undefined;
  const ovfDisk = byTarget ?? ovfDisks[index] ?? ovfDisks[0];
  if (ovfDisk && ovfDisk.fileRef.length > 0 && !allowEmptyDisks) {
    throw new Error(
      `OVF descriptor references external disk file "${ovfDisk.href || ovfDisk.fileRef}" which was not provided; upload a complete .ova archive or set allow_empty_disks=true`,
    );
  }
  const capacityBytes = ovfDisk?.capacityBytes ?? 10 * 1_073_741_824;
  const diskFilename = sanitizeArchiveEntryFilename(ovfDisk?.href || dev.url, `import-disk${index + 1}.vmdk`);
  return buildStreamOptimizedVmdkFromCapacity(capacityBytes, diskFilename);
}

export async function importVmViaHttpNfc(
  transport: VcenterTransport,
  host: HypervisorHost,
  spec: NfcImportSpec,
): Promise<{ vm_external_id: string; detail: string }> {
  if (!transport.canExecuteLiveHttp()) {
    recordDriverOpMetric("esxi-bridge", "importVmViaHttpNfc", "dry_run");
    throw new Error(
      "Live hypervisor HTTP is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to import OVF/OVA via vCenter HttpNfcLease.",
    );
  }

  const entityName = spec.name.trim();
  if (!entityName) {
    throw new Error("VM name is required for OVF/OVA import");
  }
  const ovfXml = spec.ovf_xml.trim();
  if (!ovfXml || (!ovfXml.includes("Envelope") && !ovfXml.includes("VirtualSystem"))) {
    throw new Error("Invalid OVF XML descriptor: missing <Envelope> or <VirtualSystem>");
  }

  const ovfNets = parseOvfNetworkNames(ovfXml);
  const ovfDisks = parseOvfDiskDescriptors(ovfXml);
  if (spec.disks.length === 0 && !spec.allow_empty_disks) {
    const missingDisk = ovfDisks.find((d) => d.fileRef.length > 0 && d.href.length > 0) ?? ovfDisks.find((d) => d.fileRef.length > 0);
    if (missingDisk) {
      recordDriverOpMetric("esxi-bridge", "importVmViaHttpNfc", "error");
      throw new Error(
        `OVF descriptor references external disk file "${missingDisk.href || missingDisk.fileRef}" which was not provided; upload a complete .ova archive or set allow_empty_disks=true`,
      );
    }
  }

  try {
    const placement = await transport.withRest(host, async (call) => {
      const folders = await transport.restJson<Array<{ folder: string; name: string }>>(
        call,
        "GET",
        "/api/vcenter/folder?type=VIRTUAL_MACHINE",
      );
      const pools = await transport.restJson<Array<{ resource_pool: string; name: string }>>(
        call,
        "GET",
        "/api/vcenter/resource-pool",
      );
      const datastores = await transport.restJson<Array<{ datastore: string; name: string; free_space?: number }>>(
        call,
        "GET",
        "/api/vcenter/datastore",
      );
      const networks = await transport
        .restJson<Array<{ network: string; name: string; type?: string }>>(call, "GET", "/api/vcenter/network")
        .catch((): Array<{ network: string; name: string; type?: string }> => []);
      const esxiHosts = await transport
        .restJson<Array<{ host?: string; name?: string }>>(call, "GET", "/api/vcenter/host")
        .catch((): Array<{ host?: string; name?: string }> => []);

      const folderObj = folders.find((f) => f.name === "vm") ?? folders[0];
      const poolObj = pools[0];

      let dsRef: string | undefined;
      if (spec.datastore_external_id) {
        const matchedDs = datastores.find(
          (d) => d.datastore === spec.datastore_external_id || d.name === spec.datastore_external_id,
        );
        dsRef = matchedDs ? matchedDs.datastore : assertVcenterSafeId(spec.datastore_external_id, "datastore ref");
      } else {
        const envDs = process.env.OPENSPHERE_VCENTER_DATASTORE;
        const matchedEnv = envDs ? datastores.find((d) => d.name === envDs || d.datastore === envDs) : undefined;
        const largest = [...datastores].sort((a, b) => (b.free_space ?? 0) - (a.free_space ?? 0))[0];
        dsRef = (matchedEnv ?? largest)?.datastore;
      }

      let netRef: string | undefined;
      if (spec.network_external_id) {
        const matchedNet = networks.find(
          (n) => n.network === spec.network_external_id || n.name === spec.network_external_id,
        );
        netRef = matchedNet ? matchedNet.network : assertVcenterSafeId(spec.network_external_id, "network ref");
      } else {
        netRef = (networks.find((n) => n.name === "VM Network") ?? networks[0])?.network;
      }

      if (!folderObj?.folder || !poolObj?.resource_pool || !dsRef) {
        throw new Error("vCenter placement incomplete for OVF import (missing VM folder, resource pool, or datastore)");
      }

      return {
        folderRef: assertVcenterSafeId(folderObj.folder, "VM folder ref"),
        poolRef: assertVcenterSafeId(poolObj.resource_pool, "resource pool ref"),
        dsRef: assertVcenterSafeId(dsRef, "datastore ref"),
        netRef: netRef ? assertVcenterSafeId(netRef, "network ref") : undefined,
        hostRef: spec.host_external_id ? assertVcenterSafeId(spec.host_external_id, "host ref") : undefined,
        esxiHostNames: esxiHosts
          .map((h) => (typeof h.name === "string" ? h.name.trim() : ""))
          .filter((name) => name.length > 0),
      };
    });

    const imported = await transport.withSoap(host, async (soap) => {
      const cispHostXml = placement.hostRef
        ? `<vim25:hostSystem type="HostSystem">${xmlEscape(placement.hostRef)}</vim25:hostSystem>`
        : "";
      const netMapXml =
        placement.netRef && ovfNets.length > 0
          ? ovfNets
              .map(
                (ovfNet) =>
                  `<vim25:networkMapping><vim25:name>${xmlEscape(ovfNet)}</vim25:name><vim25:network type="Network">${xmlEscape(placement.netRef!)}</vim25:network></vim25:networkMapping>`,
              )
              .join("")
          : "";

      const cisXml = await soap.call(
        `<vim25:CreateImportSpec><vim25:_this type="OvfManager">${xmlEscape(soap.serviceContent.ovfManager)}</vim25:_this><vim25:ovfDescriptor>${xmlEscape(ovfXml)}</vim25:ovfDescriptor><vim25:resourcePool type="ResourcePool">${xmlEscape(placement.poolRef)}</vim25:resourcePool><vim25:datastore type="Datastore">${xmlEscape(placement.dsRef)}</vim25:datastore><vim25:cisp><vim25:locale>US</vim25:locale><vim25:deploymentOption></vim25:deploymentOption><vim25:entityName>${xmlEscape(entityName)}</vim25:entityName>${cispHostXml}${netMapXml}<vim25:diskProvisioning>thin</vim25:diskProvisioning></vim25:cisp></vim25:CreateImportSpec>`,
      );

      const cisReturn = xmlTag(cisXml, "returnval") ?? cisXml;
      const errBlocks = xmlAllBlocks(cisReturn, "error");
      for (const errBlock of errBlocks) {
        const localized = xmlTag(errBlock, "localizedMessage");
        const faultText =
          localized !== null && localized.trim().length > 0
            ? xmlUnescape(localized).trim()
            : xmlUnescape(xmlTag(errBlock, "error") ?? "").trim();
        if (faultText) {
          throw new Error(`vCenter OvfManager.CreateImportSpec rejected OVF: ${faultText}`);
        }
      }

      const importSpecInner = xmlTag(cisReturn, "importSpec");
      if (importSpecInner === null || importSpecInner.trim().length === 0) {
        throw new Error("vCenter OvfManager.CreateImportSpec returned no <importSpec>");
      }
      const specXsiType = xmlAttr(cisReturn, "importSpec", "xsi:type");
      const specTypeAttr = specXsiType ? ` xsi:type="${xmlEscape(specXsiType)}"` : "";

      const fileItems: OvfFileItemInfo[] = xmlAllBlocks(cisReturn, "fileItem").map((block) => ({
        deviceId: xmlUnescape(xmlTag(block, "deviceId") ?? "").trim(),
        path: xmlUnescape(xmlTag(block, "path") ?? "").trim(),
        size: Number(xmlUnescape(xmlTag(block, "size") ?? "0").trim()) || 0,
      }));

      const hostTag = placement.hostRef
        ? `<vim25:host type="HostSystem">${xmlEscape(placement.hostRef)}</vim25:host>`
        : "";

      const importVAppXml = await soap.call(
        `<vim25:ImportVApp><vim25:_this type="ResourcePool">${xmlEscape(placement.poolRef)}</vim25:_this><vim25:spec xmlns="urn:vim25"${specTypeAttr}>${importSpecInner}</vim25:spec><vim25:folder type="Folder">${xmlEscape(placement.folderRef)}</vim25:folder>${hostTag}</vim25:ImportVApp>`,
      );
      const rawLease = xmlTag(importVAppXml, "returnval");
      const leaseRef =
        rawLease !== null && rawLease.trim().length > 0
          ? assertVcenterSafeId(xmlUnescape(rawLease).trim(), "HttpNfcLease ref")
          : "";
      if (!leaseRef) {
        throw new Error("vCenter ResourcePool.ImportVApp returned no HttpNfcLease reference");
      }

      try {
        const ready = await waitForHttpNfcLeaseReady(soap, leaseRef);
        if (!ready.entityRef) {
          throw new Error(`vCenter HttpNfcLease ${leaseRef} returned no imported VirtualMachine entity reference`);
        }
        const vmExternalId = assertVcenterSafeId(ready.entityRef, "imported VM ref");
        const diskUrls = ready.deviceUrls.filter((u) => u.disk);
        const trustedHosts = await buildTrustedNfcHosts(
          transport,
          host,
          soap,
          diskUrls,
          placement.esxiHostNames,
        );
        for (const dev of diskUrls) {
          validateTrustedNfcUrl(soap.resolveNfcUrl(dev.url), soap.baseUrl, trustedHosts);
        }

        let currentPct = 5;
        await sendLeaseProgress(soap, leaseRef, currentPct);

        let uploadedBytes = 0;
        for (let i = 0; i < diskUrls.length; i += 1) {
          const dev = diskUrls[i]!;
          const buf = matchImportDiskBuffer(
            dev,
            i,
            fileItems,
            ovfDisks,
            spec.disks,
            Boolean(spec.allow_empty_disks),
          );
          const resolvedUrl = validateTrustedNfcUrl(soap.resolveNfcUrl(dev.url), soap.baseUrl, trustedHosts);

          await withLeaseHeartbeat(soap, leaseRef, currentPct, async () => {
            const putRes = await soap.fetchWithCookie(resolvedUrl, {
              method: "PUT",
              redirect: "error",
              headers: {
                "Content-Type": "application/x-vnd.vmware-streamVmdk",
                "Content-Length": String(buf.length),
                Overwrite: "t",
              },
              body: new Uint8Array(buf),
              timeoutMs: 300_000,
            });
            if (!putRes.ok) {
              throw new Error(
                `HttpNfcLease VMDK upload failed (${resolvedUrl}): ${await VcenterTransport.errorText(putRes)}`,
              );
            }
          });

          uploadedBytes += buf.length;
          currentPct = Math.min(95, Math.max(10, Math.round(((i + 1) / diskUrls.length) * 90)));
          await sendLeaseProgress(soap, leaseRef, currentPct);
        }

        await soap.call(
          `<vim25:HttpNfcLeaseComplete><vim25:_this type="HttpNfcLease">${xmlEscape(leaseRef)}</vim25:_this></vim25:HttpNfcLeaseComplete>`,
        );

        return {
          vmExternalId,
          disksUploaded: diskUrls.length,
          uploadedBytes,
        };
      } catch (err: unknown) {
        await abortLeaseQuietly(soap, leaseRef);
        throw err;
      }
    });

    if (spec.power_on) {
      await transport.withRest(host, (call) =>
        transport.restJson<unknown>(
          call,
          "POST",
          `/api/vcenter/vm/${encodeURIComponent(imported.vmExternalId)}/power?action=start`,
        ),
      );
    }

    recordDriverOpMetric("esxi-bridge", "importVmViaHttpNfc", "success");
    return {
      vm_external_id: imported.vmExternalId,
      detail: `Imported "${entityName}" as ${imported.vmExternalId} on ${host.name} (${imported.disksUploaded} disk(s), ${imported.uploadedBytes} bytes${spec.power_on ? ", powered on" : ""})`,
    };
  } catch (err: unknown) {
    recordDriverOpMetric("esxi-bridge", "importVmViaHttpNfc", "error");
    throw err;
  }
}
