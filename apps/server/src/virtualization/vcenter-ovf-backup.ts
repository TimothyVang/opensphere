import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { exportVmViaHttpNfc, importVmViaHttpNfc } from "../drivers/vcenter/ovf-nfc.js";
import { exportVmDisksViaHttpNfcStream } from "../drivers/vcenter/nfc-stream.js";
import { xmlAllBlocks, xmlAttr, xmlTag, xmlUnescape } from "../drivers/vcenter/transport.js";
import type { NfcExportResult, NfcImportDiskInput } from "../drivers/vcenter/types.js";
import { recordOvaExportMetric } from "../observability/metrics.js";
import {
  buildUstarTarArchive,
  parseUstarTarArchive,
  type BackupPruneResult,
  type OvaExportResult,
} from "./engine.js";
import type { ParityHttpHelpers, ParityRestHandler, ParityServerContext } from "./parity-context.js";
import { writeOvaStreaming } from "./ova-stream.js";

export interface ParsedOvfMetadata {
  name: string;
  guest_os: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
}

export interface UnpackedOvaPackage {
  ovf_filename: string;
  ovf_xml: string;
  disks: NfcImportDiskInput[];
  manifest_sha256: string | null;
  meta: ParsedOvfMetadata;
}

export interface StreamedOvaDiskRef {
  filename: string;
  offset: number;
  size: number;
  sha256: string;
}

export interface StreamedUnpackedOvaPackage {
  ova_path: string;
  ovf_filename: string;
  ovf_xml: string;
  vmdkOffsets: StreamedOvaDiskRef[];
  manifest_sha256: string | null;
  meta: ParsedOvfMetadata;
}

export interface DeployOvfOvaInput {
  name?: string;
  host_id: string;
  datastore_id?: string;
  network_id?: string;
  power_on?: boolean;
  allow_empty_disks?: boolean;
  ovf_xml?: string;
  ova_base64?: string;
  ova_buffer?: Buffer;
}

interface BackupSnapshotState {
  host_id: string;
  datastore_id: string;
  network_id: string;
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  guest_os: string;
  external_id?: string | null;
  manifest_sha256?: string;
  size_bytes?: number;
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function assertSafeTarMemberName(name: string): string {
  const trimmed = name.trim();
  if (
    !trimmed ||
    trimmed.length > 100 ||
    trimmed.startsWith("/") ||
    trimmed.includes("\\") ||
    trimmed.split("/").some((seg) => seg === ".." || seg === ".")
  ) {
    throw new Error(`Invalid archive member filename in OVA: "${name}"`);
  }
  return trimmed;
}

function parseCapacityUnitsToBytes(units: string | null, rawVal: number): number {
  if (!units) {
    return rawVal > 0 && rawVal <= 65536 ? rawVal * 1_073_741_824 : rawVal;
  }
  const trimmed = units.trim();
  if (!trimmed || trimmed.toLowerCase() === "byte" || trimmed.toLowerCase() === "bytes") return rawVal;
  const pow2 = /^byte\s*\*\s*2\s*\^\s*(\d+)$/i.exec(trimmed);
  if (pow2?.[1]) {
    const exp = Number(pow2[1]);
    if (Number.isFinite(exp) && exp >= 0 && exp <= 50) return rawVal * Math.pow(2, exp);
  }
  const pow10 = /^byte\s*\*\s*10\s*\^\s*(\d+)$/i.exec(trimmed);
  if (pow10?.[1]) {
    const exp = Number(pow10[1]);
    if (Number.isFinite(exp) && exp >= 0 && exp <= 15) return rawVal * Math.pow(10, exp);
  }
  const upper = trimmed.toUpperCase();
  if (upper === "KB" || upper === "KIB") return rawVal * 1024;
  if (upper === "MB" || upper === "MIB") return rawVal * 1_048_576;
  if (upper === "GB" || upper === "GIB") return rawVal * 1_073_741_824;
  if (upper === "TB" || upper === "TIB") return rawVal * 1_099_511_627_776;
  return rawVal * 1_073_741_824;
}

export function parseOvfMetadata(ovfXml: string): ParsedOvfMetadata {
  const vsBlock = xmlAllBlocks(ovfXml, "VirtualSystem")[0] ?? ovfXml;
  const rawName = xmlTag(vsBlock, "Name") ?? xmlAttr(vsBlock, "VirtualSystem", "id") ?? "";
  const name = xmlUnescape(rawName).trim() || "imported-vm";

  const osBlock = xmlAllBlocks(vsBlock, "OperatingSystemSection")[0] ?? "";
  const rawOs = xmlTag(osBlock, "Description") ?? xmlTag(osBlock, "Info") ?? "";
  const guestOs = xmlUnescape(rawOs).trim() || "Linux (64-bit)";

  let vcpus = 2;
  let memoryMb = 4096;
  for (const item of xmlAllBlocks(vsBlock, "Item")) {
    const resType = xmlUnescape(xmlTag(item, "ResourceType") ?? "").trim();
    const qty = Number(xmlUnescape(xmlTag(item, "VirtualQuantity") ?? "").trim());
    if (!Number.isFinite(qty) || qty <= 0) continue;
    if (resType === "3") {
      vcpus = Math.max(1, Math.min(256, Math.round(qty)));
    } else if (resType === "4") {
      const units = xmlUnescape(xmlTag(item, "AllocationUnits") ?? "byte * 2^20").trim();
      const memBytes = parseCapacityUnitsToBytes(units, qty);
      memoryMb = Math.max(128, Math.round(memBytes / 1_048_576));
    }
  }

  let totalDiskBytes = 0;
  for (const diskBlock of xmlAllBlocks(ovfXml, "Disk")) {
    const rawCap = Number(xmlAttr(diskBlock, "Disk", "capacity") ?? "0");
    if (Number.isFinite(rawCap) && rawCap > 0) {
      const units = xmlAttr(diskBlock, "Disk", "capacityAllocationUnits");
      totalDiskBytes += parseCapacityUnitsToBytes(units, rawCap);
    }
  }
  const diskGb = totalDiskBytes > 0 ? Math.max(1, Math.ceil(totalDiskBytes / 1_073_741_824)) : 20;

  return { name, guest_os: guestOs, vcpus, memory_mb: memoryMb, disk_gb: diskGb };
}

export function packNfcExportToOva(vmName: string, vmId: string, exported: NfcExportResult): OvaExportResult {
  const baseName = vmName.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64) || vmId;
  const ovfName = `${baseName}.ovf`;
  const mfName = `${baseName}.mf`;

  const ovfBuf = Buffer.from(exported.ovf_xml, "utf8");
  const diskEntries = exported.disks.map((d, idx) => {
    const safeDiskName = assertSafeTarMemberName(d.filename || `${baseName}-disk${idx + 1}.vmdk`);
    return {
      name: safeDiskName,
      content: d.vmdk_bytes,
      sha256: sha256Hex(d.vmdk_bytes),
    };
  });

  const ovfSha256 = sha256Hex(ovfBuf);
  const mfLines = [
    `SHA256(${ovfName})= ${ovfSha256}`,
    ...diskEntries.map((d) => `SHA256(${d.name})= ${d.sha256}`),
  ];
  const mfBuf = Buffer.from(`${mfLines.join("\n")}\n`, "utf8");
  const manifestSha256 = sha256Hex(mfBuf);

  const tarSpecs = [
    { name: ovfName, content: ovfBuf },
    ...diskEntries.map((d) => ({ name: d.name, content: d.content })),
    { name: mfName, content: mfBuf },
  ];
  const archiveBuf = buildUstarTarArchive(tarSpecs);

  const verifiedEntries = parseUstarTarArchive(archiveBuf);
  if (verifiedEntries.length !== tarSpecs.length) {
    throw new Error("Internal OVA verification failed: member count mismatch");
  }
  for (let i = 0; i < tarSpecs.length; i += 1) {
    const expected = tarSpecs[i]!;
    const actual = verifiedEntries[i]!;
    if (!actual.checksumValid || sha256Hex(actual.content) !== sha256Hex(expected.content)) {
      throw new Error(`Internal OVA verification failed for member "${expected.name}"`);
    }
  }

  return {
    filename: `${baseName}.ova`,
    buffer: archiveBuf,
    manifestSha256,
    archiveSha256: sha256Hex(archiveBuf),
    sizeBytes: archiveBuf.length,
    files: tarSpecs.map((s) => s.name),
  };
}

export function unpackAndVerifyOvaBuffer(ovaBuffer: Buffer): UnpackedOvaPackage {
  if (ovaBuffer.length < 512) {
    throw new Error("Corrupt OVA archive: buffer is smaller than a 512-byte POSIX USTAR header");
  }

  const entries = parseUstarTarArchive(ovaBuffer);
  if (entries.length === 0) {
    throw new Error("Corrupt OVA archive: no USTAR entries found");
  }

  const byName = new Map<string, Buffer>();
  let ovfFilename = "";
  let ovfBuf: Buffer | null = null;
  let mfBuf: Buffer | null = null;
  const disks: NfcImportDiskInput[] = [];

  for (const entry of entries) {
    if (!entry.checksumValid) {
      throw new Error(`Corrupt OVA archive: USTAR header checksum mismatch on "${entry.name}"`);
    }
    const safeName = assertSafeTarMemberName(entry.name);
    if (entry.content.length !== entry.size) {
      throw new Error(`Corrupt OVA archive: truncated member "${safeName}"`);
    }
    byName.set(safeName, entry.content);

    const lower = safeName.toLowerCase();
    if (lower.endsWith(".ovf") && !ovfBuf) {
      ovfFilename = safeName;
      ovfBuf = entry.content;
    } else if (lower.endsWith(".mf") && !mfBuf) {
      mfBuf = entry.content;
    } else if (lower.endsWith(".vmdk")) {
      disks.push({ filename: safeName, bytes: entry.content });
    }
  }

  if (!ovfBuf) {
    throw new Error("Invalid OVA archive: missing .ovf XML descriptor");
  }

  let manifestSha256: string | null = null;
  if (mfBuf) {
    manifestSha256 = sha256Hex(mfBuf);
    const mfText = mfBuf.toString("utf8");
    const lines = mfText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (lines.length === 0) {
      throw new Error("Invalid OVA manifest (.mf): manifest file is empty");
    }

    const verifiedNames = new Set<string>();
    for (const line of lines) {
      const match = /^SHA(256|1)\(([^)]+)\)\s*=\s*([0-9a-fA-F]+)$/.exec(line);
      if (!match || !match[1] || !match[2] || !match[3]) {
        throw new Error(`Invalid OVA manifest (.mf) entry: "${line.slice(0, 120)}"`);
      }
      const algo = match[1];
      const memberName = match[2].trim();
      const expectedHex = match[3].toLowerCase();
      const memberBytes = byName.get(memberName);
      if (!memberBytes) {
        throw new Error(`OVA manifest verification failed: referenced file "${memberName}" is missing from archive`);
      }
      const actualHex =
        algo === "256" ? sha256Hex(memberBytes) : crypto.createHash("sha1").update(memberBytes).digest("hex");
      if (actualHex !== expectedHex) {
        throw new Error(`OVA manifest verification failed: SHA-${algo} mismatch for "${memberName}"`);
      }
      verifiedNames.add(memberName);
    }

    if (!verifiedNames.has(ovfFilename)) {
      throw new Error(`OVA manifest verification failed: descriptor "${ovfFilename}" is not covered by .mf`);
    }
    for (const d of disks) {
      if (!verifiedNames.has(d.filename)) {
        throw new Error(`OVA manifest verification failed: disk "${d.filename}" is not covered by .mf`);
      }
    }
  }

  const ovfXml = ovfBuf.toString("utf8");
  const meta = parseOvfMetadata(ovfXml);

  return {
    ovf_filename: ovfFilename,
    ovf_xml: ovfXml,
    disks,
    manifest_sha256: manifestSha256,
    meta,
  };
}

/**
 * Constant-memory streaming POSIX USTAR OVA verifier & unpacker (SPEC-07):
 * Reads 512-byte USTAR headers from the file descriptor and streams `.vmdk` members directly through
 * SHA-256 / SHA-1 in 64 KiB chunks without accumulating disk bytes in memory (zero 2 GiB Buffer ceiling).
 * Only `.ovf` and `.mf` text descriptors are buffered; callers stream VMDKs from disk via `vmdkOffsets`
 * using `fs.createReadStream(ovaPath, { start: offset, end: offset + size - 1 })`.
 */
function parseTarHeaderSize(sizeField: Buffer): number {
  if ((sizeField[0]! & 0x80) !== 0) {
    // GNU / POSIX base-256 encoding for >8 GiB members
    let val = 0n;
    for (let i = 1; i < sizeField.length; i++) {
      val = (val << 8n) | BigInt(sizeField[i]!);
    }
    return Number(val);
  }
  return parseInt(sizeField.toString("ascii").replace(/\0.*$/, "").trim() || "0", 8);
}

const MAX_TEXT_DESCRIPTOR_BYTES = 16 * 1024 * 1024;

export async function unpackAndVerifyOvaFileStreaming(filePath: string): Promise<StreamedUnpackedOvaPackage> {
  const fh = await fs.promises.open(filePath, "r");
  try {
    const stat = await fh.stat();
    if (stat.size < 512) throw new Error("Corrupt OVA archive: file is smaller than a 512-byte POSIX USTAR header");
    let offset = 0;
    let ovfFilename = "";
    let ovfBuf: Buffer | null = null;
    let mfBuf: Buffer | null = null;
    const vmdkOffsets: StreamedOvaDiskRef[] = [];
    const hashes256 = new Map<string, string>();
    const hashes1 = new Map<string, string>();
    const hdr = Buffer.alloc(512);
    const chunkBuf = Buffer.alloc(64 * 1024);

    while (offset + 512 <= stat.size) {
      const { bytesRead } = await fh.read(hdr, 0, 512, offset);
      if (bytesRead < 512 || hdr.every((b) => b === 0)) break;
      // Verify USTAR header checksum
      const storedChk = parseInt(hdr.subarray(148, 156).toString("ascii").replace(/\0.*$/, "").trim(), 8);
      let calcChk = 0;
      for (let i = 0; i < 512; i++) calcChk += i >= 148 && i < 156 ? 32 : hdr[i]!;
      const rawName = hdr.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
      const prefix = hdr.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
      const fullName = prefix ? `${prefix}/${rawName}` : rawName;
      if (!Number.isFinite(storedChk) || storedChk !== calcChk) {
        throw new Error(`Corrupt OVA archive: USTAR header checksum mismatch on "${fullName}"`);
      }
      const safeName = assertSafeTarMemberName(fullName);
      const size = parseTarHeaderSize(hdr.subarray(124, 136));
      if (!Number.isFinite(size) || size < 0) throw new Error(`Corrupt OVA archive: invalid member size on "${safeName}"`);
      offset += 512;
      if (offset + size > stat.size) throw new Error(`Corrupt OVA archive: truncated member "${safeName}"`);

      const dataStart = offset;
      const h256 = crypto.createHash("sha256");
      const h1 = crypto.createHash("sha1");
      const lower = safeName.toLowerCase();
      const isTextDescriptor = (lower.endsWith(".ovf") && !ovfBuf) || (lower.endsWith(".mf") && !mfBuf);
      if (isTextDescriptor && size > MAX_TEXT_DESCRIPTOR_BYTES) {
        throw new Error(`OVA descriptor "${safeName}" exceeds ${MAX_TEXT_DESCRIPTOR_BYTES} byte limit`);
      }
      const textChunks: Buffer[] = [];
      let remaining = size;
      let pos = dataStart;
      while (remaining > 0) {
        const toRead = Math.min(remaining, chunkBuf.length);
        const r = await fh.read(chunkBuf, 0, toRead, pos);
        if (r.bytesRead <= 0) throw new Error(`Corrupt OVA archive: unexpected EOF reading "${safeName}"`);
        const view = chunkBuf.subarray(0, r.bytesRead);
        h256.update(view);
        h1.update(view);
        if (isTextDescriptor) textChunks.push(Buffer.from(view));
        pos += r.bytesRead;
        remaining -= r.bytesRead;
      }
      const digest256 = h256.digest("hex");
      const digest1 = h1.digest("hex");
      hashes256.set(safeName, digest256);
      hashes1.set(safeName, digest1);
      if (lower.endsWith(".ovf") && !ovfBuf) {
        ovfFilename = safeName;
        ovfBuf = Buffer.concat(textChunks);
      } else if (lower.endsWith(".mf") && !mfBuf) {
        mfBuf = Buffer.concat(textChunks);
      } else if (lower.endsWith(".vmdk")) {
        vmdkOffsets.push({ filename: safeName, offset: dataStart, size, sha256: digest256 });
      }
      offset += Math.ceil(size / 512) * 512;
    }

    if (!ovfBuf) throw new Error("Invalid OVA archive: missing .ovf XML descriptor");
    let manifestSha256: string | null = null;
    if (mfBuf) {
      manifestSha256 = sha256Hex(mfBuf);
      const lines = mfBuf.toString("utf8").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length === 0) throw new Error("Invalid OVA manifest (.mf): manifest file is empty");
      const verifiedNames = new Set<string>();
      for (const line of lines) {
        const m = /^SHA(256|1)\(([^)]+)\)\s*=\s*([0-9a-fA-F]+)$/.exec(line);
        if (!m || !m[1] || !m[2] || !m[3]) throw new Error(`Invalid OVA manifest (.mf) entry: "${line.slice(0, 120)}"`);
        const algo = m[1];
        const memberName = m[2].trim();
        const expectedHex = m[3].toLowerCase();
        const actualHex = algo === "256" ? hashes256.get(memberName) : hashes1.get(memberName);
        if (!actualHex) throw new Error(`OVA manifest verification failed: referenced file "${memberName}" is missing from archive`);
        if (actualHex !== expectedHex) throw new Error(`OVA manifest verification failed: SHA-${algo} mismatch for "${memberName}"`);
        verifiedNames.add(memberName);
      }
      if (!verifiedNames.has(ovfFilename)) throw new Error(`OVA manifest verification failed: descriptor "${ovfFilename}" is not covered by .mf`);
      for (const d of vmdkOffsets) {
        if (!verifiedNames.has(d.filename)) throw new Error(`OVA manifest verification failed: disk "${d.filename}" is not covered by .mf`);
      }
    }
    const ovfXml = ovfBuf.toString("utf8");
    return { ova_path: filePath, ovf_filename: ovfFilename, ovf_xml: ovfXml, vmdkOffsets, manifest_sha256: manifestSha256, meta: parseOvfMetadata(ovfXml) };
  } finally {
    await fh.close();
  }
}

async function readOvaVmdkSlice(ovaPath: string, ref: StreamedOvaDiskRef): Promise<Buffer> {
  if (ref.size === 0) return Buffer.alloc(0);
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    const rs = fs.createReadStream(ovaPath, { start: ref.offset, end: ref.offset + ref.size - 1 });
    rs.on("data", (chunk: Buffer | string) => chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk));
    rs.once("error", reject);
    rs.once("end", () => resolve(Buffer.concat(chunks)));
  });
}

function recordParityTask(
  ctx: ParityServerContext,
  action: string,
  targetType: string,
  targetId: string,
  targetName: string,
  actor: string,
  status: "success" | "error",
  detail: string,
): void {
  const id = `task-${crypto.randomUUID().slice(0, 10)}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 100, ?, ?, ?)`,
    )
    .run(id, action, targetType, targetId, targetName, actor, status, detail, now, now);
}

function resolvePlacementRows(
  ctx: ParityServerContext,
  hostId: string,
  hostName: string,
  datastoreId?: string,
  networkId?: string,
): {
  datastoreId: string;
  datastoreExternalId?: string;
  networkId: string;
  networkExternalId?: string;
  hostExternalId?: string;
} {
  const hostRow = ctx.db.prepare("SELECT external_id, maintenance_mode, name FROM hosts WHERE id = ?").get(hostId) as
    | { external_id: string | null; maintenance_mode: number; name: string }
    | undefined;
  if (hostRow && Number(hostRow.maintenance_mode) === 1) {
    throw new Error(`Host ${hostRow.name} is in maintenance mode`);
  }

  let dsRow: { id: string; external_id: string | null; name: string } | undefined;
  if (datastoreId) {
    dsRow = ctx.db
      .prepare("SELECT id, external_id, name FROM datastores WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
      .get(datastoreId, datastoreId, datastoreId) as { id: string; external_id: string | null; name: string } | undefined;
    if (!dsRow) throw new Error(`Datastore ${datastoreId} not found`);
  } else {
    dsRow =
      (ctx.db
        .prepare("SELECT id, external_id, name FROM datastores WHERE host_id = ? AND accessible = 1 ORDER BY free_gb DESC LIMIT 1")
        .get(hostId) as { id: string; external_id: string | null; name: string } | undefined) ??
      (ctx.db
        .prepare("SELECT id, external_id, name FROM datastores WHERE ds_type != 'remote' ORDER BY free_gb DESC LIMIT 1")
        .get() as { id: string; external_id: string | null; name: string } | undefined) ??
      (ctx.db
        .prepare("SELECT id, external_id, name FROM datastores ORDER BY free_gb DESC LIMIT 1")
        .get() as { id: string; external_id: string | null; name: string } | undefined);
  }

  let netRow: { id: string; external_id: string | null; name: string } | undefined;
  if (networkId) {
    netRow = ctx.db
      .prepare("SELECT id, external_id, name FROM networks WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
      .get(networkId, networkId, networkId) as { id: string; external_id: string | null; name: string } | undefined;
    if (!netRow) throw new Error(`Network ${networkId} not found`);
  } else {
    netRow =
      (ctx.db
        .prepare("SELECT id, external_id, name FROM networks WHERE host_id = ? ORDER BY name ASC LIMIT 1")
        .get(hostId) as { id: string; external_id: string | null; name: string } | undefined) ??
      (ctx.db
        .prepare("SELECT id, external_id, name FROM networks WHERE switch_name != 'remote' ORDER BY name ASC LIMIT 1")
        .get() as { id: string; external_id: string | null; name: string } | undefined) ??
      (ctx.db
        .prepare("SELECT id, external_id, name FROM networks ORDER BY name ASC LIMIT 1")
        .get() as { id: string; external_id: string | null; name: string } | undefined);
  }

  if (!dsRow || !netRow) {
    const dcRow = ctx.db.prepare("SELECT id FROM datacenters ORDER BY id LIMIT 1").get() as { id: string } | undefined;
    if (!dcRow) throw new Error("No datacenter available in inventory");
    const safeKey = hostName.replace(/[^A-Za-z0-9_.-]/g, "-");
    if (!dsRow) {
      const dsId = `ds-import-${safeKey}`;
      ctx.db
        .prepare(
          "INSERT OR IGNORE INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES (?, ?, ?, 'remote', 0, 0, '')",
        )
        .run(dsId, dcRow.id, `${hostName} (remote datastores)`);
      dsRow = { id: dsId, external_id: null, name: `${hostName} (remote datastores)` };
    }
    if (!netRow) {
      const netId = `net-import-${safeKey}`;
      ctx.db
        .prepare(
          "INSERT OR IGNORE INTO networks (id, datacenter_id, name, switch_name, vlan_id, cidr, isolated) VALUES (?, ?, ?, 'remote', 0, '0.0.0.0/0', 1)",
        )
        .run(netId, dcRow.id, `${hostName} (remote networks)`);
      netRow = { id: netId, external_id: null, name: `${hostName} (remote networks)` };
    }
  }

  const datastoreExternalId =
    dsRow.external_id && dsRow.external_id.length > 0
      ? dsRow.external_id
      : datastoreId && datastoreId === dsRow.name
        ? dsRow.name
        : undefined;

  const networkExternalId =
    netRow.external_id && netRow.external_id.length > 0
      ? netRow.external_id
      : networkId && networkId === netRow.name
        ? netRow.name
        : undefined;

  return {
    datastoreId: dsRow.id,
    ...(datastoreExternalId ? { datastoreExternalId } : {}),
    networkId: netRow.id,
    ...(networkExternalId ? { networkExternalId } : {}),
    ...(hostRow?.external_id ? { hostExternalId: hostRow.external_id } : {}),
  };
}

function insertImportedEsxiVmRow(
  ctx: ParityServerContext,
  params: {
    hostId: string;
    datastoreId: string;
    networkId: string;
    name: string;
    guestOs: string;
    vcpus: number;
    memoryMb: number;
    diskGb: number;
    powerOn: boolean;
    externalId: string;
    notes: string;
  },
): Record<string, unknown> {
  const vmId = `vm-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const macOctets = crypto.randomBytes(3);
  const mac = `00:50:56:${macOctets[0]!.toString(16).padStart(2, "0")}:${macOctets[1]!.toString(16).padStart(2, "0")}:${macOctets[2]!.toString(16).padStart(2, "0")}`;
  const powerState = params.powerOn ? "poweredOn" : "poweredOff";

  ctx.db
    .prepare(
      `INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, tools_status, is_template, notes, external_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'toolsNotRunning', 0, ?, ?, ?)`,
    )
    .run(
      vmId,
      params.hostId,
      params.datastoreId,
      params.networkId,
      params.name,
      params.guestOs,
      params.vcpus,
      params.memoryMb,
      params.diskGb,
      powerState,
      mac,
      params.notes,
      params.externalId,
      now,
    );

  return (ctx.fleet.getVm(vmId) as unknown as Record<string, unknown> | undefined) ??
    (ctx.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as Record<string, unknown>);
}

export async function exportVmOvaRealOrSim(
  ctx: ParityServerContext,
  vmId: string,
  actor?: string,
): Promise<OvaExportResult> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  if (host.driver === "simulator") {
    return ctx.fleet.exportVmOva(vmId, actor);
  }
  if (host.driver !== "esxi-bridge") {
    return ctx.fleet.exportVmOva(vmId, actor);
  }

  const exported = await exportVmViaHttpNfc(ctx.vcenterFor(host), host, spec);
  const ova = packNfcExportToOva(String(vm.name), String(vm.id), exported);
  recordOvaExportMetric();

  if (actor) {
    const detail = `Exported ${ova.filename} via HttpNfcLease (${ova.sizeBytes} bytes, ${exported.disks.length} VMDK disk(s), manifest ${ova.manifestSha256.slice(0, 16)})`;
    recordParityTask(ctx, "vm.export.ova", "vm", String(vm.id), String(vm.name), actor, "success", detail);
    ctx.sso.recordAudit(actor, "vm.export.ova", String(vm.id), "success", {
      filename: ova.filename,
      size_bytes: ova.sizeBytes,
      manifest_sha256: ova.manifestSha256,
      archive_sha256: ova.archiveSha256,
      files: ova.files,
      vm_external_id: exported.vm_external_id,
    });
  }

  return ova;
}

export async function deployOvfOrOva(
  ctx: ParityServerContext,
  input: DeployOvfOvaInput,
  actor: string,
): Promise<Record<string, unknown>> {
  const hostId = input.host_id.trim();
  if (!hostId) throw new Error("host_id is required");
  const host = ctx.getHost(hostId);

  let ovfXml = "";
  let disks: NfcImportDiskInput[] = [];
  let meta: ParsedOvfMetadata;

  if (input.ova_buffer && input.ova_buffer.length > 0) {
    const unpacked = unpackAndVerifyOvaBuffer(input.ova_buffer);
    ovfXml = unpacked.ovf_xml;
    disks = unpacked.disks;
    meta = unpacked.meta;
  } else if (typeof input.ova_base64 === "string" && input.ova_base64.trim().length > 0) {
    const rawBuf = Buffer.from(input.ova_base64.trim(), "base64");
    const unpacked = unpackAndVerifyOvaBuffer(rawBuf);
    ovfXml = unpacked.ovf_xml;
    disks = unpacked.disks;
    meta = unpacked.meta;
  } else if (typeof input.ovf_xml === "string" && input.ovf_xml.trim().length > 0) {
    ovfXml = input.ovf_xml.trim();
    if (!ovfXml.includes("Envelope") && !ovfXml.includes("VirtualSystem")) {
      throw new Error("Invalid OVF XML descriptor: missing <Envelope> or <VirtualSystem>");
    }
    meta = parseOvfMetadata(ovfXml);
  } else {
    throw new Error("Provide either an .ova archive (binary / ova_base64) or an ovf_xml descriptor");
  }

  const vmName = (input.name?.trim() || meta.name).trim();
  if (!vmName) throw new Error("VM name is required");

  const placement = resolvePlacementRows(ctx, host.id, host.name, input.datastore_id, input.network_id);

  if (host.driver === "simulator") {
    const created = ctx.fleet.createVm(
      {
        name: vmName,
        host_id: host.id,
        datastore_id: placement.datastoreId,
        network_id: placement.networkId,
        guest_os: meta.guest_os,
        vcpus: meta.vcpus,
        memory_mb: meta.memory_mb,
        disk_gb: meta.disk_gb,
        power_on: Boolean(input.power_on),
        notes: `Deployed from OVF/OVA (${disks.length} disk stream(s))`,
      },
      actor,
    );
    ctx.sso.recordAudit(actor, "ova.deploy", created.id, "success", {
      name: vmName,
      host_id: host.id,
      driver: host.driver,
      disks_count: disks.length,
    });
    return (ctx.fleet.getVm(created.id) as unknown as Record<string, unknown> | undefined) ??
      (created as unknown as Record<string, unknown>);
  }

  if (host.driver !== "esxi-bridge") {
    ctx.fleet.assertNotRealHost("OVF/OVA deployment", { hostId: host.id });
  }

  const imported = await importVmViaHttpNfc(ctx.vcenterFor(host), host, {
    name: vmName,
    ovf_xml: ovfXml,
    disks,
    datastore_external_id: placement.datastoreExternalId,
    network_external_id: placement.networkExternalId,
    host_external_id: placement.hostExternalId,
    power_on: Boolean(input.power_on),
    allow_empty_disks: Boolean(input.allow_empty_disks),
  });

  const vmRow = insertImportedEsxiVmRow(ctx, {
    hostId: host.id,
    datastoreId: placement.datastoreId,
    networkId: placement.networkId,
    name: vmName,
    guestOs: meta.guest_os,
    vcpus: meta.vcpus,
    memoryMb: meta.memory_mb,
    diskGb: meta.disk_gb,
    powerOn: Boolean(input.power_on),
    externalId: imported.vm_external_id,
    notes: imported.detail,
  });

  recordParityTask(ctx, "ova.deploy", "vm", String(vmRow.id), vmName, actor, "success", imported.detail);
  ctx.sso.recordAudit(actor, "ova.deploy", String(vmRow.id), "success", {
    name: vmName,
    host_id: host.id,
    vm_external_id: imported.vm_external_id,
    disks_count: disks.length,
  });

  return vmRow;
}

export async function createRealOrSimBackup(
  ctx: ParityServerContext,
  vmId: string,
  policy: string,
  actor: string,
): Promise<Record<string, unknown> | undefined> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  if (host.driver === "simulator") {
    return undefined;
  }
  if (host.driver !== "esxi-bridge") {
    ctx.fleet.assertNotRealHost("Backup", { vmId });
  }

  const backupsDir = path.resolve(ctx.dataDir, "backups-ova");
  await fs.promises.mkdir(backupsDir, { recursive: true, mode: 0o700 });
  const bkpId = `bkp-${crypto.randomUUID().slice(0, 8)}`;
  const archivePath = path.join(backupsDir, `${bkpId}.ova`);

  // Stream each VMDK from the HttpNfcLease to a part file (no whole-disk Buffer, no 2 GiB ceiling), then stream the
  // parts into the .ova: the OVF descriptor must come first and needs the final disk sizes.
  const partsDir = path.join(backupsDir, `${bkpId}.parts`);
  await fs.promises.mkdir(partsDir, { recursive: true, mode: 0o700 });
  let ova: { sizeBytes: number; archiveSha256: string; manifestSha256: string };
  try {
    const partPaths: string[] = [];
    const exported = await exportVmDisksViaHttpNfcStream(ctx.vcenterFor(host), host, spec, ({ index }) => {
      const p = path.join(partsDir, `disk${index}.vmdk`);
      partPaths[index] = p;
      return fs.createWriteStream(p, { mode: 0o600 });
    });
    const baseName = String(vm.name).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64) || String(vm.id);
    const ovfName = `${baseName}.ovf`;
    const ovfBuf = Buffer.from(exported.ovf_xml, "utf8");
    const diskMembers = exported.disks.map((d, idx) => ({
      name: assertSafeTarMemberName(d.filename || `${baseName}-disk${idx + 1}.vmdk`),
      path: partPaths[idx]!,
      size: d.bytes,
      sha256: d.sha256,
    }));
    const mfBuf = Buffer.from(
      `${[`SHA256(${ovfName})= ${sha256Hex(ovfBuf)}`, ...diskMembers.map((d) => `SHA256(${d.name})= ${d.sha256}`)].join("\n")}\n`,
      "utf8",
    );
    const written = await writeOvaStreaming(archivePath, [
      { name: ovfName, content: ovfBuf },
      ...diskMembers.map(({ name, path: p, size }) => ({ name, path: p, size })),
      { name: `${baseName}.mf`, content: mfBuf },
    ]);
    ova = { sizeBytes: written.bytes, archiveSha256: written.sha256, manifestSha256: sha256Hex(mfBuf) };
  } catch (err) {
    await fs.promises.rm(archivePath, { force: true });
    throw err;
  } finally {
    await fs.promises.rm(partsDir, { recursive: true, force: true });
  }
  const sizeMb = Math.max(1, Math.ceil(ova.sizeBytes / 1_048_576));
  const sha256 = ova.archiveSha256;
  const now = new Date().toISOString();
  const stateObj: BackupSnapshotState = {
    host_id: String(vm.host_id),
    datastore_id: String(vm.datastore_id),
    network_id: String(vm.network_id),
    vcpus: Number(vm.vcpus),
    memory_mb: Number(vm.memory_mb),
    disk_gb: Number(vm.disk_gb),
    guest_os: String(vm.guest_os),
    external_id: typeof vm.external_id === "string" ? vm.external_id : null,
    manifest_sha256: ova.manifestSha256,
    size_bytes: ova.sizeBytes,
  };

  ctx.db
    .prepare(
      `INSERT INTO backups (id, vm_id, vm_name, policy, size_mb, sha256, snapshot_state, status, created_at, archive_path)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?)`,
    )
    .run(
      bkpId,
      String(vm.id),
      String(vm.name),
      policy || "on-demand",
      sizeMb,
      sha256,
      JSON.stringify(stateObj),
      now,
      archivePath,
    );

  recordParityTask(
    ctx,
    "backup.create",
    "backup",
    bkpId,
    String(vm.name),
    actor,
    "success",
    `Captured disk-backed OVA backup ${bkpId} (${ova.sizeBytes} bytes, SHA-256 ${sha256.slice(0, 16)})`,
  );
  ctx.sso.recordAudit(actor, "backup.create", bkpId, "success", {
    vm_id: String(vm.id),
    sha256,
    manifest_sha256: ova.manifestSha256,
    size_bytes: ova.sizeBytes,
    archive_path: archivePath,
  });

  return ctx.db.prepare("SELECT * FROM backups WHERE id = ?").get(bkpId) as Record<string, unknown>;
}

function resolveContainedBackupPath(dataDir: string, archivePath: string): string {
  const backupsRoot = path.resolve(dataDir, "backups-ova");
  const resolved = path.resolve(archivePath);
  const rel = path.relative(backupsRoot, resolved);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error("Backup archive path falls outside the managed backups-ova directory");
  }
  return resolved;
}

export async function restoreRealBackup(
  ctx: ParityServerContext,
  backupId: string,
  newVmName: string | undefined,
  targetHostId: string | undefined,
  actor: string,
): Promise<Record<string, unknown>> {
  const bkp = ctx.db.prepare("SELECT * FROM backups WHERE id = ?").get(backupId) as Record<string, unknown> | undefined;
  if (!bkp) throw new Error(`Backup ${backupId} not found`);

  const state = JSON.parse(String(bkp.snapshot_state)) as BackupSnapshotState;
  const hostId = (targetHostId && targetHostId.trim()) || state.host_id;
  const host = ctx.getHost(hostId);
  const rawArchivePath = typeof bkp.archive_path === "string" && bkp.archive_path.trim() ? bkp.archive_path.trim() : null;

  if (!rawArchivePath) {
    if (host.driver === "simulator" && !targetHostId) {
      return ctx.sdn.restoreBackup(backupId, newVmName, actor) as unknown as Record<string, unknown>;
    }
    if (host.driver === "simulator") {
      const placement = resolvePlacementRows(ctx, host.id, host.name, state.datastore_id, state.network_id);
      const restored = ctx.fleet.createVm(
        {
          name: (newVmName && newVmName.trim()) || `${String(bkp.vm_name)}-restored-${Date.now().toString().slice(-3)}`,
          host_id: host.id,
          datastore_id: placement.datastoreId,
          network_id: placement.networkId,
          guest_os: state.guest_os,
          vcpus: state.vcpus,
          memory_mb: state.memory_mb,
          disk_gb: state.disk_gb,
          power_on: false,
          notes: `Restored from backup ${backupId} (SHA-256 ${String(bkp.sha256).slice(0, 16)})`,
        },
        actor,
      );
      ctx.sso.recordAudit(actor, "backup.restore", backupId, "success", { restored_vm_id: restored.id });
      return (ctx.fleet.getVm(restored.id) as unknown as Record<string, unknown> | undefined) ??
        (restored as unknown as Record<string, unknown>);
    }
    throw new Error(
      `Backup ${backupId} has no disk archive (.ova) and cannot be restored onto ${host.driver} host ${host.name}`,
    );
  }

  const safeArchivePath = resolveContainedBackupPath(ctx.dataDir, rawArchivePath);
  const st = await fs.promises.stat(safeArchivePath).catch(() => null);
  if (!st || !st.isFile()) {
    throw new Error(`Backup archive file for ${backupId} is missing on disk`);
  }

  // Constant-memory streaming SHA-256 verification (never loads multi-GB archive into a single Buffer.concat)
  const actualSha256 = await new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const rs = fs.createReadStream(safeArchivePath, { highWaterMark: 64 * 1024 });
    rs.on("data", (chunk: Buffer | string) => hash.update(chunk));
    rs.once("error", reject);
    rs.once("end", () => resolve(hash.digest("hex")));
  });
  const expectedSha256 = String(bkp.sha256);
  if (actualSha256 !== expectedSha256) {
    ctx.sso.recordAudit(actor, "backup.restore", backupId, "error", {
      reason: "sha256_mismatch",
      expected_sha256: expectedSha256,
      actual_sha256: actualSha256,
    });
    throw new Error(
      `Backup integrity check failed for ${backupId}: archive SHA-256 mismatch (tampered or corrupted backup file)`,
    );
  }

  const unpacked = await unpackAndVerifyOvaFileStreaming(safeArchivePath);
  const restoredName =
    (newVmName && newVmName.trim()) || `${String(bkp.vm_name)}-restored-${Date.now().toString().slice(-4)}`;
  const sameHost = host.id === state.host_id;
  const placement = resolvePlacementRows(
    ctx,
    host.id,
    host.name,
    sameHost ? state.datastore_id : undefined,
    sameHost ? state.network_id : undefined,
  );

  if (host.driver === "simulator") {
    const created = ctx.fleet.createVm(
      {
        name: restoredName,
        host_id: host.id,
        datastore_id: placement.datastoreId,
        network_id: placement.networkId,
        guest_os: state.guest_os || unpacked.meta.guest_os,
        vcpus: state.vcpus || unpacked.meta.vcpus,
        memory_mb: state.memory_mb || unpacked.meta.memory_mb,
        disk_gb: state.disk_gb || unpacked.meta.disk_gb,
        power_on: false,
        notes: `Restored from verified OVA backup ${backupId} (SHA-256 ${actualSha256.slice(0, 16)})`,
      },
      actor,
    );
    ctx.sso.recordAudit(actor, "backup.restore", backupId, "success", {
      restored_vm_id: created.id,
      host_id: host.id,
    });
    return (ctx.fleet.getVm(created.id) as unknown as Record<string, unknown> | undefined) ??
      (created as unknown as Record<string, unknown>);
  }

  if (host.driver !== "esxi-bridge") {
    ctx.fleet.assertNotRealHost("Restoring a backup", { hostId: host.id });
  }

  const disks: NfcImportDiskInput[] = [];
  for (const d of unpacked.vmdkOffsets) {
    disks.push({ filename: d.filename, bytes: await readOvaVmdkSlice(safeArchivePath, d) });
  }
  const imported = await importVmViaHttpNfc(ctx.vcenterFor(host), host, {
    name: restoredName,
    ovf_xml: unpacked.ovf_xml,
    disks,
    datastore_external_id: placement.datastoreExternalId,
    network_external_id: placement.networkExternalId,
    host_external_id: placement.hostExternalId,
    power_on: false,
  });

  const vmRow = insertImportedEsxiVmRow(ctx, {
    hostId: host.id,
    datastoreId: placement.datastoreId,
    networkId: placement.networkId,
    name: restoredName,
    guestOs: state.guest_os || unpacked.meta.guest_os,
    vcpus: state.vcpus || unpacked.meta.vcpus,
    memoryMb: state.memory_mb || unpacked.meta.memory_mb,
    diskGb: state.disk_gb || unpacked.meta.disk_gb,
    powerOn: false,
    externalId: imported.vm_external_id,
    notes: `Restored from backup ${backupId} (SHA-256 ${actualSha256.slice(0, 16)})`,
  });

  recordParityTask(
    ctx,
    "backup.restore",
    "vm",
    String(vmRow.id),
    restoredName,
    actor,
    "success",
    `Restored ${restoredName} (${imported.vm_external_id}) from backup ${backupId}`,
  );
  ctx.sso.recordAudit(actor, "backup.restore", backupId, "success", {
    restored_vm_id: String(vmRow.id),
    vm_external_id: imported.vm_external_id,
    host_id: host.id,
  });

  return vmRow;
}

export function pruneBackupsWithArchives(
  ctx: ParityServerContext,
  vmId?: string,
  retentionCount = 3,
  actor = "system",
): BackupPruneResult {
  if (!Number.isFinite(retentionCount) || !Number.isInteger(retentionCount) || retentionCount < 0) {
    throw new Error("retention_count must be a non-negative integer");
  }

  const vmIds: string[] = vmId
    ? [vmId]
    : (ctx.db.prepare("SELECT DISTINCT vm_id FROM backups ORDER BY vm_id ASC").all() as Array<{ vm_id: string }>).map(
        (r) => r.vm_id,
      );

  const backupsRoot = path.resolve(ctx.dataDir, "backups-ova");
  for (const vid of vmIds) {
    const rows = ctx.db
      .prepare("SELECT id, archive_path FROM backups WHERE vm_id = ? ORDER BY created_at DESC, rowid DESC")
      .all(vid) as Array<{ id: string; archive_path: string | null }>;
    const toDelete = rows.slice(retentionCount);
    for (const row of toDelete) {
      if (typeof row.archive_path === "string" && row.archive_path.trim().length > 0) {
        const resolved = path.resolve(row.archive_path);
        const rel = path.relative(backupsRoot, resolved);
        if (rel && !rel.startsWith("..") && !path.isAbsolute(rel) && fs.existsSync(resolved)) {
          fs.unlinkSync(resolved);
        }
      }
    }
  }

  return ctx.fleet.pruneBackups(vmId, retentionCount, actor);
}

export const ovfBackupRestHandler: ParityRestHandler = async (
  ctx: ParityServerContext,
  http: ParityHttpHelpers,
): Promise<boolean> => {
  const vmOvaMatch = /^\/api\/v1\/vms\/([^/]+)\/ova$/.exec(http.pathname);
  if (vmOvaMatch && http.method === "GET") {
    const vmId = decodeURIComponent(vmOvaMatch[1]!);
    const vmRow = ctx.db.prepare("SELECT id, host_id FROM vms WHERE id = ?").get(vmId) as
      | { id: string; host_id: string }
      | undefined;
    if (!vmRow) return false;
    const host = ctx.getHost(vmRow.host_id);
    if (host.driver !== "esxi-bridge") return false;

    const p = http.requireAuth("ReadOnly");
    if (!p) return true;

    const ova = await exportVmOvaRealOrSim(ctx, vmId, p.username);
    http.res.writeHead(200, {
      "Content-Type": "application/x-tar",
      "Content-Disposition": `attachment; filename="${ova.filename}"`,
      "Content-Length": String(ova.buffer.length),
      "Cache-Control": "no-store",
      "X-OpenSphere-Manifest-Sha256": ova.manifestSha256,
      "X-OpenSphere-Archive-Sha256": ova.archiveSha256,
    });
    http.res.end(ova.buffer);
    return true;
  }

  if (http.pathname === "/api/v1/ova/deploy" && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;

    const ct = String(http.req.headers["content-type"] ?? "").toLowerCase();
    if (ct.includes("application/x-tar") || ct.includes("application/octet-stream")) {
      const maxUploadBytes = Number(process.env.OPENSPHERE_MAX_UPLOAD_BYTES || 2 * 1024 * 1024 * 1024);
      const ovaBuffer = await http.readRawBuffer(maxUploadBytes);
      const q = http.url.searchParams;
      const rawPower = q.get("power_on")?.toLowerCase();
      const rawAllowEmpty = q.get("allow_empty_disks")?.toLowerCase();
      const vm = await deployOvfOrOva(
        ctx,
        {
          name: q.get("name") || undefined,
          host_id: q.get("host_id") || "",
          datastore_id: q.get("datastore_id") || undefined,
          network_id: q.get("network_id") || undefined,
          power_on: rawPower === "1" || rawPower === "true",
          allow_empty_disks: rawAllowEmpty === "1" || rawAllowEmpty === "true",
          ova_buffer: ovaBuffer,
        },
        p.username,
      );
      http.replyIdem(201, vm);
      return true;
    }

    const body = await http.readJsonBody();
    const vm = await deployOvfOrOva(
      ctx,
      {
        name: typeof body.name === "string" ? body.name : undefined,
        host_id: String(body.host_id ?? ""),
        datastore_id: typeof body.datastore_id === "string" && body.datastore_id ? body.datastore_id : undefined,
        network_id: typeof body.network_id === "string" && body.network_id ? body.network_id : undefined,
        power_on: Boolean(body.power_on),
        allow_empty_disks: Boolean(body.allow_empty_disks),
        ovf_xml: typeof body.ovf_xml === "string" ? body.ovf_xml : undefined,
        ova_base64: typeof body.ova_base64 === "string" ? body.ova_base64 : undefined,
      },
      p.username,
    );
    http.replyIdem(201, vm);
    return true;
  }

  if (http.pathname === "/api/v1/backups" && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;

    const body = await http.readJsonBody();
    const vmId = String(body.vm_id ?? "");
    const policy = String(body.policy ?? "on-demand");
    const realBkp = await createRealOrSimBackup(ctx, vmId, policy, p.username);
    if (realBkp !== undefined) {
      http.sendJson(201, realBkp);
      return true;
    }
    http.sendJson(201, ctx.sdn.createBackup(vmId, policy, p.username));
    return true;
  }

  const restoreMatch = /^\/api\/v1\/backups\/([^/]+)\/restore$/.exec(http.pathname);
  if (restoreMatch && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;

    const backupId = decodeURIComponent(restoreMatch[1]!);
    const body = await http.readJsonBody();
    const name = typeof body.name === "string" && body.name.trim() ? body.name.trim() : undefined;
    const targetHostId = typeof body.host_id === "string" && body.host_id.trim() ? body.host_id.trim() : undefined;
    const restored = await restoreRealBackup(ctx, backupId, name, targetHostId, p.username);
    http.sendJson(201, restored);
    return true;
  }

  if (http.pathname === "/api/v1/backups/prune" && http.method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;

    const body = await http.readJsonBody();
    const vmId = body.vm_id ? String(body.vm_id) : undefined;
    const rawRetention = body.retention_count === undefined ? 3 : Number(body.retention_count);
    if (!Number.isInteger(rawRetention) || rawRetention < 0) {
      http.sendProblem(400, "Invalid retention_count", "retention_count must be a non-negative integer.");
      return true;
    }
    http.sendJson(200, pruneBackupsWithArchives(ctx, vmId, rawRetention, p.username));
    return true;
  }

  return false;
};
