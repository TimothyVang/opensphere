/**
 * vSphere Changed Block Tracking (CBT) incremental backups without VDDK.
 *
 * One backup point:
 *   1. enable `changeTrackingEnabled` on the VM if needed (ReconfigVM_Task; a full is required afterwards),
 *   2. CreateSnapshot_Task (quiesced, no memory): the snapshot pins the base disk and gives the point's changeId,
 *   3. QueryChangedDiskAreas(snapshot, deviceKey, startOffset, changeId) — changeId "*" for a full (allocated areas),
 *      the parent point's changeId for an incremental — paged until the whole capacity is covered,
 *   4. each changed area is read with an HTTP Range GET of the base flat VMDK through the datastore file service
 *      (`/folder/<path>-flat.vmdk?dcPath=&dsName=`) and streamed into an extents file,
 *   5. RemoveSnapshot_Task (always).
 *
 * Extents file (`.osinc`): "OSINC1\n" + one JSON header line, then records of [offset u64 BE][length u64 BE][data],
 * terminated by a record with length 0. Restoring a chain applies the full and then every incremental, in order, onto
 * a sparse raw image. Data is streamed both ways; no record is held in memory.
 *
 * Limits (stated, not hidden): reading through `/folder` needs a flat VMDK the datastore file service can serve
 * (VMFS/NFS; not vSAN/vVols objects), and the VM must have no other snapshots (the base disk must be the flat file).
 * This path has only been exercised against the in-process fake vCenter in tests/backup-stream.test.ts.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { ReadableStream as NodeWebReadableStream } from "node:stream/web";
import { VcenterTransport, assertVcenterSafeId, xmlAllBlocks, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { HypervisorHost, HypervisorVmSpec, VcenterSoapSession } from "./types.js";

export const EXTENTS_MAGIC = "OSINC1\n";

export interface CbtDiskInfo {
  device_key: number;
  label: string;
  capacity_bytes: number;
  file_name: string;
  change_id: string | null;
}

export interface ChangedArea {
  start: number;
  length: number;
}

export interface ExtentsHeader {
  vm_external_id: string;
  disk_key: string;
  device_key: number;
  capacity_bytes: number;
  kind: "full" | "incremental";
  change_id: string;
  parent_change_id: string | null;
  created_at: string;
}

export interface CbtBackupResult {
  header: ExtentsHeader;
  areas: number;
  changed_bytes: number;
  file_bytes: number;
  sha256: string;
  cbt_enabled_now: boolean;
  soap_ops: string[];
}

function taskRef(xml: string, op: string): string {
  const raw = xmlTag(xml, "returnval");
  if (!raw || !raw.trim()) throw new Error(`vCenter ${op} returned no task`);
  return assertVcenterSafeId(xmlUnescape(raw).trim(), "task id");
}

function num(xml: string, tag: string): number {
  const v = Number(xmlUnescape(xmlTag(xml, tag) ?? "").trim());
  return Number.isFinite(v) ? v : NaN;
}

export function parseVirtualDisks(devicesXml: string): CbtDiskInfo[] {
  const out: CbtDiskInfo[] = [];
  for (const block of xmlAllBlocks(devicesXml, "VirtualDevice")) {
    if (!/xsi:type="(?:vim25:)?VirtualDisk"/.test(block)) continue;
    const backing = xmlTag(block, "backing") ?? "";
    const capBytes = num(block, "capacityInBytes");
    const capKb = num(block, "capacityInKB");
    const changeId = xmlTag(backing, "changeId");
    out.push({
      device_key: num(block, "key"),
      label: xmlUnescape(xmlTag(xmlTag(block, "deviceInfo") ?? "", "label") ?? "").trim(),
      capacity_bytes: Number.isFinite(capBytes) ? capBytes : Number.isFinite(capKb) ? capKb * 1024 : 0,
      file_name: xmlUnescape(xmlTag(backing, "fileName") ?? "").trim(),
      change_id: changeId !== null && changeId.trim() ? xmlUnescape(changeId).trim() : null,
    });
  }
  return out;
}

/** "[ds1] vm/vm.vmdk" -> { datastore: "ds1", path: "vm/vm-flat.vmdk" } (refuses snapshot delta disks). */
export function flatVmdkLocation(fileName: string): { datastore: string; path: string } {
  const m = /^\[([^\]]+)\]\s*(.+\.vmdk)$/i.exec(fileName.trim());
  if (!m) throw new Error(`Unrecognised VMDK file name ${fileName}`);
  const p = m[2]!;
  if (/-\d{6}\.vmdk$/i.test(p)) throw new Error(`Disk ${fileName} is a snapshot delta: consolidate or delete the VM's snapshots before a CBT backup`);
  if (p.split("/").some((seg) => seg === ".." || seg === ".")) throw new Error(`Unsafe VMDK path ${fileName}`);
  return { datastore: m[1]!, path: p.replace(/\.vmdk$/i, "-flat.vmdk") };
}

export function folderUrl(datastore: string, filePath: string, datacenter: string): string {
  return `/folder/${filePath.split("/").map(encodeURIComponent).join("/")}?dcPath=${encodeURIComponent(datacenter)}&dsName=${encodeURIComponent(datastore)}`;
}

async function datacenterName(soap: VcenterSoapSession): Promise<string> {
  try {
    const view = await soap.createContainerView("Datacenter");
    try {
      const objs = view.refs.length ? await soap.retrieveProps("Datacenter", view.refs, ["name"]) : [];
      if (objs.length === 1) return objs[0]!.text("name") || "ha-datacenter";
    } finally {
      await view.destroy();
    }
  } catch {
    /* standalone ESXi */
  }
  return process.env.OPENSPHERE_VCENTER_DATACENTER || "ha-datacenter";
}

export async function queryChangedDiskAreas(
  soap: VcenterSoapSession,
  vmRef: string,
  snapRef: string,
  deviceKey: number,
  capacityBytes: number,
  changeId: string,
): Promise<ChangedArea[]> {
  const areas: ChangedArea[] = [];
  let offset = 0;
  for (let page = 0; offset < capacityBytes && page < 100_000; page++) {
    const xml = await soap.call(
      `<vim25:QueryChangedDiskAreas><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:snapshot type="VirtualMachineSnapshot">${xmlEscape(snapRef)}</vim25:snapshot><vim25:deviceKey>${deviceKey}</vim25:deviceKey><vim25:startOffset>${offset}</vim25:startOffset><vim25:changeId>${xmlEscape(changeId)}</vim25:changeId></vim25:QueryChangedDiskAreas>`,
    );
    const ret = xmlTag(xml, "returnval") ?? "";
    const start = num(ret, "startOffset");
    const length = num(ret, "length");
    for (const a of xmlAllBlocks(ret, "changedArea")) {
      const s = num(a, "start");
      const l = num(a, "length");
      if (!Number.isSafeInteger(s) || !Number.isSafeInteger(l) || s < 0 || l <= 0 || s + l > capacityBytes) throw new Error("QueryChangedDiskAreas returned an out-of-range area");
      areas.push({ start: s, length: l });
    }
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(length) || length <= 0) break;
    offset = start + length;
  }
  return areas;
}

/** Writes an extents file from `areas`, reading each with `readRange` (a streamed HTTP body of exactly `length`). */
export async function writeExtentsFile(
  outPath: string,
  header: ExtentsHeader,
  areas: ChangedArea[],
  readRange: (area: ChangedArea) => Promise<Response>,
): Promise<{ file_bytes: number; sha256: string; changed_bytes: number }> {
  const hash = crypto.createHash("sha256");
  const ws = fs.createWriteStream(outPath, { mode: 0o600 });
  const failed = new Promise<never>((_, reject) => ws.once("error", reject));
  failed.catch(() => undefined);
  let fileBytes = 0;
  let changed = 0;
  const write = async (buf: Buffer) => {
    hash.update(buf);
    fileBytes += buf.length;
    if (!ws.write(buf)) await Promise.race([new Promise<void>((r) => ws.once("drain", () => r())), failed]);
  };
  const rec = (offset: number, length: number) => {
    const b = Buffer.alloc(16);
    b.writeBigUInt64BE(BigInt(offset), 0);
    b.writeBigUInt64BE(BigInt(length), 8);
    return b;
  };
  try {
    await write(Buffer.from(`${EXTENTS_MAGIC}${JSON.stringify(header)}\n`, "utf8"));
    for (const area of areas) {
      await write(rec(area.start, area.length));
      const res = await readRange(area);
      if (res.status !== 206 && !(res.status === 200 && area.start === 0 && area.length === header.capacity_bytes)) {
        await res.body?.cancel().catch(() => undefined);
        throw new Error(`Datastore range read of ${area.start}+${area.length} failed (HTTP ${res.status})`);
      }
      if (!res.body) throw new Error("Datastore range read returned no body");
      let seen = 0;
      const tap = new Transform({
        transform(chunk: Buffer, _e, cb) {
          seen += chunk.length;
          if (seen > area.length) return cb(new Error(`Datastore returned more than the ${area.length} requested bytes`));
          hash.update(chunk);
          cb(null, chunk);
        },
      });
      await pipeline(Readable.fromWeb(res.body as unknown as NodeWebReadableStream<Uint8Array>), tap, ws, { end: false });
      if (seen !== area.length) throw new Error(`Datastore range read returned ${seen} of ${area.length} bytes`);
      fileBytes += seen;
      changed += seen;
    }
    await write(rec(0, 0));
    await Promise.race([new Promise<void>((resolve) => ws.end(() => resolve())), failed]);
  } catch (err) {
    ws.destroy();
    await fs.promises.rm(outPath, { force: true });
    throw err;
  }
  return { file_bytes: fileBytes, sha256: hash.digest("hex"), changed_bytes: changed };
}

export async function readExtentsHeader(file: string): Promise<{ header: ExtentsHeader; dataOffset: number }> {
  const fh = await fs.promises.open(file, "r");
  try {
    const buf = Buffer.alloc(64 * 1024);
    const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
    const text = buf.subarray(0, bytesRead).toString("utf8");
    if (!text.startsWith(EXTENTS_MAGIC)) throw new Error(`${file} is not an OpenSphere extents file`);
    const nl = text.indexOf("\n", EXTENTS_MAGIC.length);
    if (nl < 0) throw new Error(`${file} has a truncated header`);
    const header = JSON.parse(text.slice(EXTENTS_MAGIC.length, nl)) as ExtentsHeader;
    return { header, dataOffset: Buffer.byteLength(text.slice(0, nl + 1), "utf8") };
  } finally {
    await fh.close();
  }
}

/**
 * Apply a chain (full first, then incrementals in order) onto a sparse raw image of the disk's capacity.
 * Copies in 4 MiB slices: memory stays constant whatever the disk size.
 */
export async function applyExtentsChain(files: string[], outPath: string): Promise<{ capacity_bytes: number; applied_bytes: number }> {
  if (!files.length) throw new Error("empty backup chain");
  const first = await readExtentsHeader(files[0]!);
  if (first.header.kind !== "full") throw new Error("a backup chain must start with a full point");
  const capacity = first.header.capacity_bytes;
  const out = await fs.promises.open(outPath, "w", 0o600);
  const slice = Buffer.alloc(4 * 1024 * 1024);
  let applied = 0;
  try {
    await out.truncate(capacity);
    let prevChange: string | null = null;
    for (const file of files) {
      const { header, dataOffset } = await readExtentsHeader(file);
      if (header.capacity_bytes !== capacity) throw new Error(`${file}: disk capacity changed inside the chain`);
      if (header.kind === "incremental" && header.parent_change_id !== prevChange) throw new Error(`${file}: changeId chain is broken`);
      prevChange = header.change_id;
      const fh = await fs.promises.open(file, "r");
      try {
        let pos = dataOffset;
        const recHdr = Buffer.alloc(16);
        for (;;) {
          const r = await fh.read(recHdr, 0, 16, pos);
          if (r.bytesRead !== 16) throw new Error(`${file}: truncated record`);
          pos += 16;
          const offset = Number(recHdr.readBigUInt64BE(0));
          const length = Number(recHdr.readBigUInt64BE(8));
          if (length === 0) break;
          if (offset + length > capacity) throw new Error(`${file}: record outside the disk`);
          let done = 0;
          while (done < length) {
            const n = Math.min(slice.length, length - done);
            const rr = await fh.read(slice, 0, n, pos + done);
            if (rr.bytesRead !== n) throw new Error(`${file}: truncated data`);
            await out.write(slice, 0, n, offset + done);
            done += n;
          }
          pos += length;
          applied += length;
        }
      } finally {
        await fh.close();
      }
    }
  } finally {
    await out.close();
  }
  return { capacity_bytes: capacity, applied_bytes: applied };
}

/** One CBT backup point of one disk, streamed to `outPath`. */
export async function cbtBackupDisk(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  opts: { disk_key: string; kind: "full" | "incremental"; parent_change_id: string | null; point_id: string; outPath: string },
): Promise<CbtBackupResult> {
  if (!transport.canExecuteLiveHttp()) {
    throw new Error("Live hypervisor HTTP is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to run vSphere CBT backups.");
  }
  const vmRef = transport.vmRef(vm);
  const soapOps: string[] = [];
  return transport.withSoap(host, async (soap) => {
    const call = (op: string, xml: string) => {
      soapOps.push(op);
      return soap.call(xml);
    };
    const cfg = await soap.retrieveProps("VirtualMachine", [vmRef], ["config.changeTrackingEnabled"]);
    const enabled = (cfg[0]?.text("config.changeTrackingEnabled") ?? "").trim() === "true";
    let enabledNow = false;
    if (!enabled) {
      if (opts.kind === "incremental") throw new Error(`CBT is not enabled on ${vmRef}; the chain needs a new full backup`);
      const t = await call("ReconfigVM_Task", `<vim25:ReconfigVM_Task><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:spec><vim25:changeTrackingEnabled>true</vim25:changeTrackingEnabled></vim25:spec></vim25:ReconfigVM_Task>`);
      await soap.waitTask(taskRef(t, "ReconfigVM_Task"));
      enabledNow = true;
    }
    const snapName = `opensphere-cbt-${opts.point_id}`;
    const ct = await call(
      "CreateSnapshot_Task",
      `<vim25:CreateSnapshot_Task><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:name>${xmlEscape(snapName)}</vim25:name><vim25:description>OpenSphere CBT backup point</vim25:description><vim25:memory>false</vim25:memory><vim25:quiesce>true</vim25:quiesce></vim25:CreateSnapshot_Task>`,
    );
    const created = await soap.waitTask(taskRef(ct, "CreateSnapshot_Task"));
    const snapRef = assertVcenterSafeId(xmlUnescape(xmlTag(created.resultXml, "val") ?? created.resultXml).trim(), "snapshot MoRef");
    try {
      const snapObjs = await soap.retrieveProps("VirtualMachineSnapshot", [snapRef], ["config.hardware.device"]);
      const disks = parseVirtualDisks(snapObjs[0]?.props.get("config.hardware.device") ?? "");
      const disk = /^disk(\d+)$/.test(opts.disk_key)
        ? disks[Number(opts.disk_key.slice(4))]
        : disks.find((d) => String(d.device_key) === opts.disk_key);
      if (!disk) throw new Error(`VM ${vmRef} has no virtual disk ${opts.disk_key}`);
      if (!disk.change_id) throw new Error(`Disk ${opts.disk_key} of ${vmRef} reports no CBT changeId`);
      if (!(disk.capacity_bytes > 0)) throw new Error(`Disk ${opts.disk_key} of ${vmRef} reports no capacity`);
      const location = flatVmdkLocation(disk.file_name);
      const dc = await datacenterName(soap);
      soapOps.push("QueryChangedDiskAreas");
      const areas = await queryChangedDiskAreas(soap, vmRef, snapRef, disk.device_key, disk.capacity_bytes, opts.kind === "full" ? "*" : String(opts.parent_change_id));
      const header: ExtentsHeader = {
        vm_external_id: vmRef,
        disk_key: opts.disk_key,
        device_key: disk.device_key,
        capacity_bytes: disk.capacity_bytes,
        kind: opts.kind,
        change_id: disk.change_id,
        parent_change_id: opts.kind === "incremental" ? opts.parent_change_id : null,
        created_at: new Date().toISOString(),
      };
      const url = folderUrl(location.datastore, location.path, dc);
      const written = await writeExtentsFile(opts.outPath, header, areas, (a) =>
        soap.fetchWithCookie(url, { method: "GET", headers: { Range: `bytes=${a.start}-${a.start + a.length - 1}` }, redirect: "error", timeoutMs: 24 * 3600_000 }),
      );
      return { header, areas: areas.length, changed_bytes: written.changed_bytes, file_bytes: written.file_bytes, sha256: written.sha256, cbt_enabled_now: enabledNow, soap_ops: soapOps };
    } finally {
      const rt = await call(
        "RemoveSnapshot_Task",
        `<vim25:RemoveSnapshot_Task><vim25:_this type="VirtualMachineSnapshot">${xmlEscape(snapRef)}</vim25:_this><vim25:removeChildren>false</vim25:removeChildren><vim25:consolidate>true</vim25:consolidate></vim25:RemoveSnapshot_Task>`,
      ).catch(() => "");
      if (rt) await soap.waitTask(taskRef(rt, "RemoveSnapshot_Task")).catch(() => undefined);
    }
  });
}
