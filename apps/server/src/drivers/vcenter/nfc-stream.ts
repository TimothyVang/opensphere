/**
 * Streaming HttpNfcLease export (gap audit row 10): every VMDK the lease offers is piped from the NFC GET response
 * straight into a caller-supplied Writable (a file on disk, a tar entry, a counter in tests) with backpressure. No
 * whole-disk Buffer exists, so there is no size ceiling: the `OPENSPHERE_MAX_NFC_DISK_BYTES` / 2 GiB bound of the
 * buffered `exportVmViaHttpNfc` does not apply here.
 *
 * Lease progress: HttpNfcLeaseProgress is sent whenever the overall percentage (bytes received / fileSize the lease
 * announced) moves by at least one point, plus a heartbeat timer with the current percentage so a slow disk does not
 * let the lease time out.
 */
import crypto from "node:crypto";
import { Readable, Transform, type Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { ReadableStream as NodeWebReadableStream } from "node:stream/web";
import { recordDriverOpMetric } from "../../observability/metrics.js";
import {
  abortLeaseQuietly,
  buildFallbackOvf2Xml,
  buildTrustedNfcHosts,
  parseKdmvCapacityBytes,
  sanitizeArchiveEntryFilename,
  sendLeaseProgress,
  validateTrustedNfcUrl,
  waitForHttpNfcLeaseReady,
} from "./ovf-nfc.js";
import { VcenterTransport, assertVcenterSafeId, xmlEscape, xmlTag, xmlUnescape } from "./transport.js";
import type { HypervisorHost, HypervisorVmSpec, VcenterSoapSession } from "./types.js";

export interface StreamedNfcDisk {
  file_id: string;
  filename: string;
  device_key: string;
  bytes: number;
  sha256: string;
  capacity_bytes: number;
}

export interface NfcStreamExportResult {
  vm_external_id: string;
  ovf_xml: string;
  disks: StreamedNfcDisk[];
  /** Every HttpNfcLeaseProgress percentage that was sent, in order. */
  lease_progress: number[];
}

export interface NfcDiskSinkRequest {
  index: number;
  filename: string;
  /** fileSize announced by the lease (0 when unknown). */
  expected_bytes: number;
}

export type NfcDiskSinkFactory = (disk: NfcDiskSinkRequest) => Writable | Promise<Writable>;

/**
 * Pipe a fetch Response body into `sink`, hashing and counting on the way. Backpressure comes from `pipeline`: the
 * HTTP body is only read as fast as the sink drains. `onBytes` sees the running total; `head` keeps the first 512
 * bytes (VMDK header) for capacity detection.
 */
export async function streamResponseToSink(
  res: Response,
  sink: Writable,
  onBytes?: (total: number) => void,
): Promise<{ bytes: number; sha256: string; head: Buffer }> {
  if (!res.body) throw new Error("NFC response has no body to stream");
  const hash = crypto.createHash("sha256");
  let bytes = 0;
  const headParts: Buffer[] = [];
  let headLen = 0;
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      hash.update(chunk);
      bytes += chunk.length;
      if (headLen < 512) {
        const part = chunk.subarray(0, 512 - headLen);
        headParts.push(Buffer.from(part));
        headLen += part.length;
      }
      onBytes?.(bytes);
      cb(null, chunk);
    },
  });
  await pipeline(Readable.fromWeb(res.body as unknown as NodeWebReadableStream<Uint8Array>), meter, sink);
  return { bytes, sha256: hash.digest("hex"), head: Buffer.concat(headParts, headLen) };
}

/** Lease progress reporter: sends at most one HttpNfcLeaseProgress at a time, only when the percentage rises. */
function leaseProgressReporter(soap: VcenterSoapSession, leaseRef: string) {
  const sent: number[] = [];
  let current = 0;
  let inFlight: Promise<void> | null = null;
  const send = (pct: number) => {
    sent.push(pct);
    inFlight = sendLeaseProgress(soap, leaseRef, pct)
      .catch(() => undefined)
      .finally(() => {
        inFlight = null;
      });
  };
  return {
    sent,
    update(pct: number) {
      const p = Math.max(0, Math.min(99, Math.floor(pct)));
      if (p <= current || inFlight) return;
      current = p;
      send(p);
    },
    heartbeat() {
      if (!inFlight) send(current);
    },
    async settle() {
      await inFlight;
    },
  };
}

export async function exportVmDisksViaHttpNfcStream(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  openSink: NfcDiskSinkFactory,
): Promise<NfcStreamExportResult> {
  if (!transport.canExecuteLiveHttp()) {
    recordDriverOpMetric("esxi-bridge", "exportVmViaHttpNfcStream", "dry_run");
    throw new Error("Live hypervisor HTTP is disabled; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to export VMs via vCenter HttpNfcLease.");
  }
  const vmRef = transport.vmRef(vm);
  const safeBaseName = vm.name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 48) || vmRef;
  try {
    const result = await transport.withSoap(host, async (soap) => {
      const exportXml = await soap.call(`<vim25:ExportVm><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this></vim25:ExportVm>`);
      const rawLease = xmlTag(exportXml, "returnval");
      const leaseRef = rawLease && rawLease.trim() ? assertVcenterSafeId(xmlUnescape(rawLease).trim(), "HttpNfcLease ref") : "";
      if (!leaseRef) throw new Error(`vCenter ExportVm for ${vmRef} returned no HttpNfcLease reference`);
      const progress = leaseProgressReporter(soap, leaseRef);
      const heartbeatMs = Math.max(50, Number(process.env.OPENSPHERE_NFC_HEARTBEAT_MS || 15_000) || 15_000);
      const timer = setInterval(() => progress.heartbeat(), heartbeatMs);
      timer.unref?.();
      try {
        const ready = await waitForHttpNfcLeaseReady(soap, leaseRef);
        const diskUrls = ready.deviceUrls.filter((u) => u.disk);
        if (diskUrls.length === 0) throw new Error(`vCenter HttpNfcLease ${leaseRef} returned no exportable VMDK device URLs`);
        const trustedHosts = await buildTrustedNfcHosts(transport, host, soap, diskUrls);
        const resolved = diskUrls.map((u) => validateTrustedNfcUrl(soap.resolveNfcUrl(u.url), soap.baseUrl, trustedHosts));
        const expectedTotal = diskUrls.reduce((s, u) => s + (u.fileSize > 0 ? u.fileSize : 0), 0);
        progress.update(5);

        const disks: StreamedNfcDisk[] = [];
        const usedNames = new Set<string>();
        let doneBytes = 0;
        for (let i = 0; i < diskUrls.length; i += 1) {
          const entry = diskUrls[i]!;
          let filename = sanitizeArchiveEntryFilename(entry.url, `${safeBaseName}-disk${i + 1}.vmdk`);
          if (usedNames.has(filename)) filename = `${safeBaseName}-disk${i + 1}.vmdk`;
          usedNames.add(filename);
          const res = await soap.fetchWithCookie(resolved[i]!, { method: "GET", redirect: "error", timeoutMs: 24 * 3600_000 });
          if (!res.ok) throw new Error(`HttpNfcLease VMDK download failed (${resolved[i]}): ${await VcenterTransport.errorText(res)}`);
          const sink = await openSink({ index: i, filename, expected_bytes: entry.fileSize });
          const streamed = await streamResponseToSink(res, sink, (n) => {
            const pct = expectedTotal > 0 ? 5 + (90 * Math.min(expectedTotal, doneBytes + n)) / expectedTotal : 5 + (90 * (i + 0.5)) / diskUrls.length;
            progress.update(pct);
          });
          doneBytes += streamed.bytes;
          progress.update(expectedTotal > 0 ? 5 + (90 * Math.min(expectedTotal, doneBytes)) / expectedTotal : 5 + (90 * (i + 1)) / diskUrls.length);
          disks.push({
            file_id: entry.targetId || `file${i + 1}`,
            filename,
            device_key: entry.key || entry.importKey || `/disk-${i}`,
            bytes: streamed.bytes,
            sha256: streamed.sha256,
            capacity_bytes: parseKdmvCapacityBytes(streamed.head) ?? (entry.fileSize > 0 ? entry.fileSize : Math.max(1, vm.disk_gb || 1) * 1_073_741_824),
          });
        }
        await progress.settle();

        const ovfFilesXml = disks
          .map((d) => `<vim25:ovfFiles><vim25:deviceId>${xmlEscape(d.device_key)}</vim25:deviceId><vim25:path>${xmlEscape(d.filename)}</vim25:path><vim25:size>${d.bytes}</vim25:size><vim25:capacity>${d.capacity_bytes}</vim25:capacity></vim25:ovfFiles>`)
          .join("");
        let ovfXml = "";
        try {
          const descResp = await soap.call(
            `<vim25:CreateDescriptor><vim25:_this type="OvfManager">${xmlEscape(soap.serviceContent.ovfManager)}</vim25:_this><vim25:obj type="VirtualMachine">${xmlEscape(vmRef)}</vim25:obj><vim25:cdp>${ovfFilesXml}</vim25:cdp></vim25:CreateDescriptor>`,
          );
          const raw = xmlTag(xmlTag(descResp, "returnval") ?? descResp, "ovfDescriptor");
          if (raw && raw.trim()) ovfXml = xmlUnescape(raw).trim();
        } catch {
          ovfXml = "";
        }
        if (!ovfXml) {
          // buildFallbackOvf2Xml only reads vmdk_bytes.length (the File ovf:size); the bytes are on disk, not here.
          ovfXml = buildFallbackOvf2Xml(vm, disks.map((d) => ({ file_id: d.file_id, filename: d.filename, vmdk_bytes: { length: d.bytes } as Buffer, capacity_bytes: d.capacity_bytes })));
        }
        await soap.call(`<vim25:HttpNfcLeaseComplete><vim25:_this type="HttpNfcLease">${xmlEscape(leaseRef)}</vim25:_this></vim25:HttpNfcLeaseComplete>`);
        return { vm_external_id: vmRef, ovf_xml: ovfXml, disks, lease_progress: progress.sent };
      } catch (err) {
        await progress.settle().catch(() => undefined);
        await abortLeaseQuietly(soap, leaseRef);
        throw err;
      } finally {
        clearInterval(timer);
      }
    });
    recordDriverOpMetric("esxi-bridge", "exportVmViaHttpNfcStream", "success");
    return result;
  } catch (err) {
    recordDriverOpMetric("esxi-bridge", "exportVmViaHttpNfcStream", "error");
    throw err;
  }
}
