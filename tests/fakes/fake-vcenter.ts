// In-process fake vCenter for backup tests: SOAP (lease, CBT, snapshots, tasks), HttpNfcLease VMDK streams generated on
// the fly, and datastore /folder range reads. Served through an injected fetch; no sockets, no real vCenter.
import crypto from "node:crypto";

export interface FakeVcenterOptions {
  /** Size of the generated NFC VMDK stream. */
  nfcDiskBytes?: number;
  /** Chunk size of the generated stream. */
  nfcChunkBytes?: number;
  /** Flat disk image for CBT range reads (mutable by the test). */
  flat?: Buffer;
  deviceKey?: number;
  diskFileName?: string;
}

export interface FakeVcenter {
  fetchFn: (input: string | URL, init?: RequestInit) => Promise<Response>;
  soapOps: string[];
  leaseProgress: number[];
  rangeRequests: string[];
  folderUrls: string[];
  queryChangeIds: string[];
  /** sha256 of the generated NFC stream, available once it has been fully read. */
  nfcSha256(): string | null;
  /** CBT state the test drives. */
  cbt: {
    enabled: boolean;
    /** changeId reported by the next snapshot. */
    nextChangeId: string;
    /** changed areas returned per requested changeId ("*" = allocated). */
    areas: Map<string, Array<{ start: number; length: number }>>;
  };
}

function envelope(inner: string, cookie?: string): Response {
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
    { status: 200, headers: { "content-type": "text/xml; charset=utf-8", ...(cookie ? { "set-cookie": cookie } : {}) } },
  );
}

function fault(msg: string): Response {
  return new Response(`<faultstring>${msg}</faultstring>`, { status: 500 });
}

function header(init: RequestInit | undefined, name: string): string | undefined {
  const h = init?.headers;
  if (!h) return undefined;
  if (h instanceof Headers) return h.get(name) ?? undefined;
  if (Array.isArray(h)) return h.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
  for (const [k, v] of Object.entries(h)) if (k.toLowerCase() === name.toLowerCase()) return String(v);
  return undefined;
}

export function createFakeVcenter(opts: FakeVcenterOptions = {}): FakeVcenter {
  const nfcBytes = opts.nfcDiskBytes ?? 1024 * 1024;
  const chunk = opts.nfcChunkBytes ?? 1024 * 1024;
  const deviceKey = opts.deviceKey ?? 2000;
  const diskFileName = opts.diskFileName ?? "[ds1] cbt-vm/cbt-vm.vmdk";
  const soapOps: string[] = [];
  const leaseProgress: number[] = [];
  const rangeRequests: string[] = [];
  const folderUrls: string[] = [];
  const queryChangeIds: string[] = [];
  const tasks = new Map<string, string>();
  let taskSeq = 1;
  let snapSeq = 1;
  let nfcHash: string | null = null;
  const snapChangeIds = new Map<string, string>();
  const cbt = { enabled: false, nextChangeId: "52 aa bb/1", areas: new Map<string, Array<{ start: number; length: number }>>() };

  const newTask = (result: string) => {
    const id = `task-${taskSeq++}`;
    tasks.set(id, result);
    return id;
  };

  const handleSoap = (body: string): Response => {
    const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "unknown";
    soapOps.push(op);
    switch (op) {
      case "RetrieveServiceContent":
        return envelope(`<RetrieveServiceContentResponse><returnval><sessionManager type="SessionManager">SessionManager</sessionManager><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><rootFolder type="Folder">group-d1</rootFolder><viewManager type="ViewManager">ViewManager</viewManager><ovfManager type="OvfManager">OvfManager</ovfManager></returnval></RetrieveServiceContentResponse>`);
      case "Login":
        return envelope("<LoginResponse/>", 'vmware_soap_session="fake"; Path=/');
      case "Logout":
        return envelope("<LogoutResponse/>");
      case "CreateContainerView":
        return fault("NotSupported");
      case "ExportVm":
        return envelope(`<ExportVmResponse><returnval type="HttpNfcLease">lease-1</returnval></ExportVmResponse>`);
      case "HttpNfcLeaseProgress":
        leaseProgress.push(Number(/<vim25:percent>(\d+)</.exec(body)?.[1] ?? "-1"));
        return envelope("<HttpNfcLeaseProgressResponse/>");
      case "HttpNfcLeaseComplete":
        return envelope("<HttpNfcLeaseCompleteResponse/>");
      case "HttpNfcLeaseAbort":
        return envelope("<HttpNfcLeaseAbortResponse/>");
      case "CreateDescriptor":
        return envelope("<CreateDescriptorResponse><returnval><ovfDescriptor></ovfDescriptor></returnval></CreateDescriptorResponse>");
      case "ReconfigVM_Task":
        if (body.includes("<vim25:changeTrackingEnabled>true</vim25:changeTrackingEnabled>")) cbt.enabled = true;
        return envelope(`<ReconfigVM_TaskResponse><returnval type="Task">${newTask("")}</returnval></ReconfigVM_TaskResponse>`);
      case "CreateSnapshot_Task": {
        const snap = `snapshot-${snapSeq++}`;
        snapChangeIds.set(snap, cbt.nextChangeId);
        return envelope(`<CreateSnapshot_TaskResponse><returnval type="Task">${newTask(`<val type="VirtualMachineSnapshot" xsi:type="ManagedObjectReference">${snap}</val>`)}</returnval></CreateSnapshot_TaskResponse>`);
      }
      case "RemoveSnapshot_Task":
        return envelope(`<RemoveSnapshot_TaskResponse><returnval type="Task">${newTask("")}</returnval></RemoveSnapshot_TaskResponse>`);
      case "QueryChangedDiskAreas": {
        const changeId = /<vim25:changeId>([^<]*)</.exec(body)?.[1] ?? "";
        const start = Number(/<vim25:startOffset>(\d+)</.exec(body)?.[1] ?? "0");
        queryChangeIds.push(changeId.replace(/&amp;/g, "&"));
        const all = cbt.areas.get(changeId) ?? [];
        const cap = opts.flat?.length ?? 0;
        // two pages: areas below / above the middle of the disk, to exercise startOffset paging
        const half = Math.floor(cap / 2);
        const [pStart, pLen] = start < half ? [0, half] : [half, cap - half];
        const areas = all.filter((a) => a.start >= pStart && a.start < pStart + pLen);
        return envelope(
          `<QueryChangedDiskAreasResponse><returnval><startOffset>${pStart}</startOffset><length>${pLen}</length>${areas.map((a) => `<changedArea><start>${a.start}</start><length>${a.length}</length></changedArea>`).join("")}</returnval></QueryChangedDiskAreasResponse>`,
        );
      }
      case "RetrievePropertiesEx": {
        const type = /<vim25:type>(\w+)<\/vim25:type>/.exec(body)?.[1] ?? "";
        const obj = /<vim25:obj type="\w+">([^<]+)</.exec(body)?.[1] ?? "";
        const objXml = (props: string) => envelope(`<RetrievePropertiesExResponse><returnval><objects><obj type="${type}">${obj}</obj>${props}</objects></returnval></RetrievePropertiesExResponse>`);
        if (type === "HttpNfcLease") {
          const info = `<entity type="VirtualMachine">vm-201</entity><deviceUrl><key>/vm-201/VirtualLsiLogicController0:0</key><importKey>/disk-0</importKey><url>https://*/nfc/lease-1/disk-0.vmdk</url><disk>true</disk><targetId>file1</targetId><fileSize>${nfcBytes}</fileSize></deviceUrl>`;
          return objXml(`<propSet><name>state</name><val>ready</val></propSet><propSet><name>info</name><val xsi:type="HttpNfcLeaseInfo">${info}</val></propSet>`);
        }
        if (type === "Task") {
          const result = tasks.get(obj) ?? "";
          return objXml(`<propSet><name>info.state</name><val>success</val></propSet>${result ? `<propSet><name>info.result</name>${result}</propSet>` : ""}`);
        }
        if (type === "VirtualMachine") {
          return objXml(`<propSet><name>config.changeTrackingEnabled</name><val>${cbt.enabled}</val></propSet>`);
        }
        if (type === "VirtualMachineSnapshot") {
          const cid = snapChangeIds.get(obj) ?? "";
          const cap = opts.flat?.length ?? 0;
          const dev = `<VirtualDevice xsi:type="VirtualDisk"><key>${deviceKey}</key><deviceInfo><label>Hard disk 1</label></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>${diskFileName}</fileName><changeId>${cid}</changeId></backing><capacityInBytes>${cap}</capacityInBytes></VirtualDevice>`;
          return objXml(`<propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">${dev}</val></propSet>`);
        }
        return envelope("<RetrievePropertiesExResponse><returnval/></RetrievePropertiesExResponse>");
      }
      default:
        return fault(`Unhandled SOAP operation ${op}`);
    }
  };

  const nfcStream = (): ReadableStream<Uint8Array> => {
    const hash = crypto.createHash("sha256");
    let sent = 0;
    let i = 0;
    return new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent >= nfcBytes) {
          nfcHash = hash.digest("hex");
          controller.close();
          return;
        }
        const n = Math.min(chunk, nfcBytes - sent);
        const buf = Buffer.allocUnsafe(n);
        buf.fill((i * 31 + 7) & 0xff);
        if (i === 0 && n >= 4) buf.writeUInt32LE(0x12345678, 0);
        hash.update(buf);
        sent += n;
        i += 1;
        controller.enqueue(buf);
      },
    });
  };

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = (init?.method ?? "GET").toUpperCase();
    if (url.pathname === "/sdk" && method === "POST") return handleSoap(String(init?.body ?? ""));
    if (url.pathname.startsWith("/api/")) return new Response(JSON.stringify({ error_type: "UNAUTHENTICATED" }), { status: 401 });
    if (url.pathname === "/nfc/lease-1/disk-0.vmdk" && method === "GET") {
      return new Response(nfcStream(), { status: 200, headers: { "content-type": "application/octet-stream" } });
    }
    if (url.pathname.startsWith("/folder/") && method === "GET") {
      folderUrls.push(`${url.pathname}${url.search}`);
      const flat = opts.flat;
      if (!flat) return new Response("no disk", { status: 404 });
      const range = header(init, "range") ?? "";
      rangeRequests.push(range);
      const m = /^bytes=(\d+)-(\d+)$/.exec(range);
      if (!m) return new Response(new Uint8Array(flat), { status: 200 });
      const s = Number(m[1]);
      const e = Number(m[2]);
      return new Response(new Uint8Array(flat.subarray(s, e + 1)), { status: 206, headers: { "content-range": `bytes ${s}-${e}/${flat.length}` } });
    }
    return new Response("not found", { status: 404 });
  };

  return { fetchFn, soapOps, leaseProgress, rangeRequests, folderUrls, queryChangeIds, nfcSha256: () => nfcHash, cbt };
}
