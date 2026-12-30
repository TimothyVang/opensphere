// In-process fake vSphere GuestOperationsManager (SOAP over an injected fetch; no sockets, no real vCenter or guest).
// Implements just what guest exec needs: RetrieveServiceContent (with guestOperationsManager), Login/Logout,
// RetrievePropertiesEx of the GuestOperationsManager, CreateTemporaryFileInGuest, InitiateFileTransferToGuest /
// FromGuest (+ the guestFile PUT/GET URLs), StartProgramInGuest, ListProcessesInGuest, TerminateProcessInGuest and
// DeleteFileInGuest. Guest credentials are checked against `username` / `password`.

export interface FakeGuestProgram {
  programPath: string;
  arguments: string;
  /** Content of the file redirected to stdin, if any. */
  stdin: string | null;
}

export interface FakeGuestOutcome {
  exitCode: number;
  stdout?: string;
  stderr?: string;
  /** ListProcessesInGuest polls that still report the process running. Infinity = never exits. */
  runningPolls?: number;
}

export interface FakeGuestOpsOptions {
  username: string;
  password: string;
  run(p: FakeGuestProgram): FakeGuestOutcome;
  /** Make the InvalidGuestLogin fault echo the supplied password (to prove callers scrub it). */
  echoPasswordInFault?: boolean;
  /** VM morefs whose temp files get Windows paths. */
  windowsVms?: string[];
}

export interface FakeGuestOps {
  fetchFn: (input: string | URL, init?: RequestInit) => Promise<Response>;
  ops: string[];
  bodies: string[];
  programs: FakeGuestProgram[];
  files: Map<string, string>;
  deleted: string[];
  terminated: number[];
}

function envelope(inner: string, cookie?: string): Response {
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
    { status: 200, headers: { "content-type": "text/xml; charset=utf-8", ...(cookie ? { "set-cookie": cookie } : {}) } },
  );
}

const fault = (msg: string) => new Response(`<soapenv:Envelope><soapenv:Body><soapenv:Fault><faultstring>${msg}</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`, { status: 500 });

const unescape = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
const tag = (xml: string, name: string) => {
  const m = new RegExp(`<vim25:${name}(?:\\s[^>]*)?>([\\s\\S]*?)</vim25:${name}>`).exec(xml);
  return m ? unescape(m[1]!) : null;
};

export function createFakeGuestOps(opts: FakeGuestOpsOptions): FakeGuestOps {
  const ops: string[] = [];
  const bodies: string[] = [];
  const programs: FakeGuestProgram[] = [];
  const files = new Map<string, string>();
  const deleted: string[] = [];
  const terminated: number[] = [];
  const procs = new Map<number, { outcome: FakeGuestOutcome; polls: number; cmd: string }>();
  const uploads = new Map<string, string>();
  const downloads = new Map<string, string>();
  let seq = 0;
  let pidSeq = 7000;

  const checkAuth = (body: string): Response | null => {
    const user = tag(body, "username");
    const pass = tag(body, "password");
    if (user === opts.username && pass === opts.password) return null;
    return fault(`InvalidGuestLogin: Failed to authenticate with the guest operating system using the supplied credentials${opts.echoPasswordInFault ? ` (password '${pass}')` : ""}`);
  };

  const handleSoap = (body: string): Response => {
    const op = /<vim25:(\w+)>/.exec(body)?.[1] ?? "unknown";
    ops.push(op);
    bodies.push(body);
    if (/InGuest$|FromGuest$|ToGuest$/.test(op)) {
      const denied = checkAuth(body);
      if (denied) return denied;
    }
    switch (op) {
      case "RetrieveServiceContent":
        return envelope(
          `<RetrieveServiceContentResponse><returnval><rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><sessionManager type="SessionManager">SessionManager</sessionManager><guestOperationsManager type="GuestOperationsManager">guestOperationsManager</guestOperationsManager></returnval></RetrieveServiceContentResponse>`,
        );
      case "Login":
        return envelope("<LoginResponse/>", 'vmware_soap_session="fake-go"; Path=/');
      case "Logout":
        return envelope("<LogoutResponse/>");
      case "RetrievePropertiesEx": {
        const type = /<vim25:type>(\w+)<\/vim25:type>/.exec(body)?.[1] ?? "";
        if (type !== "GuestOperationsManager") return envelope("<RetrievePropertiesExResponse><returnval/></RetrievePropertiesExResponse>");
        return envelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="GuestOperationsManager">guestOperationsManager</obj><propSet><name>fileManager</name><val type="GuestFileManager" xsi:type="ManagedObjectReference">guestOperationsFileManager</val></propSet><propSet><name>processManager</name><val type="GuestProcessManager" xsi:type="ManagedObjectReference">guestOperationsProcessManager</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
      case "CreateTemporaryFileInGuest": {
        const prefix = tag(body, "prefix") ?? "tmp";
        const suffix = tag(body, "suffix") ?? "";
        const windows = (opts.windowsVms ?? []).includes((tag(body, "vm") ?? "").trim());
        const p = windows ? `C:\\Windows\\Temp\\${prefix}${++seq}${suffix}` : `/tmp/vmware-root/${prefix}${++seq}${suffix}`;
        files.set(p, "");
        return envelope(`<CreateTemporaryFileInGuestResponse><returnval>${p}</returnval></CreateTemporaryFileInGuestResponse>`);
      }
      case "InitiateFileTransferToGuest": {
        const p = tag(body, "guestFilePath") ?? "";
        if (!files.has(p)) return fault("FileNotFound");
        const id = `up-${++seq}`;
        uploads.set(id, p);
        return envelope(`<InitiateFileTransferToGuestResponse><returnval>https://*/guestFile?id=${id}&amp;token=x</returnval></InitiateFileTransferToGuestResponse>`);
      }
      case "InitiateFileTransferFromGuest": {
        const p = tag(body, "guestFilePath") ?? "";
        const content = files.get(p);
        if (content === undefined) return fault("FileNotFound");
        const id = `dl-${++seq}`;
        downloads.set(id, p);
        return envelope(
          `<InitiateFileTransferFromGuestResponse><returnval><attributes xsi:type="GuestPosixFileAttributes"><modificationTime>2026-01-01T00:00:00Z</modificationTime></attributes><size>${Buffer.byteLength(content)}</size><url>https://*/guestFile?id=${id}&amp;token=y</url></returnval></InitiateFileTransferFromGuestResponse>`,
        );
      }
      case "StartProgramInGuest": {
        const programPath = tag(body, "programPath") ?? "";
        const args = tag(body, "arguments") ?? "";
        // redirections the guest shell would perform: "> file", "2> file", "< file" for temp files we created
        let stdin: string | null = null;
        const outs: { out?: string; err?: string } = {};
        for (const p of files.keys()) {
          const esc = p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
          // quotes and backslashes may sit between the operator and the path (POSIX quoting nested in sh -c)
          const q = String.raw`["'\\]*`;
          if (new RegExp(String.raw`2>\s*` + q + esc).test(args)) outs.err = p;
          else if (new RegExp(String.raw`>\s*` + q + esc).test(args)) outs.out = p;
          else if (new RegExp(String.raw`<\s*` + q + esc).test(args)) stdin = files.get(p) ?? "";
        }
        const prog: FakeGuestProgram = { programPath, arguments: args, stdin };
        programs.push(prog);
        const outcome = opts.run(prog);
        if (outs.out) files.set(outs.out, outcome.stdout ?? "");
        if (outs.err) files.set(outs.err, outcome.stderr ?? "");
        const pid = ++pidSeq;
        procs.set(pid, { outcome, polls: 0, cmd: `${programPath} ${args}` });
        return envelope(`<StartProgramInGuestResponse><returnval>${pid}</returnval></StartProgramInGuestResponse>`);
      }
      case "ListProcessesInGuest": {
        const pids = [...body.matchAll(/<vim25:pids>(\d+)<\/vim25:pids>/g)].map((m) => Number(m[1]));
        const items = pids
          .map((pid) => {
            const p = procs.get(pid);
            if (!p) return "";
            p.polls += 1;
            const done = p.polls > (p.outcome.runningPolls ?? 1);
            return `<returnval><name>proc</name><pid>${pid}</pid><owner>root</owner><cmdLine>${p.cmd.replace(/&/g, "&amp;").replace(/</g, "&lt;")}</cmdLine><startTime>2026-01-01T00:00:00Z</startTime>${done ? `<endTime>2026-01-01T00:00:01Z</endTime><exitCode>${p.outcome.exitCode}</exitCode>` : ""}</returnval>`;
          })
          .join("");
        return envelope(`<ListProcessesInGuestResponse>${items}</ListProcessesInGuestResponse>`);
      }
      case "TerminateProcessInGuest":
        terminated.push(Number(tag(body, "pid")));
        return envelope("<TerminateProcessInGuestResponse/>");
      case "DeleteFileInGuest":
        deleted.push(tag(body, "filePath") ?? "");
        return envelope("<DeleteFileInGuestResponse/>");
      default:
        return fault(`Unhandled SOAP operation ${op}`);
    }
  };

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = (init?.method ?? "GET").toUpperCase();
    if (url.pathname === "/sdk" && method === "POST") return handleSoap(String(init?.body ?? ""));
    if (url.pathname === "/guestFile") {
      const id = url.searchParams.get("id") ?? "";
      if (method === "PUT" && uploads.has(id)) {
        const body = init?.body;
        files.set(uploads.get(id)!, typeof body === "string" ? body : Buffer.from(body as Uint8Array).toString("utf8"));
        return new Response("", { status: 200 });
      }
      if (method === "GET" && downloads.has(id)) return new Response(files.get(downloads.get(id)!) ?? "", { status: 200 });
      return new Response("gone", { status: 404 });
    }
    if (url.pathname.startsWith("/api/")) return new Response(JSON.stringify({ error_type: "UNAUTHENTICATED" }), { status: 401 });
    return new Response("not found", { status: 404 });
  };

  return { fetchFn, ops, bodies, programs, files, deleted, terminated };
}
