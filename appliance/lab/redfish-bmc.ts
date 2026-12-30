/**
 * LAB ONLY — a minimal DMTF Redfish BMC for OpenSphere's multi-host lab.
 *
 * Each lab "server" is a privileged container; this service plays its out-of-band BMC on a
 * separate network. ComputerSystem.Reset ForceOff kills the container (every process in it —
 * hostd and all QEMU guests — dies at once, like pulling power); On starts it again.
 * It implements only the Redfish subset that OpenSphere's fence agent uses:
 *   GET  /redfish/v1, /redfish/v1/Systems, /redfish/v1/Systems/{id}
 *   POST /redfish/v1/Systems/{id}/Actions/ComputerSystem.Reset {ResetType}
 *
 * Env: BMC_PORT (8000), BMC_USER, BMC_PASSWORD, BMC_SYSTEMS="h1=oslab-h1,h2=oslab-h2"
 *      BMC_BACKEND=govc maps systems to vSphere VMs instead of containers (nested-host lab on ESXi).
 */
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.BMC_PORT || 8000);
const USER = process.env.BMC_USER || "root";
const PASS = process.env.BMC_PASSWORD || "calvin";
const SYSTEMS = new Map(
  (process.env.BMC_SYSTEMS || "")
    .split(",")
    .map((s) => s.split("="))
    .filter((p) => p.length === 2 && /^[\w.-]+$/.test(p[0]) && /^[\w.-]+$/.test(p[1])) as Array<[string, string]>,
);
const audit: Array<{ at: string; system: string; action: string; result: string }> = [];

function docker(method: string, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath: "/var/run/docker.sock", path, method, headers: { "Content-Type": "application/json" } }, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode || 0, body: b }));
    });
    req.on("error", reject);
    req.end();
  });
}

/**
 * BMC_BACKEND=govc: the "servers" are VMs on a vSphere/ESXi host (nested OpenSphere hosts). Power actions go
 * through the vSphere API via govc (GOVC_BIN, plus the usual GOVC_URL/GOVC_USERNAME/GOVC_PASSWORD env), so a
 * ForceOff is a hard power-off of the VM: every process in the nested host stops at once.
 */
const BACKEND = process.env.BMC_BACKEND === "govc" ? "govc" : "docker";
const GOVC = process.env.GOVC_BIN || "govc";

async function govc(args: string[]): Promise<{ code: number; out: string }> {
  const { execFile } = await import("node:child_process");
  return new Promise((resolve) => {
    execFile(GOVC, args, { timeout: 60_000 }, (err, stdout, stderr) =>
      resolve({ code: err ? ((err as { code?: number }).code ?? 1) : 0, out: `${stdout}${stderr}`.trim() }),
    );
  });
}

async function govcPowerState(vm: string): Promise<"On" | "Off"> {
  const r = await govc(["vm.info", "-json", vm]);
  const st = /"powerState"\s*:\s*"(\w+)"/i.exec(r.out)?.[1] ?? "";
  return st === "poweredOn" ? "On" : "Off"; // suspended (a hung host) counts as Off for Redfish, like a frozen box
}

async function govcReset(vm: string, type: string): Promise<string> {
  const map: Record<string, string[]> = {
    ForceOff: ["vm.power", "-off", "-force", vm],
    GracefulShutdown: ["vm.power", "-s", vm],
    On: ["vm.power", "-on", vm],
    ForceRestart: ["vm.power", "-reset", vm],
  };
  if (!map[type]) throw new Error(`unsupported ResetType ${type}`);
  const r = await govc(map[type]);
  // already in the requested state is success (idempotent fencing)
  return r.code === 0 || /current state \((powered off|powered on)\)/i.test(r.out) ? "ok" : `govc: ${r.out.slice(0, 200)}`;
}

async function powerState(container: string): Promise<"On" | "Off"> {
  if (BACKEND === "govc") return govcPowerState(container);
  const r = await docker("GET", `/containers/${container}/json`);
  if (r.status !== 200) return "Off";
  const st = (JSON.parse(r.body) as { State: { Running: boolean } }).State;
  return st.Running ? "On" : "Off";
}

async function reset(container: string, type: string): Promise<string> {
  if (BACKEND === "govc") return govcReset(container, type);
  if (type === "ForceOff" || type === "GracefulShutdown") {
    let r = await docker("POST", `/containers/${container}/kill?signal=SIGKILL`);
    if (r.status === 409 && /paused/i.test(r.body)) {
      // A hung (paused) host: the cgroup is frozen; unfreeze and kill in the same breath.
      await docker("POST", `/containers/${container}/unpause`);
      r = await docker("POST", `/containers/${container}/kill?signal=SIGKILL`);
    }
    return r.status === 204 || r.status === 409 ? "ok" : `docker kill HTTP ${r.status} ${r.body}`;
  }
  if (type === "On") {
    const r = await docker("POST", `/containers/${container}/start`);
    return r.status === 204 || r.status === 304 ? "ok" : `docker start HTTP ${r.status} ${r.body}`;
  }
  if (type === "ForceRestart") {
    const r = await docker("POST", `/containers/${container}/restart?t=0`);
    return r.status === 204 ? "ok" : `docker restart HTTP ${r.status}`;
  }
  throw new Error(`unsupported ResetType ${type}`);
}

function authorized(req: http.IncomingMessage): boolean {
  const want = Buffer.from(`Basic ${Buffer.from(`${USER}:${PASS}`).toString("base64")}`);
  const got = Buffer.from(req.headers.authorization || "");
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

function send(res: http.ServerResponse, status: number, body?: unknown) {
  res.writeHead(status, { "Content-Type": "application/json", "OData-Version": "4.0" });
  res.end(body === undefined ? "" : JSON.stringify(body));
}

http
  .createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://bmc");
    if (url.pathname === "/lab/audit") return send(res, 200, audit);
    if (!authorized(req)) return send(res, 401, { error: { code: "Base.1.0.InsufficientPrivilege" } });
    try {
      if (url.pathname === "/redfish/v1" || url.pathname === "/redfish/v1/") {
        return send(res, 200, { "@odata.id": "/redfish/v1", Id: "RootService", RedfishVersion: "1.15.0", Systems: { "@odata.id": "/redfish/v1/Systems" } });
      }
      if (url.pathname === "/redfish/v1/Systems") {
        return send(res, 200, {
          "@odata.id": "/redfish/v1/Systems",
          Members: Array.from(SYSTEMS.keys()).map((id) => ({ "@odata.id": `/redfish/v1/Systems/${id}` })),
          "Members@odata.count": SYSTEMS.size,
        });
      }
      const m = url.pathname.match(/^\/redfish\/v1\/Systems\/([\w.-]+)(\/Actions\/ComputerSystem\.Reset)?$/);
      const container = m ? SYSTEMS.get(m[1]) : undefined;
      if (!m || !container) return send(res, 404, { error: { code: "Base.1.0.ResourceMissingAtURI" } });
      if (!m[2] && req.method === "GET") {
        return send(res, 200, { "@odata.id": url.pathname, Id: m[1], Name: container, PowerState: await powerState(container), Manufacturer: "OpenSphere Lab BMC" });
      }
      if (m[2] && req.method === "POST") {
        let raw = "";
        for await (const c of req) raw += c;
        const type = String((JSON.parse(raw || "{}") as { ResetType?: string }).ResetType || "");
        const result = await reset(container, type);
        audit.push({ at: new Date().toISOString(), system: m[1], action: type, result });
        console.log(`[bmc] ${m[1]} (${container}) Reset ${type}: ${result}`);
        return result === "ok" ? send(res, 204) : send(res, 500, { error: { message: result } });
      }
      return send(res, 405, { error: { code: "Base.1.0.ActionNotSupported" } });
    } catch (e) {
      return send(res, 500, { error: { message: e instanceof Error ? e.message : String(e) } });
    }
  })
  .listen(PORT, process.env.BMC_HOST || "0.0.0.0", () => console.log(`[bmc] lab Redfish BMC (${BACKEND}) on ${process.env.BMC_HOST || "0.0.0.0"}:${PORT} systems=${Array.from(SYSTEMS.keys()).join(",")}`));
