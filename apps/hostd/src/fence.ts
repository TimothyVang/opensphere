/**
 * Out-of-band power fencing (STONITH) for OpenSphere HA — clean-room MIT.
 *
 * - Redfish (DMTF DSP0266): Dell iDRAC 8/9 (`System.Embedded.1`), HPE iLO 5/6, Lenovo XCC, Supermicro, OpenBMC.
 *     POST {bmc}/redfish/v1/Systems/{id}/Actions/ComputerSystem.Reset {"ResetType":"ForceOff"|"On"|"ForceRestart"}
 *     GET  {bmc}/redfish/v1/Systems/{id} -> PowerState
 * - IPMI 2.0 over LAN (`ipmitool -I lanplus ... chassis power off|on|status`), password passed via env (-E).
 *
 * A fence only counts as successful once the BMC reports PowerState "Off".
 */
import http from "node:http";
import https from "node:https";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export type FenceConfig =
  | {
      type: "redfish";
      url: string; // https://idrac-host
      username: string;
      password: string;
      system_id?: string; // e.g. System.Embedded.1; discovered when omitted
      insecure?: boolean; // accept self-signed BMC certificates
      ca_pem?: string;
      use_sessions?: boolean; // prefer Redfish X-Auth-Token session service over Basic Auth (default true)
    }
  | { type: "ipmi"; host: string; username: string; password: string; interface?: "lanplus" | "lan" }
  | {
      type: "pdu";
      url: string; // e.g. https://pdu-01.lab/api/outlets/4
      outlet: string;
      username?: string;
      password?: string;
      insecure?: boolean;
      ca_pem?: string;
    }
  | { type: "none" };

export type PowerState = "On" | "Off" | "PoweringOn" | "PoweringOff" | "Unknown";

interface HttpResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}
const IPMI_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._:\[\]-]{0,254}$/;
const IPMI_USER_RE = /^[A-Za-z0-9_][A-Za-z0-9._@-]{0,127}$/;

function assertSafeIpmi(cfg: Extract<FenceConfig, { type: "ipmi" }>): { iface: "lanplus" | "lan"; host: string; username: string } {
  const iface = cfg.interface ?? "lanplus";
  if (iface !== "lanplus" && iface !== "lan") throw new Error("invalid IPMI interface");
  if (!IPMI_HOST_RE.test(cfg.host)) throw new Error("invalid IPMI host");
  if (!IPMI_USER_RE.test(cfg.username)) throw new Error("invalid IPMI username");
  return { iface, host: cfg.host, username: cfg.username };
}

function request(
  method: string,
  url: string,
  opts: { username?: string; password?: string; authToken?: string; insecure?: boolean; ca_pem?: string },
  body?: unknown,
  timeoutMs = 8000,
): Promise<HttpResult> {
  const u = new URL(url);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(`unsupported URL protocol ${u.protocol}`);
  const lib = u.protocol === "https:" ? https : http;
  const payload = body === undefined ? undefined : JSON.stringify(body);
  const authHeaders: Record<string, string> = {};
  if (opts.authToken) authHeaders["X-Auth-Token"] = opts.authToken;
  else if (opts.username !== undefined) authHeaders.Authorization = `Basic ${Buffer.from(`${opts.username}:${opts.password || ""}`).toString("base64")}`;
  return new Promise((resolve, reject) => {
    const req = lib.request(
      u,
      {
        method,
        headers: {
          Accept: "application/json",
          "OData-Version": "4.0",
          ...authHeaders,
          ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
        },
        timeout: timeoutMs,
        ...(u.protocol === "https:" ? { rejectUnauthorized: !opts.insecure, ca: opts.ca_pem } : {}),
      },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (data += c));
        res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: data }));
      },
    );
    req.on("timeout", () => req.destroy(new Error(`HTTP ${method} ${u.pathname} timed out`)));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/** Acquire a Redfish Session Service X-Auth-Token when supported, falling back cleanly to Basic Auth. */
async function withRedfishSession<T>(
  cfg: Extract<FenceConfig, { type: "redfish" }>,
  fn: (reqOpts: { username?: string; password?: string; authToken?: string; insecure?: boolean; ca_pem?: string }) => Promise<T>,
): Promise<T> {
  const base = cfg.url.replace(/\/+$/, "");
  let token: string | undefined;
  let sessionLoc: string | undefined;
  if (cfg.use_sessions !== false) {
    try {
      const res = await request(
        "POST",
        `${base}/redfish/v1/SessionService/Sessions`,
        { insecure: cfg.insecure, ca_pem: cfg.ca_pem },
        { UserName: cfg.username, Password: cfg.password },
        4000,
      );
      const rawTok = res.headers["x-auth-token"];
      if (res.status >= 200 && res.status < 300 && typeof rawTok === "string" && rawTok) {
        token = rawTok;
        const loc = res.headers.location;
        sessionLoc = typeof loc === "string" ? new URL(loc, base).toString() : undefined;
      }
    } catch {
      // BMC does not expose SessionService; fall back to Basic auth
    }
  }
  try {
    return await fn(token ? { authToken: token, insecure: cfg.insecure, ca_pem: cfg.ca_pem } : cfg);
  } finally {
    if (token && sessionLoc) {
      await request("DELETE", sessionLoc, { authToken: token, insecure: cfg.insecure, ca_pem: cfg.ca_pem }, undefined, 3000).catch(() => undefined);
    }
  }
}

async function redfishSystemPath(
  cfg: Extract<FenceConfig, { type: "redfish" }>,
  reqOpts: { username?: string; password?: string; authToken?: string; insecure?: boolean; ca_pem?: string },
): Promise<string> {
  const base = cfg.url.replace(/\/+$/, "");
  if (cfg.system_id) return `${base}/redfish/v1/Systems/${encodeURIComponent(cfg.system_id)}`;
  const r = await request("GET", `${base}/redfish/v1/Systems`, reqOpts);
  if (r.status !== 200) throw new Error(`Redfish Systems collection HTTP ${r.status}`);
  const members = (JSON.parse(r.body) as { Members?: Array<{ "@odata.id": string }> }).Members || [];
  if (members.length !== 1) throw new Error(`Redfish exposes ${members.length} systems; set system_id explicitly`);
  return new URL(members[0]["@odata.id"], base).toString();
}
async function redfishReadPowerState(
  sysUrl: string,
  reqOpts: { username?: string; password?: string; authToken?: string; insecure?: boolean; ca_pem?: string },
): Promise<PowerState> {
  const r = await request("GET", sysUrl, reqOpts);
  if (r.status !== 200) throw new Error(`Redfish GET system HTTP ${r.status}`);
  const st = (JSON.parse(r.body) as { PowerState?: string }).PowerState;
  return (["On", "Off", "PoweringOn", "PoweringOff"].includes(String(st)) ? st : "Unknown") as PowerState;
}

async function redfishSendReset(
  sysUrl: string,
  action: "ForceOff" | "On" | "ForceRestart",
  reqOpts: { username?: string; password?: string; authToken?: string; insecure?: boolean; ca_pem?: string },
): Promise<void> {
  const r = await request("POST", `${sysUrl}/Actions/ComputerSystem.Reset`, reqOpts, { ResetType: action });
  if (r.status < 200 || r.status >= 300) throw new Error(`Redfish Reset(${action}) HTTP ${r.status}: ${r.body.slice(0, 200)}`);
}

export async function getPowerState(cfg: FenceConfig): Promise<PowerState> {
  if (cfg.type === "none") return "Unknown";
  if (cfg.type === "redfish") {
    return withRedfishSession(cfg, async (reqOpts) => {
      const sys = await redfishSystemPath(cfg, reqOpts);
      return redfishReadPowerState(sys, reqOpts);
    });
  }
  if (cfg.type === "pdu") {
    const r = await request("GET", cfg.url, cfg);
    if (r.status !== 200) throw new Error(`PDU GET HTTP ${r.status}`);
    const parsed = JSON.parse(r.body || "{}") as { state?: string; power_state?: string };
    const s = String(parsed.state || parsed.power_state || "").toLowerCase();
    return s === "off" ? "Off" : s === "on" ? "On" : "Unknown";
  }
  const ipmi = assertSafeIpmi(cfg);
  const { stdout } = await execFileAsync(
    "ipmitool",
    ["-I", ipmi.iface, "-H", ipmi.host, "-U", ipmi.username, "-E", "chassis", "power", "status"],
    { timeout: 15_000, env: { ...process.env, IPMI_PASSWORD: cfg.password } },
  );
  return /is on/i.test(stdout) ? "On" : /is off/i.test(stdout) ? "Off" : "Unknown";
}

export async function setPower(cfg: FenceConfig, action: "ForceOff" | "On" | "ForceRestart"): Promise<void> {
  if (cfg.type === "none") throw new Error("no fence device configured");
  if (cfg.type === "redfish") {
    return withRedfishSession(cfg, async (reqOpts) => {
      const sys = await redfishSystemPath(cfg, reqOpts);
      await redfishSendReset(sys, action, reqOpts);
    });
  }
  if (cfg.type === "pdu") {
    const state = action === "ForceOff" ? "off" : action === "On" ? "on" : "cycle";
    const r = await request("POST", cfg.url, cfg, { outlet: cfg.outlet, action: state });
    if (r.status < 200 || r.status >= 300) throw new Error(`PDU ${state} HTTP ${r.status}`);
    return;
  }
  const ipmi = assertSafeIpmi(cfg);
  const verb = action === "ForceOff" ? "off" : action === "On" ? "on" : "cycle";
  await execFileAsync(
    "ipmitool",
    ["-I", ipmi.iface, "-H", ipmi.host, "-U", ipmi.username, "-E", "chassis", "power", verb],
    { timeout: 15_000, env: { ...process.env, IPMI_PASSWORD: cfg.password } },
  );
}
/** Power a host off and wait until the BMC confirms "Off" (reusing one Redfish session across check -> ForceOff -> poll). */
export async function fenceHost(cfg: FenceConfig, timeoutMs = 30_000): Promise<{ fenced: boolean; method: string; elapsed_ms: number; detail: string }> {
  const t0 = Date.now();
  if (cfg.type === "none") return { fenced: false, method: "none", elapsed_ms: 0, detail: "no fence device configured" };
  try {
    if (cfg.type === "redfish") {
      return await withRedfishSession(cfg, async (reqOpts) => {
        const sys = await redfishSystemPath(cfg, reqOpts);
        if ((await redfishReadPowerState(sys, reqOpts)) !== "Off") {
          await redfishSendReset(sys, "ForceOff", reqOpts);
        }
        while (Date.now() - t0 < timeoutMs) {
          if ((await redfishReadPowerState(sys, reqOpts)) === "Off") {
            return { fenced: true, method: cfg.type, elapsed_ms: Date.now() - t0, detail: "BMC reports PowerState=Off" };
          }
          await new Promise((r) => setTimeout(r, 500));
        }
        return { fenced: false, method: cfg.type, elapsed_ms: Date.now() - t0, detail: "timed out waiting for PowerState=Off" };
      });
    }
    if ((await getPowerState(cfg)) !== "Off") await setPower(cfg, "ForceOff");
    while (Date.now() - t0 < timeoutMs) {
      if ((await getPowerState(cfg)) === "Off") {
        return { fenced: true, method: cfg.type, elapsed_ms: Date.now() - t0, detail: "BMC reports PowerState=Off" };
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    return { fenced: false, method: cfg.type, elapsed_ms: Date.now() - t0, detail: "timed out waiting for PowerState=Off" };
  } catch (e) {
    return { fenced: false, method: cfg.type, elapsed_ms: Date.now() - t0, detail: e instanceof Error ? e.message : String(e) };
  }
}

export type RedactedFence =
  | { type: "none" }
  | { type: "redfish"; url: string; username: string; system_id?: string; insecure: boolean }
  | { type: "ipmi"; host: string; username: string }
  | { type: "pdu"; url: string; outlet: string; username?: string };

export function redactFence(cfg: FenceConfig | undefined): RedactedFence {
  if (!cfg) return { type: "none" };
  if (cfg.type === "redfish") return { type: cfg.type, url: cfg.url, username: cfg.username, system_id: cfg.system_id, insecure: !!cfg.insecure };
  if (cfg.type === "ipmi") return { type: cfg.type, host: cfg.host, username: cfg.username };
  if (cfg.type === "pdu") return { type: cfg.type, url: cfg.url, outlet: cfg.outlet, username: cfg.username };
  return { type: "none" };
}
