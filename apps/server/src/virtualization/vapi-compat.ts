import type { IncomingMessage, ServerResponse } from "node:http";
import type { FleetEngine } from "./engine.js";
import { audienceAllows, type SsoService } from "../sso/oidc.js";

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

/**
 * vSphere Automation REST (vAPI) compatibility shim.
 * Allows existing vSphere REST / Terraform / govc-style probes to interact with OpenSphere.
 */
export function tryHandleVapiCompat(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  sso: SsoService,
  fleet: FleetEngine,
  issuer: string,
  clientIp: string,
): boolean {
  const p = url.pathname;
  if (!p.startsWith("/api/vcenter/") && p !== "/api/session") return false;

  // POST /api/session (Basic Auth -> vAPI session token = Bearer JWT)
  if (p === "/api/session" && req.method === "POST") {
    const auth = req.headers.authorization || "";
    const m = auth.match(/^Basic\s+(.+)$/i);
    if (!m) {
      sendJson(res, 401, { type: "com.vmware.vapi.std.errors.unauthenticated", value: { messages: [{ default_message: "Basic credentials required" }] } });
      return true;
    }
    const [u, pw] = Buffer.from(m[1], "base64").toString("utf-8").split(":", 2);
    const r = sso.authenticateCredentials(u || "", pw || "", undefined, clientIp);
    if (!r.ok) {
      sendJson(res, 401, { type: "com.vmware.vapi.std.errors.unauthenticated", value: { messages: [{ default_message: r.detail }] } });
      return true;
    }
    const tokens = sso.issueTokensForUser(r.user, issuer, "opensphere-automation");
    sendJson(res, 201, tokens.access_token);
    return true;
  }

  // Auth via vmware-api-session-id header OR Authorization: Bearer
  const sid = req.headers["vmware-api-session-id"];
  const bearer = typeof sid === "string" ? `Bearer ${sid}` : req.headers.authorization;
  const verified = sso.verifyBearer(bearer);
  // Tokens audience-restricted to /mcp or /a2a are not valid on the vAPI shim.
  const principal = verified && audienceAllows(verified, "api", issuer) ? verified : null;
  if (!principal) {
    sendJson(res, 401, { type: "com.vmware.vapi.std.errors.unauthenticated", value: { messages: [{ default_message: "Valid vmware-api-session-id or Bearer token required" }] } });
    return true;
  }

  const inv = fleet.getInventory();
  if (p === "/api/vcenter/vm" && req.method === "GET") {
    const items = (inv.vms as Array<Record<string, unknown>>).map((v) => ({
      vm: v.id,
      name: v.name,
      power_state: v.power_state === "poweredOn" ? "POWERED_ON" : v.power_state === "suspended" ? "SUSPENDED" : "POWERED_OFF",
      cpu_count: v.vcpus,
      memory_size_MiB: v.memory_mb,
    }));
    sendJson(res, 200, items);
    return true;
  }
  if (p === "/api/vcenter/host" && req.method === "GET") {
    const items = (inv.hosts as Array<Record<string, unknown>>).map((h) => ({
      host: h.id,
      name: h.name,
      connection_state: "CONNECTED",
      power_state: "POWERED_ON",
    }));
    sendJson(res, 200, items);
    return true;
  }
  if (p === "/api/vcenter/datacenter" && req.method === "GET") {
    sendJson(res, 200, (inv.datacenters as Array<Record<string, unknown>>).map((d) => ({ datacenter: d.id, name: d.name })));
    return true;
  }
  if (p === "/api/vcenter/cluster" && req.method === "GET") {
    sendJson(res, 200, (inv.clusters as Array<Record<string, unknown>>).map((c) => ({ cluster: c.id, name: c.name, ha_enabled: Boolean(c.ha_enabled), drs_enabled: c.drs_mode !== "manual" })));
    return true;
  }
  if (p === "/api/vcenter/datastore" && req.method === "GET") {
    sendJson(res, 200, (inv.datastores as Array<Record<string, unknown>>).map((d) => ({ datastore: d.id, name: d.name, type: d.ds_type, capacity: Number(d.capacity_gb) * 1073741824, free_space: Number(d.free_gb) * 1073741824 })));
    return true;
  }
  if (p === "/api/vcenter/network" && req.method === "GET") {
    sendJson(res, 200, (inv.networks as Array<Record<string, unknown>>).map((n) => ({ network: n.id, name: n.name, type: "DISTRIBUTED_PORTGROUP" })));
    return true;
  }

  return false;
}
