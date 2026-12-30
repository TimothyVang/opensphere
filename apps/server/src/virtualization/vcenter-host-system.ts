import crypto from "node:crypto";
import type { HypervisorHost } from "../drivers/index.js";
import {
  assertValidIpOrCidr,
  listEsxiFirewallRulesets,
  listEsxiHostNodes,
  listEsxiHostServices,
  manageEsxiFirewallRuleset,
  manageEsxiHostService,
  powerEsxiHost,
  setEsxiMaintenanceMode,
} from "../drivers/vcenter/host-system.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";

export interface EsxiHostLookup {
  row: Record<string, unknown>;
  host: HypervisorHost;
}

export function findHostWithRow(ctx: ParityServerContext, hostId: string): EsxiHostLookup | null {
  const row = ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as
    | Record<string, unknown>
    | undefined;
  if (!row) return null;
  const host: HypervisorHost = {
    id: String(row.id),
    name: String(row.name),
    address: String(row.address),
    driver: String(row.driver) as HypervisorHost["driver"],
    cpu_cores: Number(row.cpu_cores),
    memory_mb: Number(row.memory_mb),
    hypervisor_version: String(row.hypervisor_version ?? ""),
  };
  return { row, host };
}

export function requireEsxiBridgeHost(ctx: ParityServerContext, hostId: string): EsxiHostLookup {
  const found = findHostWithRow(ctx, hostId);
  if (!found) {
    throw new Error(`Host ${hostId} not found`);
  }
  if (found.host.driver !== "esxi-bridge") {
    throw new Error(
      `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
    );
  }
  return found;
}

function insertCompletedTask(
  ctx: ParityServerContext,
  action: string,
  targetId: string,
  targetName: string,
  actor: string,
  status: "success" | "error",
  detail: string,
): string {
  const id = `task-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
       VALUES (?, ?, 'host', ?, ?, ?, ?, 100, ?, ?, ?)`,
    )
    .run(id, action, targetId, targetName, actor, status, detail.slice(0, 4000), now, now);
  return id;
}

export async function executeEsxiHostMaintenance(
  ctx: ParityServerContext,
  hostId: string,
  opts: {
    enabled: boolean;
    esxiHostRef?: string;
    timeoutSec?: number;
    evacuatePoweredOffVms?: boolean;
  },
  actor: string,
  clientIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const { row, host } = requireEsxiBridgeHost(ctx, hostId);
  const prevMaintenance = Number(row.maintenance_mode) === 1 ? 1 : 0;
  const actionName = opts.enabled ? "host.maintenance.enter" : "host.maintenance.exit";

  const taskId = `task-${crypto.randomUUID().slice(0, 8)}`;
  const startedAt = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO tasks (id, action, target_type, target_id, target_name, actor, status, progress, detail, started_at, completed_at)
       VALUES (?, ?, 'host', ?, ?, ?, 'running', 0, 'started', ?, NULL)`,
    )
    .run(taskId, actionName, host.id, host.name, actor, startedAt);

  ctx.db.prepare("UPDATE hosts SET maintenance_mode = ? WHERE id = ?").run(opts.enabled ? 1 : 0, host.id);

  try {
    const driverRes = await setEsxiMaintenanceMode(ctx.vcenterFor(host), host, opts.enabled, {
      esxiHostRef: opts.esxiHostRef,
      timeoutSec: opts.timeoutSec,
      evacuatePoweredOffVms: opts.evacuatePoweredOffVms,
    });

    if (!driverRes.ok) {
      throw new Error(driverRes.detail);
    }

    const completedAt = new Date().toISOString();
    ctx.db
      .prepare("UPDATE tasks SET status = 'success', progress = 100, detail = ?, completed_at = ? WHERE id = ?")
      .run(driverRes.detail.slice(0, 4000), completedAt, taskId);
    ctx.sso.recordAudit(
      actor,
      actionName,
      host.id,
      "success",
      {
        esxi_host_ref: opts.esxiHostRef ?? null,
        evacuate_powered_off_vms: Boolean(opts.evacuatePoweredOffVms),
        driver_execution: driverRes,
      },
      clientIp,
    );

    const updated =
      (ctx.db.prepare("SELECT * FROM hosts WHERE id = ?").get(host.id) as Record<string, unknown> | undefined) ??
      row;
    return {
      ...updated,
      task_id: taskId,
      driver_execution: driverRes,
    };
  } catch (err: unknown) {
    ctx.db.prepare("UPDATE hosts SET maintenance_mode = ? WHERE id = ?").run(prevMaintenance, host.id);
    const msg = err instanceof Error ? err.message : String(err);
    const completedAt = new Date().toISOString();
    ctx.db
      .prepare("UPDATE tasks SET status = 'error', progress = 100, detail = ?, completed_at = ? WHERE id = ?")
      .run(msg.slice(0, 4000), completedAt, taskId);
    ctx.sso.recordAudit(
      actor,
      actionName,
      host.id,
      "error",
      {
        esxi_host_ref: opts.esxiHostRef ?? null,
        rolled_back_to: prevMaintenance,
        detail: msg,
      },
      clientIp,
    );
    throw err instanceof Error ? err : new Error(msg);
  }
}

export async function executeEsxiHostPower(
  ctx: ParityServerContext,
  hostId: string,
  opts: {
    action: "reboot" | "shutdown";
    confirmHostName: string;
    force?: boolean;
    reason?: string;
    esxiHostRef?: string;
  },
  actor: string,
  clientIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const { host } = requireEsxiBridgeHost(ctx, hostId);
  if (opts.action !== "reboot" && opts.action !== "shutdown") {
    throw new Error('Power action must be "reboot" or "shutdown"');
  }

  const confirmTrimmed = opts.confirmHostName.trim();
  let confirmed = confirmTrimmed !== "" && confirmTrimmed === host.name;

  if (!confirmed && confirmTrimmed !== "") {
    const transport = ctx.vcenterFor(host);
    if (transport.canExecuteLiveHttp()) {
      const nodes = await listEsxiHostNodes(transport, host);
      if (opts.esxiHostRef) {
        confirmed = nodes.some(
          (n) => n.external_id === opts.esxiHostRef && n.name === confirmTrimmed,
        );
      } else if (nodes.length === 1) {
        confirmed = nodes[0]?.name === confirmTrimmed;
      }
    }
  }

  if (!confirmed) {
    ctx.sso.recordAudit(
      actor,
      "host.esxi.power",
      host.id,
      "denied",
      {
        action: opts.action,
        confirm_host_name: confirmTrimmed,
        expected: host.name,
        esxi_host_ref: opts.esxiHostRef ?? null,
      },
      clientIp,
    );
    throw new Error(
      `Confirmation failed: confirm_host_name "${confirmTrimmed}" does not match host "${host.name}"`,
    );
  }

  const driverRes = await powerEsxiHost(ctx.vcenterFor(host), host, opts.action, {
    esxiHostRef: opts.esxiHostRef,
    force: opts.force,
    reason: opts.reason,
  });

  if (!driverRes.ok) {
    insertCompletedTask(ctx, "host.esxi.power", host.id, host.name, actor, "error", driverRes.detail);
    ctx.sso.recordAudit(
      actor,
      "host.esxi.power",
      host.id,
      "error",
      {
        action: opts.action,
        force: Boolean(opts.force),
        esxi_host_ref: opts.esxiHostRef ?? null,
        detail: driverRes.detail,
      },
      clientIp,
    );
    throw new Error(driverRes.detail);
  }

  const taskId = insertCompletedTask(
    ctx,
    "host.esxi.power",
    host.id,
    host.name,
    actor,
    "success",
    driverRes.detail,
  );
  ctx.sso.recordAudit(
    actor,
    "host.esxi.power",
    host.id,
    "success",
    {
      action: opts.action,
      force: Boolean(opts.force),
      reason: opts.reason ?? null,
      esxi_host_ref: opts.esxiHostRef ?? null,
      driver_execution: driverRes,
    },
    clientIp,
  );

  return {
    ok: true,
    host_id: host.id,
    host_name: host.name,
    action: opts.action,
    force: Boolean(opts.force),
    task_id: taskId,
    driver_execution: driverRes,
  };
}

export async function executeEsxiServiceManage(
  ctx: ParityServerContext,
  hostId: string,
  serviceKey: string,
  opts: {
    action: "start" | "stop" | "restart" | "policy";
    policy?: "on" | "off" | "automatic";
    esxiHostRef?: string;
  },
  actor: string,
  clientIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const { host } = requireEsxiBridgeHost(ctx, hostId);
  const driverRes = await manageEsxiHostService(ctx.vcenterFor(host), host, serviceKey, opts.action, {
    esxiHostRef: opts.esxiHostRef,
    policy: opts.policy,
  });

  if (!driverRes.ok) {
    insertCompletedTask(ctx, "host.esxi.service", host.id, host.name, actor, "error", driverRes.detail);
    ctx.sso.recordAudit(
      actor,
      "host.esxi.service",
      host.id,
      "error",
      {
        service_key: serviceKey,
        action: opts.action,
        policy: opts.policy ?? null,
        esxi_host_ref: opts.esxiHostRef ?? null,
        detail: driverRes.detail,
      },
      clientIp,
    );
    throw new Error(driverRes.detail);
  }

  const taskId = insertCompletedTask(
    ctx,
    "host.esxi.service",
    host.id,
    host.name,
    actor,
    "success",
    driverRes.detail,
  );
  ctx.sso.recordAudit(
    actor,
    "host.esxi.service",
    host.id,
    "success",
    {
      service_key: serviceKey,
      action: opts.action,
      policy: opts.policy ?? null,
      esxi_host_ref: opts.esxiHostRef ?? null,
      driver_execution: driverRes,
    },
    clientIp,
  );

  return {
    ok: true,
    host_id: host.id,
    service_key: serviceKey,
    action: opts.action,
    ...(opts.policy ? { policy: opts.policy } : {}),
    task_id: taskId,
    driver_execution: driverRes,
  };
}

export async function executeEsxiFirewallManage(
  ctx: ParityServerContext,
  hostId: string,
  rulesetKey: string,
  opts: {
    enabled?: boolean;
    allowed_all?: boolean;
    allowed_ips?: string[];
    esxiHostRef?: string;
  },
  actor: string,
  clientIp = "127.0.0.1",
): Promise<Record<string, unknown>> {
  const { host } = requireEsxiBridgeHost(ctx, hostId);
  if (opts.allowed_ips !== undefined) {
    for (const ip of opts.allowed_ips) {
      assertValidIpOrCidr(ip);
    }
  }

  const driverRes = await manageEsxiFirewallRuleset(ctx.vcenterFor(host), host, rulesetKey, {
    enabled: opts.enabled,
    allowed_all: opts.allowed_all,
    allowed_ips: opts.allowed_ips,
    esxiHostRef: opts.esxiHostRef,
  });

  if (!driverRes.ok) {
    insertCompletedTask(ctx, "host.esxi.firewall", host.id, host.name, actor, "error", driverRes.detail);
    ctx.sso.recordAudit(
      actor,
      "host.esxi.firewall",
      host.id,
      "error",
      {
        ruleset_key: rulesetKey,
        esxi_host_ref: opts.esxiHostRef ?? null,
        detail: driverRes.detail,
      },
      clientIp,
    );
    throw new Error(driverRes.detail);
  }

  const taskId = insertCompletedTask(
    ctx,
    "host.esxi.firewall",
    host.id,
    host.name,
    actor,
    "success",
    driverRes.detail,
  );
  ctx.sso.recordAudit(
    actor,
    "host.esxi.firewall",
    host.id,
    "success",
    {
      ruleset_key: rulesetKey,
      enabled: opts.enabled ?? null,
      allowed_all: opts.allowed_all ?? null,
      allowed_ips: opts.allowed_ips ?? null,
      esxi_host_ref: opts.esxiHostRef ?? null,
      driver_execution: driverRes,
    },
    clientIp,
  );

  return {
    ok: true,
    host_id: host.id,
    ruleset_key: rulesetKey,
    task_id: taskId,
    driver_execution: driverRes,
  };
}

function optionalRefFromBody(body: Record<string, unknown>): string | undefined {
  return typeof body.esxi_host_ref === "string" && body.esxi_host_ref.trim() !== ""
    ? body.esxi_host_ref.trim()
    : undefined;
}

export const hostSystemRestHandler: ParityRestHandler = async (ctx, http) => {
  const { method, pathname } = http;

  const maintMatch = /^\/api\/v1\/hosts\/([^/]+)\/maintenance$/.exec(pathname);
  if (maintMatch && method === "POST") {
    const hostId = decodeURIComponent(maintMatch[1]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found || found.host.driver !== "esxi-bridge") {
      return false;
    }
    const p = http.requireAuth("Administrator");
    if (!p) return true;
    const body = await http.readJsonBody();
    if (typeof body.enabled !== "boolean") {
      http.sendProblem(400, "Invalid request", "Field 'enabled' must be a boolean");
      return true;
    }
    const timeoutSec =
      typeof body.timeout_sec === "number" && Number.isFinite(body.timeout_sec)
        ? body.timeout_sec
        : undefined;
    const evacuatePoweredOffVms =
      typeof body.evacuate_powered_off_vms === "boolean" ? body.evacuate_powered_off_vms : undefined;

    const result = await executeEsxiHostMaintenance(
      ctx,
      hostId,
      {
        enabled: body.enabled,
        esxiHostRef: optionalRefFromBody(body),
        timeoutSec,
        evacuatePoweredOffVms,
      },
      p.username,
      http.clientIp,
    );
    http.replyIdem(200, result);
    return true;
  }

  const nodesMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/nodes$/.exec(pathname);
  if (nodesMatch && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = decodeURIComponent(nodesMatch[1]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found) {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`);
      return true;
    }
    if (found.host.driver !== "esxi-bridge") {
      http.sendProblem(
        400,
        "Unsupported driver",
        `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
      );
      return true;
    }
    const items = await listEsxiHostNodes(ctx.vcenterFor(found.host), found.host);
    http.sendJson(200, { host_id: found.host.id, host_name: found.host.name, items });
    return true;
  }

  const powerMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/power$/.exec(pathname);
  if (powerMatch && method === "POST") {
    const p = http.requireAuth("Administrator");
    if (!p) return true;
    const hostId = decodeURIComponent(powerMatch[1]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found) {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`);
      return true;
    }
    if (found.host.driver !== "esxi-bridge") {
      http.sendProblem(
        400,
        "Unsupported driver",
        `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
      );
      return true;
    }
    const body = await http.readJsonBody();
    const action = body.action;
    if (action !== "reboot" && action !== "shutdown") {
      http.sendProblem(400, "Invalid action", 'Field "action" must be "reboot" or "shutdown"');
      return true;
    }
    const confirmHostName = typeof body.confirm_host_name === "string" ? body.confirm_host_name : "";
    const force = typeof body.force === "boolean" ? body.force : undefined;
    const reason = typeof body.reason === "string" ? body.reason.slice(0, 512) : undefined;

    const result = await executeEsxiHostPower(
      ctx,
      hostId,
      {
        action,
        confirmHostName,
        force,
        reason,
        esxiHostRef: optionalRefFromBody(body),
      },
      p.username,
      http.clientIp,
    );
    http.replyIdem(200, result);
    return true;
  }

  const servicesListMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/services$/.exec(pathname);
  if (servicesListMatch && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = decodeURIComponent(servicesListMatch[1]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found) {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`);
      return true;
    }
    if (found.host.driver !== "esxi-bridge") {
      http.sendProblem(
        400,
        "Unsupported driver",
        `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
      );
      return true;
    }
    const esxiHostRef = http.url.searchParams.get("esxi_host_ref")?.trim() || undefined;
    const items = await listEsxiHostServices(ctx.vcenterFor(found.host), found.host, esxiHostRef);
    http.sendJson(200, {
      host_id: found.host.id,
      host_name: found.host.name,
      esxi_host_ref: esxiHostRef ?? null,
      items,
    });
    return true;
  }

  const serviceManageMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/services\/([^/]+)$/.exec(pathname);
  if (serviceManageMatch && method === "POST") {
    const p = http.requireAuth("Administrator");
    if (!p) return true;
    const hostId = decodeURIComponent(serviceManageMatch[1]!);
    const serviceKey = decodeURIComponent(serviceManageMatch[2]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found) {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`);
      return true;
    }
    if (found.host.driver !== "esxi-bridge") {
      http.sendProblem(
        400,
        "Unsupported driver",
        `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
      );
      return true;
    }
    const body = await http.readJsonBody();
    const action = body.action;
    if (action !== "start" && action !== "stop" && action !== "restart" && action !== "policy") {
      http.sendProblem(
        400,
        "Invalid service action",
        'Field "action" must be "start", "stop", "restart", or "policy"',
      );
      return true;
    }
    const policy =
      body.policy === "on" || body.policy === "off" || body.policy === "automatic"
        ? body.policy
        : undefined;
    if (action === "policy" && !policy) {
      http.sendProblem(
        400,
        "Invalid service policy",
        'Field "policy" must be "on", "off", or "automatic" when action is "policy"',
      );
      return true;
    }

    const result = await executeEsxiServiceManage(
      ctx,
      hostId,
      serviceKey,
      {
        action,
        policy,
        esxiHostRef: optionalRefFromBody(body),
      },
      p.username,
      http.clientIp,
    );
    http.replyIdem(200, result);
    return true;
  }

  const fwListMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/firewall$/.exec(pathname);
  if (fwListMatch && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    const hostId = decodeURIComponent(fwListMatch[1]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found) {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`);
      return true;
    }
    if (found.host.driver !== "esxi-bridge") {
      http.sendProblem(
        400,
        "Unsupported driver",
        `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
      );
      return true;
    }
    const esxiHostRef = http.url.searchParams.get("esxi_host_ref")?.trim() || undefined;
    const items = await listEsxiFirewallRulesets(ctx.vcenterFor(found.host), found.host, esxiHostRef);
    http.sendJson(200, {
      host_id: found.host.id,
      host_name: found.host.name,
      esxi_host_ref: esxiHostRef ?? null,
      items,
    });
    return true;
  }

  const fwManageMatch = /^\/api\/v1\/hosts\/([^/]+)\/esxi\/firewall\/([^/]+)$/.exec(pathname);
  if (fwManageMatch && method === "PATCH") {
    const p = http.requireAuth("Administrator");
    if (!p) return true;
    const hostId = decodeURIComponent(fwManageMatch[1]!);
    const rulesetKey = decodeURIComponent(fwManageMatch[2]!);
    const found = findHostWithRow(ctx, hostId);
    if (!found) {
      http.sendProblem(404, "Not found", `Host ${hostId} not found`);
      return true;
    }
    if (found.host.driver !== "esxi-bridge") {
      http.sendProblem(
        400,
        "Unsupported driver",
        `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem operations require driver "esxi-bridge"`,
      );
      return true;
    }
    const body = await http.readJsonBody();
    const enabled = typeof body.enabled === "boolean" ? body.enabled : undefined;
    const allowedAll = typeof body.allowed_all === "boolean" ? body.allowed_all : undefined;
    let allowedIps: string[] | undefined = undefined;
    if (body.allowed_ips !== undefined) {
      if (!Array.isArray(body.allowed_ips) || !body.allowed_ips.every((x) => typeof x === "string")) {
        http.sendProblem(400, "Invalid firewall specification", 'Field "allowed_ips" must be an array of IP/CIDR strings');
        return true;
      }
      allowedIps = body.allowed_ips as string[];
    }

    const result = await executeEsxiFirewallManage(
      ctx,
      hostId,
      rulesetKey,
      {
        enabled,
        allowed_all: allowedAll,
        allowed_ips: allowedIps,
        esxiHostRef: optionalRefFromBody(body),
      },
      p.username,
      http.clientIp,
    );
    http.replyIdem(200, result);
    return true;
  }

  return false;
};
