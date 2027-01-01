import {
  isValidIpOrCidr,
  listEsxiFirewallRulesets,
  listEsxiHostNodes,
  listEsxiHostServices,
} from "../drivers/vcenter/host-system.js";
import { assertVcenterSafeId } from "../drivers/vcenter/transport.js";
import { previewHostEvacuation } from "../virtualization/evacuation.js";
import type { McpToolDef } from "./mcp-server.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type JsonSchema,
  type ParityMcpModule,
} from "../virtualization/parity-context.js";
import {
  executeEsxiFirewallManage,
  executeEsxiHostMaintenance,
  executeEsxiHostPower,
  executeEsxiServiceManage,
  findHostWithRow,
  requireEsxiBridgeHost,
} from "../virtualization/vcenter-host-system.js";

const ESXI_REF_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 192,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,191}$",
  description: "vCenter HostSystem MoRef (e.g. host-10) when a vCenter host manages multiple ESXi nodes.",
};

const SERVICE_KEY_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 128,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
  description: "ESXi HostServiceSystem daemon key (e.g. TSM-SSH, ntpd, vpxa, hostd, dcui).",
};

const RULESET_KEY_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 128,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
  description: "ESXi HostFirewallSystem ruleset key (e.g. sshServer, nfsClient, ntpClient, syslog).",
};

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_esxi_hosts",
    title: "List ESXi HostSystem nodes",
    description:
      "Discover ESXi HostSystem nodes managed by an esxi-bridge host (or all esxi-bridge hosts when host_id is omitted), including hardware vendor/model, ESXi version, CPU cores/MHz/usage, memory usage, connection state, and maintenance mode.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "esxi", "host", "read"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: SAFE_ID_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["items"],
      properties: {
        host_id: { type: ["string", "null"] },
        items: { type: "array", items: { type: "object" } },
      },
    },
  },
  {
    name: "opensphere_host_maintenance",
    title: "Enter or exit host maintenance mode",
    description:
      "Enter or exit maintenance mode on an ESXi HostSystem node via EnterMaintenanceMode_Task / ExitMaintenanceMode_Task (or toggle control-plane maintenance mode on non-ESXi hosts). Rolls back OpenSphere state if ESXi refuses. Use dry_run=true to preview affected VMs and SOAP parameters.",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "esxi", "host", "maintenance"],
    inputSchema: {
      type: "object",
      required: ["host_id", "enabled"],
      properties: {
        host_id: SAFE_ID_PROP,
        enabled: {
          type: "boolean",
          description: "True to enter maintenance mode; false to exit maintenance mode.",
        },
        esxi_host_ref: ESXI_REF_PROP,
        evacuate_powered_off_vms: {
          type: "boolean",
          description: "Evacuate powered-off VMs to other cluster hosts when entering maintenance mode.",
        },
        timeout_sec: {
          type: "integer",
          minimum: 0,
          maximum: 86400,
          description: "Timeout in seconds for EnterMaintenanceMode_Task / ExitMaintenanceMode_Task (default 300).",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
    },
  },
  {
    name: "opensphere_host_power",
    title: "Reboot or shut down ESXi host",
    description:
      "Reboot or shut down a physical ESXi HostSystem via RebootHost_Task or ShutdownHost_Task. Requires Administrator role and confirm_host_name matching the host or ESXi node name. Use dry_run=true first to validate.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "esxi", "host", "power"],
    inputSchema: {
      type: "object",
      required: ["host_id", "action", "confirm_host_name"],
      properties: {
        host_id: SAFE_ID_PROP,
        action: {
          type: "string",
          enum: ["reboot", "shutdown"],
        },
        confirm_host_name: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description: "Exact host name or ESXi node name to confirm this physical power action.",
        },
        force: {
          type: "boolean",
          description: "Force reboot/shutdown even if the ESXi host is not in maintenance mode.",
        },
        reason: {
          type: "string",
          maxLength: 512,
          description: "Audit reason recorded for rebooting or shutting down the host.",
        },
        esxi_host_ref: ESXI_REF_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
    },
  },
  {
    name: "opensphere_list_esxi_services",
    title: "List ESXi HostServiceSystem daemons",
    description:
      "List the services of an ESXi host, such as SSH and NTP, with their state and whether they start with the host. Change one with opensphere_manage_esxi_service. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "esxi", "service", "read"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: {
        host_id: SAFE_ID_PROP,
        esxi_host_ref: ESXI_REF_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["host_id", "items"],
      properties: {
        host_id: { type: "string" },
        esxi_host_ref: { type: ["string", "null"] },
        items: { type: "array", items: { type: "object" } },
      },
    },
  },
  {
    name: "opensphere_manage_esxi_service",
    title: "Manage ESXi HostServiceSystem daemon",
    description:
      "Start, stop, restart, or change the startup policy (on, off, automatic) of an ESXi daemon on HostServiceSystem. Use dry_run=true to validate.",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "esxi", "service"],
    inputSchema: {
      type: "object",
      required: ["host_id", "service_key", "action"],
      properties: {
        host_id: SAFE_ID_PROP,
        service_key: SERVICE_KEY_PROP,
        action: {
          type: "string",
          enum: ["start", "stop", "restart", "policy"],
        },
        policy: {
          type: "string",
          enum: ["on", "off", "automatic"],
          description: 'Startup policy when action is "policy".',
        },
        esxi_host_ref: ESXI_REF_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
    },
  },
  {
    name: "opensphere_list_esxi_firewall",
    title: "List ESXi HostFirewallSystem rulesets",
    description:
      "List ESXi host firewall rulesets (sshServer, nfsClient, ntpClient, syslog, etc.), ports/protocols/direction, enabled status, and IP allowlists.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "esxi", "firewall", "read"],
    inputSchema: {
      type: "object",
      required: ["host_id"],
      properties: {
        host_id: SAFE_ID_PROP,
        esxi_host_ref: ESXI_REF_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["host_id", "items"],
      properties: {
        host_id: { type: "string" },
        esxi_host_ref: { type: ["string", "null"] },
        items: { type: "array", items: { type: "object" } },
      },
    },
  },
  {
    name: "opensphere_manage_esxi_firewall",
    title: "Manage ESXi HostFirewallSystem ruleset",
    description:
      "Enable or disable an ESXi host firewall ruleset and/or update its IPv4/IPv6/CIDR allowlist via EnableRuleset, DisableRuleset, and UpdateRuleset. Use dry_run=true to validate.",
    minRole: "Administrator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "esxi", "firewall"],
    inputSchema: {
      type: "object",
      required: ["host_id", "ruleset_key"],
      properties: {
        host_id: SAFE_ID_PROP,
        ruleset_key: RULESET_KEY_PROP,
        enabled: {
          type: "boolean",
          description: "True to enable the ruleset; false to disable it.",
        },
        allowed_all: {
          type: "boolean",
          description: "True to allow connections from all IP addresses; false to restrict to allowed_ips.",
        },
        allowed_ips: {
          type: "array",
          items: { type: "string", minLength: 2, maxLength: 64 },
          description: "Allowed IPv4, IPv6, or CIDR strings when restricting ruleset access.",
        },
        esxi_host_ref: ESXI_REF_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
    },
  },
];

function optString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

export const hostSystemMcpModule: ParityMcpModule = {
  tools: TOOLS,

  planDryRun(toolName, args, ctx): DryRunEnvelope | undefined {
    const errors: string[] = [];
    const warnings: string[] = [];
    let plan: Record<string, unknown> = {};

    const checkSafeRef = (raw: unknown, label: string): string | null => {
      const s = optString(raw);
      if (!s) return null;
      try {
        return assertVcenterSafeId(s, label);
      } catch (err: unknown) {
        errors.push(err instanceof Error ? err.message : String(err));
        return null;
      }
    };

    switch (toolName) {
      case "opensphere_host_maintenance": {
        const hostId = String(args.host_id ?? "");
        const enabled = Boolean(args.enabled);
        const esxiRef = checkSafeRef(args.esxi_host_ref, "ESXi host ref");
        const timeoutSec = typeof args.timeout_sec === "number" ? args.timeout_sec : 300;
        const evacuate = Boolean(args.evacuate_powered_off_vms);
        const found = findHostWithRow(ctx, hostId);
        if (!found) {
          errors.push(`Host ${hostId} not found`);
        } else {
          if (found.host.driver !== "esxi-bridge" && esxiRef) {
            errors.push(
              `Host ${found.host.name} uses driver "${found.host.driver}"; esxi_host_ref is only supported on "esxi-bridge"`,
            );
          }
          const alreadyMaint = Number(found.row.maintenance_mode) === 1;
          if (alreadyMaint === enabled) {
            warnings.push(
              `Host ${found.host.name} is already ${enabled ? "in" : "out of"} maintenance mode in OpenSphere`,
            );
          }
          if (enabled) {
            const runningVms = ctx.db
              .prepare("SELECT id, name FROM vms WHERE host_id = ? AND power_state = 'poweredOn'")
              .all(found.host.id) as Array<{ id: string; name: string }>;
            if (runningVms.length > 0) {
              warnings.push(
                `${runningVms.length} powered-on VM(s) reside on ${found.host.name}; ESXi requires DRS evacuation or manual power-off/vMotion before EnterMaintenanceMode_Task completes`,
              );
            }
          }
          plan = {
            host: { id: found.host.id, name: found.host.name, driver: found.host.driver },
            soap_operation:
              found.host.driver === "esxi-bridge"
                ? enabled
                  ? "EnterMaintenanceMode_Task"
                  : "ExitMaintenanceMode_Task"
                : null,
            enabled,
            esxi_host_ref: esxiRef,
            timeout_sec: timeoutSec,
            evacuate_powered_off_vms: evacuate,
          };
          if (enabled && found.host.driver !== "esxi-bridge") {
            // Non-ESXi maintenance only flips the flag; show what a real drain would do.
            const evac = previewHostEvacuation(ctx, found.host.id);
            plan.evacuation = evac.draft;
            const moving = evac.draft.steps.filter((s) => s.status === "pending").length;
            if (moving) warnings.push(`This only marks ${found.host.name} as in maintenance; ${moving} running VM(s) keep running there. Use opensphere_evacuate_host to drain them with live migration (plan in plan.evacuation).`);
            for (const e of evac.errors) warnings.push(`Evacuation: ${e}`);
          }
        }
        return { valid: errors.length === 0, errors, warnings, plan };
      }

      case "opensphere_host_power": {
        const hostId = String(args.host_id ?? "");
        const action = String(args.action ?? "");
        const confirmName = typeof args.confirm_host_name === "string" ? args.confirm_host_name.trim() : "";
        const force = Boolean(args.force);
        const esxiRef = checkSafeRef(args.esxi_host_ref, "ESXi host ref");
        const found = findHostWithRow(ctx, hostId);

        if (!found) {
          errors.push(`Host ${hostId} not found`);
        } else {
          if (found.host.driver !== "esxi-bridge") {
            errors.push(
              `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi HostSystem power actions require "esxi-bridge"`,
            );
          }
          if (!confirmName) {
            errors.push(`Confirmation failed: confirm_host_name is required`);
          } else if (confirmName !== found.host.name) {
            if (esxiRef) {
              warnings.push(
                `confirm_host_name "${confirmName}" differs from registered host "${found.host.name}"; live execution will verify it matches ESXi node ${esxiRef}`,
              );
            } else {
              errors.push(
                `Confirmation failed: confirm_host_name "${confirmName}" does not match host "${found.host.name}"`,
              );
            }
          }
          if (!force && Number(found.row.maintenance_mode) === 0) {
            warnings.push(
              `Host ${found.host.name} is not in maintenance mode; ESXi rejects ${action === "reboot" ? "RebootHost_Task" : "ShutdownHost_Task"} unless in maintenance mode or force=true`,
            );
          }
          plan = {
            host: { id: found.host.id, name: found.host.name, address: found.host.address },
            soap_operation: action === "reboot" ? "RebootHost_Task" : "ShutdownHost_Task",
            action,
            force,
            esxi_host_ref: esxiRef,
            destructive: true,
          };
        }
        return { valid: errors.length === 0, errors, warnings, plan };
      }

      case "opensphere_manage_esxi_service": {
        const hostId = String(args.host_id ?? "");
        const serviceKey = checkSafeRef(args.service_key, "ESXi service key");
        const action = String(args.action ?? "");
        const policy = optString(args.policy);
        const esxiRef = checkSafeRef(args.esxi_host_ref, "ESXi host ref");
        const found = findHostWithRow(ctx, hostId);

        if (!found) {
          errors.push(`Host ${hostId} not found`);
        } else if (found.host.driver !== "esxi-bridge") {
          errors.push(
            `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi service management requires "esxi-bridge"`,
          );
        }
        if (action === "policy" && policy !== "on" && policy !== "off" && policy !== "automatic") {
          errors.push('Field "policy" ("on", "off", or "automatic") is required when action is "policy"');
        }
        if ((serviceKey === "hostd" || serviceKey === "vpxa") && action === "stop") {
          warnings.push(`Stopping ${serviceKey} may disconnect the ESXi host from vCenter management`);
        }

        const soapOpMap: Record<string, string> = {
          start: "StartService",
          stop: "StopService",
          restart: "RestartService",
          policy: "UpdateServicePolicy",
        };
        plan = {
          host: found ? { id: found.host.id, name: found.host.name } : null,
          soap_operation: soapOpMap[action] ?? action,
          service_key: serviceKey,
          action,
          ...(policy ? { policy } : {}),
          esxi_host_ref: esxiRef,
        };
        return { valid: errors.length === 0, errors, warnings, plan };
      }

      case "opensphere_manage_esxi_firewall": {
        const hostId = String(args.host_id ?? "");
        const rulesetKey = checkSafeRef(args.ruleset_key, "firewall ruleset key");
        const esxiRef = checkSafeRef(args.esxi_host_ref, "ESXi host ref");
        const hasToggle = typeof args.enabled === "boolean";
        const hasAllowedAll = typeof args.allowed_all === "boolean";
        const hasAllowedIps = Array.isArray(args.allowed_ips);
        const found = findHostWithRow(ctx, hostId);

        if (!found) {
          errors.push(`Host ${hostId} not found`);
        } else if (found.host.driver !== "esxi-bridge") {
          errors.push(
            `Host ${found.host.name} uses driver "${found.host.driver}"; ESXi firewall management requires "esxi-bridge"`,
          );
        }
        if (!hasToggle && !hasAllowedAll && !hasAllowedIps) {
          errors.push("Specify at least one of enabled, allowed_all, or allowed_ips");
        }

        const rawIps = hasAllowedIps ? (args.allowed_ips as unknown[]).map(String) : [];
        if (rawIps.length > 256) {
          errors.push("allowed_ips may contain at most 256 entries");
        }
        for (const ip of rawIps) {
          if (!isValidIpOrCidr(ip)) {
            errors.push(`Invalid IP address or CIDR "${ip}"`);
          }
        }

        const soapOps: string[] = [];
        if (hasToggle) soapOps.push(args.enabled ? "EnableRuleset" : "DisableRuleset");
        if (hasAllowedAll || hasAllowedIps) soapOps.push("UpdateRuleset");

        plan = {
          host: found ? { id: found.host.id, name: found.host.name } : null,
          soap_operations: soapOps,
          ruleset_key: rulesetKey,
          ...(hasToggle ? { enabled: Boolean(args.enabled) } : {}),
          ...(hasAllowedAll ? { allowed_all: Boolean(args.allowed_all) } : {}),
          ...(hasAllowedIps ? { allowed_ips: rawIps } : {}),
          esxi_host_ref: esxiRef,
        };
        return { valid: errors.length === 0, errors, warnings, plan };
      }

      default:
        return undefined;
    }
  },

  async execute(toolName, args, ctx, principal): Promise<unknown> {
    const actor = `agent:${principal.username}`;

    switch (toolName) {
      case "opensphere_list_esxi_hosts": {
        const hostId = optString(args.host_id);
        if (hostId) {
          const { host } = requireEsxiBridgeHost(ctx, hostId);
          const items = await listEsxiHostNodes(ctx.vcenterFor(host), host);
          return { host_id: host.id, items };
        }
        const esxiRows = ctx.db
          .prepare("SELECT id FROM hosts WHERE driver = 'esxi-bridge' ORDER BY name ASC")
          .all() as Array<{ id: string }>;
        const allItems: Array<Record<string, unknown>> = [];
        for (const row of esxiRows) {
          const host = ctx.getHost(row.id);
          const nodes = await listEsxiHostNodes(ctx.vcenterFor(host), host);
          for (const node of nodes) {
            allItems.push({ ...node, host_id: host.id, vcenter_host_name: host.name });
          }
        }
        return { host_id: null, items: allItems };
      }

      case "opensphere_host_maintenance": {
        const hostId = String(args.host_id);
        const enabled = Boolean(args.enabled);
        const esxiHostRef = optString(args.esxi_host_ref);
        const found = findHostWithRow(ctx, hostId);
        if (!found) {
          throw new Error(`Host ${hostId} not found`);
        }
        if (found.host.driver !== "esxi-bridge") {
          if (esxiHostRef) {
            throw new Error(
              `Host ${found.host.name} uses driver "${found.host.driver}"; esxi_host_ref is only supported on "esxi-bridge"`,
            );
          }
          return ctx.fleet.toggleHostMaintenance(hostId, enabled, actor);
        }
        return executeEsxiHostMaintenance(
          ctx,
          hostId,
          {
            enabled,
            esxiHostRef,
            timeoutSec: typeof args.timeout_sec === "number" ? args.timeout_sec : undefined,
            evacuatePoweredOffVms:
              typeof args.evacuate_powered_off_vms === "boolean"
                ? args.evacuate_powered_off_vms
                : undefined,
          },
          actor,
        );
      }

      case "opensphere_host_power": {
        const hostId = String(args.host_id);
        const action = args.action as "reboot" | "shutdown";
        return executeEsxiHostPower(
          ctx,
          hostId,
          {
            action,
            confirmHostName: String(args.confirm_host_name ?? ""),
            force: typeof args.force === "boolean" ? args.force : undefined,
            reason: optString(args.reason),
            esxiHostRef: optString(args.esxi_host_ref),
          },
          actor,
        );
      }

      case "opensphere_list_esxi_services": {
        const hostId = String(args.host_id);
        const esxiHostRef = optString(args.esxi_host_ref);
        const { host } = requireEsxiBridgeHost(ctx, hostId);
        const items = await listEsxiHostServices(ctx.vcenterFor(host), host, esxiHostRef);
        return { host_id: host.id, esxi_host_ref: esxiHostRef ?? null, items };
      }

      case "opensphere_manage_esxi_service": {
        const hostId = String(args.host_id);
        const serviceKey = String(args.service_key);
        const action = args.action as "start" | "stop" | "restart" | "policy";
        const policy =
          args.policy === "on" || args.policy === "off" || args.policy === "automatic"
            ? args.policy
            : undefined;
        return executeEsxiServiceManage(
          ctx,
          hostId,
          serviceKey,
          {
            action,
            policy,
            esxiHostRef: optString(args.esxi_host_ref),
          },
          actor,
        );
      }

      case "opensphere_list_esxi_firewall": {
        const hostId = String(args.host_id);
        const esxiHostRef = optString(args.esxi_host_ref);
        const { host } = requireEsxiBridgeHost(ctx, hostId);
        const items = await listEsxiFirewallRulesets(ctx.vcenterFor(host), host, esxiHostRef);
        return { host_id: host.id, esxi_host_ref: esxiHostRef ?? null, items };
      }

      case "opensphere_manage_esxi_firewall": {
        const hostId = String(args.host_id);
        const rulesetKey = String(args.ruleset_key);
        const allowedIps = Array.isArray(args.allowed_ips)
          ? (args.allowed_ips as unknown[]).map(String)
          : undefined;
        if (allowedIps && allowedIps.length > 256) {
          throw new Error("allowed_ips may contain at most 256 entries");
        }
        return executeEsxiFirewallManage(
          ctx,
          hostId,
          rulesetKey,
          {
            enabled: typeof args.enabled === "boolean" ? args.enabled : undefined,
            allowed_all: typeof args.allowed_all === "boolean" ? args.allowed_all : undefined,
            allowed_ips: allowedIps,
            esxiHostRef: optString(args.esxi_host_ref),
          },
          actor,
        );
      }

      default:
        return undefined;
    }
  },
};
