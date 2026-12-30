import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { DriverExecutionResult, DriverKind } from "../drivers/index.js";
import {
  executeDvsCommand,
  listDistributedSwitches,
  parseDvsCommand,
  type DvsCommand,
  type DvsRecord,
  type DvPortgroupRecord,
} from "../drivers/vcenter/dvs.js";
import {
  sanitizeParityError,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

const simulatorDvsStore = new WeakMap<DatabaseSync, DvsRecord[]>();

function createDefaultSimulatorSwitches(): DvsRecord[] {
  return [
    {
      ref: "dvs-1",
      uuid: "50 10 00 00-00 00 00 00-00 00 00 00-00 00 00 01",
      name: "DSwitch-Lab",
      version: "8.0.3",
      max_mtu: 1500,
      num_ports: 128,
      config_version: "1",
      uplink_portgroup_refs: ["dvportgroup-1-uplinks"],
      host_member_refs: [],
      portgroups: [
        {
          ref: "dvportgroup-1",
          key: "dvportgroup-1",
          name: "DPortGroup-VLAN100",
          dvs_ref: "dvs-1",
          type: "earlyBinding",
          num_ports: 128,
          vlan_id: 100,
          vlan_trunk_ranges: [],
          config_version: "1",
        },
      ],
      used_vlan_ids: [100],
    },
  ];
}

function getSimulatorSwitches(db: DatabaseSync): DvsRecord[] {
  let switches = simulatorDvsStore.get(db);
  if (!switches) {
    switches = createDefaultSimulatorSwitches();
    simulatorDvsStore.set(db, switches);
  }
  return switches;
}

function cloneSwitches(switches: DvsRecord[]): DvsRecord[] {
  return switches.map((dvs) => ({
    ...dvs,
    uplink_portgroup_refs: [...dvs.uplink_portgroup_refs],
    host_member_refs: [...dvs.host_member_refs],
    used_vlan_ids: [...dvs.used_vlan_ids],
    portgroups: dvs.portgroups.map((pg) => ({
      ...pg,
      vlan_trunk_ranges: pg.vlan_trunk_ranges.map((r) => ({ ...r })),
    })),
  }));
}

function bumpConfigVersion(version: string): string {
  const num = Number(version);
  return Number.isInteger(num) ? String(num + 1) : `${version}.1`;
}

function recomputeUsedVlans(dvs: DvsRecord): void {
  const vlans = new Set<number>();
  for (const pg of dvs.portgroups) {
    if (typeof pg.vlan_id === "number" && pg.vlan_id >= 0 && pg.vlan_id <= 4094) {
      vlans.add(pg.vlan_id);
    }
    for (const range of pg.vlan_trunk_ranges) {
      const cap = Math.min(range.end, range.start + 128);
      for (let id = range.start; id <= cap; id += 1) {
        vlans.add(id);
      }
    }
  }
  dvs.used_vlan_ids = [...vlans].sort((a, b) => a - b);
}

function findPortgroup(
  switches: DvsRecord[],
  portgroupRef: string,
): { dvs: DvsRecord; pg: DvPortgroupRecord; index: number } {
  for (const dvs of switches) {
    const index = dvs.portgroups.findIndex((pg) => pg.ref === portgroupRef || pg.key === portgroupRef);
    if (index !== -1) {
      return { dvs, pg: dvs.portgroups[index]!, index };
    }
  }
  throw new Error(`DVPortgroup ${portgroupRef} not found`);
}

function executeSimulatorDvsCommand(
  db: DatabaseSync,
  driver: DriverKind,
  command: DvsCommand,
): DriverExecutionResult {
  const switches = getSimulatorSwitches(db);
  const operation = `vcenter.dvs.${command.action}`;

  switch (command.action) {
    case "create_dvs": {
      if (switches.some((s) => s.name === command.name)) {
        throw new Error(`Distributed switch ${command.name} already exists`);
      }
      const suffix = crypto.randomBytes(4).toString("hex");
      const ref = `dvs-${suffix}`;
      const record: DvsRecord = {
        ref,
        uuid: `50 10 ${suffix.slice(0, 2)} ${suffix.slice(2, 4)}-00 00 00 00-00 00 00 00-00 00 ${suffix.slice(4, 6)} ${suffix.slice(6, 8)}`,
        name: command.name,
        version: "8.0.3",
        max_mtu: command.max_mtu ?? 1500,
        num_ports: 128,
        config_version: "1",
        uplink_portgroup_refs: [`dvportgroup-${suffix}-uplinks`],
        host_member_refs: [],
        portgroups: [],
        used_vlan_ids: [],
      };
      switches.push(record);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `Distributed switch ${record.name} created (${record.ref})`,
        data: { dvs: cloneSwitches([record])[0] },
      };
    }

    case "reconfigure_dvs": {
      const dvs = switches.find((s) => s.ref === command.dvs_ref);
      if (!dvs) throw new Error(`Distributed switch ${command.dvs_ref} not found`);
      if (command.name !== undefined && command.name !== dvs.name) {
        if (switches.some((s) => s.ref !== dvs.ref && s.name === command.name)) {
          throw new Error(`Distributed switch ${command.name} already exists`);
        }
        dvs.name = command.name;
      }
      if (command.max_mtu !== undefined) {
        dvs.max_mtu = command.max_mtu;
      }
      dvs.config_version = bumpConfigVersion(dvs.config_version);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `Distributed switch ${dvs.ref} reconfigured`,
        data: { dvs: cloneSwitches([dvs])[0] },
      };
    }

    case "delete_dvs": {
      const index = switches.findIndex((s) => s.ref === command.dvs_ref);
      if (index === -1) throw new Error(`Distributed switch ${command.dvs_ref} not found`);
      const dvs = switches[index]!;
      if (dvs.host_member_refs.length > 0 && !command.force) {
        throw new Error(
          `Refusing to delete DVS ${dvs.ref} while ${dvs.host_member_refs.length} host member(s) are attached (${dvs.host_member_refs.join(", ")}); remove hosts first or pass force=true`,
        );
      }
      switches.splice(index, 1);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `Distributed switch ${dvs.ref} deleted`,
        data: { dvs_ref: dvs.ref, forced: command.force === true },
      };
    }

    case "add_portgroup": {
      const dvs = switches.find((s) => s.ref === command.dvs_ref);
      if (!dvs) throw new Error(`Distributed switch ${command.dvs_ref} not found`);
      if (dvs.portgroups.some((pg) => pg.name === command.name)) {
        throw new Error(`DVPortgroup ${command.name} already exists on ${dvs.ref}`);
      }
      const ref = `dvportgroup-${crypto.randomBytes(4).toString("hex")}`;
      const pg: DvPortgroupRecord = {
        ref,
        key: ref,
        name: command.name,
        dvs_ref: dvs.ref,
        type: command.type ?? "earlyBinding",
        num_ports: command.num_ports ?? 128,
        vlan_id: command.vlan_trunk_ranges ? null : (command.vlan_id ?? null),
        vlan_trunk_ranges: command.vlan_trunk_ranges ? command.vlan_trunk_ranges.map((r) => ({ ...r })) : [],
        config_version: "1",
      };
      dvs.portgroups.push(pg);
      dvs.num_ports = dvs.portgroups.reduce((sum, item) => sum + item.num_ports, 0);
      dvs.config_version = bumpConfigVersion(dvs.config_version);
      recomputeUsedVlans(dvs);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `DVPortgroup ${pg.name} added to ${dvs.ref}`,
        data: { portgroup: { ...pg, vlan_trunk_ranges: pg.vlan_trunk_ranges.map((r) => ({ ...r })) } },
      };
    }

    case "reconfigure_portgroup": {
      const { dvs, pg } = findPortgroup(switches, command.portgroup_ref);
      if (command.name !== undefined && command.name !== pg.name) {
        if (dvs.portgroups.some((item) => item.ref !== pg.ref && item.name === command.name)) {
          throw new Error(`DVPortgroup ${command.name} already exists on ${dvs.ref}`);
        }
        pg.name = command.name;
      }
      if (command.num_ports !== undefined) {
        pg.num_ports = command.num_ports;
        dvs.num_ports = dvs.portgroups.reduce((sum, item) => sum + item.num_ports, 0);
      }
      if (command.type !== undefined) {
        pg.type = command.type;
      }
      if (command.vlan_trunk_ranges !== undefined) {
        pg.vlan_id = null;
        pg.vlan_trunk_ranges = command.vlan_trunk_ranges.map((r) => ({ ...r }));
      } else if (command.vlan_id !== undefined) {
        pg.vlan_id = command.vlan_id;
        pg.vlan_trunk_ranges = [];
      }
      pg.config_version = bumpConfigVersion(pg.config_version);
      recomputeUsedVlans(dvs);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `DVPortgroup ${pg.ref} reconfigured`,
        data: { portgroup: { ...pg, vlan_trunk_ranges: pg.vlan_trunk_ranges.map((r) => ({ ...r })) } },
      };
    }

    case "delete_portgroup": {
      const { dvs, pg, index } = findPortgroup(switches, command.portgroup_ref);
      dvs.portgroups.splice(index, 1);
      dvs.num_ports = dvs.portgroups.reduce((sum, item) => sum + item.num_ports, 0);
      dvs.config_version = bumpConfigVersion(dvs.config_version);
      recomputeUsedVlans(dvs);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `DVPortgroup ${pg.ref} deleted`,
        data: { portgroup_ref: pg.ref, dvs_ref: dvs.ref },
      };
    }

    case "add_host": {
      const dvs = switches.find((s) => s.ref === command.dvs_ref);
      if (!dvs) throw new Error(`Distributed switch ${command.dvs_ref} not found`);
      if (!dvs.host_member_refs.includes(command.host_ref)) {
        dvs.host_member_refs.push(command.host_ref);
        dvs.config_version = bumpConfigVersion(dvs.config_version);
      }
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `Host ${command.host_ref} added to ${dvs.ref}`,
        data: {
          dvs_ref: dvs.ref,
          host_ref: command.host_ref,
          pnic_devices: command.pnic_devices ?? [],
          host_member_refs: [...dvs.host_member_refs],
        },
      };
    }

    case "remove_host": {
      const dvs = switches.find((s) => s.ref === command.dvs_ref);
      if (!dvs) throw new Error(`Distributed switch ${command.dvs_ref} not found`);
      const memberIdx = dvs.host_member_refs.indexOf(command.host_ref);
      if (memberIdx === -1) {
        throw new Error(`Host ${command.host_ref} is not a member of ${dvs.ref}`);
      }
      dvs.host_member_refs.splice(memberIdx, 1);
      dvs.config_version = bumpConfigVersion(dvs.config_version);
      return {
        ok: true,
        driver,
        operation,
        live_executed: false,
        dry_run: false,
        commands: [],
        detail: `Host ${command.host_ref} removed from ${dvs.ref}`,
        data: {
          dvs_ref: dvs.ref,
          host_ref: command.host_ref,
          host_member_refs: [...dvs.host_member_refs],
        },
      };
    }
  }
}

export function peekSimulatorDvs(db: DatabaseSync, dvsRef: string): DvsRecord | undefined {
  const found = getSimulatorSwitches(db).find((s) => s.ref === dvsRef);
  return found ? cloneSwitches([found])[0] : undefined;
}

export async function listHostDvs(
  ctx: ParityServerContext,
  hostId: string,
): Promise<{ host_id: string; driver: string; switches: DvsRecord[] }> {
  const host = ctx.getHost(hostId);
  if (host.driver === "esxi-bridge" && ctx.vcenterFor(host).canExecuteLiveHttp()) {
    const switches = await listDistributedSwitches(ctx.vcenterFor(host), host);
    return { host_id: host.id, driver: host.driver, switches };
  }
  return {
    host_id: host.id,
    driver: host.driver,
    switches: cloneSwitches(getSimulatorSwitches(ctx.db)),
  };
}

export async function manageHostDvs(
  ctx: ParityServerContext,
  hostId: string,
  rawInput: Record<string, unknown>,
): Promise<DriverExecutionResult> {
  const host = ctx.getHost(hostId);
  const command = parseDvsCommand(rawInput);
  if (host.driver === "esxi-bridge") {
    return executeDvsCommand(ctx.vcenterFor(host), host, command);
  }
  return executeSimulatorDvsCommand(ctx.db, host.driver, command);
}

export const dvsRestHandler: ParityRestHandler = async (ctx, http) => {
  const match = /^\/api\/v1\/hosts\/([^/]+)\/vcenter-dvs$/.exec(http.pathname);
  if (!match || (http.method !== "GET" && http.method !== "POST")) return false;
  const principal = http.requireAuth(http.method === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  try {
    const hostId = decodeURIComponent(match[1]!);
    if (http.method === "GET") {
      const payload = await listHostDvs(ctx, hostId);
      http.sendJson(200, payload);
      return true;
    }
    const body = await http.readJsonBody();
    const result = await manageHostDvs(ctx, hostId, body);
    if (!result.ok) throw new Error(result.detail);
    ctx.sso.recordAudit(
      principal.username,
      `vcenter.dvs.${String(body.action)}`,
      hostId,
      "success",
      { action: body.action, driver_execution: result },
      http.clientIp,
    );
    http.sendJson(200, { host_id: hostId, driver_execution: result });
    return true;
  } catch (err: unknown) {
    const message = sanitizeParityError(err);
    const status = /not found/i.test(message)
      ? 404
      : /invalid|required|refusing|already exists/i.test(message)
        ? 400
        : 502;
    http.sendProblem(status, "vCenter DVS request failed", message);
    return true;
  }
};
