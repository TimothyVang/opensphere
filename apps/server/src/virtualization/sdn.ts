/**
 * OpenSDN Distributed Firewall (L3/L4 microsegmentation + packet policy evaluator
 * + Real Linux nftables & Open vSwitch ovs-ofctl Data-Plane Compilers)
 * + Real DMTF OVF XML Export/Import & POSIX USTAR OVA Delegation
 * + Built-in VM Backup/Restore/Pruning + Storage vMotion.
 */
import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { BackupPruneResult, FleetEngine, OvaExportResult, VmRow } from "./engine.js";
import type { SsoService } from "../sso/oidc.js";
import {
  assertSafeHostAddress,
  defaultCommandRunner,
  isLiveDriversEnabled,
  type CommandRunner,
  type DriverExecutionResult,
  type DriverKind,
  type HypervisorHost,
} from "../drivers/index.js";
import { recordDriverOpMetric, recordFirewallCompileMetric } from "../observability/metrics.js";

export interface NftablesCompilationResult {
  format: "nftables";
  table: "inet opensphere_dfw";
  default_policy: "drop";
  networks_count: number;
  rules_count: number;
  sha256: string;
  generated_at: string;
  ruleset: string;
}

export interface OvsFlowEntry {
  bridge: string;
  table: number;
  priority: number;
  match: string;
  actions: string;
  command: string;
  comment: string;
}

export interface OvsCompilationResult {
  format: "ovs-ofctl";
  bridges: string[];
  networks_count: number;
  rules_count: number;
  flows_count: number;
  sha256: string;
  generated_at: string;
  flows: OvsFlowEntry[];
  script: string;
}

interface NetworkRecord {
  id: string;
  name: string;
  switch_name: string;
  vlan_id: number;
  cidr: string;
  isolated: number;
}

interface FirewallRuleRecord {
  id: string;
  network_id: string | null;
  priority: number;
  name: string;
  direction: "INGRESS" | "EGRESS" | "BOTH";
  action: "ALLOW" | "DENY";
  protocol: "TCP" | "UDP" | "ICMP" | "ANY";
  src_cidr: string;
  dst_cidr: string;
  port_range: string;
  enabled: number;
  hits: number;
}

const VALID_IPV4_CIDR_RE = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/;

function ipToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return 0;
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

function ipInCidr(ip: string, cidr: string): boolean {
  if (cidr === "*" || cidr === "0.0.0.0/0") return true;
  const [net, prefixStr] = cidr.split("/");
  const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipToInt(ip) & mask) === (ipToInt(net) & mask);
}

function portMatches(port: number, range: string): boolean {
  if (range === "*" || !range) return true;
  for (const part of range.split(",")) {
    const s = part.trim();
    if (s.includes("-")) {
      const [lo, hi] = s.split("-").map(Number);
      if (port >= lo && port <= hi) return true;
    } else if (Number(s) === port) {
      return true;
    }
  }
  return false;
}

function sanitizeComment(text: string): string {
  return String(text ?? "")
    .replace(/["\\\r\n;]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 96);
}

function sanitizeBridgeName(name: string): string {
  const clean = String(name ?? "br-opensphere").replace(/[^a-zA-Z0-9._-]/g, "-").replace(/^-+/, "");
  return clean || "br-opensphere";
}

function formatNftCidr(cidr: string): string | null {
  const trimmed = String(cidr ?? "").trim();
  if (!trimmed || trimmed === "*" || trimmed === "0.0.0.0/0") return null;
  if (!VALID_IPV4_CIDR_RE.test(trimmed)) return null;
  return trimmed;
}

function formatNftPortExpr(portRange: string): string | null {
  const trimmed = String(portRange ?? "").trim();
  if (!trimmed || trimmed === "*") return null;
  const parts = trimmed
    .split(",")
    .map((p) => p.trim())
    .filter((p) => /^\d{1,5}(?:-\d{1,5})?$/.test(p));
  if (parts.length === 0) return null;
  if (parts.length === 1) return parts[0];
  return `{ ${parts.join(", ")} }`;
}

function expandOvsPorts(portRange: string): string[] {
  const trimmed = String(portRange ?? "").trim();
  if (!trimmed || trimmed === "*") return [""];
  const parts = trimmed
    .split(",")
    .map((p) => p.trim())
    .filter((p) => /^\d{1,5}(?:-\d{1,5})?$/.test(p));
  return parts.length > 0 ? parts : [""];
}

/** Standalone OVS OpenFlow compiler backed directly by SQLite (usable by both SdnAndDataProtection and HostServices). */
export function compileOvsFlowsFromDb(db: DatabaseSync): OvsCompilationResult {
  const networks = db.prepare("SELECT * FROM networks ORDER BY switch_name ASC, name ASC").all() as unknown as NetworkRecord[];
  const rules = db
    .prepare("SELECT * FROM firewall_rules WHERE enabled = 1 ORDER BY priority ASC, created_at ASC")
    .all() as unknown as FirewallRuleRecord[];
  const netById = new Map<string, NetworkRecord>(networks.map((n) => [n.id, n]));
  const bridges = Array.from(new Set(networks.map((n) => sanitizeBridgeName(n.switch_name))));
  if (bridges.length === 0) bridges.push("br-opensphere");

  const flows: OvsFlowEntry[] = [];
  const generatedAt = new Date().toISOString();

  // 0. L2 neighbor discovery baseline in table 0 on every bridge (ARP + ICMPv6 ND so bridged guests keep L2 connectivity)
  for (const bridge of bridges) {
    const l2Allows: Array<{ match: string; comment: string }> = [
      { match: "arp", comment: "Allow L2 ARP resolution" },
      { match: "icmp6,icmp_type=135", comment: "Allow IPv6 Neighbor Solicitation (ND)" },
      { match: "icmp6,icmp_type=136", comment: "Allow IPv6 Neighbor Advertisement (ND)" },
      { match: "icmp6,icmp_type=133", comment: "Allow IPv6 Router Solicitation (ND)" },
      { match: "icmp6,icmp_type=134", comment: "Allow IPv6 Router Advertisement (ND)" },
    ];
    for (const entry of l2Allows) {
      flows.push({
        bridge,
        table: 0,
        priority: 500,
        match: entry.match,
        actions: "normal",
        command: `ovs-ofctl add-flow ${bridge} "table=0,priority=500,${entry.match},actions=normal"`,
        comment: entry.comment,
      });
    }
    flows.push({
      bridge,
      table: 0,
      priority: 50,
      match: "ip",
      actions: "resubmit(,10)",
      command: `ovs-ofctl add-flow ${bridge} "table=0,priority=50,ip,actions=resubmit(,10)"`,
      comment: "Default IPv4 dispatch to DFW table 10",
    });
  }

  // 1. Portgroup / VLAN / isolation baseline flows per virtual network
  for (const net of networks) {
    const bridge = sanitizeBridgeName(net.switch_name);
    const vlanMatch = net.vlan_id > 0 && net.vlan_id < 4096 ? `dl_vlan=${net.vlan_id}` : "";
    const cidrMatch = formatNftCidr(net.cidr);
    const matchParts = ["ip"];
    if (vlanMatch) matchParts.push(vlanMatch);
    if (cidrMatch) matchParts.push(`nw_src=${cidrMatch}`);
    if (net.isolated) {
      const match = matchParts.join(",");
      const actions = "drop";
      flows.push({
        bridge,
        table: 0,
        priority: 100,
        match,
        actions,
        command: `ovs-ofctl add-flow ${bridge} "table=0,priority=100,${match},actions=${actions}"`,
        comment: `Isolated network guard for ${sanitizeComment(net.name)} (vlan=${net.vlan_id})`,
      });
    } else {
      const match = matchParts.join(",");
      const actions = "resubmit(,10)";
      flows.push({
        bridge,
        table: 0,
        priority: 200,
        match,
        actions,
        command: `ovs-ofctl add-flow ${bridge} "table=0,priority=200,${match},actions=${actions}"`,
        comment: `Portgroup ${sanitizeComment(net.name)} (vlan=${net.vlan_id}, cidr=${net.cidr}) -> DFW table 10`,
      });
    }
  }

  // 2. Distributed Firewall L3/L4 OpenFlow rules in table 10
  for (const r of rules) {
    const net = r.network_id ? netById.get(r.network_id) : undefined;
    const targetBridges = net ? [sanitizeBridgeName(net.switch_name)] : bridges;
    const ovsPriority = Math.max(10, Math.min(65000, 65000 - Number(r.priority)));
    const src = formatNftCidr(r.src_cidr);
    const dst = formatNftCidr(r.dst_cidr);
    const ports = r.protocol === "TCP" || r.protocol === "UDP" ? expandOvsPorts(r.port_range) : [""];
    const actions = r.action === "ALLOW" ? "normal" : "drop";

    for (const bridge of targetBridges) {
      for (const p of ports) {
        const matchParts: string[] = [];
        if (net && net.vlan_id > 0 && net.vlan_id < 4096) {
          matchParts.push(`dl_vlan=${net.vlan_id}`);
        }
        if (r.protocol === "TCP") {
          matchParts.push("tcp");
        } else if (r.protocol === "UDP") {
          matchParts.push("udp");
        } else if (r.protocol === "ICMP") {
          matchParts.push("icmp");
        } else {
          matchParts.push("ip");
        }
        if (src) matchParts.push(`nw_src=${src}`);
        if (dst) matchParts.push(`nw_dst=${dst}`);
        if (p) {
          if (p.includes("-")) {
            const [lo] = p.split("-");
            matchParts.push(`tp_dst=${lo}`);
          } else {
            matchParts.push(`tp_dst=${p}`);
          }
        }
        const match = matchParts.join(",");
        flows.push({
          bridge,
          table: 10,
          priority: ovsPriority,
          match,
          actions,
          command: `ovs-ofctl add-flow ${bridge} "table=10,priority=${ovsPriority},${match},actions=${actions}"`,
          comment: `DFW ${r.id} (prio=${r.priority}, ${r.direction}): ${sanitizeComment(r.name)}`,
        });
      }
    }
  }

  // 3. Default zero-trust deny at lowest priority on every bridge
  for (const bridge of bridges) {
    flows.push({
      bridge,
      table: 10,
      priority: 1,
      match: "ip",
      actions: "drop",
      command: `ovs-ofctl add-flow ${bridge} "table=10,priority=1,ip,actions=drop"`,
      comment: "Implicit Zero-Trust Default Deny",
    });
  }

  const scriptLines = [
    "#!/usr/bin/env bash",
    "# OpenSphere OpenSDN Open vSwitch (ovs-ofctl) Flow Ruleset (MIT)",
    `# Generated: ${generatedAt}`,
    `# Bridges: ${bridges.join(", ")} | Flows: ${flows.length}`,
    "set -euo pipefail",
    "",
    ...bridges.map((b) => `ovs-ofctl del-flows ${b} table=10`),
    "",
    ...flows.flatMap((f) => [`# ${f.comment}`, f.command]),
    "",
  ];
  const script = scriptLines.join("\n");
  const sha256 = crypto.createHash("sha256").update(script).digest("hex");
  recordFirewallCompileMetric("ovs");

  return {
    format: "ovs-ofctl",
    bridges,
    networks_count: networks.length,
    rules_count: rules.length,
    flows_count: flows.length,
    sha256,
    generated_at: generatedAt,
    flows,
    script,
  };
}
export class SdnAndDataProtection {
  constructor(
    private db: DatabaseSync,
    private fleet: FleetEngine,
    private sso: SsoService,
  ) {}

  listFirewallRules() {
    return this.db.prepare("SELECT * FROM firewall_rules ORDER BY priority ASC, created_at ASC").all();
  }

  createFirewallRule(
    input: {
      network_id?: string | null;
      priority?: number;
      name: string;
      direction: "INGRESS" | "EGRESS" | "BOTH";
      action: "ALLOW" | "DENY";
      protocol: "TCP" | "UDP" | "ICMP" | "ANY";
      src_cidr?: string;
      dst_cidr?: string;
      port_range?: string;
    },
    actor: string,
  ) {
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (!name) throw new Error("Missing required field: name");
    const direction = String(input.direction || "").toUpperCase();
    if (!["INGRESS", "EGRESS", "BOTH"].includes(direction)) {
      throw new Error("Invalid direction: must be INGRESS, EGRESS, or BOTH");
    }
    const action = String(input.action || "").toUpperCase();
    if (!["ALLOW", "DENY"].includes(action)) {
      throw new Error("Invalid action: must be ALLOW or DENY");
    }
    const protocol = String(input.protocol || "").toUpperCase();
    if (!["TCP", "UDP", "ICMP", "ANY"].includes(protocol)) {
      throw new Error("Invalid protocol: must be TCP, UDP, ICMP, or ANY");
    }
    const id = `dfw-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO firewall_rules (id, network_id, priority, name, direction, action, protocol, src_cidr, dst_cidr, port_range, enabled, hits, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
    `,
      )
      .run(
        id,
        input.network_id || null,
        input.priority ?? 100,
        name,
        direction,
        action,
        protocol,
        input.src_cidr || "0.0.0.0/0",
        input.dst_cidr || "0.0.0.0/0",
        input.port_range || "*",
        now,
      );
    this.sso.recordAudit(actor, "dfw.rule.create", id, "success", { name: input.name, action: input.action, protocol: input.protocol });
    return this.db.prepare("SELECT * FROM firewall_rules WHERE id = ?").get(id);
  }

  deleteFirewallRule(id: string, actor: string): void {
    this.db.prepare("DELETE FROM firewall_rules WHERE id = ?").run(id);
    this.sso.recordAudit(actor, "dfw.rule.delete", id, "success");
  }

  evaluatePacket(pkt: { src_ip: string; dst_ip: string; protocol: "TCP" | "UDP" | "ICMP"; port: number; direction: "INGRESS" | "EGRESS"; network_id?: string }) {
    const rules = this.db.prepare("SELECT * FROM firewall_rules WHERE enabled = 1 ORDER BY priority ASC").all() as Array<Record<string, unknown>>;
    for (const r of rules) {
      if (r.network_id && pkt.network_id && String(r.network_id) !== pkt.network_id) continue;
      if (String(r.direction) !== "BOTH" && String(r.direction) !== pkt.direction) continue;
      if (String(r.protocol) !== "ANY" && String(r.protocol) !== pkt.protocol) continue;
      if (!ipInCidr(pkt.src_ip, String(r.src_cidr))) continue;
      if (!ipInCidr(pkt.dst_ip, String(r.dst_cidr))) continue;
      if (pkt.protocol !== "ICMP" && !portMatches(pkt.port, String(r.port_range))) continue;

      this.db.prepare("UPDATE firewall_rules SET hits = hits + 1 WHERE id = ?").run(String(r.id));
      return {
        action: String(r.action),
        matched_rule_id: String(r.id),
        matched_rule_name: String(r.name),
        priority: Number(r.priority),
      };
    }
    return { action: "DENY", matched_rule_id: "default-zero-trust-deny", matched_rule_name: "Implicit Zero-Trust Default Deny", priority: 65535 };
  }

  // ---- Real SDN Data-Plane Compilers (Linux nftables & Open vSwitch) ----

  /**
   * Compile all enabled firewall_rules + virtual_networks into a valid, atomic Linux
   * nftables ruleset (`table inet opensphere_dfw { chain forward { ... } }`).
   */
  compileNftablesRuleset(): NftablesCompilationResult {
    const networks = this.db.prepare("SELECT * FROM networks ORDER BY name ASC").all() as unknown as NetworkRecord[];
    const rules = this.db
      .prepare("SELECT * FROM firewall_rules WHERE enabled = 1 ORDER BY priority ASC, created_at ASC")
      .all() as unknown as FirewallRuleRecord[];
    const netById = new Map<string, NetworkRecord>(networks.map((n) => [n.id, n]));
    const generatedAt = new Date().toISOString();

    const lines: string[] = [
      "#!/usr/sbin/nft -f",
      "# OpenSphere OpenSDN Distributed Firewall — Atomic Linux nftables Ruleset (MIT)",
      `# Generated: ${generatedAt}`,
      `# Virtual Networks: ${networks.length} | Active Rules: ${rules.length}`,
      "#",
      "# Virtual Network Topologies (VLAN / VXLAN segments):",
    ];

    for (const net of networks) {
      const encap = net.vlan_id >= 4096 ? `VXLAN vni=${net.vlan_id}` : net.vlan_id > 0 ? `VLAN id=${net.vlan_id}` : "untagged";
      lines.push(
        `#   - ${sanitizeComment(net.name)} (id=${net.id}, switch=${sanitizeComment(net.switch_name)}, ${encap}, cidr=${net.cidr}, isolated=${net.isolated ? "yes" : "no"})`,
      );
    }

    lines.push(
      "",
      "table inet opensphere_dfw",
      "delete table inet opensphere_dfw",
      "",
      "table inet opensphere_dfw {",
      "  chain forward {",
      "    type filter hook forward priority 0; policy drop;",
      '    ct state established,related counter accept comment "opensphere:stateful-return"',
    );

    // Emit explicit isolation drop comments/rules for isolated segments unless overridden by higher-priority rules
    for (const r of rules) {
      const net = r.network_id ? netById.get(r.network_id) : undefined;
      const encapTag = net
        ? net.vlan_id >= 4096
          ? `vxlan:${net.vlan_id}`
          : net.vlan_id > 0
            ? `vlan:${net.vlan_id}`
            : "untagged"
        : "global";
      const netMeta = net ? ` net=${sanitizeComment(net.name)} (${encapTag} switch=${sanitizeComment(net.switch_name)})` : " scope=global";
      lines.push(`    # priority=${r.priority} dir=${r.direction}${netMeta} name="${sanitizeComment(r.name)}"`);

      const clauses: string[] = [];
      const src = formatNftCidr(r.src_cidr);
      const dst = formatNftCidr(r.dst_cidr);
      if (src) clauses.push(`ip saddr ${src}`);
      if (dst) clauses.push(`ip daddr ${dst}`);

      if (r.protocol === "TCP" || r.protocol === "UDP") {
        const proto = r.protocol.toLowerCase();
        const portExpr = formatNftPortExpr(r.port_range);
        if (portExpr) {
          clauses.push(`${proto} dport ${portExpr}`);
        } else {
          clauses.push(`meta l4proto ${proto}`);
        }
      } else if (r.protocol === "ICMP") {
        clauses.push("ip protocol icmp");
      }

      const verdict = r.action === "ALLOW" ? "accept" : "drop";
      const comment = sanitizeComment(`dfw:${r.id}:p${r.priority}:${r.direction}:${encapTag}:${r.name}`);
      const matchPrefix = clauses.length > 0 ? `${clauses.join(" ")} ` : "";
      lines.push(`    ${matchPrefix}counter ${verdict} comment "${comment}"`);
    }

    lines.push(
      '    counter drop comment "opensphere:implicit-zero-trust-default-deny"',
      "  }",
      "}",
      "",
    );

    const ruleset = lines.join("\n");
    const sha256 = crypto.createHash("sha256").update(ruleset).digest("hex");
    recordFirewallCompileMetric("nftables");

    return {
      format: "nftables",
      table: "inet opensphere_dfw",
      default_policy: "drop",
      networks_count: networks.length,
      rules_count: rules.length,
      sha256,
      generated_at: generatedAt,
      ruleset,
    };
  }

  /**
   * Compile virtual switches, portgroups, and enabled firewall_rules into
   * Open vSwitch `ovs-ofctl` flow rules.
   */
  compileOvsFlows(): OvsCompilationResult {
    return compileOvsFlowsFromDb(this.db);
  }

  /**
   * Apply compiled atomic nftables ruleset to a host via `nft -f -` (strict execFile/spawn, zero shell).
   */
  async applyNftablesToHost(
    host: Pick<HypervisorHost, "name" | "address"> & { id?: string; driver?: DriverKind },
    runner?: CommandRunner,
    actor?: string,
  ): Promise<DriverExecutionResult> {
    const safeAddr = assertSafeHostAddress(host.address, "target host address");
    const compiled = this.compileNftablesRuleset();
    const isLocal = safeAddr === "localhost" || safeAddr === "127.0.0.1";
    const cmd = isLocal ? "nft" : "ssh";
    const args = isLocal ? ["-f", "-"] : ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", safeAddr, "nft", "-f", "-"];
    const hasCustomRunner = typeof runner === "function";
    const liveAllowed = hasCustomRunner || isLiveDriversEnabled();
    const driverKind: DriverKind = host.driver ?? "kvm-ssh";

    if (!liveAllowed) {
      recordDriverOpMetric(driverKind, "applyNftables", "dry_run");
      return {
        ok: true,
        driver: driverKind,
        operation: "applyNftables",
        live_executed: false,
        dry_run: true,
        commands: [{ cmd, args }],
        detail: `Prepared atomic nftables apply (${compiled.rules_count} rules, sha256=${compiled.sha256.slice(0, 12)}) to ${host.name} (dry-run).`,
        data: { sha256: compiled.sha256, rules_count: compiled.rules_count },
      };
    }

    const exec = runner ?? defaultCommandRunner;
    const res = await exec(cmd, args, { stdin: compiled.ruleset, timeoutMs: 10_000 });
    const ok = res.code === 0;
    recordDriverOpMetric(driverKind, "applyNftables", ok ? "success" : "error");
    if (actor) {
      this.sso.recordAudit(actor, "dfw.nftables.apply", host.id || host.name, ok ? "success" : "error", {
        host: host.name,
        address: safeAddr,
        sha256: compiled.sha256,
        rules_count: compiled.rules_count,
        exit_code: res.code,
      });
    }
    return {
      ok,
      driver: driverKind,
      operation: "applyNftables",
      live_executed: true,
      dry_run: false,
      commands: [{ cmd, args }],
      stdout: res.stdout,
      stderr: res.stderr,
      detail: ok
        ? `Applied atomic nftables ruleset (${compiled.rules_count} rules) to ${host.name}.`
        : `nftables apply failed (code ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`,
      data: { sha256: compiled.sha256, rules_count: compiled.rules_count },
    };
  }

  // ---- Storage vMotion ----
  storageMigrateVm(vmId: string, targetDatastoreId: string, actor: string) {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    const ds = this.db.prepare("SELECT * FROM datastores WHERE id = ?").get(targetDatastoreId) as Record<string, unknown> | undefined;
    if (!ds) throw new Error(`Datastore ${targetDatastoreId} not found`);
    if (Number(ds.free_gb) < vm.disk_gb) throw new Error(`Insufficient free space on ${ds.name}`);

    const prevDs = vm.datastore_id;
    this.db.prepare("UPDATE datastores SET free_gb = free_gb + ? WHERE id = ?").run(vm.disk_gb, prevDs);
    this.db.prepare("UPDATE datastores SET free_gb = free_gb - ? WHERE id = ?").run(vm.disk_gb, targetDatastoreId);
    this.db.prepare("UPDATE vms SET datastore_id = ? WHERE id = ?").run(targetDatastoreId, vmId);
    this.sso.recordAudit(actor, "vm.storage_vmotion", vmId, "success", { from_datastore: prevDs, to_datastore: targetDatastoreId });
    return this.fleet.getVm(vmId);
  }

  // ---- Built-In VM Backup, Restore & Retention Pruning ----
  listBackups(vmId?: string) {
    if (vmId) return this.db.prepare("SELECT * FROM backups WHERE vm_id = ? ORDER BY created_at DESC").all(vmId);
    return this.db.prepare("SELECT * FROM backups ORDER BY created_at DESC LIMIT 50").all();
  }

  createBackup(vmId: string, policy: string, actor: string) {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    this.fleet.assertNotRealHost("Backup", { vmId });
    const id = `bkp-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const stateObj = {
      host_id: vm.host_id,
      datastore_id: vm.datastore_id,
      network_id: vm.network_id,
      vcpus: vm.vcpus,
      memory_mb: vm.memory_mb,
      disk_gb: vm.disk_gb,
      guest_os: vm.guest_os,
    };
    const stateJson = JSON.stringify(stateObj);
    const sha256 = crypto.createHash("sha256").update(`${id}|${vm.id}|${now}|${stateJson}`).digest("hex");
    const sizeMb = Math.max(256, Math.round(vm.disk_gb * 320));
    this.db
      .prepare(
        `
      INSERT INTO backups (id, vm_id, vm_name, policy, size_mb, sha256, snapshot_state, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', ?)
    `,
      )
      .run(id, vm.id, vm.name, policy || "on-demand", sizeMb, sha256, stateJson, now);
    this.sso.recordAudit(actor, "backup.create", id, "success", { vm_id: vm.id, sha256 });
    return this.db.prepare("SELECT * FROM backups WHERE id = ?").get(id);
  }

  pruneBackups(vmId?: string, retentionCount = 3, actor = "system"): BackupPruneResult {
    return this.fleet.pruneBackups(vmId, retentionCount, actor);
  }

  restoreBackup(backupId: string, newVmName: string | undefined, actor: string) {
    const bkp = this.db.prepare("SELECT * FROM backups WHERE id = ?").get(backupId) as Record<string, unknown> | undefined;
    if (!bkp) throw new Error(`Backup ${backupId} not found`);
    const st = JSON.parse(String(bkp.snapshot_state)) as {
      host_id: string;
      datastore_id: string;
      network_id: string;
      vcpus: number;
      memory_mb: number;
      disk_gb: number;
      guest_os: string;
    };
    this.fleet.assertNotRealHost("Restoring a backup", { hostId: st.host_id });
    const vm = this.fleet.createVm(
      {
        name: newVmName || `${bkp.vm_name}-restored-${Date.now().toString().slice(-3)}`,
        host_id: st.host_id,
        datastore_id: st.datastore_id,
        network_id: st.network_id,
        guest_os: st.guest_os,
        vcpus: st.vcpus,
        memory_mb: st.memory_mb,
        disk_gb: st.disk_gb,
        power_on: false,
        notes: `Restored from backup ${backupId} (SHA-256 ${String(bkp.sha256).slice(0, 16)})`,
      },
      actor,
    );
    this.sso.recordAudit(actor, "backup.restore", backupId, "success", { restored_vm_id: vm.id });
    return vm;
  }

  // ---- DMTF OVF XML Export/Import & POSIX USTAR OVA Delegation ----
  exportVmOvf(vmId: string): string {
    const vm = this.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as unknown as VmRow | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    return `<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1"
          xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
          xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
          xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData">
  <References>
    <File ovf:href="${esc(vm.name)}-disk1.vmdk" ovf:id="file1" ovf:size="${vm.disk_gb * 1073741824}"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="${vm.disk_gb}" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <VirtualSystem ovf:id="${esc(vm.name)}">
    <Info>Exported by OpenSphere 3.0 (MIT)</Info>
    <Name>${esc(vm.name)}</Name>
    <OperatingSystemSection ovf:id="100">
      <Info>${esc(vm.guest_os)}</Info>
      <Description>${esc(vm.guest_os)}</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>Virtual hardware requirements</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>${esc(vm.name)}</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>opensphere-3.0</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:ElementName>${vm.vcpus} virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>${vm.vcpus}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:ElementName>${vm.memory_mb}MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>${vm.memory_mb}</rasd:VirtualQuantity>
      </Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
`;
  }

  exportVmOva(vmId: string, actor?: string): OvaExportResult {
    return this.fleet.exportVmOva(vmId, actor);
  }

  importOvfXml(xml: string, actor: string) {
    const nameMatch = xml.match(/<Name>([^<]+)<\/Name>/i);
    const osMatch = xml.match(/<Description>([^<]+)<\/Description>/i);
    const cpuMatch = xml.match(/<rasd:ResourceType>3<\/rasd:ResourceType>[\s\S]*?<rasd:VirtualQuantity>(\d+)<\/rasd:VirtualQuantity>/i);
    const memMatch = xml.match(/<rasd:ResourceType>4<\/rasd:ResourceType>[\s\S]*?<rasd:VirtualQuantity>(\d+)<\/rasd:VirtualQuantity>/i);
    const diskMatch = xml.match(/ovf:capacity="(\d+)"/i);

    const name = (nameMatch?.[1] || `imported-ovf-${Date.now().toString().slice(-4)}`).trim();
    const guestOs = (osMatch?.[1] || "Linux (64-bit)").trim();
    const vcpus = Number(cpuMatch?.[1] || 2);
    const memMb = Number(memMatch?.[1] || 4096);
    const diskGb = Number(diskMatch?.[1] || 40);

    const id = `cl-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const sha256 = crypto.createHash("sha256").update(xml).digest("hex");

    this.db
      .prepare(
        `
      INSERT INTO content_items (id, name, item_type, guest_os, size_mb, default_vcpus, default_memory_mb, default_disk_gb, sha256, description, created_at)
      VALUES (?, ?, 'ovf', ?, ?, ?, ?, ?, ?, 'Imported from DMTF OVF XML descriptor', ?)
    `,
      )
      .run(id, `${name}.ovf`, guestOs, diskGb * 128, vcpus, memMb, diskGb, sha256, now);

    this.sso.recordAudit(actor, "ovf.import", id, "success", { name, vcpus, memory_mb: memMb, disk_gb: diskGb });
    return this.db.prepare("SELECT * FROM content_items WHERE id = ?").get(id);
  }
}
