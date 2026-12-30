/**
 * Enterprise Host Networking Engine for opensphere-hostd (SPEC-03) — Clean-Room MIT.
 * Implements:
 *   - 802.1Q VLAN tagging/trunking & 802.1ad QinQ on Linux bridges & OVS
 *   - LACP 802.3ad / Active-Backup / XOR uplink bonding with rollback safety
 *   - Atomic OVS OpenFlow DFW enforcement (`ovs-ofctl -O OpenFlow13 --bundle replace-flows`)
 *   - FRR BGP-EVPN config generation (L2VPN EVPN + L3 VRF/anycast gateway)
 *   - SR-IOV VF allocation, MAC/IP anti-spoofing, tc QoS shaping, and SPAN port mirroring
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export type NetExecFn = (bin: string, args: string[], input?: string) => Promise<{ stdout: string; stderr: string; code: number }>;

const defaultNetExec: NetExecFn = async (bin, args, input) => {
  if (input === undefined) {
    try {
      const r = await execFileAsync(bin, args, { timeout: 20_000, maxBuffer: 8 << 20 });
      return { stdout: r.stdout, stderr: r.stderr, code: 0 };
    } catch (e) {
      const err = e as { code?: number; stdout?: string; stderr?: string; message: string };
      return { stdout: err.stdout || "", stderr: err.stderr || err.message, code: typeof err.code === "number" ? err.code : 1 };
    }
  }
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { shell: false, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ stdout, stderr, code: code ?? 1 }));
    child.stdin.end(input);
  });
};

const IFNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6_RE = /^[0-9a-fA-F:]{2,39}$/;
const CIDR_RE = /^[0-9a-fA-F:.]+\/\d{1,3}$/;
const PCI_BDF_RE = /^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/i;

export interface BondConfig {
  name: string;
  mode: "802.3ad" | "active-backup" | "balance-xor";
  slaves: string[];
  lacp_rate?: "fast" | "slow";
  xmit_hash_policy?: "layer2" | "layer2+3" | "layer3+4";
  mtu?: number;
  miimon_ms?: number;
  datapath?: "linux" | "ovs";
  ovs_bridge?: string;
}

export interface VlanPortConfig {
  bridge: string;
  port: string;
  datapath?: "linux" | "ovs";
  access_vlan?: number;
  trunks?: number[];
  qinq_outer_vlan?: number;
}

export interface EvpnConfig {
  asn: number;
  router_id: string;
  neighbors: Array<{ ip: string; remote_asn: number }>;
  vnis: Array<{ vni: number; vrf?: string; anycast_gateway_cidr?: string }>;
  route_target_auto?: boolean;
}

export interface PortQosConfig {
  ifname: string;
  ingress_mbps?: number;
  egress_mbps?: number;
  burst_kb?: number;
}

export interface SpanMirrorConfig {
  bridge: string;
  mirror_name: string;
  source_ports: string[];
  output_port: string;
  datapath?: "linux" | "ovs";
}

export class HostEnterpriseNetworking {
  private bonds = new Map<string, BondConfig>();
  private stateFile: string;

  constructor(
    stateDir: string,
    private exec: NetExecFn = defaultNetExec,
    private bins = {
      ip: process.env.OPENSPHERE_IP_BIN || "ip",
      bridge: process.env.OPENSPHERE_BRIDGE_BIN || "bridge",
      vsctl: process.env.OPENSPHERE_OVS_VSCTL_BIN || "ovs-vsctl",
      ofctl: process.env.OPENSPHERE_OVS_OFCTL_BIN || "ovs-ofctl",
      tc: process.env.OPENSPHERE_TC_BIN || "tc",
    },
  ) {
    this.stateFile = path.join(stateDir, "enterprise-network.json");
    if (fs.existsSync(this.stateFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.stateFile, "utf-8")) as { bonds?: BondConfig[] };
        for (const b of parsed.bonds || []) this.bonds.set(b.name, b);
      } catch {
        // ignore
      }
    }
  }

  private persist() {
    fs.writeFileSync(this.stateFile, JSON.stringify({ bonds: Array.from(this.bonds.values()) }, null, 2));
  }

  listBonds(): BondConfig[] {
    return Array.from(this.bonds.values());
  }

  // ---- LACP / NIC Teaming Bonding ----
  async configureBond(cfg: BondConfig): Promise<BondConfig & { applied: boolean }> {
    if (!IFNAME_RE.test(cfg.name)) throw new Error(`Invalid bond name: ${cfg.name}`);
    if (!["802.3ad", "active-backup", "balance-xor"].includes(cfg.mode)) throw new Error(`Unsupported bond mode: ${cfg.mode}`);
    if (!Array.isArray(cfg.slaves) || cfg.slaves.length < 1 || cfg.slaves.length > 8) throw new Error("slaves must contain 1..8 interfaces");
    for (const s of cfg.slaves) {
      if (!IFNAME_RE.test(s)) throw new Error(`Invalid slave interface: ${s}`);
    }
    const mtu = cfg.mtu ? Math.max(1280, Math.min(9216, Math.floor(cfg.mtu))) : 1500;
    const lacpRate = cfg.lacp_rate === "slow" ? "slow" : "fast";
    const xmit = cfg.xmit_hash_policy || "layer3+4";
    const miimon = Math.max(50, Math.min(2000, Math.floor(cfg.miimon_ms ?? 100)));

    if (cfg.datapath === "ovs") {
      const br = cfg.ovs_bridge || "br-uplink";
      if (!IFNAME_RE.test(br)) throw new Error(`Invalid OVS bridge: ${br}`);
      const ovsMode = cfg.mode === "802.3ad" ? "balance-tcp" : cfg.mode === "balance-xor" ? "balance-slb" : "active-backup";
      await this.mustRun(this.bins.vsctl, ["--may-exist", "add-br", br]);
      const args = [
        "--may-exist", "add-bond", br, cfg.name, ...cfg.slaves,
        `bond_mode=${ovsMode}`,
        ...(cfg.mode === "802.3ad" ? ["lacp=active", `other_config:lacp-time=${lacpRate}`] : []),
      ];
      try {
        await this.mustRun(this.bins.vsctl, args);
      } catch (err) {
        await this.exec(this.bins.vsctl, ["--if-exists", "del-port", br, cfg.name]).catch(() => undefined);
        throw err;
      }
    } else {
      const exists = (await this.exec(this.bins.ip, ["link", "show", "dev", cfg.name])).code === 0;
      const createdBond = !exists;
      const touchedSlaves: string[] = [];
      try {
        if (!exists) {
          await this.mustRun(this.bins.ip, [
            "link", "add", cfg.name, "type", "bond",
            "mode", cfg.mode,
            "miimon", String(miimon),
            ...(cfg.mode === "802.3ad" ? ["lacp_rate", lacpRate, "xmit_hash_policy", xmit] : []),
          ]);
        }
        await this.mustRun(this.bins.ip, ["link", "set", "dev", cfg.name, "mtu", String(mtu)]);
        for (const s of cfg.slaves) {
          touchedSlaves.push(s);
          await this.mustRun(this.bins.ip, ["link", "set", "dev", s, "down"]);
          await this.mustRun(this.bins.ip, ["link", "set", "dev", s, "master", cfg.name]);
          await this.mustRun(this.bins.ip, ["link", "set", "dev", s, "up"]);
        }
        await this.mustRun(this.bins.ip, ["link", "set", "dev", cfg.name, "up"]);
      } catch (err) {
        for (const s of touchedSlaves) {
          await this.exec(this.bins.ip, ["link", "set", "dev", s, "nomaster"]).catch(() => undefined);
          await this.exec(this.bins.ip, ["link", "set", "dev", s, "up"]).catch(() => undefined);
        }
        if (createdBond) {
          await this.exec(this.bins.ip, ["link", "del", "dev", cfg.name]).catch(() => undefined);
        }
        throw err;
      }
    }

    const saved: BondConfig = { ...cfg, mtu, lacp_rate: lacpRate, xmit_hash_policy: xmit, miimon_ms: miimon };
    this.bonds.set(saved.name, saved);
    this.persist();
    return { ...saved, applied: true };
  }

  // ---- 802.1Q VLAN Tagging, Trunking & 802.1ad QinQ ----
  async configureVlanPort(cfg: VlanPortConfig) {
    if (!IFNAME_RE.test(cfg.bridge) || !IFNAME_RE.test(cfg.port)) throw new Error("Invalid bridge or port name");
    const checkVlan = (v: number) => {
      if (!Number.isInteger(v) || v < 1 || v > 4094) throw new Error(`Invalid VLAN ID: ${v}`);
    };
    if (cfg.access_vlan !== undefined) checkVlan(cfg.access_vlan);
    if (cfg.qinq_outer_vlan !== undefined) checkVlan(cfg.qinq_outer_vlan);
    for (const t of cfg.trunks || []) checkVlan(t);

    if (cfg.datapath === "ovs") {
      const args = ["set", "port", cfg.port];
      if (cfg.access_vlan !== undefined) args.push(`tag=${cfg.access_vlan}`);
      if (cfg.trunks?.length) args.push(`trunks=[${cfg.trunks.join(",")}]`);
      if (cfg.qinq_outer_vlan !== undefined) args.push("vlan_mode=dot1q-tunnel", `tag=${cfg.qinq_outer_vlan}`);
      await this.mustRun(this.bins.vsctl, args);
    } else {
      await this.mustRun(this.bins.ip, ["link", "set", "dev", cfg.bridge, "type", "bridge", "vlan_filtering", "1", ...(cfg.qinq_outer_vlan ? ["vlan_protocol", "802.1ad"] : [])]);
      if (cfg.access_vlan !== undefined) {
        await this.mustRun(this.bins.bridge, ["vlan", "add", "dev", cfg.port, "vid", String(cfg.access_vlan), "pvid", "untagged"]);
      }
      for (const t of cfg.trunks || []) {
        await this.mustRun(this.bins.bridge, ["vlan", "add", "dev", cfg.port, "vid", String(t)]);
      }
    }
    return { applied: true, ...cfg };
  }

  // ---- Atomic OVS OpenFlow DFW Enforcement (fixes compileOvsFlows() dead code!) ----
  async applyOvsDfw(bridge: string, flows: Array<{ table: number; priority: number; match: string; actions: string }>) {
    if (!IFNAME_RE.test(bridge)) throw new Error(`Invalid OVS bridge name: ${bridge}`);
    if (!Array.isArray(flows) || flows.length === 0) throw new Error("flows array must be non-empty");
    const lines = flows.map((f) => {
      if (!Number.isInteger(f.table) || f.table < 0 || f.table > 254) throw new Error("Invalid OVS table");
      if (!Number.isInteger(f.priority) || f.priority < 0 || f.priority > 65535) throw new Error("Invalid OVS priority");
      if (/[\r\n\0;`$]/.test(f.match) || /[\r\n\0;`$]/.test(f.actions)) throw new Error("Unsafe characters in OVS flow rule");
      return `table=${f.table},priority=${f.priority},${f.match},actions=${f.actions}`;
    });
    const flowText = lines.join("\n") + "\n";
    await this.mustRun(this.bins.ofctl, ["-O", "OpenFlow13", "--bundle", "replace-flows", bridge, "-"], flowText);
    const sha256 = crypto.createHash("sha256").update(flowText).digest("hex");
    return { applied: true, bridge, flow_count: flows.length, sha256 };
  }

  // ---- FRR BGP-EVPN Control Plane Config Generator ----
  generateFrrEvpnConfig(cfg: EvpnConfig): string {
    if (!Number.isInteger(cfg.asn) || cfg.asn < 1 || cfg.asn > 4294967295) throw new Error("Invalid BGP ASN");
    if (!IPV4_RE.test(cfg.router_id)) throw new Error("router_id must be an IPv4 address");
    const lines = [
      "! Generated by OpenSphere Enterprise Networking (MIT)",
      "frr defaults datacenter",
      "service integrated-vtysh-config",
      "!",
      ...cfg.vnis
        .filter((v) => v.vrf)
        .map((v) => `vrf ${v.vrf}\n vni ${v.vni}\nexit-vrf\n!`),
      `router bgp ${cfg.asn}`,
      ` bgp router-id ${cfg.router_id}`,
      " no bgp default ipv4-unicast",
      " bgp bestpath as-path multipath-relax",
      " neighbor fabric peer-group",
    ];
    for (const n of cfg.neighbors) {
      if (!IPV4_RE.test(n.ip) && !IPV6_RE.test(n.ip)) throw new Error(`Invalid BGP neighbor IP: ${n.ip}`);
      lines.push(` neighbor ${n.ip} remote-as ${Math.floor(n.remote_asn)}`);
      lines.push(` neighbor ${n.ip} peer-group fabric`);
    }
    lines.push(" !", " address-family l2vpn evpn", "  neighbor fabric activate", "  advertise-all-vni");
    if (cfg.vnis.some((v) => v.vrf)) lines.push("  advertise-svi-ip");
    if (cfg.route_target_auto !== false) lines.push("  autort rfc8365-compatible");
    lines.push(" exit-address-family", "!", "end", "");
    return lines.join("\n");
  }

  // ---- Anti-Spoofing (MAC + IP guard on VM tap port) ----
  async applyPortAntiSpoofing(opts: { bridge: string; tap: string; allowed_mac: string; allowed_ips: string[]; datapath?: "linux" | "ovs" }) {
    if (!IFNAME_RE.test(opts.bridge) || !IFNAME_RE.test(opts.tap)) throw new Error("Invalid bridge or tap");
    if (!MAC_RE.test(opts.allowed_mac)) throw new Error(`Invalid MAC: ${opts.allowed_mac}`);
    for (const ip of opts.allowed_ips) {
      if (!IPV4_RE.test(ip) && !IPV6_RE.test(ip) && !CIDR_RE.test(ip)) throw new Error(`Invalid allowed IP: ${ip}`);
    }
    if (opts.datapath === "ovs") {
      // Scoped cookie per (bridge, tap) so updating one VM's anti-spoof rules NEVER wipes bridge DFW or other VMs' flows
      const cookieHash = crypto.createHash("sha256").update(`antispoof:${opts.bridge}:${opts.tap}`).digest("hex").slice(0, 12);
      const cookie = `0xa5${cookieHash}`;
      await this.mustRun(this.bins.ofctl, ["-O", "OpenFlow13", "del-flows", opts.bridge, `table=0,cookie=${cookie}/-1`]);
      const flowLines: string[] = [];
      if (opts.allowed_ips.length > 0) {
        for (const ip of opts.allowed_ips) {
          const isV6 = ip.includes(":");
          if (isV6) {
            flowLines.push(
              `table=0,cookie=${cookie},priority=510,in_port=${opts.tap},ipv6,dl_src=${opts.allowed_mac},ipv6_src=${ip},actions=resubmit(,10)`,
            );
          } else {
            flowLines.push(
              `table=0,cookie=${cookie},priority=510,in_port=${opts.tap},ip,dl_src=${opts.allowed_mac},nw_src=${ip},actions=resubmit(,10)`,
            );
            flowLines.push(
              `table=0,cookie=${cookie},priority=510,in_port=${opts.tap},arp,dl_src=${opts.allowed_mac},arp_spa=${ip},actions=normal`,
            );
          }
        }
      } else {
        flowLines.push(`table=0,cookie=${cookie},priority=510,in_port=${opts.tap},dl_src=${opts.allowed_mac},actions=resubmit(,10)`);
      }
      flowLines.push(`table=0,cookie=${cookie},priority=400,in_port=${opts.tap},actions=drop`);
      const flowText = flowLines.join("\n") + "\n";
      await this.mustRun(this.bins.ofctl, ["-O", "OpenFlow13", "--bundle", "add-flows", opts.bridge, "-"], flowText);
      return {
        applied: true,
        bridge: opts.bridge,
        tap: opts.tap,
        allowed_mac: opts.allowed_mac,
        allowed_ips: opts.allowed_ips,
        cookie,
        flow_count: flowLines.length,
      };
    }
    await this.mustRun(this.bins.bridge, ["fdb", "replace", opts.allowed_mac, "dev", opts.tap, "master", "static"]);
    return { applied: true, bridge: opts.bridge, tap: opts.tap, allowed_mac: opts.allowed_mac, allowed_ips: opts.allowed_ips };
  }

  // ---- Port QoS (tc HTB / ingress policing) ----
  async applyPortQos(cfg: PortQosConfig) {
    if (!IFNAME_RE.test(cfg.ifname)) throw new Error(`Invalid interface name: ${cfg.ifname}`);
    const burst = Math.max(16, Math.min(65536, Math.floor(cfg.burst_kb ?? 256)));
    if (cfg.egress_mbps) {
      const rate = `${Math.max(1, Math.floor(cfg.egress_mbps))}mbit`;
      await this.mustRun(this.bins.tc, ["qdisc", "replace", "dev", cfg.ifname, "root", "tbf", "rate", rate, "burst", `${burst}kb`, "latency", "50ms"]);
    }
    if (cfg.ingress_mbps) {
      const rate = `${Math.max(1, Math.floor(cfg.ingress_mbps))}mbit`;
      await this.exec(this.bins.tc, ["qdisc", "add", "dev", cfg.ifname, "handle", "ffff:", "ingress"]);
      await this.mustRun(this.bins.tc, [
        "filter", "replace", "dev", cfg.ifname, "parent", "ffff:", "protocol", "all",
        "u32", "match", "u32", "0", "0", "police", "rate", rate, "burst", `${burst}k`, "drop", "flowid", ":1",
      ]);
    }
    return { applied: true, ...cfg };
  }

  // ---- SR-IOV VF Allocation ----
  configureSriovVfs(pciAddress: string, numVfs: number, sysfsRoot = "/sys/bus/pci/devices") {
    if (!PCI_BDF_RE.test(pciAddress)) throw new Error(`Invalid PCI BDF: ${pciAddress}`);
    const n = Math.max(0, Math.min(256, Math.floor(numVfs)));
    const file = path.join(sysfsRoot, pciAddress, "sriov_numvfs");
    if (!fs.existsSync(file)) throw new Error(`SR-IOV not supported on ${pciAddress} (${file} missing)`);
    fs.writeFileSync(file, String(n));
    return { pci_address: pciAddress, num_vfs: n };
  }

  // ---- SPAN / Port Mirroring ----
  async configureSpanMirror(cfg: SpanMirrorConfig) {
    if (!IFNAME_RE.test(cfg.bridge) || !IFNAME_RE.test(cfg.output_port) || !IFNAME_RE.test(cfg.mirror_name)) {
      throw new Error("Invalid bridge, mirror_name, or output_port");
    }
    if (!cfg.source_ports.length || cfg.source_ports.some((p) => !IFNAME_RE.test(p))) throw new Error("Invalid source_ports");
    if (cfg.datapath === "ovs") {
      const vsctlArgs: string[] = ["--", "--id=@out", "get", "Port", cfg.output_port];
      const srcRefs: string[] = [];
      cfg.source_ports.forEach((src, idx) => {
        const ref = `@src${idx}`;
        vsctlArgs.push("--", `--id=${ref}`, "get", "Port", src);
        srcRefs.push(ref);
      });
      const portList = srcRefs.join(",");
      vsctlArgs.push(
        "--", "--id=@m", "create", "Mirror",
        `name=${cfg.mirror_name}`,
        `select-src-port=${portList}`,
        `select-dst-port=${portList}`,
        "output-port=@out",
        "--", "add", "Bridge", cfg.bridge, "mirrors", "@m",
      );
      await this.mustRun(this.bins.vsctl, vsctlArgs);
    } else {
      for (const src of cfg.source_ports) {
        await this.exec(this.bins.tc, ["qdisc", "add", "dev", src, "clsact"]);
        await this.mustRun(this.bins.tc, [
          "filter", "replace", "dev", src, "ingress", "matchall", "action", "mirred", "egress", "mirror", "dev", cfg.output_port,
        ]);
        await this.mustRun(this.bins.tc, [
          "filter", "replace", "dev", src, "egress", "matchall", "action", "mirred", "egress", "mirror", "dev", cfg.output_port,
        ]);
      }
    }
    return { applied: true, ...cfg };
  }

  private async mustRun(bin: string, args: string[], input?: string) {
    const res = await this.exec(bin, args, input);
    if (res.code !== 0) throw new Error(`${bin} ${args.slice(0, 4).join(" ")} failed: ${res.stderr.trim() || res.stdout.trim()}`);
    return res;
  }
}
