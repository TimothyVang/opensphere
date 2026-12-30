/**
 * OpenSphere host overlay networking — clean-room MIT.
 *
 * Programs real Linux kernel L2 overlays on a hypervisor host:
 *   segment  -> Linux bridge `osb<vni>` (MTU = underlay - encapsulation overhead)
 *   VXLAN    -> one `osvx<vni>` device; one all-zero FDB entry per peer VTEP (head-end replication)
 *               plus kernel MAC->VTEP learning
 *   Geneve   -> one point-to-point device per peer (`osg<hash>`) with bridge-port isolation
 *               (split horizon) so a full mesh does not loop
 *   VM NICs  -> tap devices (`ost<hash>`) enslaved to the segment bridge, handed to QEMU
 *
 * DFW: compiled `table inet opensphere_dfw` rulesets can be applied as-is (routed traffic) or
 * re-targeted to the bridge family so they filter VM-to-VM traffic on overlay bridges.
 *
 * All commands run through execFile (no shell). Every name is derived from validated input.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export type OverlayType = "vxlan" | "geneve";
/** linux = kernel bridge + vxlan/geneve netdevs (default); ovs = Open vSwitch bridge + OVS tunnel ports. */
export type OverlayDatapath = "linux" | "ovs";

export interface OverlaySegment {
  id: string;
  vni: number;
  type: OverlayType;
  local_ip: string;
  underlay_dev?: string | null;
  peers: string[];
  mtu: number;
  dstport: number;
  bridge: string;
  host_cidr?: string | null;
  /** VXLAN data-plane MAC learning (default true). false = static head-end replication only, as with a
   *  controller-programmed overlay; also required when peers sit behind NAT (learned VTEP would be wrong). */
  learning?: boolean;
  /** Data path; absent on segments created before OVS support = "linux". */
  datapath?: OverlayDatapath;
  created_at: string;
}

export interface SegmentInput {
  id?: unknown;
  vni?: unknown;
  type?: unknown;
  local_ip?: unknown;
  underlay_dev?: unknown;
  peers?: unknown;
  mtu?: unknown;
  dstport?: unknown;
  host_cidr?: unknown;
  learning?: unknown;
  datapath?: unknown;
}

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const IFNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const CIDR4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/([0-9]|[12]\d|3[0-2])$/;
const IP_ANY_RE = (ip: string) => net.isIP(ip) !== 0;
const CIDR_ANY_RE = (c: string) => {
  const [addr, prefix] = c.split("/");
  const fam = net.isIP(addr || "");
  const p = Number(prefix);
  if (fam === 4) return Number.isInteger(p) && p >= 0 && p <= 32;
  if (fam === 6) return Number.isInteger(p) && p >= 0 && p <= 128;
  return false;
};
const ENCAP_OVERHEAD: Record<OverlayType, number> = { vxlan: 50, geneve: 50 };
const DEFAULT_PORT: Record<OverlayType, number> = { vxlan: 4789, geneve: 6081 };
/** OVS metadata-mode tunnel vports and Linux tunnel devices cannot share a UDP port (whichever binds first wins,
 *  the other fails), so OVS segments default to their own ports. */
const DEFAULT_PORT_OVS: Record<OverlayType, number> = { vxlan: 4790, geneve: 6082 };

export function shortHash(...parts: Array<string | number>): string {
  return crypto.createHash("sha256").update(parts.join("|")).digest("hex").slice(0, 8);
}

export function bridgeName(vni: number) {
  return `osb${vni}`;
}
export function vxlanName(vni: number) {
  return `osvx${vni}`;
}
export function geneveName(vni: number, peer: string) {
  return `osg${shortHash(vni, peer)}`;
}
export function tapName(vmId: string, index: number) {
  return `ost${shortHash(vmId, index)}`;
}
/** OVS tunnel port (one per peer, VXLAN or Geneve). */
export function ovsTunnelName(type: OverlayType, vni: number, peer: string) {
  return `${type === "vxlan" ? "osx" : "osg"}${shortHash("ovs", type, vni, peer)}`;
}

export function validateSegment(input: SegmentInput, defaults: { local_ip?: string; underlay_dev?: string } = {}): OverlaySegment {
  const vni = Number(input.vni);
  if (!Number.isInteger(vni) || vni < 1 || vni > 16_777_215) throw new Error("vni must be an integer 1..16777215");
  const type = String(input.type || "vxlan").toLowerCase() as OverlayType;
  if (type !== "vxlan" && type !== "geneve") throw new Error("type must be vxlan or geneve");
  const id = String(input.id || `seg-${vni}`);
  if (!SAFE_ID_RE.test(id)) throw new Error("invalid segment id");
  const localIp = String(input.local_ip || defaults.local_ip || "");
  if (!IP_ANY_RE(localIp)) throw new Error("local_ip (underlay VTEP address) must be an IPv4 or IPv6 address");
  const underlay = input.underlay_dev ?? defaults.underlay_dev ?? null;
  if (underlay !== null && (typeof underlay !== "string" || !IFNAME_RE.test(underlay))) {
    throw new Error("underlay_dev must be a valid interface name");
  }
  const peersRaw = Array.isArray(input.peers) ? input.peers : [];
  const peers = Array.from(new Set(peersRaw.map((p) => String(p).trim()))).filter((p) => p && p !== localIp);
  for (const p of peers) if (!IP_ANY_RE(p)) throw new Error(`invalid peer VTEP ${p}`);
  const dp = String(input.datapath ?? "linux");
  const dstport = input.dstport === undefined ? (dp === "ovs" ? DEFAULT_PORT_OVS : DEFAULT_PORT)[type] : Number(input.dstport);
  if (!Number.isInteger(dstport) || dstport < 1 || dstport > 65535) throw new Error("invalid dstport");
  const mtu = input.mtu === undefined ? 1500 - ENCAP_OVERHEAD[type] : Number(input.mtu);
  if (!Number.isInteger(mtu) || mtu < 576 || mtu > 9000 - ENCAP_OVERHEAD[type]) throw new Error("invalid mtu");
  const hostCidr = input.host_cidr == null || input.host_cidr === "" ? null : String(input.host_cidr);
  if (hostCidr && !CIDR_ANY_RE(hostCidr)) throw new Error("host_cidr must be an IPv4 or IPv6 CIDR");
  const datapath = String(input.datapath ?? "linux");
  if (datapath !== "linux" && datapath !== "ovs") throw new Error("datapath must be linux or ovs");
  return {
    id,
    vni,
    type,
    local_ip: localIp,
    underlay_dev: underlay as string | null,
    peers,
    mtu,
    dstport,
    bridge: bridgeName(vni),
    host_cidr: hostCidr,
    learning: input.learning !== false,
    datapath: datapath as OverlayDatapath,
    created_at: new Date().toISOString(),
  };
}

/** Rewrite a compiled `inet opensphere_dfw` ruleset so it filters bridged overlay traffic. */
export function toBridgeFamilyRuleset(ruleset: string, bridgeGlob = "osb*"): string {
  if (!/table inet opensphere_dfw/.test(ruleset)) throw new Error("ruleset must define table inet opensphere_dfw");
  const lines = ruleset.replace(/table inet opensphere_dfw/g, "table bridge opensphere_dfw").split("\n");
  const out: string[] = [];
  for (const line of lines) {
    out.push(line);
    if (/type filter hook forward priority/.test(line)) {
      out.push(
        `    meta ibrname != "${bridgeGlob}" accept comment "opensphere:non-overlay-bridges"`,
        '    ether type arp accept comment "opensphere:l2-arp"',
        "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept comment \"opensphere:l2-nd\"",
      );
    }
  }
  return out.join("\n");
}

export function assertDfwRuleset(ruleset: string) {
  if (typeof ruleset !== "string" || ruleset.length === 0 || ruleset.length > 512 * 1024) throw new Error("ruleset required (<=512 KiB)");
  if (/flush\s+ruleset/i.test(ruleset)) throw new Error("ruleset may not flush the host ruleset");
  // Only the OpenSphere DFW table may be touched.
  const tables = ruleset.match(/\btable\s+\w+\s+[\w-]+/g) || [];
  for (const t of tables) {
    if (!/\btable\s+(inet|bridge)\s+opensphere_dfw$/.test(t)) throw new Error(`ruleset may only define opensphere_dfw (found "${t}")`);
  }
  if (tables.length === 0) throw new Error("ruleset defines no table");
}

async function run(bin: string, args: string[], opts: { input?: string; allowFail?: boolean } = {}): Promise<{ code: number; stdout: string; stderr: string }> {
  if (opts.input === undefined) {
    try {
      const r = await execFileAsync(bin, args, { timeout: 20_000, maxBuffer: 8 * 1024 * 1024 });
      return { code: 0, stdout: r.stdout, stderr: r.stderr };
    } catch (e) {
      const err = e as { code?: number; stdout?: string; stderr?: string; message: string };
      if (!opts.allowFail) throw new Error(`${bin} ${args.join(" ")} failed: ${(err.stderr || err.message).trim()}`);
      return { code: typeof err.code === "number" ? err.code : 1, stdout: err.stdout || "", stderr: err.stderr || err.message };
    }
  }
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { shell: false, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0 && !opts.allowFail) reject(new Error(`${bin} ${args.join(" ")} failed: ${stderr.trim()}`));
      else resolve({ code: code ?? 1, stdout, stderr });
    });
    child.stdin.end(opts.input);
  });
}

export class OverlayManager {
  private segments = new Map<string, OverlaySegment>();
  private stateFile: string;

  constructor(
    stateDir: string,
    private defaults: { local_ip?: string; underlay_dev?: string } = {},
    private ipBin = process.env.OPENSPHERE_IP_BIN || "ip",
    private bridgeBin = process.env.OPENSPHERE_BRIDGE_BIN || "bridge",
    private nftBin = process.env.OPENSPHERE_NFT_BIN || "nft",
    private vsctlBin = process.env.OPENSPHERE_OVS_VSCTL_BIN || "ovs-vsctl",
  ) {
    this.stateFile = path.join(stateDir, "network.json");
    if (fs.existsSync(this.stateFile)) {
      try {
        for (const s of JSON.parse(fs.readFileSync(this.stateFile, "utf-8")) as OverlaySegment[]) this.segments.set(s.id, s);
      } catch {
        // ignore corrupt state; segments can be re-pushed by the control plane
      }
    }
  }

  private persist() {
    fs.writeFileSync(this.stateFile, JSON.stringify(Array.from(this.segments.values()), null, 2));
  }

  list(): OverlaySegment[] {
    return Array.from(this.segments.values());
  }

  get(id: string) {
    return this.segments.get(id);
  }

  private async linkExists(name: string) {
    return (await run(this.ipBin, ["link", "show", "dev", name], { allowFail: true })).code === 0;
  }

  private async delLink(name: string) {
    if (await this.linkExists(name)) await run(this.ipBin, ["link", "del", "dev", name]);
  }

  /** Create or reconcile a segment on this host (idempotent). */
  async apply(input: SegmentInput): Promise<OverlaySegment> {
    const seg = validateSegment(input, this.defaults);
    const prev = Array.from(this.segments.values()).find((s) => s.vni === seg.vni && s.id !== seg.id);
    if (prev) throw new Error(`VNI ${seg.vni} already used by segment ${prev.id}`);
    const clash = Array.from(this.segments.values()).find((s) => s.id !== seg.id && s.dstport === seg.dstport && (s.datapath ?? "linux") !== seg.datapath);
    if (clash) {
      throw new Error(`UDP port ${seg.dstport} is used by ${clash.datapath ?? "linux"} segment ${clash.id}; a ${seg.datapath} segment needs a different dstport (OVS and Linux tunnels cannot share a port)`);
    }
    const existing = this.segments.get(seg.id);
    if (existing && (existing.vni !== seg.vni || existing.type !== seg.type || (existing.learning !== false) !== seg.learning || (existing.datapath ?? "linux") !== seg.datapath)) {
      await this.teardown(existing);
    }
    if (seg.datapath === "ovs") {
      await this.applyOvs(seg, existing && (existing.datapath ?? "linux") === "ovs" ? existing : undefined);
      this.segments.set(seg.id, seg);
      this.persist();
      return seg;
    }

    const br = seg.bridge;
    if (!(await this.linkExists(br))) await run(this.ipBin, ["link", "add", "name", br, "type", "bridge"]);
    await run(this.ipBin, ["link", "set", "dev", br, "mtu", String(seg.mtu), "up"]);

    if (seg.type === "vxlan") {
      const vx = vxlanName(seg.vni);
      if (!(await this.linkExists(vx))) {
        const args = ["link", "add", vx, "type", "vxlan", "id", String(seg.vni), "local", seg.local_ip, "dstport", String(seg.dstport)];
        if (seg.learning === false) args.push("nolearning");
        if (seg.underlay_dev) args.push("dev", seg.underlay_dev);
        await run(this.ipBin, args);
      }
      await run(this.ipBin, ["link", "set", "dev", vx, "mtu", String(seg.mtu), "master", br, "up"]);
      // Reconcile the head-end replication list: one all-zero FDB entry per peer VTEP.
      const fdb = await run(this.bridgeBin, ["-j", "fdb", "show", "dev", vx], { allowFail: true });
      const current = new Set<string>();
      try {
        for (const e of JSON.parse(fdb.stdout || "[]") as Array<{ mac: string; dst?: string }>) {
          if (e.mac === "00:00:00:00:00:00" && e.dst) current.add(e.dst);
        }
      } catch {
        // older iproute2 without -j: fall through and re-append
      }
      for (const p of seg.peers) {
        if (!current.has(p)) await run(this.bridgeBin, ["fdb", "append", "00:00:00:00:00:00", "dev", vx, "dst", p]);
      }
      for (const p of current) {
        if (!seg.peers.includes(p)) await run(this.bridgeBin, ["fdb", "del", "00:00:00:00:00:00", "dev", vx, "dst", p], { allowFail: true });
      }
    } else {
      const wanted = new Map(seg.peers.map((p) => [geneveName(seg.vni, p), p]));
      const old = existing && existing.type === "geneve" ? existing.peers.map((p) => geneveName(existing.vni, p)) : [];
      for (const name of old) if (!wanted.has(name)) await this.delLink(name);
      for (const [name, peer] of wanted) {
        if (!(await this.linkExists(name))) {
          await run(this.ipBin, ["link", "add", name, "type", "geneve", "id", String(seg.vni), "remote", peer, "dstport", String(seg.dstport)]);
        }
        await run(this.ipBin, ["link", "set", "dev", name, "mtu", String(seg.mtu), "master", br, "up"]);
        // Split horizon: never forward tunnel -> tunnel in a full mesh.
        await run(this.bridgeBin, ["link", "set", "dev", name, "isolated", "on"]);
      }
    }

    if (seg.host_cidr) {
      await run(this.ipBin, ["addr", "replace", seg.host_cidr, "dev", br]);
    }
    this.segments.set(seg.id, seg);
    this.persist();
    return seg;
  }

  /**
   * Open vSwitch datapath: an OVS bridge with one tunnel port per peer VTEP (key = VNI). Tunnel ports are
   * `protected`, OVS's split horizon (no forwarding between protected ports), so a full mesh cannot loop.
   * The bridge's internal port carries host_cidr like the Linux bridge does.
   */
  private async applyOvs(seg: OverlaySegment, existing?: OverlaySegment) {
    const br = seg.bridge;
    await run(this.vsctlBin, ["--may-exist", "add-br", br]);
    await run(this.ipBin, ["link", "set", "dev", br, "mtu", String(seg.mtu), "up"]);
    const wanted = new Map(seg.peers.map((p) => [ovsTunnelName(seg.type, seg.vni, p), p]));
    for (const p of existing?.peers ?? []) {
      const name = ovsTunnelName(existing!.type, existing!.vni, p);
      if (!wanted.has(name)) await run(this.vsctlBin, ["--if-exists", "del-port", br, name]);
    }
    for (const [name, peer] of wanted) {
      await run(this.vsctlBin, [
        "--may-exist", "add-port", br, name,
        "--", "set", "interface", name, `type=${seg.type}`,
        `options:remote_ip=${peer}`, `options:local_ip=${seg.local_ip}`, `options:key=${seg.vni}`, `options:dst_port=${seg.dstport}`,
        "--", "set", "port", name, "protected=true",
      ]);
    }
    if (seg.host_cidr) await run(this.ipBin, ["addr", "replace", seg.host_cidr, "dev", br]);
  }

  private async teardown(seg: OverlaySegment) {
    if ((seg.datapath ?? "linux") === "ovs") {
      await run(this.vsctlBin, ["--if-exists", "del-br", seg.bridge]);
      return;
    }
    if (seg.type === "vxlan") await this.delLink(vxlanName(seg.vni));
    else for (const p of seg.peers) await this.delLink(geneveName(seg.vni, p));
    await this.delLink(seg.bridge);
  }

  async remove(id: string): Promise<boolean> {
    const seg = this.segments.get(id);
    if (!seg) return false;
    await this.teardown(seg);
    this.segments.delete(id);
    this.persist();
    return true;
  }

  /** Re-create all persisted segments (host boot / hostd restart). */
  async reconcileAll(): Promise<Array<{ id: string; ok: boolean; error?: string }>> {
    const out: Array<{ id: string; ok: boolean; error?: string }> = [];
    for (const s of this.list()) {
      try {
        await this.apply(s as unknown as SegmentInput);
        out.push({ id: s.id, ok: true });
      } catch (e) {
        out.push({ id: s.id, ok: false, error: e instanceof Error ? e.message : String(e) });
      }
    }
    return out;
  }

  /** Live kernel view: bridge ports, tunnel parameters and VTEP FDB. */
  async status(id: string) {
    const seg = this.segments.get(id);
    if (!seg) throw new Error(`segment ${id} not found`);
    if ((seg.datapath ?? "linux") === "ovs") {
      const names = (await run(this.vsctlBin, ["list-ports", seg.bridge], { allowFail: true })).stdout.split("\n").map((s) => s.trim()).filter(Boolean);
      const ports = [];
      for (const n of names) {
        const r = await run(this.vsctlBin, ["get", "interface", n, "type", "options", "statistics"], { allowFail: true });
        const [type, options, stats] = r.stdout.split("\n");
        const opt = (k: string) => new RegExp(`${k}="?([^",}]+)`).exec(options || "")?.[1];
        const stat = (k: string) => Number(new RegExp(`${k}=(\\d+)`).exec(stats || "")?.[1] ?? 0);
        const prot = (await run(this.vsctlBin, ["get", "port", n, "protected"], { allowFail: true })).stdout.trim() === "true";
        ports.push({ ifname: n, kind: (type || "").trim() || "system", remote: opt("remote_ip"), vni: opt("key"), isolated: prot, rx_packets: stat("rx_packets"), tx_packets: stat("tx_packets") });
      }
      return { segment: seg, datapath: "ovs", ports, vtep_fdb: [] };
    }
    const links = await run(this.ipBin, ["-j", "-d", "link", "show", "master", seg.bridge], { allowFail: true });
    let ports: unknown[] = [];
    try {
      ports = (JSON.parse(links.stdout || "[]") as Array<Record<string, unknown>>).map((l) => {
        const info = (l.linkinfo || {}) as { info_kind?: string; info_data?: Record<string, unknown>; info_slave_data?: Record<string, unknown> };
        return {
          ifname: l.ifname,
          operstate: l.operstate,
          mtu: l.mtu,
          kind: info.info_kind || "ether",
          vni: info.info_data?.id,
          remote: info.info_data?.remote,
          local: info.info_data?.local,
          isolated: info.info_slave_data?.isolated,
        };
      });
    } catch {
      ports = [];
    }
    let fdb: unknown[] = [];
    if (seg.type === "vxlan") {
      const r = await run(this.bridgeBin, ["-j", "fdb", "show", "dev", vxlanName(seg.vni)], { allowFail: true });
      try {
        fdb = JSON.parse(r.stdout || "[]");
      } catch {
        fdb = [];
      }
    }
    return { segment: seg, ports, vtep_fdb: fdb };
  }

  /** Create a tap for a VM NIC and enslave it to the segment bridge. */
  async attachTap(segmentId: string, vmId: string, index: number): Promise<string> {
    const seg = this.segments.get(segmentId);
    if (!seg) throw new Error(`segment ${segmentId} not found on this host`);
    const tap = tapName(vmId, index);
    if (!(await this.linkExists(tap))) await run(this.ipBin, ["tuntap", "add", "dev", tap, "mode", "tap"]);
    if ((seg.datapath ?? "linux") === "ovs") {
      await run(this.ipBin, ["link", "set", "dev", tap, "mtu", String(seg.mtu), "up"]);
      await run(this.vsctlBin, ["--may-exist", "add-port", seg.bridge, tap]);
      return tap;
    }
    await run(this.ipBin, ["link", "set", "dev", tap, "mtu", String(seg.mtu), "master", seg.bridge, "up"]);
    return tap;
  }

  async detachTap(vmId: string, index: number) {
    const tap = tapName(vmId, index);
    if (this.list().some((s) => (s.datapath ?? "linux") === "ovs")) await run(this.vsctlBin, ["--if-exists", "del-port", tap], { allowFail: true });
    await this.delLink(tap);
  }

  /** Apply a compiled DFW ruleset atomically (`nft -c` dry check first, then `nft -f -`). */
  async applyDfw(ruleset: string, family: "inet" | "bridge" = "inet") {
    assertDfwRuleset(ruleset);
    const text = family === "bridge" ? toBridgeFamilyRuleset(ruleset) : ruleset;
    const check = await run(this.nftBin, ["-c", "-f", "-"], { input: text, allowFail: true });
    if (check.code !== 0) throw new Error(`nft rejected ruleset: ${check.stderr.trim()}`);
    await run(this.nftBin, ["-f", "-"], { input: text });
    const sha256 = crypto.createHash("sha256").update(text).digest("hex");
    return { applied: true, family, sha256, bytes: Buffer.byteLength(text) };
  }

  async listDfw(family: "inet" | "bridge" = "inet") {
    const r = await run(this.nftBin, ["-j", "list", "table", family, "opensphere_dfw"], { allowFail: true });
    if (r.code !== 0) return { present: false };
    return { present: true, ruleset: JSON.parse(r.stdout) as unknown };
  }

  async removeDfw(family: "inet" | "bridge" = "inet") {
    const r = await run(this.nftBin, ["delete", "table", family, "opensphere_dfw"], { allowFail: true });
    return { removed: r.code === 0 };
  }
}
