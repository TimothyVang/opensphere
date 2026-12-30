/**
 * Enterprise Block SAN Initiator & DM-Multipath ALUA Manager for opensphere-hostd (SPEC-02) — Clean-Room MIT.
 * Supports iSCSI (`open-iscsi` + CHAP), Fibre Channel HBA (`/sys/class/fc_host` + LIP rescan),
 * NVMe-oF/TCP (`nvme-cli`), and Linux DM-MPIO (`multipathd`) path health monitoring.
 * Security: strict execFile argument arrays (shell: false), strict regex validation on IQN/NQN/portal/WWN.
 */
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export type SanExecFn = (bin: string, args: string[], timeoutMs?: number) => Promise<{ stdout: string; stderr: string }>;

const defaultExec: SanExecFn = async (bin, args, timeoutMs = 30_000) => {
  const r = await execFileAsync(bin, args, { timeout: timeoutMs, maxBuffer: 8 << 20 });
  return { stdout: r.stdout, stderr: r.stderr };
};

const PORTAL_RE = /^[A-Za-z0-9._:\[\]-]{1,253}(:\d{1,5})?$/;
const IQN_RE = /^(iqn\.\d{4}-\d{2}\.[a-z0-9._:-]{2,200}|eui\.[0-9a-f]{16})$/i;
const NQN_RE = /^nqn\.[0-9]{4}-[0-9]{2}\.[a-z0-9._:-]{2,200}$/i;
const SAFE_USER_RE = /^[A-Za-z0-9._@:-]{1,128}$/;
const ALIAS_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const MAX_CHAP_SECRET_LEN = 256;
const isMatch = (re: RegExp, v: unknown): v is string => typeof v === "string" && re.test(v);
export interface IscsiLoginOptions {
  portal: string;
  iqn: string;
  chap_username?: string;
  chap_password?: string;
  mutual_chap_username?: string;
  mutual_chap_password?: string;
  automatic?: boolean;
}

function assertValidChapText(opts: IscsiLoginOptions): void {
  for (const field of ["chap_username", "chap_password", "mutual_chap_username", "mutual_chap_password"] as const) {
    const value: unknown = opts[field];
    if (value !== undefined && (typeof value !== "string" || /[\u0000-\u001f\u007f]/.test(value))) {
      throw new Error(`${field} must be text without control characters`);
    }
  }
}

function assertValidChapPair(label: string, user: string | undefined, pass: string | undefined): void {
  if (Boolean(user) !== Boolean(pass)) throw new Error(`${label} needs both a username and a password`);
  if (!user || !pass) return;
  if (!isMatch(SAFE_USER_RE, user)) throw new Error(`Invalid ${label === "CHAP" ? "CHAP" : "mutual CHAP"} username`);
  if (pass.length < 12) throw new Error(`${label} password must be at least 12 characters (RFC 3720)`);
  if (pass.length > MAX_CHAP_SECRET_LEN) throw new Error(`${label} password must be at most ${MAX_CHAP_SECRET_LEN} characters`);
}

function validateIscsiLogin(opts: IscsiLoginOptions): void {
  if (!opts || typeof opts !== "object") throw new Error("Invalid iSCSI login options");
  if (!isMatch(PORTAL_RE, opts.portal)) throw new Error(`Invalid iSCSI portal: ${String(opts.portal)}`);
  if (!isMatch(IQN_RE, opts.iqn)) throw new Error(`Invalid iSCSI IQN: ${String(opts.iqn)}`);
  assertValidChapText(opts);
  assertValidChapPair("CHAP", opts.chap_username, opts.chap_password);
  assertValidChapPair("Mutual CHAP", opts.mutual_chap_username, opts.mutual_chap_password);
  if (opts.mutual_chap_username && !opts.chap_username) throw new Error("Mutual CHAP needs the initiator's CHAP username and password as well");
}

export interface IscsiTarget {
  portal: string;
  iqn: string;
}

export interface IscsiSession {
  protocol: string;
  sid: string;
  portal: string;
  iqn: string;
}

export interface FcHbaInfo {
  host: string;
  node_name: string;
  port_name: string;
  port_state: string;
  speed: string;
  symbolic_name: string;
}

export interface MultipathPath {
  dev: string;
  hctl: string;
  dm_state: string;
  chk_state: string;
  priority: number;
}

export interface MultipathMap {
  name: string;
  wwid: string;
  size: string;
  vendor_product: string;
  path_selector: string;
  active_paths: number;
  failed_paths: number;
  degraded: boolean;
  paths: MultipathPath[];
}

export class HostSanManager {
  constructor(
    private exec: SanExecFn = defaultExec,
    private bins = {
      iscsiadm: process.env.OPENSPHERE_ISCSIADM_BIN || "iscsiadm",
      nvme: process.env.OPENSPHERE_NVME_BIN || "nvme",
      multipathd: process.env.OPENSPHERE_MULTIPATHD_BIN || "multipathd",
      multipath: process.env.OPENSPHERE_MULTIPATH_BIN || "multipath",
    },
    private fcSysfsRoot = "/sys/class/fc_host",
  ) {}

  // ---- iSCSI (open-iscsi) ----
  async iscsiDiscover(portal: string): Promise<IscsiTarget[]> {
    if (!isMatch(PORTAL_RE, portal)) throw new Error(`Invalid iSCSI portal: ${String(portal)}`);
    const { stdout } = await this.exec(this.bins.iscsiadm, ["-m", "discovery", "-t", "sendtargets", "-p", portal]);
    const targets: IscsiTarget[] = [];
    for (const line of stdout.split(/\r?\n/)) {
      const m = /^\s*(\S+),\d+\s+(\S+)\s*$/.exec(line);
      if (m && IQN_RE.test(m[2])) targets.push({ portal: m[1], iqn: m[2] });
    }
    return targets;
  }

  async iscsiLogin(opts: IscsiLoginOptions) {
    validateIscsiLogin(opts);
    // iscsiadm takes the secret on its command line, and a failed command reports its command line: never pass that on
    const setAuth = async (setting: string, value: string) => {
      try {
        await this.exec(this.bins.iscsiadm, ["-m", "node", "-T", opts.iqn, "-p", opts.portal, "--op=update", "-n", setting, "-v", value]);
      } catch {
        throw new Error(`iscsiadm could not set ${setting} for ${opts.iqn} at ${opts.portal}`);
      }
    };
    if (opts.chap_username && opts.chap_password) {
      await setAuth("node.session.auth.authmethod", "CHAP");
      await setAuth("node.session.auth.username", opts.chap_username);
      await setAuth("node.session.auth.password", opts.chap_password);
      if (opts.mutual_chap_username && opts.mutual_chap_password) {
        await setAuth("node.session.auth.username_in", opts.mutual_chap_username);
        await setAuth("node.session.auth.password_in", opts.mutual_chap_password);
      }
    }
    if (opts.automatic !== false) {
      await this.exec(this.bins.iscsiadm, ["-m", "node", "-T", opts.iqn, "-p", opts.portal, "--op=update", "-n", "node.startup", "-v", "automatic"]);
    }
    await this.exec(this.bins.iscsiadm, ["-m", "node", "-T", opts.iqn, "-p", opts.portal, "--login"]);
    return { logged_in: true, portal: opts.portal, iqn: opts.iqn, chap_enabled: !!opts.chap_username };
  }

  async iscsiLogout(portal: string, iqn: string) {
    if (!isMatch(PORTAL_RE, portal)) throw new Error(`Invalid iSCSI portal: ${String(portal)}`);
    if (!isMatch(IQN_RE, iqn)) throw new Error(`Invalid iSCSI IQN: ${String(iqn)}`);
    await this.exec(this.bins.iscsiadm, ["-m", "node", "-T", iqn, "-p", portal, "--logout"]);
    return { logged_out: true, portal, iqn };
  }

  async iscsiSessions(): Promise<IscsiSession[]> {
    try {
      const { stdout } = await this.exec(this.bins.iscsiadm, ["-m", "session"]);
      const out: IscsiSession[] = [];
      for (const line of stdout.split(/\r?\n/)) {
        const m = /^(\w+):\s+\[(\d+)\]\s+(\S+),\d+\s+(\S+)/.exec(line.trim());
        if (m) out.push({ protocol: m[1], sid: m[2], portal: m[3], iqn: m[4] });
      }
      return out;
    } catch {
      return [];
    }
  }

  // ---- Fibre Channel HBAs ----
  listFcHbas(): FcHbaInfo[] {
    if (!fs.existsSync(this.fcSysfsRoot)) return [];
    const readTrim = (p: string) => (fs.existsSync(p) ? fs.readFileSync(p, "utf-8").trim() : "");
    return fs
      .readdirSync(this.fcSysfsRoot)
      .filter((h) => /^host\d+$/.test(h))
      .sort()
      .map((host) => {
        const dir = path.join(this.fcSysfsRoot, host);
        return {
          host,
          node_name: readTrim(path.join(dir, "node_name")),
          port_name: readTrim(path.join(dir, "port_name")),
          port_state: readTrim(path.join(dir, "port_state")) || "Unknown",
          speed: readTrim(path.join(dir, "speed")) || "Unknown",
          symbolic_name: readTrim(path.join(dir, "symbolic_name")),
        };
      });
  }

  rescanFcHbas(): { rescanned: string[] } {
    const rescanned: string[] = [];
    for (const hba of this.listFcHbas()) {
      const lip = path.join(this.fcSysfsRoot, hba.host, "issue_lip");
      const scan = path.join("/sys/class/scsi_host", hba.host, "scan");
      try {
        if (fs.existsSync(lip)) fs.writeFileSync(lip, "1");
        if (fs.existsSync(scan)) fs.writeFileSync(scan, "- - -");
        rescanned.push(hba.host);
      } catch {
        // non-writable sysfs in unit tests
      }
    }
    return { rescanned };
  }

  // ---- NVMe-oF / TCP ----
  async nvmeDiscover(addr: string, port = 4420, transport: "tcp" | "rdma" = "tcp") {
    if (!isMatch(PORTAL_RE, addr)) throw new Error(`Invalid NVMe-oF address: ${String(addr)}`);
    if (typeof port !== "number" || !Number.isFinite(port)) throw new Error(`Invalid NVMe-oF port: ${String(port)}`);
    const p = Math.max(1, Math.min(65535, Math.floor(port)));
    const { stdout } = await this.exec(this.bins.nvme, ["discover", "-t", transport, "-a", addr, "-s", String(p), "-o", "json"]);
    const parsed = JSON.parse(stdout || "{}") as { records?: Array<Record<string, unknown>> };
    return { address: addr, port: p, transport, records: parsed.records || [] };
  }

  async nvmeConnect(opts: { nqn: string; addr: string; port?: number; transport?: "tcp" | "rdma"; hostnqn?: string }) {
    if (!opts || typeof opts !== "object") throw new Error("Invalid NVMe-oF connect options");
    if (!isMatch(NQN_RE, opts.nqn)) throw new Error(`Invalid NVMe NQN: ${String(opts.nqn)}`);
    if (!isMatch(PORTAL_RE, opts.addr)) throw new Error(`Invalid NVMe-oF address: ${String(opts.addr)}`);
    if (opts.port !== undefined && (typeof opts.port !== "number" || !Number.isFinite(opts.port))) throw new Error("Invalid NVMe-oF port");
    const transport = opts.transport === "rdma" ? "rdma" : "tcp";
    const port = Math.max(1, Math.min(65535, Math.floor(opts.port ?? 4420)));
    const args = ["connect", "-t", transport, "-n", opts.nqn, "-a", opts.addr, "-s", String(port)];
    if (opts.hostnqn !== undefined) {
      if (!isMatch(NQN_RE, opts.hostnqn)) throw new Error("Invalid hostnqn");
      args.push("-q", opts.hostnqn);
    }
    await this.exec(this.bins.nvme, args);
    return { connected: true, nqn: opts.nqn, addr: opts.addr, port, transport };
  }

  async nvmeDisconnect(nqn: string) {
    if (!isMatch(NQN_RE, nqn)) throw new Error(`Invalid NVMe NQN: ${String(nqn)}`);
    await this.exec(this.bins.nvme, ["disconnect", "-n", nqn]);
    return { disconnected: true, nqn };
  }

  // ---- DM-Multipath (ALUA / MPIO) ----
  async listMultipath(): Promise<MultipathMap[]> {
    // multipathd has no map wildcard for the path selector (%s is vend/prod/rev, %S the size): it is read from the topology
    const quiet = (args: string[]) => this.exec(this.bins.multipathd, args).catch(() => ({ stdout: "", stderr: "" }));
    const [mapsRaw, pathsRaw, topology] = await Promise.all([
      quiet(["show", "maps", "raw", "format", "%n|%w|%S|%v/%p"]),
      quiet(["show", "paths", "raw", "format", "%m|%d|%i|%t|%T|%p"]),
      quiet(["show", "topology"]),
    ]);
    const selectorByMap = new Map<string, string>();
    let topologyMap = "";
    for (const line of topology.stdout.split(/\r?\n/)) {
      const header = /^(\S+) (?:\(\S+\) )?dm-\d+/.exec(line);
      if (header) topologyMap = header[1];
      const policy = /policy='([^']+)'/.exec(line);
      if (policy && topologyMap && !selectorByMap.has(topologyMap)) selectorByMap.set(topologyMap, policy[1]);
    }
    const pathsByMap = new Map<string, MultipathPath[]>();
    for (const line of pathsRaw.stdout.split(/\r?\n/)) {
      const parts = line.trim().split("|");
      if (parts.length < 6) continue;
      const [mapName, dev, hctl, dmState, chkState, prioStr] = parts;
      const list = pathsByMap.get(mapName) || [];
      list.push({ dev, hctl, dm_state: dmState, chk_state: chkState, priority: Number(prioStr) || 0 });
      pathsByMap.set(mapName, list);
    }
    const maps: MultipathMap[] = [];
    for (const line of mapsRaw.stdout.split(/\r?\n/)) {
      const parts = line.trim().split("|");
      if (parts.length < 4) continue;
      const [name, wwid, size, vendorProduct] = parts;
      if (!name) continue;
      const paths = pathsByMap.get(name) || [];
      const activePaths = paths.filter((p) => p.dm_state === "active" && (p.chk_state === "ready" || p.chk_state === "ghost")).length;
      const failedPaths = paths.filter((p) => p.dm_state === "failed" || p.chk_state === "faulty").length;
      maps.push({
        name,
        wwid,
        size,
        vendor_product: vendorProduct,
        path_selector: selectorByMap.get(name) ?? "unknown",
        active_paths: activePaths,
        failed_paths: failedPaths,
        degraded: failedPaths > 0 || activePaths < 2,
        paths,
      });
    }
    return maps;
  }

  generateMultipathConf(opts: {
    aliases?: Array<{ wwid: string; alias: string }>;
    path_grouping_policy?: "group_by_prio" | "multibus" | "failover";
    no_path_retry?: number | "queue" | "fail";
  } = {}): string {
    const policy = opts.path_grouping_policy || "group_by_prio";
    const retry = opts.no_path_retry ?? 5;
    const aliasBlocks = (opts.aliases || [])
      .map((a) => {
        if (!ALIAS_RE.test(a.alias)) throw new Error(`Invalid multipath alias: ${a.alias}`);
        if (!/^[A-Za-z0-9._:-]{6,128}$/.test(a.wwid)) throw new Error(`Invalid WWID: ${a.wwid}`);
        return `    multipath {\n        wwid ${a.wwid}\n        alias ${a.alias}\n    }`;
      })
      .join("\n");
    return [
      "defaults {",
      "    user_friendly_names yes",
      "    find_multipaths smart",
      `    path_grouping_policy ${policy}`,
      "    prio alua",
      "    path_checker tur",
      "    failback immediate",
      `    no_path_retry ${retry}`,
      "    rr_min_io_rq 1",
      "}",
      ...(aliasBlocks ? ["multipaths {", aliasBlocks, "}"] : []),
      "",
    ].join("\n");
  }

  async reloadMultipath() {
    await this.exec(this.bins.multipathd, ["reconfigure"]);
    return { reloaded: true, maps: await this.listMultipath() };
  }
}
