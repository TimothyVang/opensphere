/**
 * ESXi/vCenter -> KVM migration pipeline (virt-v2v), for kvm-ssh, opensphere-hostd and Proxmox VE targets.
 *
 * Every step runs ON THE TARGET HOST over `ssh -o BatchMode=yes -- <target> <argv...>` (execFile argv arrays; the
 * remote argv is restricted to shell-inert characters because ssh joins it into a remote command line):
 *   1. mkdir the staging dir, create a 0600 password file with `install -m 0600 /dev/null`, and write the vCenter
 *      password into it with `dd` from stdin (the password never appears in any argv, env or result);
 *   2. `[env VIRTIO_WIN=<iso>] virt-v2v -ic vpx://... -ip <passfile> -o local -os <staging> -of qcow2 [--mac ...] <vm>`
 *      which writes `<staging>/<vm>-sda` (qcow2) and keeps the source MACs; `--mac MAC:ip:...` injects static IPs;
 *   3. per target: `qemu-img convert -f qcow2 -O qcow2` + `virsh define` (kvm-ssh), `qemu-img convert` into the hostd
 *      image library + POST /host/v1/vms (hostd), or `qm create ... --scsi0 <storage>:0,import-from=...` (proxmox);
 *      Windows guests get the virtio-win ISO attached as a CD-ROM;
 *   4. `rm -f -- <passfile>`, which always runs, also after a failed step.
 */
import crypto from "node:crypto";
import {
  OpenSphereHostdAdapter,
  assertSafeDiskPath,
  assertSafeHostAddress,
  assertSafeIdentifier,
  generateLibvirtDomainXml,
  type CommandRunner,
  type DriverExecutionResult,
  type DriverKind,
  type EsxiToKvmMigrationPlan,
  type EsxiToKvmMigrationResult,
  type EsxiToKvmMigrationStep,
  type FetchLike,
  type HypervisorHost,
  type HypervisorVmDiskSpec,
  type HypervisorVmSpec,
} from "./index.js";

export const ESXI_MIGRATION_TARGETS: readonly DriverKind[] = ["kvm-ssh", "hostd", "proxmox"];

export interface StaticIpConfig {
  mac: string;
  address: string;
  prefix: number;
  gateway: string;
  dns?: string[];
}

export interface EsxiMigrationOptions {
  /** Static IPs to re-apply in the guest (virt-v2v --mac MAC:ip:...); recorded in the plan either way. */
  static_ips?: StaticIpConfig[];
  /** Source MAC when the VM is not in the inventory yet (vm_name-only migrations). */
  mac_address?: string;
  /** virtio-win ISO path on the target host (VIRTIO_WIN for virt-v2v and the CD-ROM for the guest). */
  virtio_win_iso?: string;
  /** Proxmox: storage for the imported disk, bridge for net0, VMID, and the virtio-win ISO volume id. */
  target_storage?: string;
  target_bridge?: string;
  target_vmid?: number;
  virtio_win_volid?: string;
  /** vCenter inventory path after the server, e.g. "Datacenter/Cluster/esxi01.lab" (default ha-datacenter/<server>). */
  vcenter_path?: string;
  /** Skip vCenter certificate verification in virt-v2v (?no_verify=1). */
  vcenter_no_verify?: boolean;
  /** hostd image library on the target (default /var/lib/opensphere-hostd/images). */
  hostd_images_dir?: string;
  /** Staging directory on the target (default /var/lib/opensphere/v2v-staging). */
  staging_dir?: string;
  /** Source hypervisor type: "vcenter" (vpx://) or standalone "esxi" (esx://). */
  source_type?: "vcenter" | "esxi";
  /** Migration mode: "cold" (standard virt-v2v) or "warm" (CBT/NBD iterative pre-copy + cutover). */
  mode?: "cold" | "warm";
  /** Optional VMware VDDK library directory on the target host for 5-10x faster transport (-it vddk). */
  vddk_libdir?: string;
  /** SHA-1 thumbprint of vCenter/ESXi cert when using VDDK transport. */
  vddk_thumbprint?: string;
  /** Number of disks to convert/attach (-sda..-sdz; default 1). */
  disks_count?: number;
  /** Inject Linux Netplan/NetworkManager static IP config matched by MAC address via virt-customize. */
  inject_linux_static_ips?: boolean;
  /** Power off source ESXi VM automatically before cutover. */
  auto_shutdown?: boolean;
}

const MAC_RE = /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const STORAGE_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const BRIDGE_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,15}$/;
const VOLID_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}:iso\/[A-Za-z0-9_.-]{1,128}\.iso$/;
const VC_PATH_RE = /^[A-Za-z0-9._%-]+(\/[A-Za-z0-9._%-]+){0,7}$/;
/** Characters a remote argv element may contain: nothing a POSIX shell treats specially. */
export const REMOTE_ARG_RE = /^[A-Za-z0-9_./:=,@%+-]+$/;
const DEFAULT_STAGING = "/var/lib/opensphere/v2v-staging";
const DEFAULT_HOSTD_IMAGES = "/var/lib/opensphere-hostd/images";
const DEFAULT_VIRTIO_WIN = "/usr/share/virtio-win/virtio-win.iso";
const DEFAULT_PVE_VIRTIO_WIN = "/var/lib/vz/template/iso/virtio-win.iso";

function fail(field: string, why: string): never {
  throw new Error(`Invalid ${field}: ${why}`);
}

function isoPath(value: unknown, field: string): string {
  const s = String(value ?? "");
  if (!s.startsWith("/") || !/\.iso$/i.test(s)) fail(field, "expected an absolute path to a .iso file");
  try {
    return assertSafeDiskPath(s, field);
  } catch {
    return fail(field, "contains disallowed characters");
  }
}

function dirPath(value: unknown, field: string): string {
  const s = String(value ?? "").replace(/\/+$/, "");
  if (!s.startsWith("/")) fail(field, "expected an absolute path");
  try {
    return assertSafeDiskPath(s, field);
  } catch {
    return fail(field, "contains disallowed characters");
  }
}

/** Picks and validates the migration options out of a request body (unknown keys are ignored). */
export function parseEsxiMigrationOptions(raw: unknown): EsxiMigrationOptions {
  const o = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const out: EsxiMigrationOptions = {};
  if (o.static_ips !== undefined) {
    if (!Array.isArray(o.static_ips) || o.static_ips.length > 16) fail("static_ips", "expected an array of up to 16 entries");
    out.static_ips = o.static_ips.map((e, i) => {
      const r = (e ?? {}) as Record<string, unknown>;
      const mac = String(r.mac ?? "");
      if (!MAC_RE.test(mac)) fail(`static_ips[${i}].mac`, "expected aa:bb:cc:dd:ee:ff");
      const address = String(r.address ?? "");
      if (!IPV4_RE.test(address)) fail(`static_ips[${i}].address`, "expected an IPv4 address");
      const prefix = Number(r.prefix);
      if (!Number.isInteger(prefix) || prefix < 1 || prefix > 32) fail(`static_ips[${i}].prefix`, "expected 1-32");
      const gateway = String(r.gateway ?? "");
      if (!IPV4_RE.test(gateway)) fail(`static_ips[${i}].gateway`, "expected an IPv4 address");
      const dns = r.dns === undefined ? undefined : Array.isArray(r.dns) && r.dns.length <= 4 ? r.dns.map(String) : fail(`static_ips[${i}].dns`, "expected up to 4 addresses");
      for (const d of dns ?? []) if (!IPV4_RE.test(d)) fail(`static_ips[${i}].dns`, `${d} is not an IPv4 address`);
      return { mac: mac.toLowerCase(), address, prefix, gateway, ...(dns ? { dns } : {}) };
    });
  }
  if (o.mac_address !== undefined) {
    if (!MAC_RE.test(String(o.mac_address))) fail("mac_address", "expected aa:bb:cc:dd:ee:ff");
    out.mac_address = String(o.mac_address).toLowerCase();
  }
  if (o.virtio_win_iso !== undefined) out.virtio_win_iso = isoPath(o.virtio_win_iso, "virtio_win_iso");
  if (o.target_storage !== undefined) {
    if (!STORAGE_RE.test(String(o.target_storage))) fail("target_storage", "expected a PVE storage id");
    out.target_storage = String(o.target_storage);
  }
  if (o.target_bridge !== undefined) {
    if (!BRIDGE_RE.test(String(o.target_bridge))) fail("target_bridge", "expected a bridge name such as vmbr0");
    out.target_bridge = String(o.target_bridge);
  }
  if (o.target_vmid !== undefined) {
    const n = Number(o.target_vmid);
    if (!Number.isInteger(n) || n < 100 || n > 999_999_999) fail("target_vmid", "expected an integer 100-999999999");
    out.target_vmid = n;
  }
  if (o.virtio_win_volid !== undefined) {
    if (!VOLID_RE.test(String(o.virtio_win_volid))) fail("virtio_win_volid", "expected <storage>:iso/<file>.iso");
    out.virtio_win_volid = String(o.virtio_win_volid);
  }
  if (o.vcenter_path !== undefined) {
    if (!VC_PATH_RE.test(String(o.vcenter_path))) fail("vcenter_path", "expected Datacenter/Cluster/host");
    out.vcenter_path = String(o.vcenter_path);
  }
  if (o.vcenter_no_verify !== undefined) out.vcenter_no_verify = o.vcenter_no_verify === true;
  if (o.hostd_images_dir !== undefined) out.hostd_images_dir = dirPath(o.hostd_images_dir, "hostd_images_dir");
  if (o.staging_dir !== undefined) out.staging_dir = dirPath(o.staging_dir, "staging_dir");
  if (o.source_type === "esxi" || o.source_type === "vcenter") out.source_type = o.source_type;
  if (o.mode === "warm" || o.mode === "cold") out.mode = o.mode;
  if (o.vddk_libdir !== undefined) out.vddk_libdir = dirPath(o.vddk_libdir, "vddk_libdir");
  if (o.vddk_thumbprint !== undefined) {
    const tp = String(o.vddk_thumbprint).trim();
    if (!/^([0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}$/.test(tp)) fail("vddk_thumbprint", "expected SHA-1 colon-separated thumbprint");
    out.vddk_thumbprint = tp.toUpperCase();
  }
  if (o.disks_count !== undefined) {
    const d = Number(o.disks_count);
    if (!Number.isInteger(d) || d < 1 || d > 26) fail("disks_count", "expected integer 1..26");
    out.disks_count = d;
  }
  if (o.inject_linux_static_ips !== undefined) out.inject_linux_static_ips = o.inject_linux_static_ips === true;
  if (o.auto_shutdown !== undefined) out.auto_shutdown = o.auto_shutdown === true;
  if (out.vddk_libdir && !out.vddk_thumbprint) {
    fail("vddk_thumbprint", "required whenever vddk_libdir is supplied");
  }
  return out;
}

export function isWindowsGuest(vm: HypervisorVmSpec): boolean {
  return /windows/i.test(vm.guest_os || "");
}

/** user@host for ssh, from a target host's address (plain, user@host, qemu+ssh:// or http(s):// URL). */
export function sshDestination(host: HypervisorHost): string {
  const addr = assertSafeHostAddress(host.address, "target host address");
  let user = host.credentials?.ssh_user ? assertSafeIdentifier(host.credentials.ssh_user, "ssh user") : "";
  let hostname: string;
  if (addr.includes("://")) {
    const u = new URL(addr);
    hostname = u.hostname.replace(/^\[|\]$/g, "");
    if (u.username && !user) user = assertSafeIdentifier(decodeURIComponent(u.username), "ssh user");
  } else if (addr.includes("@")) {
    const [u, h] = addr.split("@", 2);
    if (!user) user = assertSafeIdentifier(u!, "ssh user");
    hostname = h!;
  } else hostname = addr;
  hostname = assertSafeHostAddress(hostname, "target host name");
  if (hostname.includes("/")) throw new Error(`Invalid target host name "${hostname}"`);
  return user ? `${user}@${hostname}` : hostname;
}

/** Generate deterministic Linux Netplan YAML matching NICs by MAC address for post-migration static IP preservation. */
export function buildLinuxStaticIpNetplan(staticIps: StaticIpConfig[]): string {
  const lines = ["network:", "  version: 2", "  renderer: networkd", "  ethernets:"];
  staticIps.forEach((cfg, idx) => {
    lines.push(
      `    nic${idx}:`,
      "      match:",
      `        macaddress: "${cfg.mac.toLowerCase()}"`,
      "      dhcp4: false",
      `      addresses: [${cfg.address}/${cfg.prefix}]`,
      "      routes:",
      "        - to: default",
      `          via: ${cfg.gateway}`,
    );
    if (cfg.dns?.length) lines.push("      nameservers:", `        addresses: [${cfg.dns.join(", ")}]`);
  });
  return lines.join("\n") + "\n";
}

function vpxUri(esxiHost: HypervisorHost, user: string, opts: EsxiMigrationOptions): string {
  const server = assertSafeHostAddress(esxiHost.address, "vCenter address").replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  if (server.includes("/") || server.includes("@")) throw new Error("Invalid vCenter address for virt-v2v");
  const encUser = encodeURIComponent(user);
  if (!/^[A-Za-z0-9._%-]{1,128}$/.test(encUser)) throw new Error("Invalid vCenter user name for virt-v2v");
  if (opts.source_type === "esxi") {
    return `esx://${encUser}@${server}/${opts.vcenter_no_verify ? "?no_verify=1" : ""}`;
  }
  const path = opts.vcenter_path ?? `ha-datacenter/${server}`;
  return `vpx://${encUser}@${server}/${path}${opts.vcenter_no_verify ? "?no_verify=1" : ""}`;
}
interface PipelineStep extends EsxiToKvmMigrationStep {
  /** Remote argv (what runs on the target), before the ssh wrapper. */
  remote: string[];
  stdin?: "password" | "domain-xml" | "netplan-yaml";
  always?: boolean;
  /** HTTP call to hostd instead of a command. */
  hostdCreate?: boolean;
  /** Extra disks to forward to POST /host/v1/vms on hostd targets. */
  hostdDisks?: HypervisorVmDiskSpec[];
  /** ESXi/vCenter power-off call before cutover (honors auto_shutdown: true). */
  esxiPowerOff?: boolean;
}

export interface EsxiPipelinePlan extends EsxiToKvmMigrationPlan {
  steps: PipelineStep[];
}

/** Builds the full, shell-free plan. Throws on an unsupported target or unsafe input. */
export function planEsxiMigration(esxiHost: HypervisorHost, target: HypervisorHost, vmIn: HypervisorVmSpec, vcUser: string, opts: EsxiMigrationOptions = {}): EsxiPipelinePlan {
  if (!ESXI_MIGRATION_TARGETS.includes(target.driver)) {
    throw new Error(`ESXi migration targets must be kvm-ssh, hostd or proxmox hosts (got ${target.driver})`);
  }
  if (opts.vddk_libdir && !opts.vddk_thumbprint) {
    throw new Error("Invalid vddk_thumbprint: required whenever vddk_libdir is supplied");
  }
  const name = assertSafeIdentifier(vmIn.name, "VM name");
  const diskGb = Number(vmIn.disk_gb);
  if (!Number.isInteger(diskGb) || diskGb < 1 || diskGb > 65536) throw new Error("Invalid disk_gb: expected integer between 1 and 65536");
  const mac = vmIn.mac_address && MAC_RE.test(vmIn.mac_address) ? vmIn.mac_address.toLowerCase() : opts.mac_address;
  const vm: HypervisorVmSpec = { ...vmIn, name, disk_gb: diskGb, ...(mac ? { mac_address: mac } : {}) };
  const windows = isWindowsGuest(vm);
  const dest = sshDestination(target);
  const staging = opts.staging_dir ?? DEFAULT_STAGING;
  const passfile = `${staging}/.${name}-${crypto.randomBytes(6).toString("hex")}.pass`;
  const v2vDisk = `${staging}/${name}-sda`;
  const diskCount = Math.max(1, Math.min(26, opts.disks_count ?? 1));
  const diskSuffix = (i: number) => `sd${String.fromCharCode(97 + i)}`;
  const allStagingDisks = Array.from({ length: diskCount }, (_, i) => `${staging}/${name}-${diskSuffix(i)}`);
  const precopyDisks = Array.from({ length: diskCount }, (_, i) => `${staging}/${name}-precopy-${diskSuffix(i)}.qcow2`);
  const virtioIso = windows ? (opts.virtio_win_iso ?? (target.driver === "proxmox" ? DEFAULT_PVE_VIRTIO_WIN : process.env.OPENSPHERE_VIRTIO_WIN ?? DEFAULT_VIRTIO_WIN)) : null;
  if (virtioIso) isoPath(virtioIso, "virtio_win_iso");
  const staticIps = opts.static_ips ?? [];
  const warnings: string[] = [];
  if (!mac) warnings.push("Source MAC unknown: the target NIC gets a new MAC address (pass mac_address, or migrate a VM from the inventory).");
  if (staticIps.length && !windows) warnings.push("virt-v2v applies --mac static IPs inside Windows guests only; for this guest re-apply network_reapply after first boot.");
  if (opts.mode === "warm" && !opts.auto_shutdown) {
    warnings.push("Warm migration without auto_shutdown=true expects the source ESXi VM to be powered off before final cutover delta sync.");
  }
  const macArgs = staticIps.flatMap((s) => ["--mac", `${s.mac}:ip:${[s.address, s.gateway, String(s.prefix), ...(s.dns ?? [])].join(",")}`]);

  const steps: PipelineStep[] = [];
  const add = (stepName: string, description: string, remoteIn: string[], extra: Partial<PipelineStep> = {}) => {
    // `?` (vpx ...?no_verify=1) is a glob character for the remote shell: single-quote that one argument. Every
    // other character allowed here is shell-inert, so the quoting cannot be broken out of.
    const remote = remoteIn.map((a) => (a.includes("?") && REMOTE_ARG_RE.test(a.replace(/\?/g, "")) ? `'${a}'` : a));
    for (const a of remote) if (!REMOTE_ARG_RE.test(a) && !/^'[A-Za-z0-9_./:=,@%+?-]+'$/.test(a)) throw new Error(`Refusing unsafe remote argument for ${stepName}: ${a.slice(0, 80)}`);
    steps.push({ step: steps.length + 1, name: stepName, description, cmd: "ssh", args: ["-o", "BatchMode=yes", "--", dest, ...remote], remote, ...extra });
  };
  add("staging-dir", `Create the staging directory ${staging} on ${dest}`, ["mkdir", "-p", "--", staging]);
  add("create-passfile", "Create an empty 0600 vCenter password file", ["install", "-m", "0600", "/dev/null", passfile]);
  add("write-passfile", "Write the vCenter password into it from stdin (never on a command line)", ["dd", `of=${passfile}`, "status=none"], { stdin: "password" });
  const sourceUri = vpxUri(esxiHost, vcUser, opts);
  const vddkArgs = opts.vddk_libdir
    ? ["-it", "vddk", "-io", `vddk-libdir=${opts.vddk_libdir}`, "-io", `vddk-thumbprint=${opts.vddk_thumbprint!}`]
    : [];
  const esxiServer = assertSafeHostAddress(esxiHost.address, "vCenter address").replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  const vddkSock = `${staging}/.${name}-vddk.sock`;
  const vddkPid = `${staging}/.${name}-vddk.pid`;

  if (opts.mode === "warm") {
    // Stage 1: CBT/VDDK snapshot pre-copy into staging while source VM remains online (NO duplicate cold virt-v2v!)
    if (opts.vddk_libdir) {
      add(
        "warm-vddk-nbdkit",
        `Start read-only nbdkit VDDK bridge for CBT pre-copy of ${name}`,
        [
          "nbdkit",
          "-r",
          "-U",
          vddkSock,
          `--pidfile=${vddkPid}`,
          "vddk",
          `libdir=${opts.vddk_libdir}`,
          `thumbprint=${opts.vddk_thumbprint!}`,
          `server=${esxiServer}`,
          `user=${vcUser}`,
          `password=+${passfile}`,
          `vm=name=${name}`,
          `file=${name}-sda.vmdk`,
        ],
      );
      for (let i = 0; i < diskCount; i++) {
        add(
          i === 0 ? "warm-cbt-precopy" : `warm-cbt-precopy-${diskSuffix(i)}`,
          `Warm CBT/VDDK NBD pre-copy of ${name} ${diskSuffix(i)} into staging while VM remains online`,
          ["nbdcopy", "--sparse=4096", `nbd+unix:///?socket=${vddkSock}`, precopyDisks[i]!],
        );
      }
    } else {
      for (let i = 0; i < diskCount; i++) {
        add(
          i === 0 ? "warm-cbt-precopy" : `warm-cbt-precopy-${diskSuffix(i)}`,
          `Warm snapshot pre-copy of ${name} ${diskSuffix(i)} into staging while VM remains online`,
          ["qemu-img", "convert", "-p", "-O", "qcow2", sourceUri, precopyDisks[i]!],
        );
      }
    }

    // Stage 2: Source VM power-off before final cutover delta sync (when auto_shutdown=true)
    if (opts.auto_shutdown) {
      steps.push({
        step: steps.length + 1,
        name: "source-auto-shutdown",
        description: `Power off source ESXi VM ${name} on ${esxiHost.name} for warm cutover`,
        cmd: "ESXi API",
        args: ["powerVm", "off", vm.external_id ?? vm.id],
        remote: [],
        esxiPowerOff: true,
      });
    }

    // Stage 3: Final incremental delta sync + offline virt-v2v -i disk conversion
    for (let i = 0; i < diskCount; i++) {
      add(
        i === 0 ? "warm-cbt-delta-sync" : `warm-cbt-delta-sync-${diskSuffix(i)}`,
        `Final incremental CBT delta sync of ${name} ${diskSuffix(i)} after cutover power-off`,
        opts.vddk_libdir
          ? ["nbdcopy", "--sparse=4096", "--flush", `nbd+unix:///?socket=${vddkSock}`, precopyDisks[i]!]
          : ["qemu-img", "convert", "-p", "-O", "qcow2", sourceUri, precopyDisks[i]!],
      );
    }
    add(
      "virt-v2v-convert",
      `Convert warm pre-copied & delta-synced disk(s) for ${name} via virt-v2v -i disk${windows ? " with virtio-win drivers" : ""}`,
      [...(virtioIso ? ["env", `VIRTIO_WIN=${virtioIso}`] : []), "virt-v2v", "-i", "disk", ...precopyDisks, "-o", "local", "-os", staging, "-of", "qcow2", ...macArgs],
    );
  } else {
    if (opts.auto_shutdown) {
      steps.push({
        step: steps.length + 1,
        name: "source-auto-shutdown",
        description: `Power off source ESXi VM ${name} on ${esxiHost.name} before cold conversion`,
        cmd: "ESXi API",
        args: ["powerVm", "off", vm.external_id ?? vm.id],
        remote: [],
        esxiPowerOff: true,
      });
    }
    add(
      "virt-v2v-convert",
      `Convert ${name} from ${opts.source_type === "esxi" ? "standalone ESXi" : "vCenter"} ${esxiHost.name} to qcow2 in ${staging}${windows ? " with virtio-win drivers" : ""}`,
      [...(virtioIso ? ["env", `VIRTIO_WIN=${virtioIso}`] : []), "virt-v2v", "-ic", sourceUri, "-ip", passfile, ...vddkArgs, "-o", "local", "-os", staging, "-of", "qcow2", ...macArgs, name],
    );
  }

  const netplanFile = `${staging}/.netplan.yaml`;
  const hasNetplan = Boolean(opts.inject_linux_static_ips && !windows && staticIps.length > 0);
  if (hasNetplan) {
    add("stage-linux-netplan", "Stage plain MAC-matched Netplan YAML via stdin", ["dd", `of=${netplanFile}`, "status=none"], { stdin: "netplan-yaml" });
    add(
      "inject-linux-static-ip",
      "Upload MAC-matched Netplan static IP YAML into migrated Linux guest disk with 0600 permissions",
      ["virt-customize", "-a", v2vDisk, "--upload", `${netplanFile}:/etc/netplan/99-opensphere-migrated.yaml`, "--chmod", "0600:/etc/netplan/99-opensphere-migrated.yaml"],
    );
  }
  let targetDisk: string;
  let libvirtUri = "";
  if (target.driver === "kvm-ssh") {
    const baseDir = vm.datastore_path ? dirPath(vm.datastore_path, "datastore path") : "/var/lib/libvirt/images";
    targetDisk = `${baseDir}/${name}.qcow2`;
    libvirtUri = "qemu:///system";
    add("qemu-img-convert", `Write the KVM disk ${targetDisk}`, ["qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", v2vDisk, targetDisk]);
    for (let i = 1; i < diskCount; i++) {
      const extraOut = `${baseDir}/${name}-${diskSuffix(i)}.qcow2`;
      add(`qemu-img-convert-${diskSuffix(i)}`, `Write extra KVM disk ${extraOut}`, ["qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", allStagingDisks[i]!, extraOut]);
    }
    add("virsh-define", `Define the libvirt domain ${name} (source MAC kept)`, ["virsh", "-c", libvirtUri, "define", "/dev/stdin"], { stdin: "domain-xml" });
    for (let i = 1; i < diskCount; i++) {
      const extraOut = `${baseDir}/${name}-${diskSuffix(i)}.qcow2`;
      add(`attach-disk-${diskSuffix(i)}`, `Attach extra migrated disk ${diskSuffix(i)}`, ["virsh", "-c", libvirtUri, "attach-disk", name, extraOut, `vd${String.fromCharCode(97 + i)}`, "--subdriver", "qcow2", "--config"]);
    }
    if (virtioIso) add("attach-virtio-win", "Attach the virtio-win ISO as a CD-ROM", ["virsh", "-c", libvirtUri, "attach-disk", name, virtioIso, "sdb", "--type", "cdrom", "--mode", "readonly", "--config"]);
  } else if (target.driver === "hostd") {
    const images = opts.hostd_images_dir ?? DEFAULT_HOSTD_IMAGES;
    targetDisk = `${images}/${name}-v2v.qcow2`;
    add("qemu-img-convert", `Write the disk into the hostd image library as ${targetDisk}`, ["qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", v2vDisk, targetDisk]);
    const hostdDisks: HypervisorVmDiskSpec[] | undefined =
      diskCount > 1
        ? [
            { id: "disk0", bus: "virtio-blk", size_gb: diskGb, boot_order: 1 },
            ...Array.from({ length: diskCount - 1 }, (_, idx) => ({
              id: `disk${idx + 1}`,
              bus: "virtio-scsi" as const,
              path: `${images}/${name}-v2v-${diskSuffix(idx + 1)}.qcow2`,
              size_gb: diskGb,
              boot_order: idx + 2,
            })),
          ]
        : undefined;
    for (let i = 1; i < diskCount; i++) {
      add(`qemu-img-convert-${diskSuffix(i)}`, `Write extra hostd disk ${diskSuffix(i)}`, ["qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", allStagingDisks[i]!, `${images}/${name}-v2v-${diskSuffix(i)}.qcow2`]);
    }
    if (virtioIso) add("stage-virtio-win", "Copy the virtio-win ISO into the hostd image library", ["install", "-m", "0644", virtioIso, `${images}/virtio-win.iso`]);
    steps.push({
      step: steps.length + 1,
      name: "hostd-create-vm",
      description: `POST /host/v1/vms with base_image ${name}-v2v.qcow2${diskCount > 1 ? ` and ${diskCount - 1} extra disk(s)` : ""} and the source MAC`,
      cmd: "POST",
      args: ["/host/v1/vms", vm.id],
      remote: [],
      hostdCreate: true,
      ...(hostdDisks ? { hostdDisks } : {}),
    });
  } else {
    const vmid = opts.target_vmid;
    if (!vmid) throw new Error("target_vmid is required for Proxmox VE targets");
    const storage = opts.target_storage ?? "local-lvm";
    const bridge = opts.target_bridge ?? "vmbr0";
    targetDisk = `${storage}:vm-${vmid}-disk-0`;
    const net0 = mac ? `virtio=${mac},bridge=${bridge}` : `virtio,bridge=${bridge}`;
    const extraScsiArgs = Array.from({ length: diskCount - 1 }, (_, idx) => [`--scsi${idx + 1}`, `${storage}:0,import-from=${allStagingDisks[idx + 1]!}`]).flat();
    add("qm-create", `Create VM ${vmid} importing ${diskCount} disk(s) into ${storage}`, [
      "qm", "create", String(vmid),
      "--name", name,
      "--memory", String(vm.memory_mb),
      "--cores", String(vm.vcpus),
      "--net0", net0,
      "--scsihw", "virtio-scsi-pci",
      "--scsi0", `${storage}:0,import-from=${v2vDisk}`,
      ...extraScsiArgs,
      "--boot", "order=scsi0",
      "--ostype", windows ? "win11" : "l26",
      ...(virtioIso ? ["--ide2", `${opts.virtio_win_volid ?? "local:iso/virtio-win.iso"},media=cdrom`] : []),
    ]);
  }
  const stagingCleanupFiles = [
    ...allStagingDisks,
    ...(opts.mode === "warm" ? precopyDisks : []),
    ...(opts.mode === "warm" && opts.vddk_libdir ? [vddkSock, vddkPid] : []),
    ...(hasNetplan ? [netplanFile] : []),
    `${staging}/${name}.xml`,
  ];
  add("remove-staging", "Remove the converted staging disk(s) and virt-v2v metadata (already copied/imported)", ["rm", "-f", "--", ...stagingCleanupFiles]);
  add("remove-passfile", "Remove the vCenter password file (always runs)", ["rm", "-f", "--", passfile, ...(hasNetplan ? [netplanFile] : [])], { always: true });
  return {
    plan_id: `mig-${crypto.randomUUID().slice(0, 8)}`,
    source_esxi_host: { id: esxiHost.id, name: esxiHost.name, address: esxiHost.address },
    target_kvm_host: { id: target.id, name: target.name, address: target.address, libvirt_uri: libvirtUri },
    target_driver: target.driver,
    ssh_target: dest,
    vm,
    target_disk_format: "qcow2",
    source_vmdk_path: v2vDisk,
    target_disk_path: targetDisk,
    staging_dir: staging,
    passfile,
    preserved_macs: [...new Set([mac, ...staticIps.map((s) => s.mac)].filter((m): m is string => Boolean(m)))],
    network_reapply: staticIps.map((s) => ({ ...s })),
    virtio_win_iso: virtioIso,
    warnings,
    estimated_transfer_mb: Math.max(256, Math.round(diskGb * 384)),
    steps,
  };
}

export interface EsxiPipelineDeps {
  runner: CommandRunner;
  live: boolean;
  password: string;
  /** fetch for the hostd target's API (undefined: global fetch, gated by OPENSPHERE_ENABLE_LIVE_DRIVERS). */
  hostdFetch?: FetchLike;
  /** Power off the source ESXi VM when auto_shutdown=true. */
  powerOffSource?: () => Promise<DriverExecutionResult>;
}

/**
 * Runs the plan step by step. Steps are strictly ordered (each depends on the previous one's files), so the loop
 * awaits one at a time; `always` steps (the passfile removal) run even after a failure.
 */
export async function executeEsxiMigration(deps: EsxiPipelineDeps, plan: EsxiPipelinePlan, opts: { startOnTarget?: boolean } = {}): Promise<EsxiToKvmMigrationResult> {
  const steps: PipelineStep[] = [...plan.steps];
  if (opts.startOnTarget) {
    const startRemote =
      plan.target_driver === "kvm-ssh" ? ["virsh", "-c", plan.target_kvm_host.libvirt_uri, "start", plan.vm.name] : plan.target_driver === "proxmox" ? ["qm", "start", String(plan.target_disk_path.match(/vm-(\d+)-disk/)?.[1])] : null;
    if (startRemote) {
      const at = steps.findIndex((s) => s.name === "remove-staging");
      steps.splice(at, 0, { step: 0, name: "start-on-target", description: "Start the migrated VM", cmd: "ssh", args: ["-o", "BatchMode=yes", "--", plan.ssh_target ?? "", ...startRemote], remote: startRemote });
    }
  }
  const publicPlan = { ...plan, steps: plan.steps.map(({ remote: _r, stdin: _s, hostdCreate: _h, esxiPowerOff: _p, hostdDisks: _d, ...s }) => s) } as EsxiToKvmMigrationPlan;
  const executed: EsxiToKvmMigrationResult["executed_commands"] = [];
  if (!deps.live) {
    return {
      ok: true,
      plan: publicPlan,
      live_executed: false,
      dry_run: true,
      executed_commands: steps.map((s) => ({ cmd: s.cmd, args: s.args, code: 0, stdout: "", stderr: "" })),
      detail: `Prepared ESXi -> ${plan.target_driver} migration plan ${plan.plan_id} for ${plan.vm.name} (dry-run; set OPENSPHERE_ENABLE_LIVE_DRIVERS=1 to execute).`,
    };
  }
  if (!deps.password) {
    return { ok: false, plan: publicPlan, live_executed: false, dry_run: false, executed_commands: [], detail: "vCenter password is not configured (host credentials or OPENSPHERE_ESXI_PASSWORD); virt-v2v needs it." };
  }
  const domainXml = plan.target_driver === "kvm-ssh" ? generateLibvirtDomainXml(plan.vm, plan.target_disk_path) : "";
  const netplanYaml = plan.network_reapply?.length ? buildLinuxStaticIpNetplan(plan.network_reapply) : "";
  let failure: string | null = null;
  for (const s of steps) {
    if (failure && !s.always) continue;
    if (s.esxiPowerOff) {
      try {
        if (!deps.powerOffSource) throw new Error("auto_shutdown requested but no powerOffSource callback was provided");
        const res = await deps.powerOffSource();
        executed.push({ cmd: s.cmd, args: res.commands[0]?.args ?? s.args, code: res.ok ? 0 : 1, stdout: res.ok ? res.detail : "", stderr: res.ok ? "" : res.detail });
        if (!res.ok) failure = `source ESXi power-off failed: ${res.detail}`;
      } catch (err) {
        executed.push({ cmd: s.cmd, args: s.args, code: 1, stdout: "", stderr: err instanceof Error ? err.message : String(err) });
        failure = `source ESXi power-off failed: ${err instanceof Error ? err.message : String(err)}`;
      }
      continue;
    }
    if (s.hostdCreate) {
      try {
        // Ordered: the hostd VM is created from the disk(s) the previous step(s) wrote.
        const res = await new OpenSphereHostdAdapter(deps.hostdFetch).createVm(
          { ...publicPlan.target_kvm_host, driver: "hostd" },
          {
            ...plan.vm,
            base_image: `${plan.vm.name}-v2v.qcow2`,
            ...(plan.virtio_win_iso ? { seed_iso: "virtio-win.iso" } : {}),
            ...(s.hostdDisks ? { disks: s.hostdDisks } : {}),
            power_state: opts.startOnTarget ? "poweredOn" : "poweredOff",
          },
        );
        executed.push({ cmd: s.cmd, args: res.commands[0]?.args ?? s.args, code: res.ok ? 0 : 1, stdout: "", stderr: res.ok ? "" : res.detail });
        if (!res.ok) failure = `hostd create failed: ${res.detail}`;
      } catch (err) {
        executed.push({ cmd: s.cmd, args: s.args, code: 1, stdout: "", stderr: err instanceof Error ? err.message : String(err) });
        failure = `hostd create failed: ${err instanceof Error ? err.message : String(err)}`;
      }
      continue;
    }
    const stdin = s.stdin === "password" ? deps.password : s.stdin === "domain-xml" ? domainXml : s.stdin === "netplan-yaml" ? netplanYaml : undefined;
    let code: number;
    let stdout = "";
    let stderr = "";
    try {
      // Ordered: each step consumes the files the previous one produced.
      const isLongStep =
        s.name === "virt-v2v-convert" ||
        s.name === "qemu-img-convert" ||
        s.name.startsWith("qemu-img-convert-") ||
        s.name === "qm-create" ||
        s.name.startsWith("warm-cbt-");
      const res = await deps.runner(s.cmd, s.args, { timeoutMs: isLongStep ? 12 * 3600_000 : 120_000, ...(stdin !== undefined ? { stdin } : {}) });
      code = res.code;
      stdout = res.stdout;
      stderr = res.stderr;
    } catch (err) {
      code = -1;
      stderr = err instanceof Error ? err.message : String(err);
    }
    executed.push({ cmd: s.cmd, args: s.args, code, stdout: stdout.slice(0, 4000), stderr: stderr.slice(0, 4000) });
    if (code !== 0 && !failure) failure = `Migration step ${s.name} (${s.remote[0] === "env" ? "virt-v2v" : s.remote[0]}) failed with exit code ${code}: ${(stderr.trim() || stdout.trim()).slice(0, 500)}`;
  }
  if (failure) return { ok: false, plan: publicPlan, live_executed: true, dry_run: false, executed_commands: executed, detail: failure };
  return {
    ok: true,
    plan: publicPlan,
    live_executed: true,
    dry_run: false,
    executed_commands: executed,
    detail: `Migrated ${plan.vm.name} from ESXi (${plan.source_esxi_host.name}) to ${plan.target_driver} (${plan.target_kvm_host.name}) as ${plan.target_disk_path}.`,
  };
}
