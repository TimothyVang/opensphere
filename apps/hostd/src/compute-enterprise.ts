/**
 * Enterprise Host Compute Helpers for opensphere-hostd (SPEC-01, SPEC-04, SPEC-05) — Clean-Room MIT.
 * Multi-disk device model, EVC CPU compatibility baselines, vTPM 2.0, OVMF Secure Boot,
 * PCIe/VFIO with critical-device denylist, USB passthrough, NUMA/balloon, TLS migration creds,
 * real host/datastore telemetry, and per-host local secret sealing (so shared NFS never stores plaintext secrets).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type DiskBus = "virtio-blk" | "virtio-scsi" | "nvme" | "sata";

export interface HostVmDisk {
  id: string;
  bus: DiskBus;
  path: string;
  size_gb: number;
  datastore?: string | null;
  boot_order?: number;
  iops_limit?: number;
  bps_limit?: number;
  readonly?: boolean;
  serial?: string;
}

export interface HostVmPciDevice {
  address: string; // e.g. 0000:01:00.0
  rombar?: boolean;
}

export interface HostVmUsbDevice {
  vendor_id: string; // hex e.g. 0x046d
  product_id: string; // hex e.g. 0xc52b
}

export interface HostVmNumaConfig {
  nodes: number;
  pin_host_nodes?: number[];
}

export interface HostVmEnterpriseFields {
  disks?: HostVmDisk[];
  evc_mode?: EvcMode | null;
  vtpm?: boolean;
  secure_boot?: boolean;
  pci_devices?: HostVmPciDevice[];
  usb_devices?: HostVmUsbDevice[];
  numa?: HostVmNumaConfig | null;
  balloon?: boolean;
  cpu_sockets?: number;
  cpu_cores_per_socket?: number;
  cpu_threads?: number;
}

export type EvcMode =
  | "host-passthrough"
  | "intel-haswell"
  | "intel-skylake"
  | "intel-icelake"
  | "intel-sapphirerapids"
  | "amd-epyc-naples"
  | "amd-epyc-rome"
  | "amd-epyc-milan"
  | "amd-epyc-genoa"
  | "arm-neoverse-n1";

export const EVC_BASELINES: Record<EvcMode, { arch: "x64" | "arm64"; qemuCpu: string; requiredFlags: string[]; rank: number }> = {
  "host-passthrough": { arch: "x64", qemuCpu: "host", requiredFlags: [], rank: 99 },
  "intel-haswell": { arch: "x64", qemuCpu: "Haswell-v4", requiredFlags: ["avx", "avx2", "bmi1", "bmi2", "fma"], rank: 10 },
  "intel-skylake": { arch: "x64", qemuCpu: "Skylake-Server-v4", requiredFlags: ["avx", "avx2", "avx512f", "clwb"], rank: 20 },
  "intel-icelake": { arch: "x64", qemuCpu: "Icelake-Server-v4", requiredFlags: ["avx512f", "avx512vnni", "vaes", "sha_ni"], rank: 30 },
  "intel-sapphirerapids": { arch: "x64", qemuCpu: "SapphireRapids-v2", requiredFlags: ["avx512f", "amx_tile", "serialize"], rank: 40 },
  "amd-epyc-naples": { arch: "x64", qemuCpu: "EPYC-v4", requiredFlags: ["avx", "avx2", "sha_ni", "smep"], rank: 11 },
  "amd-epyc-rome": { arch: "x64", qemuCpu: "EPYC-Rome-v4", requiredFlags: ["avx2", "umip", "rdpid", "wbnoinvd"], rank: 21 },
  "amd-epyc-milan": { arch: "x64", qemuCpu: "EPYC-Milan-v2", requiredFlags: ["avx2", "pcid", "invpcid", "erms"], rank: 31 },
  "amd-epyc-genoa": { arch: "x64", qemuCpu: "EPYC-Genoa-v1", requiredFlags: ["avx512f", "avx512vnni", "vaes"], rank: 41 },
  "arm-neoverse-n1": { arch: "arm64", qemuCpu: "neoverse-n1", requiredFlags: ["asimd", "aes", "sha2"], rank: 25 },
};

const PCI_BDF_RE = /^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/i;
const USB_HEX_RE = /^0x[0-9a-f]{4}$/i;
const DISK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;

/** Critical PCI class codes that must never be passed through to a guest (host bridges, LPC/ISA). */
const CRITICAL_PCI_CLASSES = new Set(["0x060000", "0x060100", "0x060400", "0x050000"]);

export function resolveEvcCpuModel(evcMode: string | null | undefined, arch: string, useKvm: boolean): string {
  if (!useKvm) return arch === "arm64" ? "cortex-a72" : "qemu64";
  if (!evcMode || evcMode === "host-passthrough") return "host";
  const spec = EVC_BASELINES[evcMode as EvcMode];
  if (!spec) throw new Error(`Unsupported EVC baseline: ${evcMode}`);
  if (arch === "arm64" && spec.arch !== "arm64") throw new Error(`EVC mode ${evcMode} is incompatible with arm64 host`);
  if (arch !== "arm64" && spec.arch === "arm64") throw new Error(`EVC mode ${evcMode} is incompatible with x86_64 host`);
  return spec.qemuCpu;
}

export function detectHostCpuCapabilities(): {
  arch: string;
  vendor: string;
  model: string;
  cores: number;
  flags: string[];
  supported_evc_modes: EvcMode[];
  iommu_enabled: boolean;
  swtpm_available: boolean;
} {
  const cpus = os.cpus();
  const model = cpus[0]?.model || "Unknown CPU";
  const arch = os.arch();
  let flags: string[] = [];
  let vendor = model.includes("AMD") ? "AuthenticAMD" : model.includes("Intel") ? "GenuineIntel" : arch;
  try {
    if (fs.existsSync("/proc/cpuinfo")) {
      const txt = fs.readFileSync("/proc/cpuinfo", "utf-8");
      const m = /^(?:flags|Features)\s*:\s*(.+)$/m.exec(txt);
      if (m) flags = m[1].trim().split(/\s+/);
      const vm = /^vendor_id\s*:\s*(.+)$/m.exec(txt);
      if (vm) vendor = vm[1].trim();
    }
  } catch {
    // non-Linux host
  }
  const flagSet = new Set(flags);
  const supported: EvcMode[] = ["host-passthrough"];
  for (const [mode, spec] of Object.entries(EVC_BASELINES) as Array<[EvcMode, (typeof EVC_BASELINES)[EvcMode]]>) {
    if (mode === "host-passthrough") continue;
    if ((arch === "arm64" && spec.arch !== "arm64") || (arch !== "arm64" && spec.arch === "arm64")) continue;
    if (flags.length === 0 || spec.requiredFlags.every((f) => flagSet.has(f))) supported.push(mode);
  }
  const iommuEnabled = fs.existsSync("/sys/kernel/iommu_groups") && (fs.readdirSync("/sys/kernel/iommu_groups").length > 0);
  const swtpmAvailable = ["/usr/bin/swtpm", "/usr/local/bin/swtpm"].some((p) => fs.existsSync(p));
  return { arch, vendor, model, cores: cpus.length, flags, supported_evc_modes: supported, iommu_enabled: iommuEnabled, swtpm_available: swtpmAvailable };
}

export function checkEvcCompatibility(
  targetCaps: { arch: string; flags: string[]; supported_evc_modes?: string[] },
  evcMode: string | null | undefined,
): { compatible: boolean; missing_flags: string[]; reason?: string } {
  if (!evcMode || evcMode === "host-passthrough") return { compatible: true, missing_flags: [] };
  const spec = EVC_BASELINES[evcMode as EvcMode];
  if (!spec) return { compatible: false, missing_flags: [], reason: `Unknown EVC mode ${evcMode}` };
  if ((targetCaps.arch === "arm64") !== (spec.arch === "arm64")) {
    return { compatible: false, missing_flags: spec.requiredFlags, reason: `Architecture mismatch for EVC ${evcMode} on ${targetCaps.arch}` };
  }
  if (targetCaps.flags.length === 0) return { compatible: true, missing_flags: [] };
  const have = new Set(targetCaps.flags);
  const missing = spec.requiredFlags.filter((f) => !have.has(f));
  if (missing.length > 0) {
    return { compatible: false, missing_flags: missing, reason: `Target host missing CPU flags for ${evcMode}: ${missing.join(", ")}` };
  }
  return { compatible: true, missing_flags: [] };
}

export interface HostPciInfo {
  address: string;
  vendor: string;
  device: string;
  pci_class: string;
  driver: string | null;
  iommu_group: number | null;
  passthrough_safe: boolean;
  denylist_reason?: string;
}

export function listHostPciDevices(sysfsRoot = "/sys/bus/pci/devices"): HostPciInfo[] {
  if (!fs.existsSync(sysfsRoot)) return [];
  const readTrim = (p: string) => (fs.existsSync(p) ? fs.readFileSync(p, "utf-8").trim() : "");
  const out: HostPciInfo[] = [];
  for (const addr of fs.readdirSync(sysfsRoot).sort()) {
    if (!PCI_BDF_RE.test(addr)) continue;
    const base = path.join(sysfsRoot, addr);
    const vendor = readTrim(path.join(base, "vendor"));
    const device = readTrim(path.join(base, "device"));
    const pciClass = readTrim(path.join(base, "class"));
    let driver: string | null = null;
    try {
      const link = fs.readlinkSync(path.join(base, "driver"));
      driver = path.basename(link);
    } catch {
      driver = null;
    }
    let iommuGroup: number | null = null;
    try {
      const grp = fs.readlinkSync(path.join(base, "iommu_group"));
      iommuGroup = Number(path.basename(grp));
    } catch {
      iommuGroup = null;
    }
    let denylistReason: string | undefined;
    if (CRITICAL_PCI_CLASSES.has(pciClass)) denylistReason = `critical host bridge/system class ${pciClass}`;
    else if (iommuGroup === null) denylistReason = "no IOMMU group (enable VT-d / AMD-Vi)";
    else if (driver && ["nvme", "ahci", "megaraid_sas", "mpt3sas"].includes(driver) && pciClass.startsWith("0x01")) {
      denylistReason = `host storage driver ${driver} bound (unbind to vfio-pci first)`;
    }
    out.push({
      address: addr,
      vendor,
      device,
      pci_class: pciClass,
      driver,
      iommu_group: iommuGroup,
      passthrough_safe: !denylistReason,
      ...(denylistReason ? { denylist_reason: denylistReason } : {}),
    });
  }
  return out;
}

/** Validate PCI passthrough devices against BDF syntax and host sysfs passthrough_safe denylist/IOMMU checks. */
export function assertSafePciPassthrough(pciDevices: HostVmPciDevice[] | undefined, sysfsRoot = "/sys/bus/pci/devices"): void {
  if (!pciDevices || pciDevices.length === 0) return;
  for (const dev of pciDevices) {
    if (!PCI_BDF_RE.test(dev.address)) {
      throw Object.assign(new Error(`Invalid PCIe BDF address: ${dev.address}`), { status: 400 });
    }
  }
  if (!fs.existsSync(sysfsRoot)) return;
  const hostDevs = listHostPciDevices(sysfsRoot);
  for (const dev of pciDevices) {
    const found = hostDevs.find((d) => d.address.toLowerCase() === dev.address.toLowerCase());
    if (!found) {
      throw Object.assign(new Error(`PCI device ${dev.address} not found on host (${sysfsRoot})`), { status: 400 });
    }
    if (!found.passthrough_safe) {
      throw Object.assign(
        new Error(`PCI device ${dev.address} is not passthrough-safe: ${found.denylist_reason || "denied"}`),
        { status: 409 },
      );
    }
  }
}

const SECBOOT_VARS_TEMPLATES = [
  "/usr/share/OVMF/OVMF_VARS_4M.ms.fd",
  "/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd",
  "/usr/share/OVMF/OVMF_VARS.ms.fd",
  "/usr/share/OVMF/OVMF_VARS.snakeoil.fd",
  "/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd",
];

/** Ensure nvramDir exists and copy an OVMF Secure Boot VARS template to `${id}_VARS.secboot.fd` if missing. */
export function prepareSecureBootNvram(
  nvramPath: string,
  templatePaths: string[] = SECBOOT_VARS_TEMPLATES,
): { nvramPath: string; copied: boolean; template: string | null } {
  fs.mkdirSync(path.dirname(nvramPath), { recursive: true });
  if (fs.existsSync(nvramPath)) return { nvramPath, copied: false, template: null };
  const tpl = templatePaths.find((p) => fs.existsSync(p)) ?? null;
  if (tpl) {
    fs.copyFileSync(tpl, nvramPath);
    return { nvramPath, copied: true, template: tpl };
  }
  return { nvramPath, copied: false, template: null };
}

/** Build QEMU `-blockdev` (and optional `throttle-group`) arguments for a VM disk, wiring read-only & IOPS/BPS throttling. */
export function buildDiskBlockdevArgs(
  d: Pick<HostVmDisk, "path" | "readonly" | "iops_limit" | "bps_limit">,
  idx: number,
  helpers: {
    isRbd: (p: string) => boolean;
    parseRbd: (p: string) => { pool: string; image: string };
    isRawBlock: (p: string) => boolean;
    isShared: (p: string) => boolean;
  },
): string[] {
  const args: string[] = [];
  const fileNode = `file${idx}`;
  const diskNode = `disk${idx}`;
  const hasThrottle = Boolean(d.iops_limit || d.bps_limit);
  const fmtNode = hasThrottle ? `${diskNode}_fmt` : diskNode;
  const ro = d.readonly === true ? ",read-only=on" : "";
  if (helpers.isRbd(d.path)) {
    const { pool, image } = helpers.parseRbd(d.path);
    args.push(
      "-blockdev",
      `driver=rbd,pool=${pool},image=${image},node-name=${fileNode}${ro}`,
      "-blockdev",
      `driver=raw,file=${fileNode},node-name=${fmtNode}${ro}`,
    );
  } else if (helpers.isRawBlock(d.path)) {
    args.push(
      "-blockdev",
      `driver=host_device,filename=${d.path},node-name=${fileNode},cache.direct=on${ro}`,
      "-blockdev",
      `driver=raw,file=${fileNode},node-name=${fmtNode}${ro}`,
    );
  } else {
    args.push(
      "-blockdev",
      `driver=file,filename=${d.path},node-name=${fileNode},cache.direct=${helpers.isShared(d.path) ? "on" : "off"}${ro}`,
      "-blockdev",
      `driver=qcow2,file=${fileNode},node-name=${fmtNode}${ro}`,
    );
  }
  if (hasThrottle) {
    const tgParts = ["throttle-group", `id=tg${idx}`];
    if (d.iops_limit) tgParts.push(`limits.iops-total=${d.iops_limit}`);
    if (d.bps_limit) tgParts.push(`limits.bps-total=${d.bps_limit}`);
    args.push(
      "-object",
      tgParts.join(","),
      "-blockdev",
      `driver=throttle,throttle-group=tg${idx},file=${fmtNode},node-name=${diskNode}${ro}`,
    );
  }
  return args;
}

export function normalizeVmDisks(
  inputDisks: unknown,
  primary: { disk_path: string; disk_gb: number; datastore?: string | null },
  resolveDiskPath: (diskId: string, datastore?: string | null) => string,
): HostVmDisk[] {
  if (!Array.isArray(inputDisks) || inputDisks.length === 0) {
    return [{ id: "disk0", bus: "virtio-blk", path: primary.disk_path, size_gb: primary.disk_gb, datastore: primary.datastore ?? null, boot_order: 1 }];
  }
  const seen = new Set<string>();
  return inputDisks.map((raw, idx) => {
    const d = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
    const id = String(d.id || `disk${idx}`);
    if (!DISK_ID_RE.test(id)) throw new Error(`Invalid disk id: ${id}`);
    if (seen.has(id)) throw new Error(`Duplicate disk id: ${id}`);
    seen.add(id);
    const bus = (["virtio-blk", "virtio-scsi", "nvme", "sata"].includes(String(d.bus || "virtio-blk")) ? String(d.bus || "virtio-blk") : "virtio-blk") as DiskBus;
    const sizeGb = Math.max(1, Math.min(65536, Math.floor(Number(d.size_gb ?? (idx === 0 ? primary.disk_gb : 20)))));
    const ds = d.datastore !== undefined ? (d.datastore ? String(d.datastore) : null) : primary.datastore ?? null;
    const diskPath = typeof d.path === "string" && d.path.trim() ? d.path.trim() : idx === 0 ? primary.disk_path : resolveDiskPath(id, ds);
    return {
      id,
      bus,
      path: diskPath,
      size_gb: sizeGb,
      datastore: ds,
      boot_order: d.boot_order !== undefined ? Math.max(1, Math.min(99, Math.floor(Number(d.boot_order)))) : idx + 1,
      ...(d.iops_limit !== undefined ? { iops_limit: Math.max(10, Math.floor(Number(d.iops_limit))) } : {}),
      ...(d.bps_limit !== undefined ? { bps_limit: Math.max(1024, Math.floor(Number(d.bps_limit))) } : {}),
      ...(d.readonly === true ? { readonly: true } : {}),
      ...(typeof d.serial === "string" && DISK_ID_RE.test(d.serial) ? { serial: d.serial } : {}),
    };
  });
}

/** Build QEMU argv fragments for extra disks (index >= 1), vTPM 2.0, Secure Boot, VFIO PCIe, USB, NUMA, balloon, and TLS migration. */
export function buildEnterpriseQemuArgs(opts: {
  vmId: string;
  memoryMb: number;
  vcpus: number;
  arch?: string;
  disks: HostVmDisk[];
  isRbd: (p: string) => boolean;
  parseRbd: (p: string) => { pool: string; image: string };
  isRawBlock: (p: string) => boolean;
  isShared: (p: string) => boolean;
  vtpm?: boolean;
  vtpmSockPath?: string;
  secureBoot?: boolean;
  nvramPath?: string;
  pciDevices?: HostVmPciDevice[];
  pciSysfsRoot?: string;
  usbDevices?: HostVmUsbDevice[];
  numa?: HostVmNumaConfig | null;
  balloon?: boolean;
  migrationTlsDir?: string | null;
  migrationTlsEndpoint?: "client" | "server";
}): string[] {
  const args: string[] = [];
  let hasScsi = false;
  let hasNvme = false;
  let sataIndex = 0;
  const ahciControllers = new Set<number>();

  // Additional disks (index 0 is emitted by core buildQemuArgs for PCI slot stability)
  for (let i = 1; i < opts.disks.length; i++) {
    const d = opts.disks[i];
    const diskNode = `disk${i}`;
    args.push(...buildDiskBlockdevArgs(d, i, opts));
    const bootSuffix = d.boot_order ? `,bootindex=${d.boot_order}` : "";
    const serialSuffix = d.serial ? `,serial=${d.serial}` : "";
    if (d.bus === "virtio-scsi") {
      if (!hasScsi) {
        args.push("-device", "virtio-scsi-pci,id=scsi0");
        hasScsi = true;
      }
      args.push("-device", `scsi-hd,bus=scsi0.0,drive=${diskNode},id=v${diskNode}${bootSuffix}${serialSuffix}`);
    } else if (d.bus === "nvme") {
      if (!hasNvme) {
        args.push("-device", `nvme,id=nvme0,serial=${opts.vmId.slice(0, 16)}`);
        hasNvme = true;
      }
      args.push("-device", `nvme-ns,drive=${diskNode},bus=nvme0,id=v${diskNode}${bootSuffix}`);
    } else if (d.bus === "sata") {
      // ICH9 AHCI supports at most 6 ports (0..5) per controller; allocate ahci1, ahci2, ... when >= 6
      const ahciIdx = Math.floor(sataIndex / 6);
      const portIdx = sataIndex % 6;
      if (!ahciControllers.has(ahciIdx)) {
        args.push("-device", `ahci,id=ahci${ahciIdx}`);
        ahciControllers.add(ahciIdx);
      }
      args.push("-device", `ide-hd,drive=${diskNode},bus=ahci${ahciIdx}.${portIdx},id=v${diskNode}${bootSuffix}${serialSuffix}`);
      sataIndex += 1;
    } else {
      args.push("-device", `virtio-blk-pci,drive=${diskNode},id=v${diskNode}${bootSuffix}${serialSuffix}`);
    }
  }

  // vTPM 2.0 via swtpm socket
  if (opts.vtpm && opts.vtpmSockPath) {
    args.push("-chardev", `socket,id=chrtpm,path=${opts.vtpmSockPath}`, "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0");
  }

  // OVMF Secure Boot pflash pair (only when caller requests secure_boot explicitly)
  if (opts.secureBoot && opts.nvramPath) {
    prepareSecureBootNvram(opts.nvramPath);
    const sbCode =
      ["/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", "/usr/share/OVMF/OVMF_CODE.secboot.fd"].find((p) => fs.existsSync(p)) ||
      "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";
    const arch = opts.arch || os.arch();
    if (arch !== "arm64") {
      args.push("-global", "driver=cfi.pflash01,property=secure,value=on", "-global", "ICH9-LPC.disable_s3=1");
    }
    args.push(
      "-drive",
      `if=pflash,format=raw,unit=0,readonly=on,file=${sbCode}`,
      "-drive",
      `if=pflash,format=raw,unit=1,file=${opts.nvramPath}`,
    );
  }

  // PCIe / VFIO passthrough
  if (opts.pciDevices && opts.pciDevices.length > 0) {
    if (opts.pciSysfsRoot) {
      assertSafePciPassthrough(opts.pciDevices, opts.pciSysfsRoot);
    }
    for (const dev of opts.pciDevices) {
      if (!PCI_BDF_RE.test(dev.address)) throw new Error(`Invalid PCIe BDF address: ${dev.address}`);
      args.push("-device", `vfio-pci,host=${dev.address}${dev.rombar === false ? ",rombar=0" : ""}`);
    }
  }
  // USB passthrough
  for (const usb of opts.usbDevices || []) {
    if (!USB_HEX_RE.test(usb.vendor_id) || !USB_HEX_RE.test(usb.product_id)) {
      throw new Error(`Invalid USB vendor/product ID: ${usb.vendor_id}:${usb.product_id}`);
    }
    args.push("-device", `usb-host,vendorid=${usb.vendor_id},productid=${usb.product_id}`);
  }

  // NUMA topology
  if (opts.numa && opts.numa.nodes > 1) {
    const n = Math.min(8, Math.max(2, Math.floor(opts.numa.nodes)));
    const memPerNode = Math.floor(opts.memoryMb / n);
    for (let i = 0; i < n; i++) {
      const m = i === n - 1 ? opts.memoryMb - memPerNode * (n - 1) : memPerNode;
      args.push("-object", `memory-backend-ram,id=mem${i},size=${m}M`, "-numa", `node,nodeid=${i},memdev=mem${i}`);
    }
  }

  // Memory ballooning
  if (opts.balloon) {
    args.push("-device", "virtio-balloon-pci,id=balloon0");
  }

  // TLS credentials object for encrypted QEMU live migration & NBD
  if (opts.migrationTlsDir) {
    args.push("-object", `tls-creds-x509,id=mig-tls,dir=${opts.migrationTlsDir},endpoint=${opts.migrationTlsEndpoint || "client"},verify-peer=yes`);
  }

  return args;
}

export interface DatastoreMeta {
  name: string;
  root: string;
  type: "ceph-rbd" | "zfs" | "lvm-shared" | "posix";
  shared: boolean;
  fstype: string;
  total_bytes: number | null;
  free_bytes: number | null;
  used_bytes: number | null;
}

export function inspectDatastoreMeta(
  name: string,
  root: string,
  explicitShared?: boolean,
): DatastoreMeta {
  const isRbd = root.startsWith("rbd:");
  const isZfs = root.startsWith("zfs:");
  const isLvmShared = root.startsWith("lvm-shared:");
  const type: DatastoreMeta["type"] = isRbd ? "ceph-rbd" : isZfs ? "zfs" : isLvmShared ? "lvm-shared" : "posix";
  let fstype = isRbd ? "rbd" : isZfs ? "zfs" : isLvmShared ? "lvm-shared" : "posix";
  let shared = explicitShared !== undefined ? explicitShared : isRbd || isLvmShared;
  let totalBytes: number | null = null;
  let freeBytes: number | null = null;
  let usedBytes: number | null = null;

  if (type === "posix") {
    // Detect network/clustered filesystem mount via /proc/mounts when available
    try {
      if (fs.existsSync("/proc/mounts")) {
        const mounts = fs.readFileSync("/proc/mounts", "utf-8").split("\n");
        let bestLen = -1;
        for (const line of mounts) {
          const parts = line.split(" ");
          if (parts.length < 3) continue;
          const mp = parts[1];
          const fsT = parts[2];
          if ((root === mp || root.startsWith(mp.endsWith("/") ? mp : `${mp}/`)) && mp.length > bestLen) {
            bestLen = mp.length;
            fstype = fsT;
          }
        }
        if (explicitShared === undefined) {
          shared = ["nfs", "nfs4", "cifs", "smb3", "ceph", "glusterfs", "ocfs2", "gfs2", "gpfs", "lustre"].includes(fstype);
        }
      } else if (explicitShared === undefined) {
        // Explicit configured named datastores on test/dev platforms default to shared if not local stateDir
        shared = true;
      }
    } catch {
      // ignore
    }
    try {
      if (fs.existsSync(root) && typeof fs.statfsSync === "function") {
        const st = fs.statfsSync(root);
        totalBytes = Number(st.blocks) * Number(st.bsize);
        freeBytes = Number(st.bavail) * Number(st.bsize);
        usedBytes = Math.max(0, totalBytes - freeBytes);
      }
    } catch {
      // statfs unavailable
    }
  }
  return { name, root, type, shared, fstype, total_bytes: totalBytes, free_bytes: freeBytes, used_bytes: usedBytes };
}

export function collectHostMetrics(
  vms: Array<{ id: string; name: string; power_state: string; vcpus: number; memory_mb: number; disk_gb: number; pid: number | null }>,
  datastores: Record<string, string>,
  datastoreSharedMap?: Map<string, boolean>,
) {
  const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
  const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
  const usedMemMb = Math.max(0, totalMemMb - freeMemMb);
  const load = os.loadavg();
  const cores = Math.max(1, os.cpus().length);
  const cpuPct = Math.min(100, Math.round((load[0] / cores) * 1000) / 10);
  const memPct = totalMemMb > 0 ? Math.round((usedMemMb / totalMemMb) * 1000) / 10 : 0;
  const dsMetrics = Object.entries(datastores).map(([name, root]) => inspectDatastoreMeta(name, root, datastoreSharedMap?.get(name)));
  return {
    collected_at: new Date().toISOString(),
    hostname: os.hostname(),
    cpu_cores: cores,
    cpu_usage_pct: cpuPct,
    load_avg: { m1: load[0], m5: load[1], m15: load[2] },
    memory_total_mb: totalMemMb,
    memory_used_mb: usedMemMb,
    memory_free_mb: freeMemMb,
    memory_usage_pct: memPct,
    uptime_sec: Math.round(os.uptime()),
    vm_count: vms.length,
    running_vms: vms.filter((v) => v.power_state === "poweredOn").length,
    vms: vms.map((v) => ({
      id: v.id,
      name: v.name,
      power_state: v.power_state,
      vcpus: v.vcpus,
      memory_mb: v.memory_mb,
      disk_gb: v.disk_gb,
      running: v.power_state === "poweredOn" && v.pid !== null,
    })),
    datastores: dsMetrics,
  };
}

// ---- Per-Host Local Secret Sealing (SPEC-05: never store plaintext BMC/peer tokens on shared NFS) ----
function getLocalSealKey(stateDir: string, sealKeyPath?: string): Buffer {
  const envKey = process.env.OPENSPHERE_HOSTD_SEAL_KEY?.trim();
  if (envKey) {
    if (/^[0-9a-f]{64}$/i.test(envKey)) return Buffer.from(envKey, "hex");
    return Buffer.from(crypto.hkdfSync("sha256", envKey, "opensphere-hostd-seal-v1", "aes-256-gcm", 32));
  }
  const keyFile = sealKeyPath || process.env.OPENSPHERE_HOSTD_SEAL_KEY_FILE || path.join(stateDir, ".host-seal.key");
  fs.mkdirSync(path.dirname(keyFile), { recursive: true });
  if (fs.existsSync(keyFile)) {
    const raw = fs.readFileSync(keyFile, "utf-8").trim();
    const buf = Buffer.from(raw, "hex");
    if (buf.length === 32) return buf;
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, key.toString("hex"), { mode: 0o600 });
  return key;
}

export function sealLocalSecret(plaintext: string, stateDir: string, sealKeyPath?: string): string {
  if (!plaintext || plaintext.startsWith("sealed:v1:")) return plaintext;
  const key = getLocalSealKey(stateDir, sealKeyPath);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `sealed:v1:${iv.toString("base64url")}.${tag.toString("base64url")}.${enc.toString("base64url")}`;
}

export function unsealLocalSecret(stored: string | undefined | null, stateDir: string, sealKeyPath?: string): string | undefined {
  if (!stored) return undefined;
  if (!stored.startsWith("sealed:v1:")) return stored;
  const parts = stored.slice("sealed:v1:".length).split(".");
  if (parts.length !== 3) {
    throw new Error("Failed to unseal host secret: malformed sealed:v1 payload");
  }
  try {
    const key = getLocalSealKey(stateDir, sealKeyPath);
    const iv = Buffer.from(parts[0], "base64url");
    const tag = Buffer.from(parts[1], "base64url");
    const enc = Buffer.from(parts[2], "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf-8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[hostd] failed to unseal host secret: ${msg}`);
    throw new Error(`Failed to unseal host secret (verify OPENSPHERE_HOSTD_SEAL_KEY or persistent seal key file): ${msg}`);
  }
}

/** Seal all peer tokens and BMC fence passwords before persisting HA config to local ha.json or shared datastore profile. */
export function sealHaConfigForProfile(haCfg: Record<string, unknown>, stateDir: string, sealKeyPath?: string): Record<string, unknown> {
  const clone = structuredClone(haCfg);
  if (Array.isArray(clone.peers)) {
    clone.peers = clone.peers.map((raw) => {
      const p = { ...(raw as Record<string, unknown>) };
      if (typeof p.token === "string" && p.token) p.token = sealLocalSecret(p.token, stateDir, sealKeyPath);
      if (p.fence && typeof p.fence === "object") {
        const f = { ...(p.fence as Record<string, unknown>) };
        if (typeof f.password === "string" && f.password) f.password = sealLocalSecret(f.password, stateDir, sealKeyPath);
        p.fence = f;
      }
      return p;
    });
  }
  return clone;
}

export function unsealHaConfigFromProfile(haCfg: Record<string, unknown>, stateDir: string, sealKeyPath?: string): Record<string, unknown> {
  const clone = structuredClone(haCfg);
  if (Array.isArray(clone.peers)) {
    clone.peers = clone.peers.map((raw) => {
      const p = { ...(raw as Record<string, unknown>) };
      if (typeof p.token === "string") p.token = unsealLocalSecret(p.token, stateDir, sealKeyPath);
      if (p.fence && typeof p.fence === "object") {
        const f = { ...(p.fence as Record<string, unknown>) };
        if (typeof f.password === "string") f.password = unsealLocalSecret(f.password, stateDir, sealKeyPath);
        p.fence = f;
      }
      return p;
    });
  }
  return clone;
}
