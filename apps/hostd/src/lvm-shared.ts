/**
 * Shared SAN Block Datastore Backend (`lvm-shared:<vg>`) using LVM2 + lvmlockd/sanlock (SPEC-02) — Clean-Room MIT.
 * Mirrors ESXi VMFS clustered block LUN semantics on shared iSCSI/FC/NVMe-oF DM-Multipath LUNs:
 *   - Shared Volume Group (`vgcreate --shared --lock-type sanlock`)
 *   - Thick linear logical volumes (`lvcreate -L ...`) by default on shared sanlock VGs: Linux `lvmlockd` does NOT
 *     allow shared concurrent activation of LVM thin pools across hosts (thin pools are local-VG only).
 *   - Exclusive/shared lock activation (`lvchange -aey` / `-asy` / `-an`) for safe zero-copy live migration
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export type LvmExecFn = (bin: string, args: string[], timeoutMs?: number) => Promise<{ stdout: string; stderr: string }>;
const defaultExec: LvmExecFn = async (bin, args, timeoutMs = 60_000) => {
  const r = await execFileAsync(bin, args, { timeout: timeoutMs, maxBuffer: 8 << 20 });
  return { stdout: r.stdout, stderr: r.stderr };
};

const VG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const LV_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DEV_RE = /^\/dev\/(mapper\/[A-Za-z0-9._-]+|disk\/by-[a-z]+\/[A-Za-z0-9:._-]+|[a-z]{2,4}[a-z0-9]{0,8}|nvme\d+n\d+)$/;

export function isLvmSharedDatastore(root: string | null | undefined): boolean {
  return typeof root === "string" && root.startsWith("lvm-shared:");
}

export function lvmSharedVg(root: string): string {
  const vg = root.slice("lvm-shared:".length);
  if (!VG_RE.test(vg)) throw new Error(`Invalid lvm-shared VG: ${vg}`);
  return vg;
}

const NON_LVM_DEV_PREFIXES = ["/dev/zvol/", "/dev/disk/", "/dev/mapper/", "/dev/pts/", "/dev/shm/", "/dev/bus/", "/dev/char/", "/dev/block/", "/dev/input/", "/dev/net/", "/dev/vfio/", "/dev/snd/", "/dev/dri/", "/dev/cpu/", "/dev/hugepages/", "/dev/mqueue/"];

export function isLvmSharedDiskPath(p: string | null | undefined): boolean {
  return (
    typeof p === "string" &&
    /^\/dev\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(p) &&
    !NON_LVM_DEV_PREFIXES.some((prefix) => p.startsWith(prefix))
  );
}

export function parseLvmDiskPath(p: string): { vg: string; lv: string } {
  const m = /^\/dev\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+)$/.exec(p);
  if (!m) throw new Error(`Invalid LVM disk path: ${p}`);
  return { vg: m[1], lv: m[2] };
}

export class SharedLvmManager {
  constructor(private exec: LvmExecFn = defaultExec) {}

  async createSharedVg(vgName: string, devices: string[], lockType: "sanlock" | "dlm" = "sanlock") {
    if (!VG_RE.test(vgName)) throw new Error(`Invalid VG name: ${vgName}`);
    if (!devices.length) throw new Error("At least one block device is required");
    for (const d of devices) {
      if (!DEV_RE.test(d)) throw new Error(`Invalid SAN device path: ${d}`);
    }
    // vgcreate initialises the PVs itself. A separate pvcreate needs the lvmlockd global lock, which does not exist
    // until the first sanlock VG has been created.
    await this.exec("vgcreate", ["--shared", "--lock-type", lockType, "-y", vgName, ...devices]);
    await this.exec("vgchange", ["--lock-start", vgName]);
    return { vg: vgName, lock_type: lockType, devices, datastore_root: `lvm-shared:${vgName}` };
  }

  async startLock(vgName: string) {
    if (!VG_RE.test(vgName)) throw new Error(`Invalid VG name: ${vgName}`);
    await this.exec("vgchange", ["--lock-start", vgName]);
    return { vg: vgName, lock_started: true };
  }

  async createVmLv(vgName: string, lvName: string, sizeGb: number, thinPool?: string, opts: { sharedVg?: boolean } = {}): Promise<string> {
    if (!VG_RE.test(vgName)) throw new Error(`Invalid VG name: ${vgName}`);
    if (!LV_RE.test(lvName)) throw new Error(`Invalid LV name: ${lvName}`);
    const gb = Math.max(1, Math.min(65536, Math.floor(sizeGb)));
    const isSharedVg = opts.sharedVg !== false;
    if (thinPool && isSharedVg) {
      throw new Error("Linux lvmlockd/sanlock does not support concurrent shared thin-pool activation; use thick linear LVs on shared SAN VGs (thin pools are permitted only on local VGs with sharedVg=false)");
    }
    const args = thinPool && LV_RE.test(thinPool)
      ? ["-V", `${gb}G`, "-T", `${vgName}/${thinPool}`, "-n", lvName]
      : ["-L", `${gb}G`, "-n", lvName, vgName];
    await this.exec("lvcreate", args);
    await this.exec("lvchange", ["-aey", `${vgName}/${lvName}`]);
    return `/dev/${vgName}/${lvName}`;
  }

  async activateLv(vgName: string, lvName: string, mode: "exclusive" | "shared" | "inactive") {
    if (!VG_RE.test(vgName) || !LV_RE.test(lvName)) throw new Error("Invalid VG/LV name");
    const flag = mode === "exclusive" ? "-aey" : mode === "shared" ? "-asy" : "-an";
    await this.exec("lvchange", [flag, `${vgName}/${lvName}`]);
    return { vg: vgName, lv: lvName, mode };
  }

  async extendLv(vgName: string, lvName: string, newSizeGb: number) {
    if (!VG_RE.test(vgName) || !LV_RE.test(lvName)) throw new Error("Invalid VG/LV name");
    const gb = Math.max(1, Math.min(65536, Math.floor(newSizeGb)));
    await this.exec("lvextend", ["-L", `${gb}G`, `${vgName}/${lvName}`]);
    return { vg: vgName, lv: lvName, size_gb: gb };
  }

  async createSnapshot(vgName: string, lvName: string, snapName: string, sizeGb = 4) {
    if (!VG_RE.test(vgName) || !LV_RE.test(lvName) || !LV_RE.test(snapName)) throw new Error("Invalid VG/LV/snapshot name");
    await this.exec("lvcreate", ["-s", "-L", `${Math.max(1, Math.floor(sizeGb))}G`, "-n", `${lvName}-${snapName}`, `${vgName}/${lvName}`]);
    return { vg: vgName, lv: lvName, snapshot: `${lvName}-${snapName}` };
  }

  async revertSnapshot(vgName: string, lvName: string, snapName: string) {
    if (!VG_RE.test(vgName) || !LV_RE.test(lvName) || !LV_RE.test(snapName)) throw new Error("Invalid VG/LV/snapshot name");
    await this.exec("lvconvert", ["--merge", `${vgName}/${lvName}-${snapName}`]);
    return { vg: vgName, lv: lvName, reverted: `${lvName}-${snapName}` };
  }

  async deleteLv(vgName: string, lvName: string) {
    if (!VG_RE.test(vgName) || !LV_RE.test(lvName)) throw new Error("Invalid VG/LV name");
    await this.exec("lvchange", ["-an", `${vgName}/${lvName}`]).catch(() => undefined);
    await this.exec("lvremove", ["-f", `${vgName}/${lvName}`]);
    return { vg: vgName, lv: lvName, deleted: true };
  }

  async listLvs(vgName?: string) {
    const args = ["lvs", "--reportformat", "json", "-o", "vg_name,lv_name,lv_size,lv_attr,origin"];
    if (vgName) {
      if (!VG_RE.test(vgName)) throw new Error(`Invalid VG name: ${vgName}`);
      args.push(vgName);
    }
    const { stdout } = await this.exec(args[0], args.slice(1)).catch(() => ({ stdout: "{}" }));
    const parsed = JSON.parse(stdout || "{}") as { report?: Array<{ lv?: Array<Record<string, string>> }> };
    return parsed.report?.[0]?.lv ?? [];
  }
}
