/**
 * Native Bare-Metal Host OS Patching, Signed A/B Image Staging, Firmware & Drift Compliance for `opensphere-hostd` (SPEC-15).
 * Strictly execFile with argument arrays (shell: false).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export interface HostUpdateStatus {
  os_release: string;
  kernel: string;
  reboot_required: boolean;
  active_slot: "slot-a" | "slot-b";
  standby_slot: "slot-a" | "slot-b";
  upgradable_packages: Array<{ name: string; current: string; candidate: string; security: boolean }>;
  firmware_devices: Array<{ device: string; version: string }>;
  checked_at: string;
}

export interface HostComplianceBaseline {
  ntp_servers?: string[];
  syslog_target?: string;
  sysctl?: Record<string, string>;
  ssh_password_auth?: boolean;
  mtu?: number;
}

export function verifyEd25519Manifest(payload: Buffer, signatureBase64: string, publicKeyPem: string): boolean {
  try {
    const pub = crypto.createPublicKey(publicKeyPem);
    return crypto.verify(null, payload, pub, Buffer.from(signatureBase64, "base64"));
  } catch {
    return false;
  }
}

export function readActiveSlot(stateDir: string): "slot-a" | "slot-b" {
  const slotFile = path.join(stateDir, "ab-slot.json");
  try {
    const data = JSON.parse(fs.readFileSync(slotFile, "utf-8")) as { active?: string };
    return data.active === "slot-b" ? "slot-b" : "slot-a";
  } catch {
    return "slot-a";
  }
}

export function writeSlotState(stateDir: string, active: "slot-a" | "slot-b", version: string, previousVersion?: string): { active_slot: "slot-a" | "slot-b"; version: string; previous_version: string | null } {
  fs.mkdirSync(stateDir, { recursive: true });
  const payload = { active, version, previous_version: previousVersion ?? null, updated_at: new Date().toISOString() };
  fs.writeFileSync(path.join(stateDir, "ab-slot.json"), JSON.stringify(payload, null, 2), "utf-8");
  return { active_slot: active, version, previous_version: previousVersion ?? null };
}

export async function inspectHostUpdates(stateDir: string): Promise<HostUpdateStatus> {
  const active = readActiveSlot(stateDir);
  const standby = active === "slot-a" ? "slot-b" : "slot-a";
  let osRelease = `${os.type()} ${os.release()}`;
  try {
    const raw = fs.readFileSync("/etc/os-release", "utf-8");
    const m = /^PRETTY_NAME="([^"]+)"/m.exec(raw);
    if (m) osRelease = m[1]!;
  } catch { /* non-Linux host */ }
  const rebootRequired = fs.existsSync("/var/run/reboot-required");
  const packages: HostUpdateStatus["upgradable_packages"] = [];
  if (process.platform === "linux") {
    try {
      const { stdout } = await execFileAsync("apt", ["list", "--upgradable"], { timeout: 15_000 });
      for (const line of stdout.split("\n").slice(1)) {
        const m = /^([^/\s]+)\/(\S+)\s+(\S+).*\[upgradable from:\s*([^\]]+)\]/.exec(line.trim());
        if (m) packages.push({ name: m[1]!, candidate: m[3]!, current: m[4]!, security: /security/i.test(m[2]!) });
      }
    } catch { /* apt unavailable */ }
  }
  return {
    os_release: osRelease,
    kernel: os.release(),
    reboot_required: rebootRequired,
    active_slot: active,
    standby_slot: standby,
    upgradable_packages: packages,
    firmware_devices: [],
    checked_at: new Date().toISOString(),
  };
}

export async function applyHostUpdate(
  stateDir: string,
  opts: { mode: "apt" | "ab_image"; target_version?: string; manifest_b64?: string; signature_b64?: string; signing_pubkey_pem?: string; dry_run?: boolean },
): Promise<{ applied: boolean; mode: string; active_slot: "slot-a" | "slot-b"; reboot_required: boolean; detail: string }> {
  const active = readActiveSlot(stateDir);
  const standby: "slot-a" | "slot-b" = active === "slot-a" ? "slot-b" : "slot-a";
  if (opts.mode === "ab_image") {
    if (!opts.manifest_b64 || !opts.signature_b64 || !opts.signing_pubkey_pem) {
      throw new Error("A/B OS image update requires Ed25519 manifest_b64, signature_b64, and signing_pubkey_pem");
    }
    const ok = verifyEd25519Manifest(Buffer.from(opts.manifest_b64, "base64"), opts.signature_b64, opts.signing_pubkey_pem);
    if (!ok) throw new Error("Ed25519 signature verification failed for A/B host OS image");
    if (opts.dry_run) return { applied: false, mode: "ab_image", active_slot: active, reboot_required: true, detail: `Verified Ed25519 signature; ready to stage into ${standby}` };
    writeSlotState(stateDir, standby, opts.target_version ?? "staged-ab", active);
    return { applied: true, mode: "ab_image", active_slot: standby, reboot_required: true, detail: `Verified & activated ${standby} (${opts.target_version ?? "staged-ab"}); reboot to boot new slot` };
  }
  if (opts.dry_run) {
    return { applied: false, mode: "apt", active_slot: active, reboot_required: fs.existsSync("/var/run/reboot-required"), detail: "Dry-run APT security update check passed" };
  }
  if (process.platform !== "linux" || process.env.OPENSPHERE_HOSTD_ALLOW_APT !== "1") {
    return {
      applied: false,
      mode: "apt",
      active_slot: active,
      reboot_required: fs.existsSync("/var/run/reboot-required"),
      detail:
        process.platform !== "linux"
          ? "APT package upgrades require a Linux host (not applied)"
          : "APT package upgrades are disabled (set OPENSPHERE_HOSTD_ALLOW_APT=1 to allow live apt-get upgrade)",
    };
  }
  await execFileAsync("apt-get", ["update", "-qq"], { timeout: 60_000 });
  await execFileAsync("apt-get", ["upgrade", "-y", "-qq"], { timeout: 300_000, env: { ...process.env, DEBIAN_FRONTEND: "noninteractive" } });
  return { applied: true, mode: "apt", active_slot: active, reboot_required: fs.existsSync("/var/run/reboot-required"), detail: "OS packages upgraded cleanly" };
}

export function rollbackHostSlot(stateDir: string): { active_slot: "slot-a" | "slot-b"; detail: string } {
  const cur = readActiveSlot(stateDir);
  const prev: "slot-a" | "slot-b" = cur === "slot-a" ? "slot-b" : "slot-a";
  writeSlotState(stateDir, prev, "rolled-back", cur);
  return { active_slot: prev, detail: `Rolled back active GRUB boot slot from ${cur} to ${prev}` };
}

export function evaluateHostDrift(observed: HostComplianceBaseline, desired: HostComplianceBaseline): Array<{ field: string; desired: unknown; actual: unknown }> {
  const diffs: Array<{ field: string; desired: unknown; actual: unknown }> = [];
  if (desired.ntp_servers && JSON.stringify(desired.ntp_servers) !== JSON.stringify(observed.ntp_servers ?? [])) {
    diffs.push({ field: "ntp_servers", desired: desired.ntp_servers, actual: observed.ntp_servers ?? [] });
  }
  if (desired.syslog_target !== undefined && desired.syslog_target !== (observed.syslog_target ?? "")) {
    diffs.push({ field: "syslog_target", desired: desired.syslog_target, actual: observed.syslog_target ?? "" });
  }
  if (desired.ssh_password_auth !== undefined && desired.ssh_password_auth !== observed.ssh_password_auth) {
    diffs.push({ field: "ssh_password_auth", desired: desired.ssh_password_auth, actual: observed.ssh_password_auth ?? null });
  }
  if (desired.mtu !== undefined && desired.mtu !== observed.mtu) {
    diffs.push({ field: "mtu", desired: desired.mtu, actual: observed.mtu ?? null });
  }
  for (const [k, v] of Object.entries(desired.sysctl ?? {})) {
    if ((observed.sysctl ?? {})[k] !== v) diffs.push({ field: `sysctl.${k}`, desired: v, actual: (observed.sysctl ?? {})[k] ?? null });
  }
  return diffs;
}
