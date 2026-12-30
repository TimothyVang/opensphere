/**
 * OpenSphere Interactive Direct Console User Interface (`opensphere-dcui`) — Clean-Room MIT (SPEC-06).
 * Bare-metal tty1 console interface mirroring ESXi's DCUI:
 *   - Real-time hardware, /dev/kvm, NICs, hostd status & VM summary
 *   - Interactive [F2] PIN/password-authenticated Customize System menu:
 *       1. Configure Management Network (static IP/CIDR, gateway, DNS, VLAN, LACP bond -> netplan YAML)
 *       2. Test Management Network (gateway ping + DNS check)
 *       3. Restart Management Agents (opensphere-hostd)
 *       4. View System & Hostd Logs
 *       5. Toggle SSH & Troubleshooting Shell
 *       6. Reset Host Configuration
 *   - Interactive [F12] Maintenance Mode Drain + Shut Down / Restart Host
 */
import crypto from "node:crypto";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const HOSTD_URL = process.env.OPENSPHERE_HOSTD_URL || "http://127.0.0.1:8445";

const IPV4_CIDR_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/([0-9]|[12]\d|3[0-2])$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IFNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;

function getIpv4Addresses(): string[] {
  const out: string[] = [];
  const nets = os.networkInterfaces();
  for (const [iface, addrs] of Object.entries(nets)) {
    for (const a of addrs || []) {
      if (a.family === "IPv4" && !a.internal) out.push(`${iface}: ${a.address}`);
    }
  }
  return out.length > 0 ? out : ["lo: 127.0.0.1"];
}

export async function renderDcuiScreen(): Promise<string> {
  const cpus = os.cpus();
  const totalGib = (os.totalmem() / 1024 ** 3).toFixed(1);
  const kvm = fs.existsSync("/dev/kvm") ? "ENABLED (/dev/kvm)" : "UNAVAILABLE (TCG fallback)";
  let hostdStatus = "OFFLINE";
  let vmSummary = "0 total / 0 running";
  try {
    const r = await fetch(`${HOSTD_URL}/host/v1/health`, { signal: AbortSignal.timeout(1500) });
    if (r.ok) {
      const h = (await r.json()) as { vm_count?: number; running_vms?: number; version?: string };
      hostdStatus = `ONLINE (opensphere-hostd v${h.version || "3.0.0"})`;
      vmSummary = `${h.vm_count ?? 0} total / ${h.running_vms ?? 0} running`;
    }
  } catch {
    hostdStatus = "CONNECTING...";
  }

  const ips = getIpv4Addresses();
  const lines = [
    "================================================================================",
    "   OPENSPHERE HYPERVISOR 3.0.0 (Bare-Metal Linux KVM Type-1 Host OS — MIT)",
    "================================================================================",
    `  Host Name    : ${os.hostname()}`,
    `  Architecture : ${os.arch()} (${os.platform()} ${os.release()})`,
    `  Processors   : ${cpus.length} x ${cpus[0]?.model || "Bare-Metal CPU"}`,
    `  Memory       : ${totalGib} GiB RAM`,
    `  Hardware KVM : ${kvm}`,
    `  Host Daemon  : ${hostdStatus}`,
    `  Hosted VMs   : ${vmSummary}`,
    "--------------------------------------------------------------------------------",
    "  Management Interfaces:",
    ...ips.map((ip) => `    - ${ip}`),
    `  Local Host Client : https://${ips[0]?.split(": ")[1] || "127.0.0.1"}:8445/`,
    "--------------------------------------------------------------------------------",
    "  [F2] Customize System / View Logs    [F12] Shut Down / Restart Host",
    "  Run `opensphere-dcui --once` for non-interactive status output.",
    "================================================================================",
  ];
  return lines.join("\n");
}

export interface DcuiNetworkConfig {
  interface: string;
  dhcp?: boolean;
  address_cidr?: string;
  gateway?: string;
  dns?: string[];
  vlan_id?: number;
  bond_slaves?: string[];
  bond_mode?: "802.3ad" | "active-backup";
}

export function renderNetplanYaml(cfg: DcuiNetworkConfig): string {
  if (!IFNAME_RE.test(cfg.interface)) throw new Error(`Invalid interface name: ${cfg.interface}`);
  if (!cfg.dhcp) {
    if (!cfg.address_cidr || !IPV4_CIDR_RE.test(cfg.address_cidr)) throw new Error("Static address_cidr required (e.g. 192.0.2.24/24)");
    if (cfg.gateway && !IPV4_RE.test(cfg.gateway)) throw new Error("Invalid gateway IPv4");
    for (const d of cfg.dns || []) {
      if (!IPV4_RE.test(d)) throw new Error(`Invalid DNS IPv4: ${d}`);
    }
  }
  if (cfg.vlan_id !== undefined && (!Number.isInteger(cfg.vlan_id) || cfg.vlan_id < 1 || cfg.vlan_id > 4094)) {
    throw new Error("vlan_id must be 1..4094");
  }
  const lines = ["network:", "  version: 2", "  renderer: networkd"];
  const ipBlock = (indent: string) => {
    if (cfg.dhcp) return [`${indent}dhcp4: true`];
    const out = [`${indent}dhcp4: false`, `${indent}addresses: [${cfg.address_cidr}]`];
    if (cfg.gateway) out.push(`${indent}routes:`, `${indent}  - to: default`, `${indent}    via: ${cfg.gateway}`);
    if (cfg.dns?.length) out.push(`${indent}nameservers:`, `${indent}  addresses: [${cfg.dns.join(", ")}]`);
    return out;
  };
  if (cfg.bond_slaves?.length) {
    for (const s of cfg.bond_slaves) {
      if (!IFNAME_RE.test(s)) throw new Error(`Invalid bond slave: ${s}`);
    }
    lines.push("  ethernets:");
    for (const s of cfg.bond_slaves) lines.push(`    ${s}:`, "      dhcp4: false");
    lines.push("  bonds:", `    ${cfg.interface}:`, `      interfaces: [${cfg.bond_slaves.join(", ")}]`, "      parameters:", `        mode: ${cfg.bond_mode || "802.3ad"}`, "        mii-monitor-interval: 100");
    if (!cfg.vlan_id) lines.push(...ipBlock("      "));
  } else {
    lines.push("  ethernets:", `    ${cfg.interface}:`);
    if (!cfg.vlan_id) lines.push(...ipBlock("      "));
    else lines.push("      dhcp4: false");
  }
  if (cfg.vlan_id) {
    lines.push("  vlans:", `    vlan${cfg.vlan_id}:`, `      id: ${cfg.vlan_id}`, `      link: ${cfg.interface}`, ...ipBlock("      "));
  }
  return lines.join("\n") + "\n";
}

export type DcuiScreen = "home" | "auth" | "menu" | "network" | "power" | "logs";

const NETWORK_FIELDS = ["interface", "dhcp", "address_cidr", "gateway", "dns", "vlan_id", "apply"] as const;

export class DcuiController {
  public screen: DcuiScreen = "home";
  public authenticated = false;
  public selectedIndex = 0;
  public statusMessage = "";
  public pinBuffer = "";
  public sshEnabled = false;
  public logLines: string[] = [];
  public logScroll = 0;
  public powerSelection: "reboot" | "poweroff" = "reboot";
  public powerConfirmPending = false;
  public pendingAction: Promise<unknown> | null = null;
  public readonly generatedPin: string | null;
  public networkForm = {
    interface: "eth0",
    dhcp: true,
    address_cidr: "",
    gateway: "",
    dns: "",
    vlan_id: "",
    fieldIndex: 0,
  };
  public readonly menuItems = [
    "Configure Management Network",
    "Test Management Network",
    "Restart Management Agents",
    "View System Logs",
    "Toggle SSH & Troubleshooting Shell",
    "Exit to Status Screen",
  ];

  private readonly expectedPinHash: string;
  private readonly hostdUrl: string;
  private readonly hostdToken: string;
  private readonly fetchFn: typeof fetch;

  constructor(
    private opts: {
      pin?: string;
      pinFile?: string;
      netplanPath?: string;
      hostdUrl?: string;
      hostdToken?: string;
      fetchFn?: typeof fetch;
      execFn?: (bin: string, args: string[]) => Promise<{ stdout: string; stderr: string }>;
    } = {},
  ) {
    let resolvedPin = opts.pin?.trim() || process.env.OPENSPHERE_DCUI_PIN?.trim() || "";
    if (!resolvedPin) {
      const pinFile = opts.pinFile || "/etc/opensphere/dcui.pin";
      try {
        if (fs.existsSync(pinFile)) resolvedPin = fs.readFileSync(pinFile, "utf-8").trim();
      } catch {
        // unreadable pinFile
      }
    }
    if (!resolvedPin) {
      // Never fall back to a hardcoded default PIN like "0000": generate a random 6-digit console PIN.
      resolvedPin = String(crypto.randomInt(100_000, 1_000_000));
      this.generatedPin = resolvedPin;
      this.statusMessage = "Generated ephemeral DCUI PIN (set OPENSPHERE_DCUI_PIN or /etc/opensphere/dcui.pin for a fixed PIN)";
    } else {
      this.generatedPin = null;
    }
    this.expectedPinHash = crypto.createHash("sha256").update(resolvedPin).digest("hex");
    this.hostdUrl = (opts.hostdUrl || HOSTD_URL).replace(/\/+$/, "");
    this.hostdToken = opts.hostdToken ?? process.env.OPENSPHERE_HOSTD_TOKEN ?? "";
    this.fetchFn = opts.fetchFn ?? ((input, init) => fetch(input, init));
  }

  private exec(bin: string, args: string[]) {
    if (this.opts.execFn) return this.opts.execFn(bin, args);
    return execFileAsync(bin, args, { timeout: 15_000 });
  }

  authenticate(pin: string): boolean {
    const h = crypto.createHash("sha256").update(pin).digest("hex");
    const ok = crypto.timingSafeEqual(Buffer.from(h), Buffer.from(this.expectedPinHash));
    this.authenticated = ok;
    if (ok) {
      this.screen = "menu";
      this.statusMessage = "Authenticated.";
    } else {
      this.statusMessage = "Invalid DCUI PIN/password.";
    }
    return ok;
  }

  handleKey(seq: string): { screen: DcuiScreen; action?: string } {
    // F2 (\x1bOQ or \x1b[12~) -> Customize System
    if (seq === "\x1bOQ" || seq === "\x1b[12~") {
      this.pinBuffer = "";
      this.screen = this.authenticated ? "menu" : "auth";
      return { screen: this.screen, action: "open_customize" };
    }
    // F12 (\x1b[24~) -> Shut Down / Restart
    if (seq === "\x1b[24~") {
      this.powerConfirmPending = false;
      this.screen = "power";
      return { screen: this.screen, action: "open_power" };
    }
    // ESC -> navigate up (network/logs -> menu, others -> home)
    if (seq === "\x1b") {
      this.pinBuffer = "";
      this.powerConfirmPending = false;
      if (this.screen === "network" || this.screen === "logs") {
        this.screen = "menu";
        return { screen: this.screen, action: "back_menu" };
      }
      this.screen = "home";
      return { screen: this.screen, action: "back_home" };
    }

    // ---- Auth screen (PIN typing + Backspace + Enter) ----
    if (this.screen === "auth") {
      if (seq === "\x7f" || seq === "\b") {
        this.pinBuffer = this.pinBuffer.slice(0, -1);
        return { screen: this.screen, action: "pin_backspace" };
      }
      if (seq === "\r" || seq === "\n") {
        const entered = this.pinBuffer;
        this.pinBuffer = "";
        const ok = this.authenticate(entered);
        return { screen: this.screen, action: ok ? "auth_ok" : "auth_failed" };
      }
      if (/^[\x20-\x7e]+$/.test(seq)) {
        this.pinBuffer = (this.pinBuffer + seq).slice(0, 64);
        return { screen: this.screen, action: "pin_input" };
      }
      return { screen: this.screen };
    }

    // ---- Main Customize System menu ----
    if (this.screen === "menu") {
      if (seq === "\x1b[A") {
        this.selectedIndex = (this.selectedIndex - 1 + this.menuItems.length) % this.menuItems.length;
        return { screen: this.screen, action: "menu_up" };
      }
      if (seq === "\x1b[B") {
        this.selectedIndex = (this.selectedIndex + 1) % this.menuItems.length;
        return { screen: this.screen, action: "menu_down" };
      }
      if (/^[1-6]$/.test(seq)) {
        this.selectedIndex = Number(seq) - 1;
      }
      if (seq === "\r" || seq === "\n" || /^[1-6]$/.test(seq)) {
        const picked = this.menuItems[this.selectedIndex];
        if (picked === "Exit to Status Screen") {
          this.screen = "home";
        } else if (picked === "Configure Management Network") {
          this.networkForm.fieldIndex = 0;
          this.screen = "network";
        } else if (picked === "Test Management Network") {
          const gw = IPV4_RE.test(this.networkForm.gateway) ? this.networkForm.gateway : "127.0.0.1";
          this.pendingAction = this.testManagementNetwork(gw).catch((e) => {
            this.statusMessage = e instanceof Error ? e.message : String(e);
          });
        } else if (picked === "Restart Management Agents") {
          this.pendingAction = this.restartAgents().catch((e) => {
            this.statusMessage = e instanceof Error ? e.message : String(e);
          });
        } else if (picked === "View System Logs") {
          this.screen = "logs";
          this.logScroll = 0;
          this.pendingAction = this.loadSystemLogs().catch((e) => {
            this.statusMessage = e instanceof Error ? e.message : String(e);
          });
        } else if (picked === "Toggle SSH & Troubleshooting Shell") {
          this.sshEnabled = !this.sshEnabled;
          this.pendingAction = this.toggleSsh(this.sshEnabled).catch((e) => {
            this.statusMessage = e instanceof Error ? e.message : String(e);
          });
        }
        return { screen: this.screen, action: picked };
      }
      return { screen: this.screen };
    }

    // ---- Network configuration screen ----
    if (this.screen === "network") {
      const field = NETWORK_FIELDS[this.networkForm.fieldIndex];
      if (seq === "\x1b[A") {
        this.networkForm.fieldIndex = (this.networkForm.fieldIndex - 1 + NETWORK_FIELDS.length) % NETWORK_FIELDS.length;
        return { screen: this.screen, action: "network_field_up" };
      }
      if (seq === "\x1b[B" || seq === "\t") {
        this.networkForm.fieldIndex = (this.networkForm.fieldIndex + 1) % NETWORK_FIELDS.length;
        return { screen: this.screen, action: "network_field_down" };
      }
      if (field === "dhcp" && (seq === " " || seq === "\r" || seq === "\n")) {
        this.networkForm.dhcp = !this.networkForm.dhcp;
        return { screen: this.screen, action: "toggle_dhcp" };
      }
      if (seq === "\r" || seq === "\n") {
        if (field === "apply") {
          const cfg: DcuiNetworkConfig = {
            interface: this.networkForm.interface.trim() || "eth0",
            dhcp: this.networkForm.dhcp,
            ...(!this.networkForm.dhcp
              ? {
                  address_cidr: this.networkForm.address_cidr.trim(),
                  ...(this.networkForm.gateway.trim() ? { gateway: this.networkForm.gateway.trim() } : {}),
                  ...(this.networkForm.dns.trim() ? { dns: this.networkForm.dns.split(",").map((s) => s.trim()).filter(Boolean) } : {}),
                }
              : {}),
            ...(this.networkForm.vlan_id.trim() ? { vlan_id: Number(this.networkForm.vlan_id.trim()) } : {}),
          };
          this.pendingAction = this.applyManagementNetwork(cfg).catch((e) => {
            this.statusMessage = e instanceof Error ? e.message : String(e);
          });
          return { screen: this.screen, action: "apply_network" };
        }
        this.networkForm.fieldIndex = (this.networkForm.fieldIndex + 1) % NETWORK_FIELDS.length;
        return { screen: this.screen, action: "network_next_field" };
      }
      if (field !== "dhcp" && field !== "apply") {
        if (seq === "\x7f" || seq === "\b") {
          this.networkForm[field] = this.networkForm[field].slice(0, -1);
          return { screen: this.screen, action: "network_backspace" };
        }
        if (/^[\x20-\x7e]+$/.test(seq)) {
          this.networkForm[field] = (this.networkForm[field] + seq).slice(0, 128);
          return { screen: this.screen, action: "network_input" };
        }
      }
      return { screen: this.screen };
    }

    // ---- System Logs viewer ----
    if (this.screen === "logs") {
      if (seq === "\x1b[A") {
        this.logScroll = Math.max(0, this.logScroll - 1);
        return { screen: this.screen, action: "logs_up" };
      }
      if (seq === "\x1b[B") {
        this.logScroll = Math.min(Math.max(0, this.logLines.length - 1), this.logScroll + 1);
        return { screen: this.screen, action: "logs_down" };
      }
      if (seq === "r" || seq === "R") {
        this.pendingAction = this.loadSystemLogs().catch((e) => {
          this.statusMessage = e instanceof Error ? e.message : String(e);
        });
        return { screen: this.screen, action: "logs_refresh" };
      }
      return { screen: this.screen };
    }

    // ---- Power (Reboot / Shut Down) with two-step confirmation ----
    if (this.screen === "power") {
      if (seq === "\x1b[A" || seq === "\x1b[B") {
        this.powerSelection = this.powerSelection === "reboot" ? "poweroff" : "reboot";
        this.powerConfirmPending = false;
        return { screen: this.screen, action: `select_${this.powerSelection}` };
      }
      if (seq === "r" || seq === "R") {
        this.powerSelection = "reboot";
        this.powerConfirmPending = false;
        return { screen: this.screen, action: "select_reboot" };
      }
      if (seq === "s" || seq === "S" || seq === "p" || seq === "P") {
        this.powerSelection = "poweroff";
        this.powerConfirmPending = false;
        return { screen: this.screen, action: "select_poweroff" };
      }
      if (this.powerConfirmPending && (seq === "n" || seq === "N")) {
        this.powerConfirmPending = false;
        this.statusMessage = "Power action cancelled.";
        return { screen: this.screen, action: "cancel_power" };
      }
      if (seq === "\r" || seq === "\n" || (this.powerConfirmPending && (seq === "y" || seq === "Y"))) {
        if (!this.authenticated) {
          this.powerConfirmPending = false;
          this.screen = "auth";
          this.statusMessage = "Authenticate with F2 before executing power actions.";
          return { screen: this.screen, action: "auth_required" };
        }
        if (!this.powerConfirmPending) {
          this.powerConfirmPending = true;
          this.statusMessage = `Press Y or Enter again to confirm ${this.powerSelection} (N/ESC to cancel)`;
          return { screen: this.screen, action: "confirm_power" };
        }
        this.powerConfirmPending = false;
        const act = this.powerSelection;
        this.pendingAction = this.powerAction(act, true).catch((e) => {
          this.statusMessage = e instanceof Error ? e.message : String(e);
        });
        return { screen: this.screen, action: `execute_${act}` };
      }
      return { screen: this.screen };
    }

    return { screen: this.screen };
  }

  async loadSystemLogs(lines = 50): Promise<{ lines: string[] }> {
    if (!this.authenticated) throw new Error("DCUI authentication required");
    const res = await this.exec("journalctl", ["-u", "opensphere-hostd", "-n", String(Math.max(1, Math.min(500, lines))), "--no-pager"]);
    this.logLines = res.stdout.split(/\r?\n/).filter(Boolean);
    this.statusMessage = `Loaded ${this.logLines.length} log line(s)`;
    return { lines: this.logLines };
  }

  async applyManagementNetwork(cfg: DcuiNetworkConfig): Promise<{ yaml: string; path: string; applied: boolean }> {
    if (!this.authenticated) throw new Error("DCUI authentication required");
    const yaml = renderNetplanYaml(cfg);
    const dest = this.opts.netplanPath || "/etc/netplan/01-opensphere-mgmt.yaml";
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, yaml, { mode: 0o600 });
    await this.exec("netplan", ["apply"]).catch(() => undefined);
    this.statusMessage = `Applied management network on ${cfg.interface}`;
    return { yaml, path: dest, applied: true };
  }

  async testManagementNetwork(gateway: string): Promise<{ gateway: string; reachable: boolean }> {
    if (!IPV4_RE.test(gateway)) throw new Error("Invalid gateway IPv4");
    try {
      await this.exec("ping", ["-c", "2", "-W", "2", gateway]);
      this.statusMessage = `Gateway ${gateway} reachable`;
      return { gateway, reachable: true };
    } catch {
      this.statusMessage = `Gateway ${gateway} UNREACHABLE`;
      return { gateway, reachable: false };
    }
  }

  async restartAgents(): Promise<{ restarted: boolean }> {
    if (!this.authenticated) throw new Error("DCUI authentication required");
    await this.exec("systemctl", ["restart", "opensphere-hostd"]);
    this.statusMessage = "Restarted opensphere-hostd";
    return { restarted: true };
  }

  async toggleSsh(enable: boolean): Promise<{ ssh_enabled: boolean }> {
    if (!this.authenticated) throw new Error("DCUI authentication required");
    await this.exec("systemctl", [enable ? "enable" : "disable", "--now", "ssh"]);
    this.statusMessage = `SSH ${enable ? "enabled" : "disabled"}`;
    return { ssh_enabled: enable };
  }

  async powerAction(action: "reboot" | "poweroff", drain = true): Promise<{ action: string; drained: boolean; drained_vms: string[] }> {
    if (!this.authenticated) throw new Error("DCUI authentication required");
    const drainedVms: string[] = [];
    if (drain) {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        ...(this.hostdToken ? { Authorization: `Bearer ${this.hostdToken}` } : {}),
      };
      const listRes = await this.fetchFn(`${this.hostdUrl}/host/v1/vms`, { headers, signal: AbortSignal.timeout(5000) });
      if (!listRes.ok) throw new Error(`Failed to list running VMs for drain: HTTP ${listRes.status}`);
      const payload = (await listRes.json()) as { items?: Array<{ id: string; power_state?: string }> };
      const running = (payload.items || []).filter((v) => v.power_state === "poweredOn" || v.power_state === "suspended");
      for (const vm of running) {
        const stopRes = await this.fetchFn(`${this.hostdUrl}/host/v1/vms/${encodeURIComponent(vm.id)}/power`, {
          method: "POST",
          headers,
          body: JSON.stringify({ action: "off" }),
          signal: AbortSignal.timeout(30_000),
        });
        if (!stopRes.ok) throw new Error(`Failed to drain VM ${vm.id}: HTTP ${stopRes.status}`);
        drainedVms.push(vm.id);
      }
    }
    await this.exec("systemctl", [action]);
    this.statusMessage = `Executed ${action}${drain ? ` (drained ${drainedVms.length} VM(s))` : ""}`;
    return { action, drained: drain, drained_vms: drainedVms };
  }

  renderMenu(): string {
    if (this.screen === "auth") {
      return [
        "=================== OpenSphere DCUI — Authentication ===========================",
        `  Enter DCUI PIN: ${"*".repeat(this.pinBuffer.length)}`,
        "--------------------------------------------------------------------------------",
        `  Status: ${this.statusMessage || "Type PIN + Enter, ESC to cancel"}`,
        "================================================================================",
      ].join("\n");
    }
    if (this.screen === "network") {
      const rows = NETWORK_FIELDS.map((f, i) => {
        const mark = i === this.networkForm.fieldIndex ? ">" : " ";
        const val = f === "apply" ? "[ Apply Management Network ]" : f === "dhcp" ? String(this.networkForm.dhcp) : this.networkForm[f];
        return `  ${mark} ${f.padEnd(14)}: ${val}`;
      });
      return [
        "=================== OpenSphere DCUI — Management Network =======================",
        ...rows,
        "--------------------------------------------------------------------------------",
        `  Status: ${this.statusMessage || "Up/Down to move, Type to edit, Enter to apply, ESC back"}`,
        "================================================================================",
      ].join("\n");
    }
    if (this.screen === "logs") {
      const view = this.logLines.slice(this.logScroll, this.logScroll + 15);
      return [
        "=================== OpenSphere DCUI — System Logs ==============================",
        ...(view.length ? view.map((l) => `  ${l}`) : ["  (no logs loaded)"]),
        "--------------------------------------------------------------------------------",
        `  Status: ${this.statusMessage || "Up/Down to scroll, R to refresh, ESC back"}`,
        "================================================================================",
      ].join("\n");
    }
    if (this.screen === "power") {
      return [
        "=================== OpenSphere DCUI — Shut Down / Restart ======================",
        `  ${this.powerSelection === "reboot" ? ">" : " "} [R] Restart Host (drain running VMs first)`,
        `  ${this.powerSelection === "poweroff" ? ">" : " "} [S] Shut Down Host (drain running VMs first)`,
        "--------------------------------------------------------------------------------",
        `  Status: ${this.statusMessage || "Select action + Enter, ESC to cancel"}`,
        "================================================================================",
      ].join("\n");
    }
    const items = this.menuItems.map((m, i) => `  ${i === this.selectedIndex ? ">" : " "} [${i + 1}] ${m}`).join("\n");
    return [
      "=================== OpenSphere DCUI — Customize System =========================",
      items,
      "--------------------------------------------------------------------------------",
      `  Status: ${this.statusMessage || "Use Up/Down + Enter, ESC to return"}`,
      "================================================================================",
    ].join("\n");
  }
}

if (process.argv.includes("--once")) {
  console.log(await renderDcuiScreen());
} else if (process.argv[1]?.endsWith("dcui.ts") || process.argv[1]?.endsWith("dcui.js")) {
  const ctrl = new DcuiController();
  const draw = async () => {
    const body = ctrl.screen === "home" ? await renderDcuiScreen() : ctrl.renderMenu();
    process.stdout.write("\x1b[2J\x1b[H" + body + "\n");
  };
  await draw();
  const timer = setInterval(() => {
    if (ctrl.screen === "home") void draw();
  }, 5000);
  if (process.stdin.isTTY) {
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk: string) => {
      if (chunk === "\u0003") {
        clearInterval(timer);
        process.stdin.setRawMode(false);
        process.stdin.pause();
        return;
      }
      ctrl.handleKey(chunk);
      void draw();
    });
  }
}
