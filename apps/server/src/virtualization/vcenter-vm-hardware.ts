import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  addVmController,
  addVmNic,
  configureVmBootAndTools,
  deleteVmController,
  deleteVmDisk,
  deleteVmNic,
  getVmHardwareAndOptions,
  resizeVmDisk,
  updateVmNic,
  type VmBootAndToolsUpdate,
  type VmControllerCreateSpec,
  type VmNicCreateSpec,
  type VmNicUpdateSpec,
  type VmToolsMutableOptions,
} from "../drivers/vcenter/vm-hardware.js";
import type {
  VmBootOptions,
  VmControllerDetail,
  VmDiskDetail,
  VmHardwareAndOptions,
  VmNicDetail,
  VmToolsOptions,
} from "../drivers/vcenter/types.js";
import type { ParityRestHandler, ParityServerContext } from "./parity-context.js";

interface NetworkLookupRow {
  id: string;
  name: string;
  external_id: string | null;
}

interface SimulatorHardwareState {
  nextKey: number;
  nics: VmNicDetail[];
  controllers: VmControllerDetail[];
  disks: VmDiskDetail[];
  boot: VmBootOptions;
  tools: VmToolsOptions;
}

const simulatorStateByDb = new WeakMap<DatabaseSync, Map<string, SimulatorHardwareState>>();

function getSimulatorMap(db: DatabaseSync): Map<string, SimulatorHardwareState> {
  let map = simulatorStateByDb.get(db);
  if (!map) {
    map = new Map<string, SimulatorHardwareState>();
    simulatorStateByDb.set(db, map);
  }
  return map;
}

function protectedVmSet(): Set<string> {
  return new Set(
    (process.env.OPENSPHERE_PROTECTED_VMS ?? "")
      .split(",")
      .map((name) => name.trim().toLowerCase())
      .filter(Boolean),
  );
}

export function vmHardwareGuardReason(
  ctx: ParityServerContext,
  vm: Record<string, unknown>,
  destructive = false,
): string | null {
  const vmName = String(vm.name ?? "");
  if (protectedVmSet().has(vmName.toLowerCase())) {
    return `ERR_PROTECTED_VM: ${vmName} is protected (OPENSPHERE_PROTECTED_VMS); this action is refused`;
  }
  if (destructive) {
    const owner = ctx.fleet.externalOwnerOf({
      name: vmName,
      external_id: typeof vm.external_id === "string" ? vm.external_id : null,
      managed_by: typeof vm.managed_by === "string" ? vm.managed_by : null,
    });
    if (owner && !ctx.fleet.allowManagedVmChanges()) {
      return `ERR_MANAGED_VM: ${vmName} is managed by ${owner}; modify destructive hardware there`;
    }
  }
  return null;
}

function assertVmHardwareAllowed(ctx: ParityServerContext, vm: Record<string, unknown>, destructive = false): void {
  const reason = vmHardwareGuardReason(ctx, vm, destructive);
  if (reason) {
    const code = reason.startsWith("ERR_PROTECTED_VM:") ? "ERR_PROTECTED_VM" : "ERR_MANAGED_VM";
    throw Object.assign(new Error(reason), { code });
  }
}

function assertSupportedDriver(driver: string): void {
  if (driver !== "simulator" && driver !== "esxi-bridge") {
    throw new Error(`VM hardware and options editing is not supported on ${driver} hosts`);
  }
}

function resolveNetworkBinding(
  db: DatabaseSync,
  input: { network_external_id?: string; network_id?: string },
): { externalId: string; localId: string | null; name: string } {
  const rawRef = (input.network_external_id ?? input.network_id ?? "").trim();
  if (!rawRef) {
    throw new Error("network_external_id or network_id is required");
  }
  const row = db
    .prepare("SELECT id, name, external_id FROM networks WHERE id = ? OR external_id = ? LIMIT 1")
    .get(rawRef, rawRef) as NetworkLookupRow | undefined;

  if (input.network_external_id) {
    return {
      externalId: input.network_external_id.trim(),
      localId: row?.id ?? null,
      name: row?.name ?? input.network_external_id.trim(),
    };
  }
  return {
    externalId: row?.external_id && row.external_id.trim().length > 0 ? row.external_id.trim() : rawRef,
    localId: row?.id ?? null,
    name: row?.name ?? rawRef,
  };
}

function generateSimMac(): string {
  const bytes = crypto.randomBytes(3);
  return `00:50:56:${bytes[0]!.toString(16).padStart(2, "0")}:${bytes[1]!.toString(16).padStart(2, "0")}:${bytes[2]!.toString(16).padStart(2, "0")}`;
}

function ensureSimulatorState(db: DatabaseSync, vm: Record<string, unknown>): SimulatorHardwareState {
  const vmId = String(vm.id);
  const store = getSimulatorMap(db);
  const existing = store.get(vmId);

  const netRow = db
    .prepare("SELECT id, name, external_id FROM networks WHERE id = ? LIMIT 1")
    .get(String(vm.network_id ?? "")) as NetworkLookupRow | undefined;
  const dsRow = db
    .prepare("SELECT name FROM datastores WHERE id = ? LIMIT 1")
    .get(String(vm.datastore_id ?? "")) as { name?: string } | undefined;

  const firmware: "bios" | "efi" = String(vm.boot_firmware ?? "bios").toLowerCase() === "efi" ? "efi" : "bios";
  const secureBoot = Number(vm.secure_boot ?? 0) === 1;
  const diskGb = Number(vm.disk_gb ?? 20);
  const running = String(vm.power_state) === "poweredOn";

  if (existing) {
    existing.boot.firmware = firmware;
    existing.boot.secure_boot = secureBoot;
    existing.tools.tools_status = String(vm.tools_status ?? "toolsOk");
    return existing;
  }

  const dsName = dsRow?.name ?? String(vm.datastore_id ?? "datastore1");
  const vmName = String(vm.name ?? vmId);
  const state: SimulatorHardwareState = {
    nextKey: 5000,
    nics: [
      {
        nic_id: "4000",
        label: "Network adapter 1",
        type: "VMXNET3",
        mac_type: "GENERATED",
        mac_address: String(vm.mac_address ?? "00:50:56:00:00:01"),
        network_id: netRow?.external_id || String(vm.network_id ?? "net-default"),
        network_name: netRow?.name ?? String(vm.network_id ?? "Default Network"),
        start_connected: true,
        connected: running,
        upt_compatibility_enabled: false,
      },
    ],
    controllers: [
      {
        controller_id: "1000",
        category: "scsi",
        label: "SCSI controller 0",
        type: "PVSCSI",
        bus_number: 0,
        sharing: "NONE",
      },
    ],
    disks: [
      {
        disk_id: "2000",
        label: "Hard disk 1",
        capacity_bytes: Math.round(diskGb * 1024 ** 3),
        capacity_gb: diskGb,
        vmdk_file: `[${dsName}] ${vmName}/${vmName}.vmdk`,
        controller_type: "SCSI",
        bus: 0,
        unit: 0,
      },
    ],
    boot: {
      firmware,
      efi_legacy_boot: false,
      secure_boot: secureBoot,
      delay_ms: 0,
      retry: false,
      retry_delay_ms: 10_000,
      enter_setup_mode: false,
      boot_order: ["DISK", "CDROM", "ETHERNET"],
    },
    tools: {
      tools_status: String(vm.tools_status ?? "toolsOk"),
      tools_version: "12389",
      upgrade_policy: "manual",
      sync_time_with_host: true,
      before_guest_shutdown: true,
      after_power_on: true,
      after_resume: true,
      before_guest_standby: true,
    },
  };
  store.set(vmId, state);
  return state;
}

function cloneHardwareSnapshot(vmId: string, externalId: string, state: SimulatorHardwareState): VmHardwareAndOptions & { vm_id: string } {
  return {
    vm_id: vmId,
    vm_external_id: externalId,
    nics: state.nics.map((n) => ({ ...n })),
    controllers: state.controllers.map((c) => ({ ...c })),
    disks: state.disks.map((d) => ({ ...d })),
    boot: { ...state.boot, boot_order: [...state.boot.boot_order] },
    tools: { ...state.tools },
  };
}

export async function inspectVmHardwareService(
  ctx: ParityServerContext,
  vmId: string,
): Promise<VmHardwareAndOptions & { vm_id: string }> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertSupportedDriver(host.driver);

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    return cloneHardwareSnapshot(vmId, String(vm.external_id || vmId), state);
  }

  const hw = await getVmHardwareAndOptions(ctx.vcenterFor(host), host, spec);
  ctx.db
    .prepare("UPDATE vms SET boot_firmware = ?, secure_boot = ? WHERE id = ?")
    .run(hw.boot.firmware, hw.boot.secure_boot ? 1 : 0, vmId);
  return { vm_id: vmId, ...hw };
}

export async function addVmNicService(
  ctx: ParityServerContext,
  vmId: string,
  input: {
    network_external_id?: string;
    network_id?: string;
    type?: "VMXNET3" | "E1000E";
    start_connected?: boolean;
    mac_type?: "GENERATED" | "MANUAL";
    mac_address?: string;
  },
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  const net = resolveNetworkBinding(ctx.db, input);
  const nicType = input.type ?? "VMXNET3";
  const macType = input.mac_type ?? "GENERATED";

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const nicId = String(state.nextKey++);
    const mac = input.mac_address ?? generateSimMac();
    const startConnected = input.start_connected ?? true;
    const nic: VmNicDetail = {
      nic_id: nicId,
      label: `Network adapter ${state.nics.length + 1}`,
      type: nicType,
      mac_type: macType,
      mac_address: mac,
      network_id: net.externalId,
      network_name: net.name,
      start_connected: startConnected,
      connected: startConnected && String(vm.power_state) === "poweredOn",
      upt_compatibility_enabled: false,
    };
    state.nics.push(nic);
    if (net.localId && state.nics.length === 1) {
      ctx.db.prepare("UPDATE vms SET network_id = ?, mac_address = ? WHERE id = ?").run(net.localId, mac, vmId);
    }
    ctx.sso.recordAudit(actor, "vm.hardware.nic.add", vmId, "success", { nic_id: nicId, network: net.externalId }, clientIp);
    return { ok: true, vm_id: vmId, nic_id: nicId, nic };
  }

  const createSpec: VmNicCreateSpec = {
    network_external_id: net.externalId,
    type: nicType,
    start_connected: input.start_connected ?? true,
    mac_type: macType,
    ...(input.mac_address ? { mac_address: input.mac_address } : {}),
  };
  const driverRes = await addVmNic(ctx.vcenterFor(host), host, spec, createSpec);
  const nicId = typeof driverRes.data?.nic_id === "string" ? driverRes.data.nic_id : "";
  ctx.sso.recordAudit(actor, "vm.hardware.nic.add", vmId, "success", { nic_id: nicId, network: net.externalId }, clientIp);
  return { ok: true, vm_id: vmId, nic_id: nicId, driver_execution: driverRes };
}

export async function updateVmNicService(
  ctx: ParityServerContext,
  vmId: string,
  nicId: string,
  input: {
    network_external_id?: string;
    network_id?: string;
    start_connected?: boolean;
    connected?: boolean;
  },
  actor: string,
  clientIp?: string,
  opts: { bypassProtectedGuard?: boolean } = {},
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  if (!opts.bypassProtectedGuard) assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  const hasNet = input.network_external_id !== undefined || input.network_id !== undefined;
  const net = hasNet ? resolveNetworkBinding(ctx.db, input) : null;

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const target = state.nics.find((n) => n.nic_id === nicId);
    if (!target) throw new Error(`NIC ${nicId} not found on VM ${vmId}`);
    if (net) {
      target.network_id = net.externalId;
      target.network_name = net.name;
      if (net.localId && state.nics[0]?.nic_id === nicId) {
        ctx.db.prepare("UPDATE vms SET network_id = ? WHERE id = ?").run(net.localId, vmId);
      }
    }
    if (input.start_connected !== undefined) target.start_connected = input.start_connected;
    if (input.connected !== undefined) target.connected = input.connected;
    ctx.sso.recordAudit(actor, "vm.hardware.nic.update", vmId, "success", { nic_id: nicId }, clientIp);
    return { ok: true, vm_id: vmId, nic_id: nicId, nic: { ...target } };
  }

  const updateSpec: VmNicUpdateSpec = {
    ...(net ? { network_external_id: net.externalId } : {}),
    ...(input.start_connected !== undefined ? { start_connected: input.start_connected } : {}),
    ...(input.connected !== undefined ? { connected: input.connected } : {}),
  };
  const driverRes = await updateVmNic(ctx.vcenterFor(host), host, spec, nicId, updateSpec);
  if (net?.localId && (nicId === "4000" || !vm.network_id)) {
    ctx.db.prepare("UPDATE vms SET network_id = ? WHERE id = ?").run(net.localId, vmId);
  }
  ctx.sso.recordAudit(actor, "vm.hardware.nic.update", vmId, "success", { nic_id: nicId }, clientIp);
  return { ok: true, vm_id: vmId, nic_id: nicId, driver_execution: driverRes };
}

export async function deleteVmNicService(
  ctx: ParityServerContext,
  vmId: string,
  nicId: string,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const idx = state.nics.findIndex((n) => n.nic_id === nicId);
    if (idx === -1) throw new Error(`NIC ${nicId} not found on VM ${vmId}`);
    state.nics.splice(idx, 1);
    ctx.sso.recordAudit(actor, "vm.hardware.nic.delete", vmId, "success", { nic_id: nicId }, clientIp);
    return { ok: true, vm_id: vmId, removed_nic_id: nicId };
  }

  const driverRes = await deleteVmNic(ctx.vcenterFor(host), host, spec, nicId);
  ctx.sso.recordAudit(actor, "vm.hardware.nic.delete", vmId, "success", { nic_id: nicId }, clientIp);
  return { ok: true, vm_id: vmId, removed_nic_id: nicId, driver_execution: driverRes };
}

export async function addVmControllerService(
  ctx: ParityServerContext,
  vmId: string,
  specInput: VmControllerCreateSpec,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const sameCategory = state.controllers.filter((c) => c.category === specInput.category);
    const busNumber = specInput.bus ?? sameCategory.length;
    const controllerId = String(state.nextKey++);
    const ctrlType =
      specInput.type ?? (specInput.category === "scsi" ? "PVSCSI" : specInput.category === "sata" ? "AHCI" : "NVME");
    const created: VmControllerDetail = {
      controller_id: controllerId,
      category: specInput.category,
      label: `${specInput.category.toUpperCase()} controller ${busNumber}`,
      type: ctrlType,
      bus_number: busNumber,
      ...(specInput.category === "scsi" ? { sharing: specInput.sharing ?? "NONE" } : {}),
    };
    state.controllers.push(created);
    ctx.sso.recordAudit(actor, "vm.hardware.controller.add", vmId, "success", { controller_id: controllerId, category: specInput.category }, clientIp);
    return { ok: true, vm_id: vmId, controller_id: controllerId, controller: created };
  }

  const driverRes = await addVmController(ctx.vcenterFor(host), host, spec, specInput);
  const controllerId = typeof driverRes.data?.controller_id === "string" ? driverRes.data.controller_id : "";
  ctx.sso.recordAudit(actor, "vm.hardware.controller.add", vmId, "success", { controller_id: controllerId, category: specInput.category }, clientIp);
  return { ok: true, vm_id: vmId, controller_id: controllerId, category: specInput.category, driver_execution: driverRes };
}

export async function deleteVmControllerService(
  ctx: ParityServerContext,
  vmId: string,
  category: "scsi" | "sata" | "nvme",
  controllerId: string,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const idx = state.controllers.findIndex((c) => c.category === category && c.controller_id === controllerId);
    if (idx === -1) throw new Error(`Controller ${category}/${controllerId} not found on VM ${vmId}`);
    state.controllers.splice(idx, 1);
    ctx.sso.recordAudit(actor, "vm.hardware.controller.delete", vmId, "success", { category, controller_id: controllerId }, clientIp);
    return { ok: true, vm_id: vmId, category, removed_controller_id: controllerId };
  }

  const driverRes = await deleteVmController(ctx.vcenterFor(host), host, spec, category, controllerId);
  ctx.sso.recordAudit(actor, "vm.hardware.controller.delete", vmId, "success", { category, controller_id: controllerId }, clientIp);
  return { ok: true, vm_id: vmId, category, removed_controller_id: controllerId, driver_execution: driverRes };
}

export async function resizeVmDiskService(
  ctx: ParityServerContext,
  vmId: string,
  diskId: string,
  capacityGb: number,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  if (!Number.isFinite(capacityGb) || capacityGb <= 0 || capacityGb > 65536) {
    throw new Error("capacity_gb must be between 1 and 65536");
  }

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const disk = state.disks.find((d) => d.disk_id === diskId);
    if (!disk) throw new Error(`Disk ${diskId} not found on VM ${vmId}`);
    if (capacityGb < disk.capacity_gb) {
      throw new Error(
        `Cannot shrink virtual disk ${diskId} from ${disk.capacity_gb} GB to ${capacityGb} GB; vSphere only supports growing virtual disks`,
      );
    }
    disk.capacity_gb = capacityGb;
    disk.capacity_bytes = Math.round(capacityGb * 1024 ** 3);
    const totalGb = Math.round(state.disks.reduce((sum, d) => sum + d.capacity_gb, 0));
    ctx.db.prepare("UPDATE vms SET disk_gb = ? WHERE id = ?").run(totalGb, vmId);
    ctx.sso.recordAudit(actor, "vm.hardware.disk.resize", vmId, "success", { disk_id: diskId, capacity_gb: capacityGb }, clientIp);
    return { ok: true, vm_id: vmId, disk_id: diskId, capacity_gb: capacityGb, disk: { ...disk } };
  }

  const driverRes = await resizeVmDisk(ctx.vcenterFor(host), host, spec, diskId, capacityGb);
  const previousGb = typeof driverRes.data?.previous_capacity_gb === "number" ? driverRes.data.previous_capacity_gb : 0;
  const deltaGb = Math.round(capacityGb - previousGb);
  if (deltaGb > 0) {
    ctx.db.prepare("UPDATE vms SET disk_gb = disk_gb + ? WHERE id = ?").run(deltaGb, vmId);
  }
  ctx.sso.recordAudit(actor, "vm.hardware.disk.resize", vmId, "success", { disk_id: diskId, capacity_gb: capacityGb }, clientIp);
  return { ok: true, vm_id: vmId, disk_id: diskId, capacity_gb: capacityGb, driver_execution: driverRes };
}

export async function deleteVmDiskService(
  ctx: ParityServerContext,
  vmId: string,
  diskId: string,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, true);
  assertSupportedDriver(host.driver);

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    const idx = state.disks.findIndex((d) => d.disk_id === diskId);
    if (idx === -1) throw new Error(`Disk ${diskId} not found on VM ${vmId}`);
    state.disks.splice(idx, 1);
    const totalGb = Math.round(state.disks.reduce((sum, d) => sum + d.capacity_gb, 0));
    ctx.db.prepare("UPDATE vms SET disk_gb = ? WHERE id = ?").run(totalGb, vmId);
    ctx.sso.recordAudit(actor, "vm.hardware.disk.delete", vmId, "success", { disk_id: diskId }, clientIp);
    return { ok: true, vm_id: vmId, removed_disk_id: diskId };
  }

  const driverRes = await deleteVmDisk(ctx.vcenterFor(host), host, spec, diskId);
  ctx.sso.recordAudit(actor, "vm.hardware.disk.delete", vmId, "success", { disk_id: diskId }, clientIp);
  return { ok: true, vm_id: vmId, removed_disk_id: diskId, driver_execution: driverRes };
}

export async function configureVmOptionsService(
  ctx: ParityServerContext,
  vmId: string,
  update: VmBootAndToolsUpdate,
  actor: string,
  clientIp?: string,
): Promise<Record<string, unknown>> {
  const { vm, host, spec } = ctx.getVmAndHost(vmId);
  assertVmHardwareAllowed(ctx, vm, false);
  assertSupportedDriver(host.driver);

  const effectiveFirmware = update.boot?.firmware ?? (String(vm.boot_firmware ?? "bios") === "efi" ? "efi" : "bios");
  if (update.boot?.secure_boot === true && effectiveFirmware === "bios") {
    throw new Error("EFI Secure Boot requires firmware='efi'");
  }

  if (host.driver === "simulator") {
    const state = ensureSimulatorState(ctx.db, vm);
    if (update.boot) {
      if (update.boot.firmware !== undefined) state.boot.firmware = update.boot.firmware;
      if (update.boot.efi_legacy_boot !== undefined) state.boot.efi_legacy_boot = update.boot.efi_legacy_boot;
      if (update.boot.secure_boot !== undefined) state.boot.secure_boot = update.boot.secure_boot;
      if (state.boot.firmware === "bios") state.boot.secure_boot = false;
      if (update.boot.delay_ms !== undefined) state.boot.delay_ms = update.boot.delay_ms;
      if (update.boot.retry !== undefined) state.boot.retry = update.boot.retry;
      if (update.boot.retry_delay_ms !== undefined) state.boot.retry_delay_ms = update.boot.retry_delay_ms;
      if (update.boot.enter_setup_mode !== undefined) state.boot.enter_setup_mode = update.boot.enter_setup_mode;
      if (update.boot.boot_order !== undefined) {
        state.boot.boot_order = update.boot.boot_order.map((b) => b.trim().toUpperCase());
      }
    }
    if (update.tools) {
      if (update.tools.upgrade_policy !== undefined) state.tools.upgrade_policy = update.tools.upgrade_policy;
      if (update.tools.sync_time_with_host !== undefined) state.tools.sync_time_with_host = update.tools.sync_time_with_host;
      if (update.tools.before_guest_shutdown !== undefined) state.tools.before_guest_shutdown = update.tools.before_guest_shutdown;
      if (update.tools.after_power_on !== undefined) state.tools.after_power_on = update.tools.after_power_on;
      if (update.tools.after_resume !== undefined) state.tools.after_resume = update.tools.after_resume;
      if (update.tools.before_guest_standby !== undefined) state.tools.before_guest_standby = update.tools.before_guest_standby;
    }
    ctx.db
      .prepare("UPDATE vms SET boot_firmware = ?, secure_boot = ? WHERE id = ?")
      .run(state.boot.firmware, state.boot.secure_boot ? 1 : 0, vmId);
    ctx.sso.recordAudit(actor, "vm.options.configure", vmId, "success", { boot: update.boot, tools: update.tools }, clientIp);
    return {
      ok: true,
      vm_id: vmId,
      boot: { ...state.boot, boot_order: [...state.boot.boot_order] },
      tools: { ...state.tools },
    };
  }

  const driverRes = await configureVmBootAndTools(ctx.vcenterFor(host), host, spec, update);
  const nextFirmware = update.boot?.firmware ?? effectiveFirmware;
  const nextSecureBoot =
    nextFirmware === "bios"
      ? 0
      : update.boot?.secure_boot !== undefined
        ? update.boot.secure_boot
          ? 1
          : 0
        : Number(vm.secure_boot ?? 0);
  ctx.db.prepare("UPDATE vms SET boot_firmware = ?, secure_boot = ? WHERE id = ?").run(nextFirmware, nextSecureBoot, vmId);
  ctx.sso.recordAudit(actor, "vm.options.configure", vmId, "success", { boot: update.boot, tools: update.tools }, clientIp);
  return { ok: true, vm_id: vmId, driver_execution: driverRes };
}

function sendHardwareError(
  sendProblem: (status: number, title: string, detail: string, code?: string) => void,
  err: unknown,
): void {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.startsWith("ERR_PROTECTED_VM:")) {
    sendProblem(403, "Protected VM", raw, "ERR_PROTECTED_VM");
    return;
  }
  if (raw.startsWith("ERR_MANAGED_VM:")) {
    sendProblem(403, "Externally managed VM", raw, "ERR_MANAGED_VM");
    return;
  }
  if (/^VM .* not found$|^Host .* not found$/i.test(raw)) {
    sendProblem(404, "Not found", raw, "ERR_NOT_FOUND");
    return;
  }
  const safe = /SQLite|error:[0-9a-f]{8}:|ERR_/i.test(raw) ? "Invalid request parameters." : raw;
  sendProblem(400, "VM hardware request failed", safe);
}

function parseBootInput(raw: unknown): Partial<VmBootOptions> | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const b = raw as Record<string, unknown>;
  const out: Partial<VmBootOptions> = {};
  if (b.firmware === "bios" || b.firmware === "efi") out.firmware = b.firmware;
  else if (typeof b.firmware === "string") throw new Error(`Invalid boot firmware: ${b.firmware}`);
  if (typeof b.efi_legacy_boot === "boolean") out.efi_legacy_boot = b.efi_legacy_boot;
  if (typeof b.secure_boot === "boolean") out.secure_boot = b.secure_boot;
  if (typeof b.delay_ms === "number" && Number.isFinite(b.delay_ms)) out.delay_ms = b.delay_ms;
  if (typeof b.retry === "boolean") out.retry = b.retry;
  if (typeof b.retry_delay_ms === "number" && Number.isFinite(b.retry_delay_ms)) out.retry_delay_ms = b.retry_delay_ms;
  if (typeof b.enter_setup_mode === "boolean") out.enter_setup_mode = b.enter_setup_mode;
  if (Array.isArray(b.boot_order)) out.boot_order = b.boot_order.map((item) => String(item));
  return out;
}

function parseToolsInput(raw: unknown): Partial<VmToolsMutableOptions> | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const t = raw as Record<string, unknown>;
  const out: Partial<VmToolsMutableOptions> = {};
  if (t.upgrade_policy === "manual" || t.upgrade_policy === "upgradeAtPowerCycle") {
    out.upgrade_policy = t.upgrade_policy;
  } else if (typeof t.upgrade_policy === "string") {
    throw new Error(`Invalid tools upgrade_policy: ${t.upgrade_policy}`);
  }
  if (typeof t.sync_time_with_host === "boolean") out.sync_time_with_host = t.sync_time_with_host;
  if (typeof t.before_guest_shutdown === "boolean") out.before_guest_shutdown = t.before_guest_shutdown;
  if (typeof t.after_power_on === "boolean") out.after_power_on = t.after_power_on;
  if (typeof t.after_resume === "boolean") out.after_resume = t.after_resume;
  if (typeof t.before_guest_standby === "boolean") out.before_guest_standby = t.before_guest_standby;
  return out;
}

export const vmHardwareRestHandler: ParityRestHandler = async (ctx, http) => {
  const { pathname, method } = http;

  const getHwMatch = /^\/api\/v1\/vms\/([^/]+)\/hardware$/.exec(pathname);
  if (getHwMatch && method === "GET") {
    const p = http.requireAuth("ReadOnly");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(getHwMatch[1]!);
      http.sendJson(200, await inspectVmHardwareService(ctx, vmId));
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  const postNicsMatch = /^\/api\/v1\/vms\/([^/]+)\/hardware\/nics$/.exec(pathname);
  if (postNicsMatch && method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(postNicsMatch[1]!);
      const body = await http.readJsonBody();
      const nicType =
        body.type === undefined
          ? undefined
          : body.type === "VMXNET3" || body.type === "E1000E"
            ? body.type
            : (() => {
                throw new Error(`Invalid NIC type: ${String(body.type)}`);
              })();
      const macType =
        body.mac_type === undefined
          ? undefined
          : body.mac_type === "GENERATED" || body.mac_type === "MANUAL"
            ? body.mac_type
            : (() => {
                throw new Error(`Invalid mac_type: ${String(body.mac_type)}`);
              })();
      const res = await addVmNicService(
        ctx,
        vmId,
        {
          ...(typeof body.network_external_id === "string" ? { network_external_id: body.network_external_id } : {}),
          ...(typeof body.network_id === "string" ? { network_id: body.network_id } : {}),
          ...(nicType !== undefined ? { type: nicType } : {}),
          ...(typeof body.start_connected === "boolean" ? { start_connected: body.start_connected } : {}),
          ...(macType !== undefined ? { mac_type: macType } : {}),
          ...(typeof body.mac_address === "string" ? { mac_address: body.mac_address } : {}),
        },
        p.username,
        http.clientIp,
      );
      http.replyIdem(201, res);
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  const nicItemMatch = /^\/api\/v1\/vms\/([^/]+)\/hardware\/nics\/([^/]+)$/.exec(pathname);
  if (nicItemMatch && (method === "PATCH" || method === "DELETE")) {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(nicItemMatch[1]!);
      const nicId = decodeURIComponent(nicItemMatch[2]!);
      if (method === "DELETE") {
        http.sendJson(200, await deleteVmNicService(ctx, vmId, nicId, p.username, http.clientIp));
      } else {
        const body = await http.readJsonBody();
        const res = await updateVmNicService(
          ctx,
          vmId,
          nicId,
          {
            ...(typeof body.network_external_id === "string" ? { network_external_id: body.network_external_id } : {}),
            ...(typeof body.network_id === "string" ? { network_id: body.network_id } : {}),
            ...(typeof body.start_connected === "boolean" ? { start_connected: body.start_connected } : {}),
            ...(typeof body.connected === "boolean" ? { connected: body.connected } : {}),
          },
          p.username,
          http.clientIp,
        );
        http.replyIdem(200, res);
      }
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  const postCtrlMatch = /^\/api\/v1\/vms\/([^/]+)\/hardware\/controllers$/.exec(pathname);
  if (postCtrlMatch && method === "POST") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(postCtrlMatch[1]!);
      const body = await http.readJsonBody();
      const cat = body.category;
      if (cat !== "scsi" && cat !== "sata" && cat !== "nvme") {
        throw new Error('category must be "scsi", "sata", or "nvme"');
      }
      const sharing =
        body.sharing === undefined
          ? undefined
          : body.sharing === "NONE" || body.sharing === "VIRTUAL" || body.sharing === "PHYSICAL"
            ? body.sharing
            : (() => {
                throw new Error(`Invalid SCSI sharing mode: ${String(body.sharing)}`);
              })();
      const res = await addVmControllerService(
        ctx,
        vmId,
        {
          category: cat,
          ...(typeof body.type === "string" ? { type: body.type } : {}),
          ...(typeof body.bus === "number" && Number.isInteger(body.bus) ? { bus: body.bus } : {}),
          ...(sharing !== undefined ? { sharing } : {}),
        },
        p.username,
        http.clientIp,
      );
      http.replyIdem(201, res);
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  const delCtrlMatch = /^\/api\/v1\/vms\/([^/]+)\/hardware\/controllers\/([^/]+)\/([^/]+)$/.exec(pathname);
  if (delCtrlMatch && method === "DELETE") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(delCtrlMatch[1]!);
      const category = decodeURIComponent(delCtrlMatch[2]!);
      const controllerId = decodeURIComponent(delCtrlMatch[3]!);
      if (category !== "scsi" && category !== "sata" && category !== "nvme") {
        throw new Error('category must be "scsi", "sata", or "nvme"');
      }
      http.sendJson(200, await deleteVmControllerService(ctx, vmId, category, controllerId, p.username, http.clientIp));
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  const diskItemMatch = /^\/api\/v1\/vms\/([^/]+)\/hardware\/disks\/([^/]+)$/.exec(pathname);
  if (diskItemMatch && (method === "PATCH" || method === "DELETE")) {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(diskItemMatch[1]!);
      const diskId = decodeURIComponent(diskItemMatch[2]!);
      if (method === "DELETE") {
        http.sendJson(200, await deleteVmDiskService(ctx, vmId, diskId, p.username, http.clientIp));
      } else {
        const body = await http.readJsonBody();
        const capacityGb = Number(body.capacity_gb);
        const res = await resizeVmDiskService(ctx, vmId, diskId, capacityGb, p.username, http.clientIp);
        http.replyIdem(200, res);
      }
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  const optionsMatch = /^\/api\/v1\/vms\/([^/]+)\/options$/.exec(pathname);
  if (optionsMatch && method === "PATCH") {
    const p = http.requireAuth("Operator");
    if (!p) return true;
    try {
      const vmId = decodeURIComponent(optionsMatch[1]!);
      const body = await http.readJsonBody();
      const boot = parseBootInput(body.boot);
      const tools = parseToolsInput(body.tools);
      const res = await configureVmOptionsService(
        ctx,
        vmId,
        { ...(boot ? { boot } : {}), ...(tools ? { tools } : {}) },
        p.username,
        http.clientIp,
      );
      http.replyIdem(200, res);
    } catch (err) {
      sendHardwareError(http.sendProblem, err);
    }
    return true;
  }

  return false;
};
