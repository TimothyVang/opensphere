import assert from "node:assert/strict";
import test from "node:test";
import { HyperVAdapter, HypervisorDriverRegistry, SnapshotIdentityError, type HypervisorHost, type HypervisorVmSpec } from "../apps/server/src/drivers/index.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";

const ID = "aca95ec4-964e-4ab3-9965-98eb5e8e8fd9";
const SNAP = "0f8fad5b-d9cb-469f-a165-70867728950e";
const host: HypervisorHost = { id: "h", name: "hv", address: "localhost", driver: "hyperv" };
const vm: HypervisorVmSpec = {
  id: "vm-1", external_id: ID, name: "web 01", guest_os: "ubuntu-24.04", vcpus: 2, memory_mb: 1024, disk_gb: 8,
  mac_address: "00:50:56:00:00:01", network_name: "Lab's LAN", datastore_path: "", power_state: "poweredOff",
};

function adapter(reply: { code?: number; stdout?: string; stderr?: string } = {}) {
  const scripts: string[] = [];
  const driver = new HyperVAdapter(async (_cmd, args) => {
    scripts.push(args.at(-1)!);
    return { code: reply.code ?? 0, stdout: reply.stdout ?? "", stderr: reply.stderr ?? "" };
  });
  return { driver, scripts };
}

test("acts on the Hyper-V Id, so names with spaces or duplicates are safe", async () => {
  const { driver, scripts } = adapter();
  await driver.powerVm(host, vm, "on");
  assert.match(scripts[0]!, new RegExp(`Get-VM @h -Id '${ID}'`));
  assert.doesNotMatch(scripts[0]!, /web 01/);
});

test("without an Id, a name must be safe and unique", async () => {
  const { driver, scripts } = adapter();
  await driver.powerVm(host, { ...vm, external_id: undefined, name: "web-01" }, "on");
  assert.match(scripts[0]!, /-Name 'web-01'.*Count -ne 1/);
  await assert.rejects(driver.powerVm(host, { ...vm, external_id: "x'; calc; '", name: "web'; calc; '" }, "on"));
  assert.equal(scripts.length, 1);
});

test("quotes, including typographic ones, cannot end a PowerShell string", async () => {
  const { driver, scripts } = adapter({ stdout: JSON.stringify({ external_id: `hyperv:${SNAP}` }) });
  await driver.createSnapshot(host, vm, "a\u2019; Stop-Computer; '");
  assert.ok(scripts[0]!.includes("'a\u2019\u2019; Stop-Computer; '''"));
  await assert.rejects(driver.createSnapshot(host, vm, "two\nlines"));
});

test("create returns the new VM's Id and surfaces what was left undone", async () => {
  const { driver, scripts } = adapter({ stdout: JSON.stringify({ external_id: ID, note: "The network adapter is not connected." }) });
  const result = await driver.createVm(host, { ...vm, name: "web-01" });
  assert.equal(result.data?.external_id, ID);
  assert.match(result.detail, /not connected/);
  assert.match(scripts[0]!, /'Lab''s LAN'/);
});

test("a failed command is a failed result with Hyper-V's own message", async () => {
  const { driver } = adapter({ code: 1, stderr: "Not enough memory\n" });
  const result = await driver.powerVm(host, vm, "on");
  assert.equal(result.ok, false);
  assert.match(result.detail, /Not enough memory/);
});

test("inventory reports configured memory for stopped VMs and fails rather than returning nothing", async () => {
  const row = { Id: ID, Name: "web 01", State: 3, ProcessorCount: 2, MemoryStartup: 1073741824 };
  const running = {
    ...row, State: 2, DiskBytes: 64_424_509_440, Mac: "00155D000001", Ips: ["fe80::1", "192.0.2.10"], Heartbeat: "OkApplicationsHealthy",
  };
  const [listed, on] = await adapter({ stdout: JSON.stringify([{ ...row, Mac: "000000000000", Ips: [null] }, running]) }).driver.listHostVms(host);
  assert.equal(listed?.mac_address, undefined, "an unassigned MAC is not an address");
  assert.equal(listed?.ip_address, null);
  assert.equal(listed?.tools_status, "toolsNotRunning");
  assert.equal(on?.disk_gb, 60);
  assert.equal(on?.mac_address, "00:15:5d:00:00:01");
  assert.equal(on?.ip_address, "192.0.2.10");
  assert.equal(on?.tools_status, "toolsOk");
  assert.equal(listed?.external_id, ID);
  assert.equal(listed?.memory_mb, 1024);
  assert.equal(listed?.power_state, "poweredOff");
  await assert.rejects(adapter({ code: 1, stderr: "denied" }).driver.listHostVms(host), /denied/);
});

test("a guest shutdown never cuts the power", async () => {
  const { driver, scripts } = adapter();
  await driver.guestPower(host, vm, "shutdown");
  assert.match(scripts[0]!, /InitiateShutdown/);
  assert.doesNotMatch(scripts[0]!, /Stop-VM/);
});

test("revert is bound to the recorded checkpoint", async () => {
  const { driver, scripts } = adapter();
  await driver.revertSnapshot(host, vm, "before", `hyperv:${SNAP}`);
  assert.ok(scripts[0]!.includes(`$s.Id -ne '${SNAP}'`));
  // Hyper-V resumes a VM that was running; only an uptime younger than the restore proves the revert landed.
  assert.match(scripts[0]!, /\$t0=Get-Date[\s\S]*Restore-VMSnapshot[\s\S]*\$now\.Uptime -le \(\(Get-Date\)-\$t0\)[\s\S]*'Saved'\) \{ Start-VM/);
  await driver.revertSnapshot(host, vm, "before", `hyperv:${SNAP}:suspended`);
  assert.doesNotMatch(scripts[1]!, /Start-VM/);
  assert.match(scripts[1]!, /'Running'\) \{ Save-VM/);
  await assert.rejects(driver.revertSnapshot(host, vm, "before", "libvirt:1"), SnapshotIdentityError);
  const replaced = adapter({ code: 1, stderr: SnapshotIdentityError.detail });
  await assert.rejects(replaced.driver.revertSnapshot(host, vm, "before", `hyperv:${SNAP}`), SnapshotIdentityError);
});

test("host size comes from the host itself, and unreadable facts are left out", async () => {
  const full = adapter({
    stdout: JSON.stringify({
      Logical: 32, Memory: 68_447_055_872, Cpu: "Intel(R) Core(TM) i9-14900K ", Mhz: 3200, Cores: 24, FreeKb: 2_097_152,
      Version: "10.0.26300", Vendor: "ASUS", Model: "Z790", Usage: 12,
    }),
  });
  assert.deepEqual(await full.driver.readHardware(host), {
    cpu_model: "Intel(R) Core(TM) i9-14900K", cpu_cores: 24, cpu_mhz: 3200, cpu_usage_pct: 12,
    memory_mb: 65_276, memory_used_mb: 63_228, vendor: "ASUS", model: "Z790", hypervisor_version: "Microsoft Hyper-V (Windows 10.0.26300)",
  });
  // A remote host without WinRM answers Get-VMHost only.
  const partial = await adapter({ stdout: JSON.stringify({ Logical: 8, Memory: 17_179_869_184, Cpu: null, Cores: null, FreeKb: null }) }).driver.readHardware(host);
  assert.equal(partial?.cpu_cores, 8);
  assert.equal(partial?.memory_mb, 16_384);
  assert.equal(partial?.memory_used_mb, undefined);
  assert.equal(partial?.cpu_model, undefined);
  await assert.rejects(adapter({ code: 1, stderr: "Access denied" }).driver.readHardware(host), /Access denied/);
});

test("an inventory sync replaces the placeholder host size and keeps what the driver could not read", async () => {
  const registry = new HypervisorDriverRegistry();
  const size = JSON.stringify({ Logical: 8, Memory: 17_179_869_184 });
  registry.register(new HyperVAdapter(async (_cmd, args) => ({ code: 0, stderr: "", stdout: args.at(-1)!.includes("Get-VMHost") ? size : "[]" })));
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  try {
    const row = () => app.db.sqlite.prepare("SELECT id, cpu_cores, memory_mb, cpu_model FROM hosts WHERE name = 'hv-1'").get();
    const cluster = String(app.db.sqlite.prepare("SELECT id FROM clusters").get()?.id);
    app.fleet.registerHost({ name: "hv-1", address: "localhost", driver: "hyperv", cluster_id: cluster }, "test");
    const before = row();
    await app.fleet.syncHostInventory(String(before?.id), "test");
    assert.deepEqual({ ...row() }, { ...before, cpu_cores: 8, memory_mb: 16_384 });
  } finally {
    await app.close();
  }
});
