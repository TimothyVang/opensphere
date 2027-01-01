import assert from "node:assert/strict";
import test from "node:test";
import { HyperVAdapter, SnapshotIdentityError, type HypervisorHost, type HypervisorVmSpec } from "../apps/server/src/drivers/index.js";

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
  const [listed] = await adapter({ stdout: JSON.stringify([row]) }).driver.listHostVms(host);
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
