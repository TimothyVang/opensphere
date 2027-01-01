// hostd guest agent: the org.qemu.guest_agent.0 virtio-serial channel in the QEMU device model, and guest-exec /
// guest-exec-status over the QGA socket. QEMU's guest agent is an in-process fake (named pipe on Windows, UNIX
// socket elsewhere); no real QEMU or guest runs.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import net from "node:net";
import { OpenSphereHostdAdapter, type HypervisorHost, type HypervisorVmSpec } from "../apps/server/src/drivers/index.js";
import { fakeSocketPath, startFakeQmp, type FakeQmpCommand, type FakeQmpServer } from "./fakes/fake-qmp.js";
import { guestAgentDeps, guestAgentQemuArgs, qgaCall, qgaSocketPath } from "../apps/hostd/src/guest-agent.js";

const b64 = (s: string | Buffer) => Buffer.from(s).toString("base64");

function vmRecord(id: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id,
    name: id,
    guest_os: "linux",
    vcpus: 1,
    memory_mb: 512,
    disk_gb: 10,
    disk_path: "/var/lib/opensphere-hostd/disks/x.qcow2",
    mac_address: "52:54:00:00:00:01",
    vnc_display: 1,
    vnc_port: 5901,
    vnc_backend: "127.0.0.1:5901",
    qmp_socket: path.join("/var/lib/opensphere-hostd/run", `${id}.qmp`),
    power_state: "poweredOn",
    pid: null,
    accel: "tcg",
    arch: "x86_64",
    created_at: new Date().toISOString(),
    ...over,
  };
}

test("guest agent channel: virtio-serial org.qemu.guest_agent.0 next to the QMP socket", () => {
  const vm = { id: "vm-a", qmp_socket: path.join("/srv/run", "vm-a.qmp") };
  const sock = qgaSocketPath(vm);
  assert.equal(sock, path.join("/srv/run", "vm-a.qga"));
  const args = guestAgentQemuArgs(vm);
  assert.deepEqual(args, [
    "-chardev",
    `socket,path=${sock},server=on,wait=off,id=qga0`,
    "-device",
    "virtio-serial-pci,id=qga-serial0",
    "-device",
    "virtserialport,bus=qga-serial0.0,chardev=qga0,name=org.qemu.guest_agent.0",
  ]);
  // QEMU option values are comma-separated: a comma in the path would inject options
  assert.throws(() => guestAgentQemuArgs({ id: "vm-a", qmp_socket: "/srv/run,evil=on/vm-a.qmp" }), /comma/);
});

test("qgaCall drops a guest agent that floods the channel instead of buffering without bound", async (t) => {
  const sockPath = fakeSocketPath("qga-flood");
  const chunk = "A".repeat(64 * 1024);
  const server = net.createServer((sock) => {
    sock.on("error", () => undefined);
    // a hostile guest: never sends a newline, just keeps writing
    const pump = () => {
      while (!sock.destroyed && sock.write(chunk)) {
        /* fill the socket buffer */
      }
      if (!sock.destroyed) sock.once("drain", pump);
    };
    pump();
  });
  await new Promise<void>((resolve) => server.listen(sockPath, resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const started = Date.now();
  await assert.rejects(qgaCall(sockPath, "guest-info", undefined, 10_000, 1024 * 1024), /more than 1048576 bytes/);
  assert.ok(Date.now() - started < 10_000, "rejected on the byte cap, not on the timeout");
});

test("hostd buildQemuArgs carries the guest agent channel on power-on and on incoming migration", async (t) => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-qga-args-"));
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "qga-args", stateDir, datastores: {} });
  t.after(async () => {
    await hostd.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  });
  const vm = vmRecord("vm-args", { qmp_socket: path.join(stateDir, "run", "vm-args.qmp") }) as never;
  for (const mode of [{}, { incoming: true }]) {
    const args = hostd.qemuArgsFor(vm, mode);
    const i = args.indexOf(`socket,path=${path.join(stateDir, "run", "vm-args.qga")},server=on,wait=off,id=qga0`);
    assert.ok(i > 0 && args[i - 1] === "-chardev", `QGA chardev in ${JSON.stringify(mode)}`);
    assert.ok(args.includes("virtserialport,bus=qga-serial0.0,chardev=qga0,name=org.qemu.guest_agent.0"));
  }
  assert.ok(hostd.qemuArgsFor(vm, { incoming: true }).includes("-incoming"));
  // PCI slots follow command-line order: the new virtio-serial-pci must come after the disk, NICs, USB and display
  // devices that existing VMs (and older migration sources) already have, or their slots shift.
  for (const mode of [{}, { incoming: true }]) {
    const args = hostd.qemuArgsFor(vm, mode);
    const serial = args.indexOf("virtio-serial-pci,id=qga-serial0");
    for (const dev of ["virtio-blk-pci,drive=disk0,id=vdisk0", "qemu-xhci", "usb-tablet"]) {
      const at = args.indexOf(dev);
      assert.ok(at > 0 && at < serial, `${dev} precedes the guest agent controller in ${JSON.stringify(mode)}`);
    }
    const nic = args.findIndex((a) => a.startsWith("virtio-net-pci,"));
    assert.ok(nic > 0 && nic < serial, `NIC precedes the guest agent controller in ${JSON.stringify(mode)}`);
    const display = args.includes("-vga") ? args.indexOf("-vga") : args.indexOf("virtio-gpu-pci");
    assert.ok(display > 0 && display < serial, "display device precedes the guest agent controller");
  }
});

test("hostd guest-exec / guest-exec-status over QGA: argv, stdin, base64 decode, output cap, timeout, errors", async (t) => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-qga-"));
  const statusCalls = new Map<number, number>();
  const execs = new Map<number, Record<string, unknown>>();
  let nextPid = 4000;
  const big = Buffer.alloc(200_000, 0x41);
  const qga: FakeQmpServer = await startFakeQmp(
    (c: FakeQmpCommand) => {
      const a = c.arguments ?? {};
      if (c.execute === "guest-exec") {
        if (a.path === "/no/such/bin") return { error: { class: "GenericError", desc: "Guest agent command failed, error was 'Failed to execute child process \"/no/such/bin\" (No such file or directory)'" } };
        const pid = ++nextPid;
        statusCalls.set(pid, 0);
        execs.set(pid, a);
        return { return: { pid } };
      }
      if (c.execute === "guest-exec-status") {
        const pid = Number(a.pid);
        const n = (statusCalls.get(pid) ?? 0) + 1;
        statusCalls.set(pid, n);
        const exec = execs.get(pid) ?? {};
        const argv = [String(exec.path), ...((exec.arg as string[]) ?? [])];
        if (argv[0] === "/bin/sleep") return { return: { exited: false } };
        if (n < 2) return { return: { exited: false } };
        if (argv[0] === "/bin/yes") return { return: { exited: true, exitcode: 0, "out-data": b64(big), "out-truncated": false } };
        if (argv[0] === "/bin/cat") {
          const input = Buffer.from(String(exec["input-data"] ?? ""), "base64").toString("utf8");
          return { return: { exited: true, exitcode: 0, "out-data": b64(input) } };
        }
        return { return: { exited: true, exitcode: 3, "out-data": b64(`hello ${argv.slice(1).join(" ")}\n`), "err-data": b64("warn: ünïcode\n") } };
      }
      return undefined;
    },
    { greeting: false, label: "qga-exec" },
  );
  // Stand-in QEMU process: hostd keeps a VM powered on only while its pid is alive.
  const idle = spawn(process.execPath, [path.join(import.meta.dirname, "fakes", "idle-child.mjs")], { stdio: "ignore" });
  const qemuPid = idle.pid!;
  fs.writeFileSync(
    path.join(stateDir, "vms.json"),
    JSON.stringify([vmRecord("vm-g", { pid: qemuPid }), vmRecord("vm-off", { power_state: "poweredOff" }), vmRecord("vm-noagent", { pid: qemuPid })]),
  );
  const prev = { ...guestAgentDeps };
  guestAgentDeps.socketFor = (vm) => (vm.id === "vm-noagent" ? null : qga.path);
  guestAgentDeps.isRunning = (vm) => vm.power_state === "poweredOn";
  guestAgentDeps.pollMs = 5;
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "qga-a", stateDir, datastores: {} });
  const port = await hostd.listen();
  const base = `http://127.0.0.1:${port}/host/v1/vms`;
  const auth = { Authorization: "Bearer t0k", "Content-Type": "application/json" };
  const post = async (route: string, body: unknown) => {
    const r = await fetch(`${base}${route}`, { method: "POST", headers: auth, body: JSON.stringify(body) });
    return { status: r.status, json: (await r.json()) as Record<string, any> };
  };
  const get = async (route: string) => {
    const r = await fetch(`${base}${route}`, { headers: auth });
    return { status: r.status, json: (await r.json()) as Record<string, any> };
  };
  const waitDone = async (route: string) => {
    for (let i = 0; i < 400; i++) {
      const s = await get(route);
      if (s.json.status !== "running") return s;
      await new Promise((r) => setTimeout(r, 5));
    }
    throw new Error("exec never finished");
  };
  t.after(async () => {
    Object.assign(guestAgentDeps, prev);
    await hostd.close();
    idle.kill();
    await qga.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  });

  // argv goes over as path + arg (no shell), capture-output on
  const started = await post("/vm-g/guest/exec", { argv: ["/bin/echo", "a b", "$(rm -rf /)"] });
  assert.equal(started.status, 202, JSON.stringify(started.json));
  const pid = Number(started.json.pid);
  const execCmd = qga.commands.find((c) => c.execute === "guest-exec")!;
  assert.deepEqual(execCmd.arguments, { path: "/bin/echo", arg: ["a b", "$(rm -rf /)"], "capture-output": true });
  let st = await get(`/vm-g/guest/exec/${pid}`);
  assert.equal(st.json.status, "running");
  assert.equal(st.json.exited, false);
  st = await waitDone(`/vm-g/guest/exec/${pid}`);
  assert.equal(st.status, 200);
  assert.equal(st.json.status, "exited");
  assert.equal(st.json.exit_code, 3);
  assert.equal(st.json.stdout, "hello a b $(rm -rf /)\n");
  assert.equal(st.json.stderr, "warn: ünïcode\n");
  assert.equal(st.json.truncated, false);
  // the final status is kept: QGA forgets a process once it reported it exited
  const again = await get(`/vm-g/guest/exec/${pid}`);
  assert.equal(again.json.stdout, "hello a b $(rm -rf /)\n");

  // wait=true answers with the finished status in one call
  const waited = await post("/vm-g/guest/exec", { argv: ["/bin/true"], wait: true, timeout_sec: 5 });
  assert.equal(waited.status, 200, JSON.stringify(waited.json));
  assert.equal(waited.json.status, "exited");
  assert.equal(waited.json.exit_code, 3);

  // stdin is passed base64 as input-data
  const cat = await post("/vm-g/guest/exec", { argv: ["/bin/cat"], stdin_b64: b64("line1\nline2\n"), wait: true });
  assert.equal(cat.json.stdout, "line1\nline2\n");
  assert.equal(qga.commands.filter((c) => c.execute === "guest-exec").pop()!.arguments!["input-data"], b64("line1\nline2\n"));

  // output above max_output_bytes is cut and flagged
  const yes = await post("/vm-g/guest/exec", { argv: ["/bin/yes"], wait: true, max_output_bytes: 1024 });
  assert.equal(yes.json.status, "exited");
  assert.equal(yes.json.stdout.length, 1024);
  assert.equal(yes.json.truncated, true);

  // a process that outlives timeout_sec is reported as timeout (QGA cannot kill it)
  const sleep = await post("/vm-g/guest/exec", { argv: ["/bin/sleep", "600"], wait: true, timeout_sec: 1 });
  assert.equal(sleep.status, 200);
  assert.equal(sleep.json.status, "timeout");
  assert.equal(sleep.json.timed_out, true);
  assert.equal(sleep.json.exit_code, null);

  // errors
  assert.equal((await post("/vm-off/guest/exec", { argv: ["/bin/true"] })).status, 409);
  const noAgent = await post("/vm-noagent/guest/exec", { argv: ["/bin/true"] });
  assert.equal(noAgent.status, 409);
  assert.match(String(noAgent.json.error), /guest agent/);
  assert.equal((await post("/vm-g/guest/exec", { argv: [] })).status, 400);
  assert.equal((await post("/vm-g/guest/exec", { argv: "ls -la" })).status, 400, "a shell string is refused");
  assert.equal((await post("/vm-g/guest/exec", { argv: ["/bin/x", 5] })).status, 400);
  assert.equal((await post("/vm-g/guest/exec", { argv: ["/bin/x"], timeout_sec: 99999 })).status, 400);
  const spawnFail = await post("/vm-g/guest/exec", { argv: ["/no/such/bin"] });
  assert.equal(spawnFail.status, 422);
  assert.match(String(spawnFail.json.error), /No such file/);
  assert.equal((await get("/vm-g/guest/exec/notapid")).status, 404);
  assert.equal((await get("/vm-missing/guest/exec")).status, 404);
});

test("hostd guest shutdown/reboot: qemu-ga without a reply, refusal, ACPI fallback, and HA intent", async (t) => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-gpower-"));
  const shared = fs.mkdtempSync(path.join(os.tmpdir(), "osst-gpower-ds-"));
  const children = new Map<string, ReturnType<typeof spawn>>();
  const idle = (id: string) => {
    const child = spawn(process.execPath, [path.join(import.meta.dirname, "fakes", "idle-child.mjs")], { stdio: "ignore" });
    children.set(id, child);
    return child.pid!;
  };
  const silent: FakeQmpServer = await startFakeQmp((c) => (c.execute === "guest-shutdown" ? { silent: true } : undefined), { greeting: false });
  const refusing: FakeQmpServer = await startFakeQmp(() => ({ error: { class: "GenericError", desc: "shutdown is disabled" } }), { greeting: false });
  const qmp: FakeQmpServer = await startFakeQmp((c) => (c.execute === "system_powerdown" ? { return: {} } : undefined));
  const ids = ["vm-agent", "vm-crash", "vm-refuse", "vm-acpi"];
  fs.writeFileSync(
    path.join(stateDir, "vms.json"),
    JSON.stringify([...ids.map((id) => vmRecord(id, { pid: idle(id), qmp_socket: qmp.path })), vmRecord("vm-off", { power_state: "poweredOff" }), vmRecord("vm-paused", { power_state: "suspended", pid: idle("vm-paused") })]),
  );
  const registry = path.join(shared, ".opensphere-ha", "vms");
  fs.mkdirSync(registry, { recursive: true });
  for (const vm_id of ids) fs.writeFileSync(path.join(registry, `${vm_id}.json`), JSON.stringify({ vm_id, owner: "gp-a", epoch: 1, spec: {}, updated_at: new Date().toISOString() }));
  const registered = (id: string) => fs.existsSync(path.join(registry, `${id}.json`));

  const prev = { ...guestAgentDeps };
  guestAgentDeps.socketFor = (vm) => (vm.id === "vm-acpi" ? null : vm.id === "vm-refuse" ? refusing.path : silent.path);
  guestAgentDeps.isRunning = (vm) => vm.power_state === "poweredOn";
  const start = () => createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "gp-a", stateDir, datastores: {} });
  let hostd = start();
  let base = `http://127.0.0.1:${await hostd.listen()}/host/v1`;
  const call = async (method: string, route: string, body?: unknown) => {
    const r = await fetch(`${base}${route}`, { method, headers: { Authorization: "Bearer t0k", "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, json: (await r.json()) as Record<string, unknown> };
  };
  const exited = (id: string) => new Promise<void>((resolve) => children.get(id)!.once("exit", () => resolve()).kill());
  t.after(async () => {
    Object.assign(guestAgentDeps, prev);
    await hostd.close();
    for (const child of children.values()) child.kill();
    await Promise.all([silent.close(), refusing.close(), qmp.close()]);
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(shared, { recursive: true, force: true });
  });
  assert.equal((await call("PUT", "/ha", { cluster_id: "c1", host_id: "gp-a", datastore_dir: shared, interval_ms: 60_000, peers: [] })).status, 200);

  // qemu-ga never confirms guest-shutdown: silence after delivery is acceptance, and the VM is still on until it exits
  const asked = await call("POST", "/vms/vm-agent/power", { action: "shutdown" });
  assert.equal(asked.status, 202, JSON.stringify(asked.json));
  assert.equal(asked.json.guest_power_method, "guest-agent");
  assert.equal(asked.json.power_state, "poweredOn");
  assert.deepEqual(silent.commands, [{ execute: "guest-shutdown", arguments: { mode: "powerdown" } }]);
  assert.ok(registered("vm-agent"), "HA still protects the VM while the guest is running");
  await exited("vm-agent");
  assert.equal((await call("GET", "/vms/vm-agent")).json.power_state, "poweredOff");
  assert.ok(!registered("vm-agent"), "a requested shutdown must not be restarted by HA");

  // an exit nobody asked for stays registered, so HA still recovers it; the same after a reboot request
  assert.equal((await call("POST", "/vms/vm-crash/power", { action: "reboot" })).status, 202);
  assert.deepEqual(silent.commands.at(-1)?.arguments, { mode: "reboot" });
  await exited("vm-crash");
  assert.equal((await call("GET", "/vms/vm-crash")).json.power_state, "poweredOff");
  assert.ok(registered("vm-crash"));

  // a refusal is reported, not overridden through ACPI, and leaves no shutdown intent behind
  const refused = await call("POST", "/vms/vm-refuse/power", { action: "shutdown" });
  assert.equal(refused.status, 422);
  assert.match(String(refused.json.error), /shutdown is disabled/);
  assert.deepEqual(qmp.commands, []);
  await exited("vm-refuse");
  await call("GET", "/vms/vm-refuse");
  assert.ok(registered("vm-refuse"));

  // no agent: a shutdown presses the ACPI power button, a reboot has no such fallback; driven through the control plane's driver
  const adapter = new OpenSphereHostdAdapter((url, init) => fetch(url, { ...init, headers: { ...init?.headers, Authorization: "Bearer t0k" } }));
  const host = { id: "gp-a", address: base.replace(/\/host\/v1$/, "") } as HypervisorHost;
  const acpi = await adapter.guestPower(host, { id: "vm-acpi" } as HypervisorVmSpec, "shutdown");
  assert.equal(acpi.live_executed, true);
  assert.match(String(acpi.detail), /ACPI power button/);
  await assert.rejects(adapter.guestPower(host, { id: "vm-refuse" } as HypervisorVmSpec, "shutdown"));
  assert.deepEqual((qmp.commands as Array<{ execute: string }>).map((c) => c.execute), ["system_powerdown"]);
  const noReboot = await call("POST", "/vms/vm-acpi/power", { action: "reboot" });
  assert.equal(noReboot.status, 409);
  assert.match(String(noReboot.json.error), /qemu-ga/);

  assert.equal((await call("POST", "/vms/vm-off/power", { action: "shutdown" })).status, 409);
  assert.equal((await call("POST", "/vms/vm-paused/power", { action: "shutdown" })).status, 409);

  // the guest finishes while hostd is down: the restart completes the shutdown, and a crash in that time stays protected.
  // close() powers VMs off, so put back what a killed hostd would have left behind.
  const records = fs.readFileSync(path.join(stateDir, "vms.json"));
  await hostd.close();
  fs.writeFileSync(path.join(stateDir, "vms.json"), records);
  for (const vm_id of ["vm-acpi", "vm-paused"]) fs.writeFileSync(path.join(registry, `${vm_id}.json`), JSON.stringify({ vm_id, owner: "gp-a", epoch: 1, spec: {}, updated_at: new Date().toISOString() }));
  hostd = start();
  assert.ok(!registered("vm-acpi"), "a shutdown that finished during the restart must not be undone by HA");
  assert.ok(registered("vm-paused"));
  base = `http://127.0.0.1:${await hostd.listen()}/host/v1`;
  assert.equal((await call("GET", "/vms/vm-acpi")).json.power_state, "poweredOff");
});
