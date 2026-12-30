// Guest exec: structured in-guest execution without SSH. Live protocols are exercised against in-process fakes only
// (an in-process hostd with a fake QEMU guest agent socket, a fake vSphere GuestOperationsManager over an injected
// fetch); never real hypervisor hosts or guests.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import {
  buildStaticIpSteps,
  guestExecMcpModule,
  guestExecRestHandler,
  guestExecServerDeps,
  setGuestExecHostdFetch,
  vmwareCommandLine,
} from "../apps/server/src/virtualization/guest-exec.js";
import { EsxiBridgeAdapter, HypervisorDriverRegistry } from "../apps/server/src/drivers/index.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { startFakeQmp, type FakeQmpCommand, type FakeQmpServer } from "./fakes/fake-qmp.js";
import { createFakeGuestOps, type FakeGuestProgram } from "./fakes/fake-guest-ops.js";
import { guestAgentDeps } from "../apps/hostd/src/guest-agent.js";

type Json = Record<string, any>;
const b64 = (s: string) => Buffer.from(s).toString("base64");
const GUEST_PASSWORD = "Gu3st-S3cr3t!<&>'\"pw";

test("Guest exec: module is registered in the MCP catalog and REST router", () => {
  assert.ok(PARITY_MCP_MODULES.includes(guestExecMcpModule));
  assert.ok(PARITY_REST_HANDLERS.includes(guestExecRestHandler));
  const names = guestExecMcpModule.tools.map((t) => t.name);
  assert.deepEqual(names, ["opensphere_guest_exec", "opensphere_guest_exec_status", "opensphere_guest_set_static_ip"]);
  for (const n of names) assert.ok(MCP_TOOLS.some((t) => t.name === n), `${n} in MCP_TOOLS`);
  const by = new Map(guestExecMcpModule.tools.map((t) => [t.name, t]));
  assert.equal(by.get("opensphere_guest_exec")!.mutating, true);
  // arbitrary commands as root inside the guest can destroy data: destructive (A2A asks for confirmation)
  assert.equal(by.get("opensphere_guest_exec")!.destructive, true);
  assert.equal(by.get("opensphere_guest_exec_status")!.mutating, false);
  assert.equal(by.get("opensphere_guest_set_static_ip")!.mutating, true);
  assert.equal(by.get("opensphere_guest_set_static_ip")!.destructive, true);
  // running programs in a guest is root-equivalent: Administrators only; reading results needs Operator
  assert.equal(by.get("opensphere_guest_exec")!.minRole, "Administrator");
  assert.equal(by.get("opensphere_guest_set_static_ip")!.minRole, "Administrator");
  assert.equal(by.get("opensphere_guest_exec_status")!.minRole, "Operator");
  for (const t of guestExecMcpModule.tools) {
    const schema = t.inputSchema as { additionalProperties?: unknown; properties: Record<string, Json> };
    assert.equal(schema.additionalProperties, false, t.name);
    assert.ok(t.title && t.tags.length, t.name);
    if (t.mutating) assert.ok(schema.properties.dry_run, `${t.name} dry_run`);
    for (const [k, p] of Object.entries(schema.properties)) {
      if (p.type === "integer" || p.type === "number") assert.ok(typeof p.minimum === "number" && typeof p.maximum === "number", `${t.name}.${k} bounded`);
      if (p.type === "string") assert.ok(typeof p.maxLength === "number" || Array.isArray(p.enum), `${t.name}.${k} bounded`);
      if (p.type === "array") assert.ok(typeof p.maxItems === "number", `${t.name}.${k} bounded`);
    }
  }
});

test("vmware-tools command lines: POSIX quoting inside sh -c, cmd.exe for Windows, metacharacters refused", () => {
  const files = { stdout: "/tmp/vmware-root/o1.out", stderr: "/tmp/vmware-root/o2.err", stdin: null };
  const lx = vmwareCommandLine("linux", ["/usr/bin/printf", "%s\n", "it's $(x)"], files);
  assert.equal(lx.programPath, "/bin/sh");
  assert.equal(lx.arguments, `-c '${["'\\''/usr/bin/printf'\\''", "'\\''%s\n'\\''", "'\\''it'\\''\\'\\'''\\''s $(x)'\\''"].join(" ")} > '\\''/tmp/vmware-root/o1.out'\\'' 2> '\\''/tmp/vmware-root/o2.err'\\'''`);
  const win = vmwareCommandLine("windows", ["netsh", "interface", "ipv4", "set", "address", "name=Ethernet 2", "static", "10.0.0.5"], {
    stdout: "C:\\Windows\\Temp\\o1.out",
    stderr: "C:\\Windows\\Temp\\o2.err",
    stdin: "C:\\Windows\\Temp\\i3.in",
  });
  assert.equal(win.programPath, "C:\\Windows\\System32\\cmd.exe");
  assert.equal(win.arguments, `/d /s /c "netsh interface ipv4 set address "name=Ethernet 2" static 10.0.0.5 > "C:\\Windows\\Temp\\o1.out" 2> "C:\\Windows\\Temp\\o2.err" < "C:\\Windows\\Temp\\i3.in""`);
  for (const bad of ["a&b", "x|y", "q\"", "%PATH%", "^", "<in", "out>"]) {
    assert.throws(() => vmwareCommandLine("windows", ["cmd", bad], files), /cannot be passed safely/, bad);
  }
});

test("static IP steps: nmcli, netplan fallback and netsh, argv only", () => {
  const req = { interface: "eth0", address: "10.0.0.5/24", gateway: "10.0.0.1", dns: ["1.1.1.1", "9.9.9.9"] };
  const lx = buildStaticIpSteps("linux", req);
  assert.deepEqual(lx.probe, ["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", "eth0"]);
  assert.deepEqual(lx.nmcli("Wired connection 1"), [
    ["nmcli", "connection", "modify", "Wired connection 1", "ipv4.method", "manual", "ipv4.addresses", "10.0.0.5/24", "ipv4.gateway", "10.0.0.1", "ipv4.dns", "1.1.1.1,9.9.9.9"],
    ["nmcli", "connection", "up", "Wired connection 1"],
  ]);
  const np = lx.netplan(null);
  assert.deepEqual(np.map((s) => s.argv), [["tee", "/etc/netplan/90-opensphere-eth0.yaml"], ["chmod", "600", "/etc/netplan/90-opensphere-eth0.yaml"], ["netplan", "apply"]]);
  assert.equal(
    np[0]!.stdin,
    "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: false\n      addresses: [10.0.0.5/24]\n      routes:\n        - to: default\n          via: 10.0.0.1\n      nameservers:\n        addresses: [1.1.1.1, 9.9.9.9]\n",
  );
  // with the NIC's MAC the file matches by MAC and pins the name, so it survives a NIC rename (ESXi -> KVM)
  assert.deepEqual(lx.macProbe, ["cat", "/sys/class/net/eth0/address"]);
  assert.equal(
    lx.netplan("00:50:56:b4:32:34")[0]!.stdin,
    'network:\n  version: 2\n  ethernets:\n    eth0:\n      match:\n        macaddress: "00:50:56:b4:32:34"\n      set-name: eth0\n      dhcp4: false\n      addresses: [10.0.0.5/24]\n      routes:\n        - to: default\n          via: 10.0.0.1\n      nameservers:\n        addresses: [1.1.1.1, 9.9.9.9]\n',
  );
  const w = buildStaticIpSteps("windows", { interface: "Ethernet 2", address: "10.0.0.5/24", gateway: "10.0.0.1", dns: ["1.1.1.1", "9.9.9.9"] });
  assert.deepEqual(w.windows, [
    ["netsh", "interface", "ipv4", "set", "address", "name=Ethernet 2", "static", "10.0.0.5", "255.255.255.0", "10.0.0.1"],
    ["netsh", "interface", "ipv4", "set", "dnsservers", "name=Ethernet 2", "static", "1.1.1.1", "primary", "validate=no"],
    ["netsh", "interface", "ipv4", "add", "dnsservers", "name=Ethernet 2", "9.9.9.9", "index=2", "validate=no"],
  ]);
  assert.throws(() => buildStaticIpSteps("linux", { ...req, address: "10.0.0.300/24" }), /address/);
  assert.throws(() => buildStaticIpSteps("linux", { ...req, interface: "eth0; reboot" }), /interface/);
  assert.throws(() => buildStaticIpSteps("linux", { ...req, gateway: "x" }), /gateway/);
  // without gateway / dns the existing gateway and resolvers are left alone (not cleared)
  assert.deepEqual(buildStaticIpSteps("linux", { interface: "eth0", address: "10.0.0.5/24" }).nmcli("c1")[0], ["nmcli", "connection", "modify", "c1", "ipv4.method", "manual", "ipv4.addresses", "10.0.0.5/24"]);
});

// ----------------------------------------------------------------------------------------------------------------
// end-to-end through a running server (REST + MCP) against fakes
// ----------------------------------------------------------------------------------------------------------------

async function startServer(registry: HypervisorDriverRegistry) {
  const { createOpenSphereApp } = await import("../apps/server/src/index.js");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-gexec-"));
  const prevPass = process.env.OPENSPHERE_ADMIN_PASSWORD;
  process.env.OPENSPHERE_ADMIN_PASSWORD = "OpenSphere!2026";
  const app = createOpenSphereApp({ dbPath: path.join(tmpDir, "opensphere.db"), enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) });
  const token = String(((await login.json()) as Json).access_token);
  const sql = app.db.sqlite;
  const now = new Date().toISOString();
  sql.prepare("INSERT INTO datastores (id, datacenter_id, name, ds_type, capacity_gb, free_gb, mount_path) VALUES ('ds-ge', 'dc-01', 'ds-ge', 'nfs', 1000, 900, '/srv/ds-ge')").run();
  sql.prepare("INSERT INTO networks (id, datacenter_id, name, switch_name, cidr) VALUES ('net-ge', 'dc-01', 'net-ge', 'vs0', '10.0.0.0/24')").run();
  const cluster = (sql.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id;
  const addHost = (id: string, driver: string, address: string) =>
    sql.prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, hypervisor_version, created_at) VALUES (?, ?, ?, ?, ?, 'x86', 8, 16384, 'test', ?)").run(id, cluster, id, address, driver, now);
  const addVm = (id: string, hostId: string, externalId: string | null, guestOs = "linux", power = "poweredOn") =>
    sql
      .prepare("INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, created_at, external_id) VALUES (?, ?, 'ds-ge', 'net-ge', ?, ?, 2, 2048, 10, ?, '52:54:00:aa:bb:02', ?, ?)")
      .run(id, hostId, id, guestOs, power, now, externalId);
  const mcp = async (name: string, args: Record<string, unknown>) => {
    const res = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    const text = await res.text();
    const rpc = JSON.parse(text) as { error?: unknown; result: { isError?: boolean; structuredContent?: Json; content?: Array<{ text?: string }> } };
    assert.equal(rpc.error, undefined, JSON.stringify(rpc.error));
    return Object.assign(rpc.result, { raw: text });
  };
  const ok = async (name: string, args: Record<string, unknown>) => {
    const r = await mcp(name, args);
    assert.notEqual(r.isError, true, JSON.stringify(r.content));
    return r.structuredContent as Json;
  };
  const api = async (method: string, route: string, body?: unknown) => {
    const res = await fetch(`${base}${route}`, { method, headers: { authorization: `Bearer ${token}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    return { status: res.status, json: JSON.parse(text) as Json, raw: text };
  };
  /** Every row of every table, as one string (for credential-leak checks). */
  const dumpDb = () => {
    const tables = sql.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>;
    return tables.map((t) => JSON.stringify(sql.prepare(`SELECT * FROM "${t.name.replace(/"/g, '""')}"`).all())).join("\n");
  };
  const close = async () => {
    await app.close();
    if (prevPass === undefined) delete process.env.OPENSPHERE_ADMIN_PASSWORD;
    else process.env.OPENSPHERE_ADMIN_PASSWORD = prevPass;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };
  return { app, base, token, sql, addHost, addVm, mcp, ok, api, dumpDb, close };
}

function hostdVm(id: string, pid: number, over: Record<string, unknown> = {}) {
  return {
    id,
    name: id,
    guest_os: "linux",
    vcpus: 1,
    memory_mb: 512,
    disk_gb: 10,
    disk_path: "/var/lib/opensphere-hostd/disks/x.qcow2",
    mac_address: "52:54:00:00:00:02",
    vnc_display: 2,
    vnc_port: 5902,
    vnc_backend: "127.0.0.1:5902",
    qmp_socket: path.join(os.tmpdir(), `${id}-missing.qmp`),
    power_state: "poweredOn",
    pid,
    accel: "tcg",
    arch: "x86_64",
    created_at: new Date().toISOString(),
    ...over,
  };
}

test("hostd (qemu-ga) end-to-end over MCP: dry run, exec with exit code/stdout/stderr, status, static IP via nmcli and netplan, live gate", async (t) => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-gexec-hd-"));
  // two guests: one with NetworkManager, one without (netplan)
  // failing steps, toggled below to drive the rollback paths
  const fail = { nmcliUp: false, netplanApply: false, netplanFileExists: false, nonRoot: false, noSudo: false };
  const mkAgent = (label: string, hasNmcli: boolean) => {
    const execs = new Map<number, Json>();
    let pid = 100;
    return startFakeQmp(
      (c: FakeQmpCommand) => {
        const a = (c.arguments ?? {}) as Json;
        if (c.execute === "guest-exec") {
          if (a.path === "nmcli" && !hasNmcli) return { error: { class: "GenericError", desc: "Failed to execute child process \u201cnmcli\u201d (No such file or directory)" } };
          execs.set(++pid, a);
          return { return: { pid } };
        }
        if (c.execute === "guest-exec-status") {
          const e = execs.get(Number(a.pid)) ?? {};
          let argv = [String(e.path), ...((e.arg as string[]) ?? [])];
          // qemu-ga runs as root; nonRoot models a guest login without root (VMware Tools style) with or without sudo
          if (argv[0] === "id" && argv[1] === "-u") return { return: { exited: true, exitcode: 0, "out-data": b64(fail.nonRoot ? "1000\n" : "0\n") } };
          if (argv[0] === "sudo" && argv[2] === "true") return { return: { exited: true, exitcode: fail.noSudo ? 1 : 0, "err-data": b64(fail.noSudo ? "sudo: a password is required\n" : "") } };
          if (argv[0] === "sudo" && argv[1] === "-n" && argv[2] === "--") argv = argv.slice(3);
          if (fail.nonRoot && ["tee", "chmod", "netplan", "rm"].includes(argv[0]!) && String(e.path) !== "sudo") return { return: { exited: true, exitcode: 1, "err-data": b64(`${argv[0]}: Permission denied\n`) } };
          if (argv[0] === "nmcli" && argv[1] === "-g" && argv[2]!.startsWith("ipv4.")) return { return: { exited: true, exitcode: 0, "out-data": b64("auto\n10.0.0.77/24\n10.0.0.254\n8.8.8.8\n") } };
          if (argv[0] === "nmcli" && argv[1] === "-g") return { return: { exited: true, exitcode: 0, "out-data": b64("Wired connection 1\n") } };
          if (argv[0] === "nmcli" && argv[2] === "up" && fail.nmcliUp) {
            fail.nmcliUp = false; // the re-activation after the rollback succeeds
            return { return: { exited: true, exitcode: 4, "err-data": b64("Error: Connection activation failed\n") } };
          }
          if (argv[0] === "cat" && argv[1]!.startsWith("/sys/class/net/")) return { return: { exited: true, exitcode: 0, "out-data": b64("52:54:00:AA:BB:CC\n") } };
          if (argv[0] === "cat") {
            return fail.netplanFileExists ? { return: { exited: true, exitcode: 0, "out-data": b64("network: {version: 2}\n") } } : { return: { exited: true, exitcode: 1, "err-data": b64("cat: no such file\n") } };
          }
          if (argv[0] === "netplan" && fail.netplanApply) {
            fail.netplanApply = false; // the re-apply after the rollback succeeds
            return { return: { exited: true, exitcode: 1, "err-data": b64("Error in network definition\n") } };
          }
          if (argv[0] === "/bin/false") return { return: { exited: true, exitcode: 1, "err-data": b64("nope\n") } };
          if (argv[0] === "tee") return { return: { exited: true, exitcode: 0, "out-data": String(e["input-data"] ?? "") } };
          return { return: { exited: true, exitcode: 0, "out-data": b64(`ran ${argv.join(" ")}\n`), "err-data": b64("") } };
        }
        return undefined;
      },
      { greeting: false, label },
    );
  };
  const qgaNm: FakeQmpServer = await mkAgent("qga-nm", true);
  const qgaNp: FakeQmpServer = await mkAgent("qga-np", false);
  const idle = spawn(process.execPath, [path.join(import.meta.dirname, "fakes", "idle-child.mjs")], { stdio: "ignore" });
  fs.writeFileSync(path.join(stateDir, "vms.json"), JSON.stringify([hostdVm("hd-nm", idle.pid!), hostdVm("hd-np", idle.pid!)]));
  const prevAgent = { ...guestAgentDeps };
  guestAgentDeps.socketFor = (vm) => (vm.id === "hd-nm" ? qgaNm.path : vm.id === "hd-np" ? qgaNp.path : null);
  guestAgentDeps.pollMs = 5;
  const prevTok = process.env.OPENSPHERE_HOSTD_TOKEN;
  process.env.OPENSPHERE_HOSTD_TOKEN = "t0k";
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "gexec-a", stateDir, datastores: {} });
  const hostdPort = await hostd.listen();
  const prevPoll = guestExecServerDeps.pollMs;
  guestExecServerDeps.pollMs = 5;
  setGuestExecHostdFetch((i, init) => fetch(i, init));
  const s = await startServer(new HypervisorDriverRegistry());
  t.after(async () => {
    setGuestExecHostdFetch(null);
    guestExecServerDeps.pollMs = prevPoll;
    Object.assign(guestAgentDeps, prevAgent);
    if (prevTok === undefined) delete process.env.OPENSPHERE_HOSTD_TOKEN;
    else process.env.OPENSPHERE_HOSTD_TOKEN = prevTok;
    await s.close();
    await hostd.close();
    idle.kill();
    await qgaNm.close();
    await qgaNp.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  });
  s.addHost("hd-1", "hostd", `http://127.0.0.1:${hostdPort}`);
  s.addVm("vm-nm", "hd-1", "hd-nm");
  s.addVm("vm-np", "hd-1", "hd-np");
  s.addVm("vm-hd-off", "hd-1", "hd-off", "linux", "poweredOff");

  // dry run: the plan, nothing reaches the guest agent
  const dry = await s.ok("opensphere_guest_exec", { vm_id: "vm-nm", argv: ["/usr/bin/id", "-u"], dry_run: true });
  assert.equal(dry.valid, true, JSON.stringify(dry.errors));
  assert.equal(dry.plan.agent, "qemu-ga");
  assert.deepEqual(dry.plan.argv, ["/usr/bin/id", "-u"]);
  assert.equal(qgaNm.commands.length, 0);
  const dryOff = await s.ok("opensphere_guest_exec", { vm_id: "vm-hd-off", argv: ["/bin/true"], dry_run: true });
  assert.equal(dryOff.valid, false);
  assert.match(JSON.stringify(dryOff.errors), /not powered on/);

  // exec: an engine task MCP waits for; the result carries exit code, stdout, stderr
  const run = await s.ok("opensphere_guest_exec", { vm_id: "vm-nm", argv: ["/usr/bin/id", "-u"], stdin: "in\n", timeout_sec: 30 });
  const task = (run.driver_tasks as Json[])[0]!;
  assert.equal(task.status, "success", String(task.detail));
  assert.equal(task.action, "guest.exec");
  const ex = task.result.exec as Json;
  assert.equal(ex.status, "exited");
  assert.equal(ex.exit_code, 0);
  assert.equal(ex.stdout, "ran /usr/bin/id -u\n");
  assert.equal(ex.agent_kind, "qemu-ga");
  assert.deepEqual(ex.argv, ["/usr/bin/id", "-u"]);
  // the documented top-level fields carry the finished result too, not the "running" snapshot from the start
  assert.equal((run.exec as Json).status, "exited");
  assert.equal((run.exec as Json).exit_code, 0);
  assert.equal((run.exec as Json).stdout, "ran /usr/bin/id -u\n");
  const ge = qgaNm.commands.find((c) => c.execute === "guest-exec")!;
  assert.deepEqual(ge.arguments, { path: "/usr/bin/id", arg: ["-u"], "capture-output": true, "input-data": b64("in\n") });
  // persisted with the argv as a JSON array
  const row = s.sql.prepare("SELECT * FROM guest_exec_results WHERE id = ?").get(ex.id) as Json;
  assert.equal(row.command, JSON.stringify(["/usr/bin/id", "-u"]));
  assert.equal(row.task_id, task.id);
  assert.equal(row.status, "exited");
  // a non-zero exit is a result, not a failure
  const f = await s.ok("opensphere_guest_exec", { vm_id: "vm-nm", argv: ["/bin/false"] });
  const fx = (f.driver_tasks as Json[])[0]!.result.exec as Json;
  assert.equal(fx.exit_code, 1);
  assert.equal(fx.stderr, "nope\n");
  // status tool: by id and by VM
  const st = await s.ok("opensphere_guest_exec_status", { exec_id: ex.id });
  assert.equal(st.exec.stdout, "ran /usr/bin/id -u\n");
  const list = await s.ok("opensphere_guest_exec_status", { vm_id: "vm-nm", limit: 10 });
  assert.equal(list.items.length, 2);
  // one audit entry per exec
  const audits = s.sql.prepare("SELECT * FROM audit_events WHERE action = 'guest.exec'").all() as Json[];
  assert.ok(audits.length >= 2, `audit rows: ${audits.length}`);
  // bad argv is refused before anything runs
  const bad = await s.mcp("opensphere_guest_exec", { vm_id: "vm-nm", argv: [] });
  assert.equal(bad.isError, true);
  const shellString = await s.mcp("opensphere_guest_exec", { vm_id: "vm-nm", argv: "id -u" });
  assert.equal(shellString.isError, true);

  // static IP, NetworkManager guest: probe the connection, modify, up
  const ipDry = await s.ok("opensphere_guest_set_static_ip", { vm_id: "vm-nm", interface: "eth0", address: "10.0.0.5/24", gateway: "10.0.0.1", dns: ["1.1.1.1"], dry_run: true });
  assert.equal(ipDry.valid, true, JSON.stringify(ipDry.errors));
  assert.ok(ipDry.warnings.some((w: string) => /connectivity/i.test(w)));
  qgaNm.commands.length = 0;
  const ip = await s.ok("opensphere_guest_set_static_ip", { vm_id: "vm-nm", interface: "eth0", address: "10.0.0.5/24", gateway: "10.0.0.1", dns: ["1.1.1.1"] });
  const ipT = (ip.driver_tasks as Json[])[0]!;
  assert.equal(ipT.status, "success", String(ipT.detail));
  assert.equal(ipT.result.method, "nmcli");
  const argvs = qgaNm.commands.filter((c) => c.execute === "guest-exec").map((c) => [c.arguments!.path, ...(c.arguments!.arg as string[])]);
  assert.deepEqual(argvs, [
    ["id", "-u"], // root (qemu-ga): no sudo
    ["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", "eth0"],
    ["nmcli", "-g", "ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns", "connection", "show", "Wired connection 1"],
    ["nmcli", "connection", "modify", "Wired connection 1", "ipv4.method", "manual", "ipv4.addresses", "10.0.0.5/24", "ipv4.gateway", "10.0.0.1", "ipv4.dns", "1.1.1.1"],
    ["nmcli", "connection", "up", "Wired connection 1"],
  ]);
  // a failed activation puts the saved settings back instead of leaving a half-applied profile for the next boot
  fail.nmcliUp = true;
  qgaNm.commands.length = 0;
  const ipBad = await s.mcp("opensphere_guest_set_static_ip", { vm_id: "vm-nm", interface: "eth0", address: "10.0.0.6/24", gateway: "10.0.0.1" });
  assert.match(ipBad.raw, /activation failed.*previous network settings restored/);
  assert.deepEqual(
    qgaNm.commands
      .filter((c) => c.execute === "guest-exec")
      .map((c) => [c.arguments!.path, ...(c.arguments!.arg as string[])])
      .slice(-2),
    [
      ["nmcli", "connection", "modify", "Wired connection 1", "ipv4.method", "auto", "ipv4.addresses", "10.0.0.77/24", "ipv4.gateway", "10.0.0.254", "ipv4.dns", "8.8.8.8"],
      ["nmcli", "connection", "up", "Wired connection 1"],
    ],
  );
  // static IP, guest without nmcli: netplan file written through tee's stdin, then netplan apply
  const ip2 = await s.ok("opensphere_guest_set_static_ip", { vm_id: "vm-np", interface: "ens3", address: "192.168.7.9/16" });
  const ip2T = (ip2.driver_tasks as Json[])[0]!;
  assert.equal(ip2T.status, "success", String(ip2T.detail));
  assert.equal(ip2T.result.method, "netplan");
  const np = qgaNp.commands.filter((c) => c.execute === "guest-exec");
  assert.deepEqual(np.map((c) => [c.arguments!.path, ...(c.arguments!.arg as string[])]), [
    ["id", "-u"],
    ["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", "ens3"], // refused by the agent: no NetworkManager
    ["cat", "/sys/class/net/ens3/address"], // the NIC's MAC, so the file matches by MAC
    ["cat", "/etc/netplan/90-opensphere-ens3.yaml"], // backup of an earlier file (none here)
    ["tee", "/etc/netplan/90-opensphere-ens3.yaml"],
    ["chmod", "600", "/etc/netplan/90-opensphere-ens3.yaml"],
    ["netplan", "apply"],
  ]);
  const written = Buffer.from(String(np[4]!.arguments!["input-data"]), "base64").toString();
  assert.match(written, /addresses: \[192\.168\.7\.9\/16\]/);
  assert.match(written, /match:\n {8}macaddress: "52:54:00:aa:bb:cc"\n {6}set-name: ens3\n/);
  // netplan apply fails: the earlier file is written back (or ours removed) and applied again
  for (const exists of [false, true]) {
    fail.netplanApply = true;
    fail.netplanFileExists = exists;
    qgaNp.commands.length = 0;
    const npBad = await s.mcp("opensphere_guest_set_static_ip", { vm_id: "vm-np", interface: "ens3", address: "192.168.7.10/16" });
    assert.match(npBad.raw, /Error in network definition.*previous network settings restored/);
    const tail = qgaNp.commands.filter((c) => c.execute === "guest-exec");
    const tailArgv = tail.map((c) => [c.arguments!.path, ...(c.arguments!.arg as string[])]);
    if (exists) {
      assert.deepEqual(tailArgv.slice(-3), [["tee", "/etc/netplan/90-opensphere-ens3.yaml"], ["chmod", "600", "/etc/netplan/90-opensphere-ens3.yaml"], ["netplan", "apply"]]);
      assert.equal(Buffer.from(String(tail.at(-3)!.arguments!["input-data"]), "base64").toString(), "network: {version: 2}\n");
    } else {
      assert.deepEqual(tailArgv.slice(-2), [["rm", "-f", "--", "/etc/netplan/90-opensphere-ens3.yaml"], ["netplan", "apply"]]);
    }
  }
  fail.netplanFileExists = false;

  // non-root guest login with passwordless sudo: every privileged step, and the backup read, go through sudo -n
  fail.nonRoot = true;
  qgaNp.commands.length = 0;
  const ip3 = await s.ok("opensphere_guest_set_static_ip", { vm_id: "vm-np", interface: "ens3", address: "192.168.7.11/16" });
  assert.equal((ip3.driver_tasks as Json[])[0]!.status, "success", String((ip3.driver_tasks as Json[])[0]!.detail));
  assert.deepEqual(qgaNp.commands.filter((c) => c.execute === "guest-exec").map((c) => [c.arguments!.path, ...(c.arguments!.arg as string[])]), [
    ["id", "-u"],
    ["sudo", "-n", "true"],
    ["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", "ens3"],
    ["cat", "/sys/class/net/ens3/address"], // readable without root
    ["sudo", "-n", "--", "cat", "/etc/netplan/90-opensphere-ens3.yaml"],
    ["sudo", "-n", "--", "tee", "/etc/netplan/90-opensphere-ens3.yaml"],
    ["sudo", "-n", "--", "chmod", "600", "/etc/netplan/90-opensphere-ens3.yaml"],
    ["sudo", "-n", "--", "netplan", "apply"],
  ]);
  // non-root without passwordless sudo: refused before anything is changed (no tee, no rollback rm)
  fail.noSudo = true;
  qgaNp.commands.length = 0;
  const noSudo = await s.mcp("opensphere_guest_set_static_ip", { vm_id: "vm-np", interface: "ens3", address: "192.168.7.12/16" });
  assert.match(noSudo.raw, /not root and has no passwordless sudo.*nothing was changed/);
  assert.deepEqual(qgaNp.commands.filter((c) => c.execute === "guest-exec").map((c) => c.arguments!.path), ["id", "sudo"]);
  fail.nonRoot = false;
  fail.noSudo = false;

  // live gate: without the hostd seam and without OPENSPHERE_ENABLE_LIVE_DRIVERS nothing is sent
  setGuestExecHostdFetch(null);
  const gated = await s.ok("opensphere_guest_exec", { vm_id: "vm-nm", argv: ["/bin/true"], dry_run: true });
  assert.equal(gated.valid, false);
  assert.match(JSON.stringify(gated.errors), /OPENSPHERE_ENABLE_LIVE_DRIVERS/);
  const gatedRun = await s.mcp("opensphere_guest_exec", { vm_id: "vm-nm", argv: ["/bin/true"] });
  assert.equal(gatedRun.isError, true);
});

test("vCenter (vmware-tools) end-to-end over MCP: GuestOperationsManager exec, file transfer, cleanup, timeout, Windows netsh, no credential leaks", async (t) => {
  const runs: FakeGuestProgram[] = [];
  const go = createFakeGuestOps({
    username: "root",
    password: GUEST_PASSWORD,
    windowsVms: ["vm-302"],
    run(p) {
      runs.push(p);
      if (p.arguments.includes("sleep")) return { exitCode: 0, runningPolls: Infinity };
      if (p.arguments.includes("netsh")) return { exitCode: 0, stdout: "Ok.\r\n" };
      if (p.arguments.includes("cat")) return { exitCode: 0, stdout: p.stdin ?? "" };
      return { exitCode: 2, stdout: "uid=0(root)\n", stderr: "warning\n", runningPolls: 2 };
    },
  });
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, go.fetchFn));
  const prevPoll = guestExecServerDeps.pollMs;
  guestExecServerDeps.pollMs = 5;
  const s = await startServer(registry);
  t.after(async () => {
    guestExecServerDeps.pollMs = prevPoll;
    await s.close();
  });
  s.addHost("vc-1", "esxi-bridge", "vcenter.lab.internal");
  s.addVm("vm-vc", "vc-1", "vm-301");
  s.addVm("vm-win", "vc-1", "vm-302", "windows2022srvNext_64Guest");
  const creds = { guest_username: "root", guest_password: GUEST_PASSWORD };

  // credentials are required for vmware-tools, and the dry run never shows the password
  const noCreds = await s.ok("opensphere_guest_exec", { vm_id: "vm-vc", argv: ["/usr/bin/id"], dry_run: true });
  assert.equal(noCreds.valid, false);
  assert.match(JSON.stringify(noCreds.errors), /guest_username and guest_password/);
  const dry = await s.mcp("opensphere_guest_exec", { vm_id: "vm-vc", argv: ["/usr/bin/id"], ...creds, dry_run: true });
  assert.equal(dry.structuredContent!.valid, true, JSON.stringify(dry.structuredContent));
  assert.equal(dry.structuredContent!.plan.agent, "vmware-tools");
  assert.ok(!dry.raw.includes(GUEST_PASSWORD), "dry run echoes no password");
  assert.equal(go.ops.length, 0, "dry run contacts nothing");

  const run = await s.mcp("opensphere_guest_exec", { vm_id: "vm-vc", argv: ["/usr/bin/id"], ...creds });
  assert.notEqual(run.isError, true, JSON.stringify(run.content));
  const task = (run.structuredContent!.driver_tasks as Json[])[0]!;
  assert.equal(task.status, "success", String(task.detail));
  const ex = task.result.exec as Json;
  assert.equal(ex.agent_kind, "vmware-tools");
  assert.equal(ex.exit_code, 2);
  assert.equal(ex.stdout, "uid=0(root)\n");
  assert.equal(ex.stderr, "warning\n");
  // the SOAP sequence: service content re-read, process/file managers, temp files, start, poll, fetch, cleanup
  const ops = go.ops;
  assert.deepEqual(ops.slice(0, 6), ["RetrieveServiceContent", "Login", "RetrieveServiceContent", "RetrievePropertiesEx", "CreateTemporaryFileInGuest", "CreateTemporaryFileInGuest"]);
  assert.ok(ops.includes("StartProgramInGuest"));
  assert.equal(ops.filter((o) => o === "ListProcessesInGuest").length, 3, "polled until exitCode appeared");
  assert.equal(ops.filter((o) => o === "InitiateFileTransferFromGuest").length, 2);
  assert.equal(ops.filter((o) => o === "DeleteFileInGuest").length, 2);
  assert.equal(go.deleted.length, 2);
  assert.equal(ops[ops.length - 1], "Logout");
  assert.equal(runs[0]!.programPath, "/bin/sh");
  assert.match(runs[0]!.arguments, /^-c ''\\''\/usr\/bin\/id'\\'' > /);

  // stdin goes up with InitiateFileTransferToGuest and is redirected from the temp file
  const cat = await s.ok("opensphere_guest_exec", { vm_id: "vm-vc", argv: ["/bin/cat"], stdin: "hello stdin\n", ...creds });
  assert.equal((cat.driver_tasks as Json[])[0]!.result.exec.stdout, "hello stdin\n");
  assert.ok(go.ops.includes("InitiateFileTransferToGuest"));

  // timeout: the process is terminated, the temp files are still removed, the call is a tool error
  const deletedBefore = go.deleted.length;
  const slow = await s.mcp("opensphere_guest_exec", { vm_id: "vm-vc", argv: ["/bin/sleep", "600"], timeout_sec: 1, ...creds });
  assert.equal(slow.isError, true);
  assert.match(JSON.stringify(slow.content), /timed out/);
  assert.equal(go.terminated.length, 1);
  assert.equal(go.deleted.length, deletedBefore + 2);
  const slowRow = s.sql.prepare("SELECT status FROM guest_exec_results WHERE command = ?").get(JSON.stringify(["/bin/sleep", "600"])) as Json;
  assert.equal(slowRow.status, "timeout");

  // Windows guest: static IP through netsh inside cmd.exe
  const win = await s.ok("opensphere_guest_set_static_ip", { vm_id: "vm-win", interface: "Ethernet 2", address: "10.1.0.5/24", gateway: "10.1.0.1", dns: ["10.1.0.2"], ...creds });
  const winT = (win.driver_tasks as Json[])[0]!;
  assert.equal(winT.status, "success", String(winT.detail));
  assert.equal(winT.result.method, "netsh");
  const winRuns = runs.filter((r) => r.arguments.includes("netsh"));
  assert.equal(winRuns.length, 2);
  assert.equal(winRuns[0]!.programPath, "C:\\Windows\\System32\\cmd.exe");
  assert.match(winRuns[0]!.arguments, /^\/d \/s \/c "netsh interface ipv4 set address "name=Ethernet 2" static 10\.1\.0\.5 255\.255\.255\.0 10\.1\.0\.1 > "C:\\Windows\\Temp\\/);

  // wrong password, and a fault that echoes it back: the error is scrubbed
  const bad = await s.mcp("opensphere_guest_exec", { vm_id: "vm-vc", argv: ["/usr/bin/id"], guest_username: "root", guest_password: "wrong-Pa55" });
  assert.equal(bad.isError, true);
  assert.match(JSON.stringify(bad.content), /InvalidGuestLogin/);

  // credential-leak checks: the password went to vCenter only inside the auth element of guest-operation calls...
  const withPw = go.bodies.filter((b) => b.includes(xmlEsc(GUEST_PASSWORD)));
  assert.ok(withPw.length > 0);
  for (const b of withPw) {
    assert.match(b, /InGuest>|FromGuest>|ToGuest>/, "password only in guest operations");
    assert.ok(b.includes(`<vim25:password>${xmlEsc(GUEST_PASSWORD)}</vim25:password>`));
  }
  assert.ok(!go.bodies.some((b) => b.includes(GUEST_PASSWORD) && !b.includes(xmlEsc(GUEST_PASSWORD))), "always XML-escaped");
  // ...and is nowhere in the database (results, tasks, audit), the MCP responses or REST reads
  const db = s.dumpDb();
  assert.ok(!db.includes(GUEST_PASSWORD), "password in the database");
  assert.ok(!db.includes(xmlEsc(GUEST_PASSWORD)), "escaped password in the database");
  assert.ok(!db.includes("wrong-Pa55"), "rejected password in the database");
  assert.ok(!run.raw.includes(GUEST_PASSWORD) && !slow.raw.includes(GUEST_PASSWORD) && !bad.raw.includes("wrong-Pa55"));
  const rest = await s.api("GET", "/api/v1/vms/vm-vc/guest/exec");
  assert.equal(rest.status, 200);
  assert.ok(rest.json.items.length >= 3);
  assert.ok(!rest.raw.includes(GUEST_PASSWORD));
  assert.ok(!db.includes("guest_password"), "no argument dump anywhere");
});

test("vCenter fault that echoes the password is scrubbed before it reaches the task, audit and MCP error", async (t) => {
  const go = createFakeGuestOps({ username: "root", password: "right", echoPasswordInFault: true, run: () => ({ exitCode: 0 }) });
  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, go.fetchFn));
  const s = await startServer(registry);
  t.after(s.close);
  s.addHost("vc-2", "esxi-bridge", "vcenter2.lab.internal");
  s.addVm("vm-vc2", "vc-2", "vm-401");
  const leaked = "Echo-Me-If-You-Dare-42";
  const r = await s.mcp("opensphere_guest_exec", { vm_id: "vm-vc2", argv: ["/usr/bin/id"], guest_username: "root", guest_password: leaked });
  assert.equal(r.isError, true);
  assert.ok(go.bodies.some((b) => b.includes(leaked)), "the fake did receive it");
  assert.ok(!r.raw.includes(leaked), "MCP error scrubbed");
  assert.match(r.raw, /\*\*\*/);
  assert.ok(!s.dumpDb().includes(leaked), "task/audit/results scrubbed");
});

test("simulator over REST: exec, list, read one; validation", async (t) => {
  const s = await startServer(new HypervisorDriverRegistry());
  t.after(s.close);
  s.addHost("sim-1", "simulator", "sim-1.local");
  s.addVm("vm-sim", "sim-1", null);
  const dry = await s.api("POST", "/api/v1/vms/vm-sim/guest/exec", { argv: ["echo", "hi"], dry_run: true });
  assert.equal(dry.status, 200);
  assert.equal(dry.json.valid, true);
  const r = await s.api("POST", "/api/v1/vms/vm-sim/guest/exec", { argv: ["echo", "hi", "there"] });
  assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.exec.stdout, "hi there\n");
  assert.equal(r.json.exec.exit_code, 0);
  assert.equal(r.json.exec.agent_kind, "simulator");
  const one = await s.api("GET", `/api/v1/guest-exec/${r.json.exec.id}`);
  assert.equal(one.status, 200);
  assert.deepEqual(one.json.argv, ["echo", "hi", "there"]);
  const list = await s.api("GET", "/api/v1/vms/vm-sim/guest/exec?limit=5");
  assert.equal(list.json.items.length, 1);
  assert.equal((await s.api("GET", "/api/v1/guest-exec/gex-nope")).status, 404);
  assert.equal((await s.api("POST", "/api/v1/vms/vm-sim/guest/exec", { argv: "echo hi" })).status, 400);
  assert.equal((await s.api("POST", "/api/v1/vms/vm-sim/guest/exec", { argv: ["echo"], extra: 1 })).status, 400);
  const ip = await s.api("POST", "/api/v1/vms/vm-sim/guest/static-ip", { interface: "eth0", address: "10.0.0.9/24", dry_run: true });
  assert.equal(ip.status, 200, ip.raw);
  assert.equal(ip.json.valid, true);
  assert.equal(ip.json.plan.method, "nmcli, else netplan");
});

test("A2A: guest credentials never reach the stored task (history, pending call) or GetTask, and confirm still runs", async (t) => {
  const s = await startServer(new HypervisorDriverRegistry());
  t.after(s.close);
  s.addHost("sim-a2a", "simulator", "sim-a2a.local");
  s.addVm("vm-a2a", "sim-a2a", null);
  const v1 = async (method: string, params: unknown) => {
    const res = await fetch(`${s.base}/a2a`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${s.token}`, "A2A-Version": "1.0" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const text = await res.text();
    return { text, json: JSON.parse(text) as Json };
  };
  const msg = (parts: unknown[], extra: Json = {}) => ({ message: { messageId: `m-${Math.random().toString(36).slice(2)}`, role: "ROLE_USER", parts, ...extra } });
  const args = { vm_id: "vm-a2a", argv: ["echo", "hi"], guest_username: "root", guest_password: GUEST_PASSWORD };
  for (const parts of [[{ data: { skill: "opensphere_guest_exec", arguments: args } }], [{ text: `opensphere_guest_exec ${JSON.stringify(args)}` }]]) {
    const sent = await v1("SendMessage", msg(parts));
    const pending = sent.json.result.task as Json;
    assert.equal(pending.status.state, "TASK_STATE_INPUT_REQUIRED", sent.text);
    assert.ok(!sent.text.includes(GUEST_PASSWORD), "SendMessage reply");
    assert.ok(!s.dumpDb().includes(GUEST_PASSWORD), "stored task while awaiting confirmation");
    const confirmed = await v1("SendMessage", msg([{ data: { confirm: true } }], { taskId: pending.id }));
    assert.equal(confirmed.json.result.task.status.state, "TASK_STATE_COMPLETED", confirmed.text);
    assert.ok(!confirmed.text.includes(GUEST_PASSWORD), "confirm reply");
    const got = await v1("GetTask", { id: pending.id });
    assert.ok(!got.text.includes(GUEST_PASSWORD), "GetTask history");
    assert.match(got.text, /\*\*\*/, "the password is shown redacted in the history");
  }
  assert.ok(!s.dumpDb().includes(GUEST_PASSWORD), "no table holds the guest password");
  assert.equal((s.sql.prepare("SELECT COUNT(*) AS n FROM guest_exec_results WHERE vm_id = 'vm-a2a'").get() as { n: number }).n, 2, "both confirmed calls ran");
});

function xmlEsc(v: string): string {
  return v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/'/g, "&apos;").replace(/"/g, "&quot;");
}
