process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { evaluateIsolationVeto, vmIsolationMcpModule, vmIsolationRestHandler } from "../apps/server/src/virtualization/vm-isolation.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Json = Record<string, any>;

async function startServer() {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json;
  const H = { authorization: `Bearer ${login.access_token}`, "content-type": "application/json" };
  let rpc = 0;
  const tool = async (name: string, args: Json = {}) => {
    const r = (await (await fetch(`${base}/mcp`, { method: "POST", headers: { ...H, accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpc, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json;
    return { isError: r.result?.isError === true || Boolean(r.error), data: (r.result?.structuredContent ?? {}) as Json, text: JSON.stringify(r) };
  };
  const api = async (method: string, p: string, body?: unknown) => {
    const r = await fetch(`${base}${p}`, { method, headers: { ...H, "idempotency-key": crypto.randomUUID() }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, json: (await r.json()) as Json };
  };
  const db = app.db.sqlite;
  const base0 = db.prepare("SELECT v.host_id, v.datastore_id, v.network_id FROM vms v JOIN hosts h ON h.id = v.host_id WHERE h.driver = 'simulator' LIMIT 1").get() as Json;
  const seedVm = (id: string, name: string, ip: string, notes = "") => {
    db.prepare(
      "INSERT INTO vms (id, host_id, datastore_id, network_id, name, guest_os, vcpus, memory_mb, disk_gb, power_state, ip_address, mac_address, cpu_usage_pct, memory_usage_pct, notes, created_at) VALUES (?, ?, ?, ?, ?, 'Linux', 2, 4096, 20, 'poweredOn', ?, ?, 1, 1, ?, ?)",
    ).run(id, base0.host_id, base0.datastore_id, base0.network_id, name, ip, `00:50:56:aa:00:${id.slice(-2)}`, notes, new Date().toISOString());
  };
  const nics = async (vmId: string) => (await api("GET", `/api/v1/vms/${vmId}/hardware`)).json.nics as Json[];
  const quarantineRules = (vmName: string) => db.prepare("SELECT * FROM firewall_rules WHERE name LIKE ? ORDER BY name").all(`quarantine:${vmName}:%`) as Json[];
  return { app, tool, api, db, seedVm, nics, quarantineRules };
}

test("VM isolation: module is registered in the MCP catalog and REST router", () => {
  assert.ok(PARITY_MCP_MODULES.includes(vmIsolationMcpModule));
  assert.ok(PARITY_REST_HANDLERS.includes(vmIsolationRestHandler));
  assert.deepEqual(vmIsolationMcpModule.tools.map((t) => t.name).sort(), ["opensphere_isolate_vm", "opensphere_release_vm", "opensphere_vm_isolation_status"]);
  for (const t of vmIsolationMcpModule.tools) assert.equal((t.inputSchema as Json).additionalProperties, false, t.name);
});

test("VM isolation veto: infrastructure, DCs, notes and env-protected VMs need emergency_override with a reason", () => {
  const previous = process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_PROTECTED_VMS = "env-guarded";
  try {
    for (const name of ["vcenter", "logs-primary", "logs-search", "logs-network", "logs-endpoints", "lab-builder", "lab-bastion", "demo-gateway", "demo-portal", "lab-dc01", "demo-server", "lab-dc02", "env-guarded"]) {
      const check = evaluateIsolationVeto({ name, notes: "" }, {});
      assert.equal(check.allowed, false, name);
      assert.equal(check.protected, true, name);
    }
    assert.equal(evaluateIsolationVeto({ name: "lab-ws01", notes: "Protected: finance" }, {}).allowed, false);
    assert.equal(evaluateIsolationVeto({ name: "lab-dc01", notes: "" }, { emergency_override: true }).allowed, false, "override needs a reason");
    assert.equal(evaluateIsolationVeto({ name: "lab-dc01", notes: "" }, { emergency_override: true, reason: "  " }).allowed, false);
    const ok = evaluateIsolationVeto({ name: "lab-dc01", notes: "" }, { emergency_override: true, reason: "active ransomware" });
    assert.deepEqual([ok.allowed, ok.override_used], [true, true]);
    const plain = evaluateIsolationVeto({ name: "lab-ws01", notes: "" }, {});
    assert.deepEqual([plain.allowed, plain.protected, plain.override_used], [true, false, false]);
  } finally {
    if (previous === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = previous;
  }
});

test("VM isolation: dry_run plans without changing anything; live isolate/release round-trips NIC state and DFW rules", async () => {
  const s = await startServer();
  try {
    s.seedVm("vm-iso-01", "iso-ws01", "10.50.0.11");
    const before = await s.nics("vm-iso-01");
    assert.equal(before.length, 1);
    assert.equal(before[0]!.connected, true);
    // a second NIC with a distinct pre-state: start_connected=false so restoring must not blindly reconnect everything
    const added = await s.api("POST", "/api/v1/vms/vm-iso-01/hardware/nics", { network_id: (s.db.prepare("SELECT network_id FROM vms WHERE id = 'vm-iso-01'").get() as Json).network_id, start_connected: false });
    assert.equal(added.status, 201, JSON.stringify(added.json));
    const pre = await s.nics("vm-iso-01");
    assert.equal(pre.length, 2);
    const rulesBefore = (s.db.prepare("SELECT COUNT(*) n FROM firewall_rules").get() as Json).n;

    const dry = await s.tool("opensphere_isolate_vm", { vm_id: "vm-iso-01", reason: "edr: c2 beacon", dry_run: true });
    assert.equal(dry.isError, false, dry.text);
    assert.equal(dry.data.valid, true, dry.text);
    const plan = dry.data.plan as Json;
    assert.equal(plan.protected_check.allowed, true);
    assert.equal(plan.nic_mode, "disconnect");
    assert.deepEqual(plan.nics_to_disconnect.map((n: Json) => n.nic_id).sort(), pre.map((n) => n.nic_id).sort());
    assert.equal(plan.dfw_quarantine_rules.length, 2);
    assert.ok(plan.dfw_quarantine_rules.every((r: Json) => r.priority === 10 && r.action === "DENY"));
    assert.deepEqual(plan.dfw_quarantine_rules.map((r: Json) => r.direction).sort(), ["EGRESS", "INGRESS"]);
    assert.match(plan.plan_sha256, /^[0-9a-f]{64}$/);
    assert.equal((s.db.prepare("SELECT COUNT(*) n FROM firewall_rules").get() as Json).n, rulesBefore);
    assert.equal((s.db.prepare("SELECT COUNT(*) n FROM vm_isolation_records").get() as Json).n, 0);
    assert.deepEqual((await s.nics("vm-iso-01")).map((n) => n.connected), pre.map((n) => n.connected));

    const live = await s.tool("opensphere_isolate_vm", { vm_id: "vm-iso-01", reason: "edr: c2 beacon" });
    assert.equal(live.isError, false, live.text);
    assert.equal(live.data.already_isolated, false);
    assert.equal(live.data.plan_sha256, plan.plan_sha256, "live run executes the dry-run plan");
    assert.ok((await s.nics("vm-iso-01")).every((n) => n.connected === false && n.start_connected === false));
    const rules = s.quarantineRules("iso-ws01");
    assert.equal(rules.length, 2);
    assert.ok(rules.every((r) => r.priority === 10 && r.action === "DENY" && r.enabled === 1));
    const ingress = rules.find((r) => r.direction === "INGRESS")!;
    assert.equal(ingress.dst_cidr, "10.50.0.11/32");
    assert.equal(rules.find((r) => r.direction === "EGRESS")!.src_cidr, "10.50.0.11/32");
    const verdict = s.app.sdn.evaluatePacket({ src_ip: "10.50.0.99", dst_ip: "10.50.0.11", protocol: "TCP", port: 445, direction: "INGRESS" });
    assert.equal(verdict.action, "DENY");
    assert.equal(verdict.priority, 10);

    const record = s.db.prepare("SELECT * FROM vm_isolation_records WHERE vm_id = 'vm-iso-01'").get() as Json;
    assert.equal(record.status, "isolated");
    assert.equal(record.reason, "edr: c2 beacon");
    assert.equal(record.actor, "agent:admin");
    assert.equal(record.plan_sha256, plan.plan_sha256);
    assert.deepEqual(JSON.parse(record.pre_nic_states_json), pre.map((n) => ({ nic_id: n.nic_id, connected: n.connected, start_connected: n.start_connected })));
    assert.equal(JSON.parse(record.dfw_rule_ids_json).length, 2);
    assert.equal(record.released_at, null);

    const status = await s.api("GET", "/api/v1/vms/vm-iso-01/isolation");
    assert.equal(status.status, 200);
    assert.equal(status.json.isolated, true);

    const again = await s.tool("opensphere_isolate_vm", { vm_id: "vm-iso-01", reason: "edr: second alert" });
    assert.equal(again.data.already_isolated, true);
    assert.equal(s.quarantineRules("iso-ws01").length, 2, "idempotent isolate adds no duplicate rules");

    const dryRelease = await s.tool("opensphere_release_vm", { vm_id: "vm-iso-01", dry_run: true });
    assert.equal(dryRelease.isError, false, dryRelease.text);
    assert.equal((await s.nics("vm-iso-01")).every((n) => n.connected === false), true, "release dry_run changes nothing");

    const rel = await s.tool("opensphere_release_vm", { vm_id: "vm-iso-01", reason: "false positive" });
    assert.equal(rel.isError, false, rel.text);
    assert.equal(rel.data.already_released, false);
    const post = await s.nics("vm-iso-01");
    assert.deepEqual(post.map((n) => [n.nic_id, n.connected, n.start_connected]), pre.map((n) => [n.nic_id, n.connected, n.start_connected]), "exact pre-isolation NIC state restored");
    assert.equal(s.quarantineRules("iso-ws01").length, 0);
    assert.equal((s.db.prepare("SELECT COUNT(*) n FROM firewall_rules").get() as Json).n, rulesBefore);
    const released = s.db.prepare("SELECT status, released_at FROM vm_isolation_records WHERE vm_id = 'vm-iso-01'").get() as Json;
    assert.equal(released.status, "released");
    assert.ok(released.released_at);

    const relAgain = await s.tool("opensphere_release_vm", { vm_id: "vm-iso-01" });
    assert.equal(relAgain.isError, false, relAgain.text);
    assert.equal(relAgain.data.already_released, true);

    const audit = s.db.prepare("SELECT action, outcome FROM audit_events WHERE resource = 'vm-iso-01' AND action IN ('vm.isolate', 'vm.release')").all() as Json[];
    assert.deepEqual(audit.map((a) => `${a.action}:${a.outcome}`), ["vm.isolate:success", "vm.release:success"]);
    assert.equal(s.app.sso.verifyAuditChain().valid, true);

    const reisolate = await s.api("POST", "/api/v1/vms/vm-iso-01/isolate", { reason: "again" });
    assert.equal(reisolate.status, 200, JSON.stringify(reisolate.json));
    assert.equal(reisolate.json.already_isolated, false);
    const restRelease = await s.api("POST", "/api/v1/vms/vm-iso-01/release", {});
    assert.equal(restRelease.status, 200, JSON.stringify(restRelease.json));
    assert.equal((await s.api("GET", "/api/v1/vms/vm-iso-01/isolation")).json.isolated, false);
  } finally {
    await s.app.close();
  }
});

test("Dry runs refuse a protected VM exactly where the real call does, and do not invent a full datastore", async () => {
  const s = await startServer();
  const previous = process.env.OPENSPHERE_PROTECTED_VMS;
  process.env.OPENSPHERE_PROTECTED_VMS = "env-guarded";
  try {
    s.seedVm("vm-env-03", "env-guarded", "10.50.0.23");
    s.seedVm("vm-free-04", "free-vm", "10.50.0.24");
    const placed = s.db.prepare("SELECT host_id, datastore_id, network_id FROM vms WHERE id = 'vm-env-03'").get() as Json;
    const other = s.db.prepare("SELECT id FROM hosts WHERE id != ? LIMIT 1").get(placed.host_id) as Json;
    for (const [tool, args] of [
      ["opensphere_power_vm", { action: "off" }],
      ["opensphere_reconfigure_vm", { vcpus: 2 }],
      ["opensphere_migrate_vm", { host_id: other.id }],
    ] as Array<[string, Json]>) {
      const dry = await s.tool(tool, { vm_id: "vm-env-03", ...args, dry_run: true });
      assert.equal(dry.data.valid, false, `${tool}: ${dry.text}`);
      assert.match(JSON.stringify(dry.data.errors), /ERR_PROTECTED_VM/, tool);
      const real = await s.tool(tool, { vm_id: "vm-env-03", ...args });
      assert.match(real.text, /ERR_PROTECTED_VM/, tool);
      const free = await s.tool(tool, { vm_id: "vm-free-04", ...args, dry_run: true });
      assert.doesNotMatch(free.text, /ERR_PROTECTED_VM/, tool);
    }

    const create = { name: "sized-vm", ...placed, vcpus: 1, memory_mb: 512, disk_gb: 4, dry_run: true };
    s.db.prepare("UPDATE datastores SET capacity_gb = 0, free_gb = 0 WHERE id = ?").run(placed.datastore_id);
    const unknown = await s.tool("opensphere_create_vm", create);
    assert.equal(unknown.data.valid, true, unknown.text);
    assert.match(JSON.stringify(unknown.data.warnings), /not known to OpenSphere/);
    s.db.prepare("UPDATE datastores SET capacity_gb = 100, free_gb = 1 WHERE id = ?").run(placed.datastore_id);
    const full = await s.tool("opensphere_create_vm", create);
    assert.equal(full.data.valid, false, full.text);
  } finally {
    if (previous === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
    else process.env.OPENSPHERE_PROTECTED_VMS = previous;
    await s.app.close();
  }
});

test("VM isolation: protected, lab-dc01 and Protected-note VMs are vetoed with no side effects; override isolates with a reason", async () => {
  const s = await startServer();
  try {
    s.seedVm("vm-dc-01", "lab-dc01", "10.50.0.21");
    s.seedVm("vm-pr-02", "lab-fin01", "10.50.0.22", "Protected: finance system");
    s.seedVm("vm-env-03", "env-guarded", "10.50.0.23");
    const rulesBefore = (s.db.prepare("SELECT COUNT(*) n FROM firewall_rules").get() as Json).n;
    const previous = process.env.OPENSPHERE_PROTECTED_VMS;
    process.env.OPENSPHERE_PROTECTED_VMS = "env-guarded";
    try {
      for (const id of ["vm-dc-01", "vm-pr-02", "vm-env-03"]) {
        const dry = await s.tool("opensphere_isolate_vm", { vm_id: id, reason: "edr alert", dry_run: true });
        assert.equal(dry.data.valid, false, id);
        assert.equal(dry.data.plan.protected_check.allowed, false, id);
        const res = await s.tool("opensphere_isolate_vm", { vm_id: id, reason: "edr alert" });
        assert.equal(res.isError, true, id);
        assert.match(res.text, /ERR_PROTECTED_VM/, id);
        const rest = await s.api("POST", `/api/v1/vms/${id}/isolate`, { reason: "edr alert" });
        assert.equal(rest.status, 403, id);
        assert.ok((await s.nics(id)).every((n) => n.connected), `${id} NICs untouched`);
      }
      assert.equal((s.db.prepare("SELECT COUNT(*) n FROM firewall_rules").get() as Json).n, rulesBefore);
      assert.equal((s.db.prepare("SELECT COUNT(*) n FROM vm_isolation_records").get() as Json).n, 0);
      const denied = s.db.prepare("SELECT COUNT(*) n FROM audit_events WHERE action = 'vm.isolate' AND outcome = 'denied'").get() as Json;
      assert.equal(denied.n, 6);

      const overrideDry = await s.tool("opensphere_isolate_vm", { vm_id: "vm-dc-01", reason: "x", emergency_override: true, dry_run: true });
      assert.equal(overrideDry.data.plan.protected_check.override_used, true);

      const overridden = await s.api("POST", "/api/v1/vms/vm-env-03/isolate", { reason: "confirmed compromise", emergency_override: true });
      assert.equal(overridden.status, 200, JSON.stringify(overridden.json));
      assert.ok((await s.nics("vm-env-03")).every((n) => n.connected === false));
      const released = await s.api("POST", "/api/v1/vms/vm-env-03/release", {});
      assert.equal(released.status, 200, JSON.stringify(released.json));
      assert.ok((await s.nics("vm-env-03")).every((n) => n.connected === true));
    } finally {
      if (previous === undefined) delete process.env.OPENSPHERE_PROTECTED_VMS;
      else process.env.OPENSPHERE_PROTECTED_VMS = previous;
    }
  } finally {
    await s.app.close();
  }
});

test("VM isolation: management_controller keeps its port reachable via a priority-9 allow while everything else is denied", async () => {
  const s = await startServer();
  try {
    s.seedVm("vm-mgmt-04", "iso-srv01", "10.50.0.31");
    const res = await s.tool("opensphere_isolate_vm", { vm_id: "vm-mgmt-04", reason: "contain", management_controller: { cidr: "203.0.113.10", port: 8740 } });
    assert.equal(res.isError, false, res.text);
    assert.equal(res.data.nic_mode, "dfw_only");
    assert.ok((await s.nics("vm-mgmt-04")).every((n) => n.connected), "NICs stay connected so the controller port stays reachable");
    assert.equal(s.quarantineRules("iso-srv01").length, 4);
    const allow = s.app.sdn.evaluatePacket({ src_ip: "203.0.113.10", dst_ip: "10.50.0.31", protocol: "TCP", port: 8740, direction: "INGRESS" });
    assert.equal(allow.action, "ALLOW");
    const deny = s.app.sdn.evaluatePacket({ src_ip: "10.50.0.77", dst_ip: "10.50.0.31", protocol: "TCP", port: 8740, direction: "INGRESS" });
    assert.equal(deny.action, "DENY");
    const denyOther = s.app.sdn.evaluatePacket({ src_ip: "203.0.113.10", dst_ip: "10.50.0.31", protocol: "TCP", port: 22, direction: "INGRESS" });
    assert.equal(denyOther.action, "DENY");
    await s.tool("opensphere_release_vm", { vm_id: "vm-mgmt-04" });
    assert.equal(s.quarantineRules("iso-srv01").length, 0);
  } finally {
    await s.app.close();
  }
});
