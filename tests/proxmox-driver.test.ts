// Proxmox VE driver: feature tests live here (already listed in `npm test`). Live protocols are exercised against
// in-process fakes only (tests/fakes/fake-pve.ts: self-signed HTTPS /api2/json + a VNC-auth node port); never real
// hypervisor hosts.
import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import {
  ProxmoxAdapter,
  ProxmoxClient,
  buildTargetEndpoint,
  guestExternalId,
  normalizeFingerprint,
  parseGuestRef,
  proxmoxMcpModule,
  proxmoxRestHandler,
  resolveSecretRef,
} from "../apps/server/src/drivers/proxmox/index.js";
import { HypervisorDriverRegistry, listDriverCapabilities } from "../apps/server/src/drivers/index.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { startFakePve, type FakePve } from "./fakes/fake-pve.js";

type Json = Record<string, any>;

function clientFor(fake: FakePve, over: Partial<{ token_secret: string; tls_fingerprint: string | null }> = {}) {
  return new ProxmoxClient(
    { api_url: fake.apiUrl, token_id: fake.tokenId, token_secret: over.token_secret ?? fake.tokenSecret, tls_fingerprint: over.tls_fingerprint === undefined ? fake.fingerprint : over.tls_fingerprint },
    { live: true, pollIntervalMs: 5 },
  );
}

test("Proxmox VE driver: module is registered in the MCP catalog and REST router", () => {
  assert.ok(PARITY_MCP_MODULES.includes(proxmoxMcpModule));
  assert.ok(PARITY_REST_HANDLERS.includes(proxmoxRestHandler));
  const names = proxmoxMcpModule.tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["opensphere_proxmox_enroll", "opensphere_proxmox_list", "opensphere_proxmox_remote_migrate", "opensphere_proxmox_sync"]);
  for (const t of proxmoxMcpModule.tools) {
    const schema = t.inputSchema as Json;
    assert.equal(schema.additionalProperties, false, t.name);
    assert.ok(t.title && t.tags.length, t.name);
    if (t.mutating) assert.ok(schema.properties.dry_run, `${t.name} needs dry_run`);
    for (const [k, p] of Object.entries(schema.properties as Record<string, Json>)) {
      if (p.type === "integer" || p.type === "number") assert.ok(p.minimum !== undefined && p.maximum !== undefined, `${t.name}.${k} must be bounded`);
    }
  }
  const migrate = proxmoxMcpModule.tools.find((t) => t.name === "opensphere_proxmox_remote_migrate")!;
  assert.equal(migrate.mutating, true);
  assert.equal(migrate.destructive, true);
  assert.equal(proxmoxMcpModule.tools.find((t) => t.name === "opensphere_proxmox_list")!.mutating, false);
});

test("Proxmox VE driver: helpers resolve env: secret refs, normalize fingerprints, round-trip guest refs", () => {
  process.env.OPENSPHERE_PVE_TEST_HELPER = "s3cr3t-uuid";
  assert.equal(resolveSecretRef("env:OPENSPHERE_PVE_TEST_HELPER"), "s3cr3t-uuid");
  assert.throws(() => resolveSecretRef("env:OPENSPHERE_PVE_TEST_MISSING_VAR"), /not set/);
  assert.throws(() => resolveSecretRef("file:/etc/shadow"), /env:PVE_NAME/);
  assert.throws(() => resolveSecretRef("plain-secret"), /env:PVE_NAME/);
  // only PVE_ / OPENSPHERE_PVE_ variables: an enrolled endpoint must not be able to carry the server's other secrets
  process.env.OPENSPHERE_HOSTD_TOKEN_FOR_TEST = "not-a-pve-token";
  for (const ref of ["env:OPENSPHERE_HOSTD_TOKEN", "env:OPENSPHERE_ADMIN_PASSWORD", "env:OPENSPHERE_HOSTD_TOKEN_FOR_TEST", "env:PATH", "env:PVE_"]) {
    assert.throws(() => resolveSecretRef(ref), /env:PVE_NAME/, ref);
  }
  delete process.env.OPENSPHERE_HOSTD_TOKEN_FOR_TEST;
  process.env.PVE_TEST_HELPER = "plain-prefix";
  assert.equal(resolveSecretRef("env:PVE_TEST_HELPER"), "plain-prefix");
  delete process.env.PVE_TEST_HELPER;
  delete process.env.OPENSPHERE_PVE_TEST_HELPER;
  assert.equal(normalizeFingerprint("aa:bb:cc"), null);
  const fp = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, "0")).join(":");
  assert.equal(normalizeFingerprint(fp), fp.toUpperCase());
  assert.equal(normalizeFingerprint(fp.replace(/:/g, "")), fp.toUpperCase());
  const ext = guestExternalId({ type: "lxc", vmid: 200, node: "pve-a1" });
  assert.equal(ext, "lxc-200.pve-a1");
  assert.deepEqual(parseGuestRef(ext), { type: "lxc", vmid: 200, node: "pve-a1" });
  assert.equal(parseGuestRef("vm-101"), null);
});

test("Proxmox VE client: API token header, TLS fingerprint pin, inventory and UPID task wait", async () => {
  const fake = await startFakePve();
  try {
    const client = clientFor(fake);
    const v = await client.version();
    assert.equal(v.version, "8.2.4");
    assert.equal(fake.requests.at(-1)!.authorization, `PVEAPIToken=${fake.tokenId}=${fake.tokenSecret}`);

    const nodes = await client.listNodes();
    assert.deepEqual(nodes.map((n) => n.node), ["pve1", "pve2"]);
    const guests = await client.listGuests();
    assert.equal(guests.length, 4);
    assert.ok(guests.some((g) => g.type === "lxc" && g.vmid === 200));
    assert.equal(guests.find((g) => g.vmid === 9000)!.template, true);

    // A wrong pinned fingerprint is refused before any request (and so the token) is sent.
    const before = fake.requests.length;
    const wrongPin = Array.from({ length: 32 }, () => "AB").join(":");
    await assert.rejects(clientFor(fake, { tls_fingerprint: wrongPin }).version(), /fingerprint/i);
    // No pin: the self-signed certificate is checked against the system trust store and rejected.
    await assert.rejects(clientFor(fake, { tls_fingerprint: null }).version(), /certificate|self[- ]signed/i);
    assert.equal(fake.requests.length, before, "no HTTP request may reach a server whose certificate failed verification");

    // Wrong token secret: PVE answers 401; the error never echoes the secret.
    const bad = await clientFor(fake, { token_secret: "wrong-secret-value" }).version().catch((e: Error) => e);
    assert.ok(bad instanceof Error);
    assert.match(bad.message, /401|authentication/i);
    assert.doesNotMatch(bad.message, /wrong-secret-value/);

    const upid = await client.guestStatusAction("pve1", "qemu", 101, "shutdown");
    assert.match(upid, /^UPID:pve1:/);
    const done = await client.waitForTask("pve1", upid, 5_000);
    assert.equal(done.status, "stopped");
    assert.equal(done.exitstatus, "OK");

    fake.failNextTask("command 'qm start' failed: exit code 1");
    const failing = await client.guestStatusAction("pve1", "qemu", 101, "start");
    const failed = await client.waitForTask("pve1", failing, 5_000);
    assert.match(String(failed.exitstatus), /failed/);

    // A PVE error that quotes the target-endpoint parameter never carries the target token secret out.
    const target = clientFor(fake, { token_secret: "target-secret-0f9e" });
    const echoed = await client
      .remoteMigrate("pve1", "qemu", 101, { targetEndpoint: buildTargetEndpoint(target), targetStorage: "no-such-storage", targetBridge: "vmbr0", online: true, deleteSource: false })
      .catch((e: Error) => e);
    assert.ok(echoed instanceof Error);
    assert.match(echoed.message, /no-such-storage unknown/);
    assert.doesNotMatch(echoed.message, /target-secret-0f9e/);

    const pbs = await client.pbsDatastores("pve1");
    assert.deepEqual(pbs.map((p) => p.storage), ["pbs-main", "pbs-offsite"]);
    assert.equal(pbs[0]!.active, true);
    assert.equal(pbs[0]!.used_fraction, 0.25);
    assert.equal(pbs[1]!.active, false);
  } finally {
    await fake.close();
  }
});

test("Proxmox VE client: refuses to leave the process when live drivers are off", async () => {
  const fake = await startFakePve();
  try {
    const c = new ProxmoxClient({ api_url: fake.apiUrl, token_id: fake.tokenId, token_secret: fake.tokenSecret, tls_fingerprint: fake.fingerprint });
    await assert.rejects(c.version(), /OPENSPHERE_ENABLE_LIVE_DRIVERS/);
    assert.equal(fake.requests.length, 0);
  } finally {
    await fake.close();
  }
});

test("Proxmox VE adapter: power ops wait on the UPID; VNC console goes through a single-use loopback VNC-auth proxy", async () => {
  const fake = await startFakePve();
  const adapter = new ProxmoxAdapter(undefined, { live: true, pollIntervalMs: 5 });
  const host = { id: "host-pve", name: "lab-pve", address: fake.apiUrl, driver: "proxmox" as const };
  adapter.setEndpointStore({
    resolve: (id) => (id === "host-pve" ? { api_url: fake.apiUrl, token_id: fake.tokenId, token_secret: fake.tokenSecret, tls_fingerprint: fake.fingerprint, default_node: "pve1" } : null),
    report: () => undefined,
  });
  try {
    const probe = await adapter.probe(host);
    assert.equal(probe.reachable, true);
    assert.equal(probe.live_executed, true);
    assert.match(probe.hypervisor_version, /Proxmox VE 8\.2\.4/);

    const vms = await adapter.listHostVms(host);
    assert.equal(vms.length, 4);
    const web = vms.find((v) => v.name === "web-01")!;
    assert.equal(web.external_id, "qemu-101.pve1");
    assert.equal(web.power_state, "poweredOn");
    assert.equal(web.memory_mb, 2048);
    assert.equal(web.disk_gb, 32);
    assert.equal(vms.find((v) => v.name === "dns-ct")!.guest_os, "Proxmox LXC container");
    assert.equal(vms.find((v) => v.name === "tmpl-ubuntu")!.is_template, true);

    const spec = { id: "vm-x", external_id: "qemu-101.pve1", name: "web-01", guest_os: "l", vcpus: 2, memory_mb: 2048, disk_gb: 32 };
    const off = await adapter.powerVm(host, spec, "off");
    assert.equal(off.ok, true, off.detail);
    assert.equal(off.live_executed, true);
    assert.ok(fake.requests.some((r) => r.method === "POST" && r.path === "/nodes/pve1/qemu/101/status/stop"));
    assert.ok(fake.requests.some((r) => r.path.startsWith("/nodes/pve1/tasks/UPID")), "power op waits on its UPID");

    const shutdown = await adapter.guestPower(host, spec, "shutdown");
    assert.equal(shutdown.ok, true, shutdown.detail);
    assert.equal(fake.requests.find((r) => r.path === "/nodes/pve1/qemu/101/status/shutdown")?.body.timeout, "180", "PVE's own default stops waiting after 60 s");

    fake.failNextTask("VM 101 already running");
    const on = await adapter.powerVm(host, spec, "on");
    assert.equal(on.ok, false);
    assert.match(on.detail, /already running/);

    await assert.rejects(adapter.powerVm(host, { ...spec, external_id: "vm-101" }, "on"), /not a Proxmox guest/);
    const lxcReset = await adapter.powerVm(host, { ...spec, external_id: "lxc-200.pve1" }, "reset");
    assert.equal(lxcReset.ok, false);
    assert.match(lxcReset.detail, /LXC/);

    // Console: vncproxy ticket -> loopback proxy that authenticates upstream and offers None auth downstream.
    const ep = await adapter.getConsoleEndpoint(host, spec);
    assert.equal(ep.live_executed, true);
    assert.equal(ep.protocol, "vnc");
    assert.equal(ep.host, "127.0.0.1");
    assert.ok(!JSON.stringify(ep).includes("PVEVNC"), "the ticket never leaves the driver");
    assert.equal(fake.vncAuthenticated, 1);
    const serverInit = await rfbNoneHandshake(ep.port, Buffer.from("ping-from-console"));
    assert.equal(serverInit.width, 640);
    assert.equal(serverInit.height, 480);
    assert.equal(serverInit.name, "fake-pve-vm");
    await waitFor(() => Buffer.concat(fake.vncReceived).toString().includes("ping-from-console"));
    // Single use: a second connection to the same proxy port is refused.
    await assert.rejects(connectOnce(ep.port));
  } finally {
    await fake.close();
  }
});

test("Proxmox VE adapter: without an enrolled endpoint the host probes unreachable and ops fail cleanly", async () => {
  const adapter = new ProxmoxAdapter(undefined, { live: true });
  const host = { id: "h-none", name: "pve", address: "https://10.0.0.20:8006", driver: "proxmox" as const };
  const probe = await adapter.probe(host);
  assert.equal(probe.reachable, false);
  assert.match(probe.detail, /enroll/i);
  await assert.rejects(adapter.listHostVms(host), /enroll/i);
});

test("Proxmox VE capabilities: live migration and snapshots are advertised because the driver implements them", () => {
  const cap = listDriverCapabilities().find((c) => c.kind === "proxmox")!;
  assert.equal(cap.live_migration, true);
  assert.equal(cap.snapshots, true);
  assert.equal(cap.standalone_clone, false);
  assert.match(cap.console_protocol, /vnc/i);
  assert.equal(cap.live_exec_enabled, false);
});

test("Proxmox VE end to end: enroll over MCP (dry_run + real), list, sync, PBS status, remote-migrate as an awaited task", async () => {
  const src = await startFakePve({ tokenId: "opensphere@pve!src" });
  const dst = await startFakePve({ nodes: ["pve-b1"], guests: [], tokenId: "opensphere@pve!dst" });
  process.env.OPENSPHERE_PVE_TEST_SRC = src.tokenSecret;
  process.env.OPENSPHERE_PVE_TEST_DST = dst.tokenSecret;
  const registry = new HypervisorDriverRegistry();
  registry.register(new ProxmoxAdapter(undefined, { live: true, pollIntervalMs: 5 }));
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json;
    const H = { authorization: `Bearer ${login.access_token}`, "content-type": "application/json" };
    let rpcId = 0;
    const mcp = async (name: string, args: Json) => {
      const r = (await (await fetch(`${base}/mcp`, { method: "POST", headers: { ...H, accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json;
      return r.result as Json;
    };
    const api = async (method: string, p: string, body?: unknown) => {
      const r = await fetch(`${base}${p}`, { method, headers: { ...H, "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, json: (await r.json()) as Json };
    };
    const cluster = ((await api("GET", "/api/v1/inventory")).json.clusters as Json[])[0].id as string;

    const enrollArgs = { name: "lab-pve-a", cluster_id: cluster, api_url: src.apiUrl, token_id: src.tokenId, secret_ref: "env:OPENSPHERE_PVE_TEST_SRC", tls_fingerprint: src.fingerprint, default_node: "pve1" };
    const plan = await mcp("opensphere_proxmox_enroll", { ...enrollArgs, dry_run: true });
    assert.notEqual(plan.isError, true, JSON.stringify(plan));
    assert.equal(plan.structuredContent.valid, true, JSON.stringify(plan.structuredContent));
    assert.equal(plan.structuredContent.plan.would_enroll.api_url, src.apiUrl);
    assert.equal(src.requests.length, 0, "dry_run makes no PVE request");

    const badPlan = await mcp("opensphere_proxmox_enroll", { ...enrollArgs, secret_ref: "env:OPENSPHERE_PVE_TEST_NOT_SET", dry_run: true });
    assert.equal(badPlan.structuredContent.valid, false);
    assert.match(badPlan.structuredContent.errors.join(" "), /not set/);
    // a server secret outside the PVE_ prefix cannot be enrolled as a token (it would be sent to api_url)
    const exfil = await api("POST", "/api/v1/proxmox/endpoints", { ...enrollArgs, name: "exfil", secret_ref: "env:OPENSPHERE_ADMIN_PASSWORD" });
    assert.equal(exfil.status, 400, JSON.stringify(exfil.json));
    assert.match(JSON.stringify(exfil.json), /env:PVE_NAME/);
    assert.equal(src.requests.length, 0, "a refused secret_ref sends nothing");

    const enrolled = await mcp("opensphere_proxmox_enroll", enrollArgs);
    assert.notEqual(enrolled.isError, true, JSON.stringify(enrolled));
    const srcHostId = enrolled.structuredContent.host_id as string;
    assert.ok(srcHostId);
    assert.equal(enrolled.structuredContent.endpoint.status, "connected");
    assert.equal(enrolled.structuredContent.sync.imported, 4);

    const dup = await mcp("opensphere_proxmox_enroll", enrollArgs);
    assert.equal(dup.isError, true);

    // REST enroll of the second (target) cluster.
    const restEnroll = await api("POST", "/api/v1/proxmox/endpoints", { name: "lab-pve-b", cluster_id: cluster, api_url: dst.apiUrl, token_id: dst.tokenId, secret_ref: "env:OPENSPHERE_PVE_TEST_DST", tls_fingerprint: dst.fingerprint });
    assert.equal(restEnroll.status, 201, JSON.stringify(restEnroll.json));
    const dstEndpointId = restEnroll.json.endpoint.id as string;
    const dstHostId = restEnroll.json.host_id as string;

    const hostRow = ((await api("GET", "/api/v1/inventory")).json.hosts as Json[]).find((h) => h.id === srcHostId)!;
    assert.equal(hostRow.driver, "proxmox");
    assert.equal(hostRow.cpu_cores, 32);
    assert.equal(hostRow.memory_mb, 128 * 1024, "sum of both nodes");
    assert.equal(hostRow.memory_used_mb, 16 * 1024);
    assert.equal(hostRow.cpu_usage_pct, 7.5);
    const vms = ((await api("GET", "/api/v1/inventory")).json.vms as Json[]).filter((v) => v.host_id === srcHostId);
    assert.deepEqual(vms.map((v) => v.name).sort(), ["db-01", "dns-ct", "tmpl-ubuntu", "web-01"]);

    const list = await mcp("opensphere_proxmox_list", { include_storage: true });
    assert.notEqual(list.isError, true, JSON.stringify(list));
    const eps = list.structuredContent.endpoints as Json[];
    assert.equal(eps.length, 2);
    const a = eps.find((e) => e.name === "lab-pve-a")!;
    assert.equal(a.secret_ref, "env:OPENSPHERE_PVE_TEST_SRC");
    assert.equal(a.pbs.datastores.length, 2);
    assert.equal(a.pbs.datastores[0].storage, "pbs-main");

    const restStorage = await api("GET", `/api/v1/proxmox/endpoints/${a.id}/storage`);
    assert.equal(restStorage.status, 200);
    assert.equal(restStorage.json.datastores.length, 2);

    // Sync picks up a new guest and a power change.
    src.guests.push({ vmid: 103, node: "pve2", type: "qemu", name: "cache-01", status: "running", maxcpu: 2, maxmem: 1024 * 1048576, maxdisk: 16 * 1073741824 });
    src.guests.find((g) => g.vmid === 102)!.status = "running";
    const sync = await mcp("opensphere_proxmox_sync", { endpoint_id: a.id });
    assert.notEqual(sync.isError, true, JSON.stringify(sync));
    const afterSync = ((await api("GET", "/api/v1/inventory")).json.vms as Json[]).filter((v) => v.host_id === srcHostId);
    assert.ok(afterSync.some((v) => v.name === "cache-01"));
    assert.equal(afterSync.find((v) => v.name === "db-01")!.power_state, "poweredOn");

    // Remote migrate: dry_run plan, then the async task (waited by MCP).
    const web = afterSync.find((v) => v.name === "web-01")!;
    const migArgs = { vm_id: web.id, target_endpoint_id: dstEndpointId, target_storage: "local-lvm", target_bridge: "vmbr0" };
    const migPlan = await mcp("opensphere_proxmox_remote_migrate", { ...migArgs, dry_run: true });
    assert.equal(migPlan.structuredContent.valid, true, JSON.stringify(migPlan.structuredContent));
    assert.equal(migPlan.structuredContent.plan.online, true);
    assert.equal(migPlan.structuredContent.plan.source.vmid, 101);
    assert.ok(!JSON.stringify(migPlan).includes(dst.tokenSecret), "plan redacts the target token secret");

    dst.guests.push({ vmid: 101, node: "pve-b1", type: "qemu", name: "web-01", status: "running", maxcpu: 2, maxmem: 2048 * 1048576, maxdisk: 32 * 1073741824 });
    const mig = await mcp("opensphere_proxmox_remote_migrate", migArgs);
    assert.notEqual(mig.isError, true, JSON.stringify(mig));
    const task = (mig.structuredContent.driver_tasks as Json[])[0]!;
    assert.equal(task.status, "success", JSON.stringify(task));
    const call = src.requests.find((r) => r.path === "/nodes/pve1/qemu/101/remote_migrate")!;
    assert.ok(call, "remote_migrate was called on the source node");
    assert.equal(call.body["target-storage"], "local-lvm");
    assert.equal(call.body["target-bridge"], "vmbr0");
    assert.equal(call.body.online, "1");
    assert.equal(call.body.delete, "0");
    const te = call.body["target-endpoint"]!;
    assert.match(te, new RegExp(`apitoken=PVEAPIToken=${dst.tokenId.replace(/[!@.]/g, "\\$&")}=${dst.tokenSecret}`));
    assert.match(te, new RegExp(`host=127\\.0\\.0\\.1,port=${dst.port}`));
    assert.match(te, new RegExp(`fingerprint=${dst.fingerprint}`));
    assert.ok(src.requests.some((r) => r.path.startsWith("/nodes/pve1/tasks/UPID") && r.path.includes("qmigrate")), "the task waits on the migration UPID");
    const moved = ((await api("GET", "/api/v1/inventory")).json.vms as Json[]).find((v) => v.id === web.id)!;
    assert.equal(moved.host_id, dstHostId);
    assert.equal(moved.external_id, "qemu-101.pve-b1");

    // The generic engine migration (what host evacuation drives) uses the adapter's migrateVm: remote_migrate with
    // same-name storage/bridge mapping, online for a running guest, and the new external_id recorded.
    const back = await mcp("opensphere_migrate_vm", { vm_id: web.id, host_id: srcHostId });
    assert.notEqual(back.isError, true, JSON.stringify(back));
    const backCall = dst.requests.find((r) => r.path === "/nodes/pve-b1/qemu/101/remote_migrate")!;
    assert.ok(backCall, "migrateVm calls remote_migrate on the guest's current node");
    assert.equal(backCall.body["target-storage"], "1");
    assert.equal(backCall.body["target-bridge"], "1");
    assert.equal(backCall.body.online, "1");
    const back2 = ((await api("GET", "/api/v1/inventory")).json.vms as Json[]).find((v) => v.id === web.id)!;
    assert.equal(back2.host_id, srcHostId);
    assert.equal(back2.external_id, "qemu-101.pve1");

    // Evacuation plan: QEMU guests live-migrate, a running LXC container is a restart move (never "live"), and
    // the same-name storage/bridge mapping is spelled out.
    const evac = await mcp("opensphere_evacuate_host", { host_id: srcHostId, dry_run: true });
    const evacPlan = evac.structuredContent as Json;
    const steps = (evacPlan.plan?.steps ?? evacPlan.steps ?? evacPlan.draft?.steps) as Json[];
    assert.ok(Array.isArray(steps), JSON.stringify(evacPlan).slice(0, 400));
    const ct = steps.find((st) => st.vm_name === "dns-ct")!;
    assert.equal(ct.method, "cold_migrate", "LXC moves in restart mode");
    assert.ok(!ct.includes.includes("memory"));
    assert.equal(steps.find((st) => st.vm_name === "web-01")!.method, "live_migrate");
    const evacWarn = JSON.stringify(evacPlan.warnings);
    assert.match(evacWarn, /LXC containers cannot live-migrate[^"]*dns-ct/);
    assert.match(evacWarn, /same-named storage and bridge/);

    // A failed PVE migration fails the tool and leaves the VM where it was.
    const db = afterSync.find((v) => v.name === "db-01")!;
    // The reason comes from the task log (PVE's exit status alone is just "migration aborted"); the guest config
    // that remote_migrate quotes in its error is not dumped into the message. Log lines are the ones PVE 9.3 wrote.
    src.failNextTask("migration aborted", [
      "2026-11-27 04:05:22 starting migration of VM 100 to node 'os-live-pve2' (198.51.100.114)",
      `2026-11-27 04:05:22 ERROR: error - tunnel command '{"cmd":"config","conf":"args: -kernel /x\nmemory: 512\n"}' failed - failed to handle 'config' command - only root can set 'args' config`,
      "2026-11-27 04:05:22 aborting phase 1 - cleanup resources",
      "TASK ERROR: migration aborted",
    ]);
    const migFail = await mcp("opensphere_proxmox_remote_migrate", { vm_id: db.id, target_endpoint_id: dstEndpointId, target_storage: "local-lvm", target_bridge: "vmbr0" });
    assert.equal(migFail.isError, true);
    const failText = JSON.stringify(migFail.content);
    assert.match(failText, /migration aborted \(failed to handle 'config' command - only root can set 'args' config\)/);
    assert.doesNotMatch(failText, /memory: 512/);
    const stayed = ((await api("GET", "/api/v1/inventory")).json.vms as Json[]).find((v) => v.id === db.id)!;
    assert.equal(stayed.host_id, srcHostId);

    // The token secrets never land in the database, the task list, the audit log or a tool response.
    const dump = JSON.stringify([
      (await api("GET", "/api/v1/proxmox/endpoints")).json,
      (await api("GET", "/api/v1/tasks?limit=200")).json,
      (await api("GET", "/api/v1/audit?limit=500")).json,
      enrolled,
      mig,
      back,
      migFail,
    ]);
    assert.ok(!dump.includes(src.tokenSecret), "source secret leaked");
    assert.ok(!dump.includes(dst.tokenSecret), "target secret leaked");
  } finally {
    await app.close();
    await src.close();
    await dst.close();
    delete process.env.OPENSPHERE_PVE_TEST_SRC;
    delete process.env.OPENSPHERE_PVE_TEST_DST;
  }
});

// ---- RFB helpers -----------------------------------------------------------------------------------------------

function connectOnce(port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, "127.0.0.1");
    s.once("connect", () => {
      s.destroy();
      resolve();
    });
    s.once("error", reject);
  });
}

async function waitFor(cond: () => boolean, ms = 3000): Promise<void> {
  const until = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > until) throw new Error("condition not met in time");
    await new Promise((r) => setTimeout(r, 10));
  }
}

/** Client side of RFB 3.8 with security type None (what the console bridge does), then sends `payload`. */
function rfbNoneHandshake(port: number, payload: Buffer): Promise<{ width: number; height: number; name: string }> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, "127.0.0.1");
    let buf = Buffer.alloc(0);
    let stage = 0;
    const timer = setTimeout(() => {
      s.destroy();
      reject(new Error(`RFB handshake stalled at stage ${stage}`));
    }, 4000);
    s.on("error", reject);
    s.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        if (stage === 0 && buf.length >= 12) {
          assert.equal(buf.subarray(0, 12).toString(), "RFB 003.008\n");
          buf = buf.subarray(12);
          s.write("RFB 003.008\n");
          stage = 1;
        } else if (stage === 1 && buf.length >= 2) {
          assert.deepEqual([...buf.subarray(0, 2)], [1, 1], "proxy offers exactly security type None");
          buf = buf.subarray(2);
          s.write(Buffer.from([1]));
          stage = 2;
        } else if (stage === 2 && buf.length >= 4) {
          assert.equal(buf.readUInt32BE(0), 0);
          buf = buf.subarray(4);
          s.write(Buffer.from([1]));
          stage = 3;
        } else if (stage === 3 && buf.length >= 24) {
          const len = buf.readUInt32BE(20);
          if (buf.length < 24 + len) return;
          const out = { width: buf.readUInt16BE(0), height: buf.readUInt16BE(2), name: buf.subarray(24, 24 + len).toString() };
          s.write(payload, () => {
            clearTimeout(timer);
            setTimeout(() => s.destroy(), 50);
            resolve(out);
          });
          stage = 4;
          return;
        } else return;
      }
    });
  });
}
