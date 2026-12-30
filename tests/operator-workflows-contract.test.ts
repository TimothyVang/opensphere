// Shared contract for the operator-workflow features (docs/research/operator-workflows-reddit-gap-audit.md):
// the proxmox driver kind, the feature modules' registration, and the hostd/web hook points. No live hosts.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  ALL_DRIVER_KINDS,
  HypervisorDriverRegistry,
  createHypervisorAdapter,
  listDriverCapabilities,
} from "../apps/server/src/drivers/index.js";
import { ProxmoxAdapter, ProxmoxClient, ProxmoxNotImplementedError, proxmoxMcpModule, proxmoxRestHandler } from "../apps/server/src/drivers/proxmox/index.js";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { evacuationMcpModule, evacuationRestHandler } from "../apps/server/src/virtualization/evacuation.js";
import { guestExecMcpModule, guestExecRestHandler } from "../apps/server/src/virtualization/guest-exec.js";
import { hygieneMcpModule, hygieneRestHandler } from "../apps/server/src/virtualization/hygiene.js";
import { backupStreamMcpModule, backupStreamRestHandler } from "../apps/server/src/virtualization/backup-stream.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Json = Record<string, any>;

test("contract: proxmox is a DriverKind with a registered adapter that fails cleanly without an enrolled endpoint", async () => {
  assert.ok(ALL_DRIVER_KINDS.includes("proxmox"));
  const adapter = createHypervisorAdapter("proxmox");
  assert.ok(adapter instanceof ProxmoxAdapter);
  assert.equal(new HypervisorDriverRegistry().get("proxmox").kind, "proxmox");
  const host = { id: "h", name: "pve", address: "10.0.0.20", driver: "proxmox" as const };
  const probe = await adapter.probe(host);
  assert.equal(probe.reachable, false);
  assert.equal(probe.live_executed, false);
  assert.match(probe.detail, /enroll/i);
  await assert.rejects(adapter.listHostVms(host), /enroll/i);
  await assert.rejects(adapter.powerVm(host, { id: "v", name: "v", guest_os: "l", vcpus: 1, memory_mb: 1, disk_gb: 1 }, "on"), /not a Proxmox guest/);
  // Creating guests fails cleanly without an enrolled Proxmox VE endpoint.
  const created = await adapter.createVm(host, { id: "v", name: "v", guest_os: "l", vcpus: 1, memory_mb: 1, disk_gb: 1 });
  assert.equal(created.ok, false);
  assert.match(created.detail, /enroll/i);
  // No live drivers: the client refuses to leave the process.
  await assert.rejects(new ProxmoxClient({ api_url: "https://x:8006", token_id: "a@pam!b", token_secret: "s", tls_fingerprint: null }).listNodes(), /OPENSPHERE_ENABLE_LIVE_DRIVERS/);
  assert.equal(typeof ProxmoxNotImplementedError, "function");
  const cap = listDriverCapabilities().find((c) => c.kind === "proxmox");
  assert.ok(cap && cap.live_exec_enabled === false);
});

test("contract: each workflow feature module is registered exactly once", () => {
  for (const mod of [proxmoxMcpModule, evacuationMcpModule, guestExecMcpModule, hygieneMcpModule, backupStreamMcpModule]) {
    assert.equal(PARITY_MCP_MODULES.filter((m) => m === mod).length, 1);
  }
  for (const h of [proxmoxRestHandler, evacuationRestHandler, guestExecRestHandler, hygieneRestHandler, backupStreamRestHandler]) {
    assert.equal(PARITY_REST_HANDLERS.filter((x) => x === h).length, 1);
  }
});

test("contract: a proxmox host registers over REST and MCP dry_run, and probes as unreachable", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json;
    const H = { authorization: `Bearer ${login.access_token}`, "content-type": "application/json" };
    const api = async (method: string, p: string, body?: unknown) => {
      const r = await fetch(`${base}${p}`, { method, headers: { ...H, "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, json: (await r.json()) as Json };
    };
    const drivers = (await api("GET", "/api/v1/drivers")).json.items as Json[];
    assert.ok(drivers.some((d) => d.kind === "proxmox"));
    const cluster = ((await api("GET", "/api/v1/inventory")).json.clusters as Json[])[0].id as string;

    const plan = (await (await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...H, accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "opensphere_register_host", arguments: { cluster_id: cluster, name: "pve-plan", address: "10.0.0.21", driver: "proxmox", dry_run: true } } }),
    })).json()) as Json;
    assert.notEqual(plan.result?.isError, true, JSON.stringify(plan));
    assert.equal(plan.result.structuredContent?.valid, true, JSON.stringify(plan.result));
    assert.equal(plan.result.structuredContent?.plan?.would_register?.driver, "proxmox");

    const created = await api("POST", "/api/v1/hosts", { cluster_id: cluster, name: "pve-01", address: "10.0.0.20", driver: "proxmox" });
    assert.equal(created.status, 201, JSON.stringify(created.json));
    assert.equal(created.json.driver, "proxmox");
    const probe = await api("POST", `/api/v1/hosts/${created.json.id}/probe`);
    assert.equal(probe.status, 200);
    assert.equal(probe.json.reachable, false);
    assert.match(String(probe.json.detail), /enroll/i);
  } finally {
    await app.close();
  }
});

test("contract: hostd feature route hooks are wired and fall through to 404 until a feature claims a path", async () => {
  const { createHostdApp } = await import("../apps/hostd/src/index.js");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "osst-wf-"));
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", token: "t0k", hostId: "wf-a", stateDir, datastores: {} });
  const port = await hostd.listen();
  try {
    for (const p of ["/host/v1/hygiene/not-a-route", "/host/v1/vms/vm-missing/guest/exec", "/host/v1/vms/vm-missing/backup/bitmaps"]) {
      const r = await fetch(`http://127.0.0.1:${port}${p}`, { headers: { Authorization: "Bearer t0k" } });
      assert.equal(r.status, 404, p);
    }
  } finally {
    await hostd.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
