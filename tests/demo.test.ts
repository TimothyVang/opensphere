import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("the stdio demo serves the sample fleet over MCP and discards its data when stdin closes", { timeout: 20_000 }, async ({ signal }) => {
  const tmp = mkdtempSync(join(tmpdir(), "opensphere-stdio-test-"));
  const operatorDb = join(tmp, "operator.sqlite");
  const child = spawn(process.execPath, ["--import", "tsx", fileURLToPath(new URL("../apps/server/src/demo.ts", import.meta.url)), "--stdio"], {
    stdio: ["pipe", "pipe", "ignore"],
    signal,
    env: { ...process.env, TMPDIR: tmp, TEMP: tmp, TMP: tmp, OPENSPHERE_DB: operatorDb, OPENSPHERE_ENABLE_LIVE_DRIVERS: "1", OPENSPHERE_MCP_TOOL_PROFILE: "full" },
  });
  const closed = once(child, "close");
  try {
    let stdout = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => { stdout += chunk; });
    const request = (id: number, method: string, params: Record<string, unknown> = {}) => JSON.stringify({ jsonrpc: "2.0", id, method, params });
    // Ending stdin right behind the last request proves pending calls are still answered.
    child.stdin.end([
      request(1, "initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      "",
      "{not json",
      request(2, "tools/list"),
      request(3, "tools/call", { name: "opensphere_list_vms", arguments: {} }),
    ].join("\n"));
    assert.deepEqual(await closed, [0, null]);

    type Reply = { id: number | null; error?: { code: number }; result?: { protocolVersion?: string; tools?: { name: string }[]; structuredContent?: { items: { telemetry_source: string }[] } } };
    const replies = stdout.trimEnd().split("\n").map((line) => JSON.parse(line) as Reply);
    assert.equal(replies.length, 4);
    const byId = new Map(replies.map((reply) => [reply.id, reply]));
    assert.equal(byId.get(1)?.result?.protocolVersion, "2025-11-25");
    assert.equal(byId.get(null)?.error?.code, -32700);
    const tools = byId.get(2)?.result?.tools?.map(({ name }) => name) ?? [];
    assert.ok(tools.includes("opensphere_delete_vm"));
    assert.ok(!tools.includes("opensphere_export_nftables"), "operator environment cannot change the demo profile");
    const vms = byId.get(3)?.result?.structuredContent?.items ?? [];
    // Powered-off VMs report no telemetry; every running one must be labelled simulated.
    assert.deepEqual([...new Set(vms.map(({ telemetry_source }) => telemetry_source))].sort(), ["simulated", "unavailable"]);
    assert.equal(existsSync(operatorDb), false);
    assert.deepEqual(readdirSync(tmp).filter((name) => name.startsWith("opensphere-demo-")), []);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    try {
      await closed;
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("the stdio demo advertises specialized tools with --full-tool-list", { timeout: 20_000 }, async ({ signal }) => {
  const child = spawn(process.execPath, [
    "--import", "tsx", fileURLToPath(new URL("../apps/server/src/demo.ts", import.meta.url)), "--stdio", "--full-tool-list",
  ], { stdio: ["pipe", "pipe", "ignore"], signal });
  const closed = once(child, "close");
  let stdout = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => { stdout += chunk; });
  child.stdin.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n");
  assert.deepEqual(await closed, [0, null]);
  const { result } = JSON.parse(stdout) as { result: { tools: { name: string }[] } };
  const names = result.tools.map(({ name }) => name);
  assert.ok(names.includes("opensphere_list_vms"));
  assert.ok(names.includes("opensphere_export_nftables"));
});

test("the isolated demo can capture, shut down, and revert a practice VM before discarding its database", { timeout: 20_000 }, async ({ signal }) => {
  const tmp = mkdtempSync(join(tmpdir(), "opensphere-demo-test-"));
  const operatorDir = join(tmp, "operator-data");
  const operatorDb = join(tmp, "operator.sqlite");
  const signalRelay = "data:text/javascript,process.once('message', () => { process.disconnect(); process.emit('SIGINT'); });";
  const child = spawn(process.execPath, ["--import", "tsx", "--import", signalRelay, fileURLToPath(new URL("../apps/server/src/demo.ts", import.meta.url))], {
    stdio: ["ignore", "pipe", "pipe", "ipc"],
    signal,
    env: {
      ...process.env,
      TMPDIR: tmp,
      TEMP: tmp,
      TMP: tmp,
      HOST: "192.0.2.1",
      PORT: "invalid",
      OPENSPHERE_HOST: "192.0.2.1",
      OPENSPHERE_PORT: "invalid",
      OPENSPHERE_ISSUER: "https://operator.invalid",
      OPENSPHERE_TLS_CERT: join(tmp, "missing.crt"),
      OPENSPHERE_TLS_KEY: join(tmp, "missing.key"),
      OPENSPHERE_DATA_DIR: operatorDir,
      OPENSPHERE_DB: operatorDb,
      OPENSPHERE_ADMIN_PASSWORD: "not-the-demo-password",
      OPENSPHERE_ENABLE_LIVE_DRIVERS: "1",
      OPENSPHERE_BROWSER: "separate",
    },
  });
  const closed = once(child, "close");
  try {
    const { promise: started, resolve } = Promise.withResolvers<{ base: string; password: string }>();
    let stdout = "";
    let stderr = "";
    const ready = () => {
      const base = /^OpenSphere demo: (\S+)\r?\n/m.exec(stdout)?.[1];
      const password = /^ +user +admin +(\S+)\r?\n/m.exec(stderr)?.[1];
      if (base && password) resolve({ base, password });
    };
    assert.ok(child.stdout && child.stderr);
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => { stdout += chunk; ready(); });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { stderr += chunk; ready(); });
    const { base, password } = await Promise.race([
      started,
      closed.then(([code]) => { throw new Error(`Demo exited before startup (code ${code})`); }),
    ]);

    assert.match(base, /^http:\/\/127\.0\.0\.1:[1-9]\d*$/);
    const demoDirs = readdirSync(tmp).filter((name) => name.startsWith("opensphere-demo-"));
    assert.equal(demoDirs.length, 1);
    const [demoDir] = demoDirs;
    assert.ok(existsSync(join(tmp, demoDir, "opensphere.sqlite")));
    assert.equal(existsSync(operatorDb), false);
    assert.equal(existsSync(operatorDir), false);
    const get = (route: string, headers?: HeadersInit) => fetch(base + route, { headers, signal });
    const html = await get("/");
    assert.equal(html.status, 200);
    assert.match(await html.text(), /<title>OpenSphere/);
    const login = (candidate: string) => fetch(`${base}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: candidate }),
      signal,
    });
    assert.equal((await login("not-the-demo-password")).status, 401);
    const authenticated = await login(password);
    assert.equal(authenticated.status, 200);
    const { access_token } = await authenticated.json() as { access_token: string };
    const headers = { Authorization: `Bearer ${access_token}` };
    const inventory = await get("/api/v1/inventory", headers);
    assert.equal(inventory.status, 200);
    const { sample_exercise: exercise } = await inventory.json() as { sample_exercise: { vm_id: string; baseline: string } };
    assert.deepEqual(exercise, { vm_id: "vm-101", baseline: "clean-baseline" });
    const vmRoute = `/api/v1/vms/${exercise.vm_id}`;
    const snapshotsRoute = `${vmRoute}/snapshots`;
    const post = (route: string, body: Record<string, unknown> = {}) => fetch(base + route, {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
    const readPower = async () => {
      const res = await get(vmRoute, headers);
      assert.equal(res.status, 200);
      return (await res.json() as { power_state: string }).power_state;
    };
    type Snapshot = { id: string; parent_id: string | null; name: string; is_current: boolean };
    const readSnapshots = async () => {
      const res = await get(snapshotsRoute, headers);
      assert.equal(res.status, 200);
      return (await res.json() as { items: Snapshot[] }).items;
    };

    assert.equal((await get(snapshotsRoute)).status, 401);
    const baseline = (await readSnapshots()).find(({ name }) => name === exercise.baseline);
    assert.ok(baseline?.is_current);
    assert.equal(await readPower(), "poweredOn");
    const captured = await post(snapshotsRoute, { name: "before-maintenance" });
    assert.equal(captured.status, 201);
    const { id } = await captured.json() as Snapshot;
    assert.deepEqual((await readSnapshots()).filter(({ is_current }) => is_current).map((item) => item.id), [id]);
    assert.equal((await post(`${vmRoute}/power`, { action: "shutdown" })).status, 200);
    assert.equal(await readPower(), "poweredOff");
    assert.equal((await post(`${snapshotsRoute}/${baseline.id}/revert`)).status, 200);
    assert.equal(await readPower(), "poweredOn");
    const restoredTree = await readSnapshots();
    assert.deepEqual(restoredTree.filter(({ is_current }) => is_current).map((item) => item.id), [baseline.id]);
    assert.equal(restoredTree.find((item) => item.id === id)?.parent_id, baseline.id);
    const browser = await get("/api/v1/browser/status", headers);
    assert.equal(browser.status, 200);
    assert.equal((await browser.json() as { enabled: boolean }).enabled, false);

    child.send("stop");
    assert.deepEqual(await closed, [0, null]);
    assert.equal(existsSync(join(tmp, demoDir)), false);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    try {
      await closed;
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});
