import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { TERRAFORM_RUNNER_SCRIPT, terraformConfigFromEnv } from "../apps/server/src/iac/terraform.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";

type Json = Record<string, any>;
const FAKE = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "fake-terraform-runner.mjs");

test("Terraform config: unset disables it; bad values are rejected", () => {
  assert.equal(terraformConfigFromEnv({}), null);
  const ok = { OPENSPHERE_TERRAFORM_RUNNER: '["ssh","box","bash","-s","--"]', OPENSPHERE_TERRAFORM_DIR: "infrastructure/lab/compute", OPENSPHERE_TERRAFORM_WORKSPACES: "default, Staging,lab" };
  assert.deepEqual(terraformConfigFromEnv(ok)?.workspaces, ["default", "Staging", "lab"]);
  assert.throws(() => terraformConfigFromEnv({ ...ok, OPENSPHERE_TERRAFORM_DIR: "x; rm -rf ~" }), /unsupported characters/);
  assert.throws(() => terraformConfigFromEnv({ ...ok, OPENSPHERE_TERRAFORM_DIR: "../etc" }), /unsupported characters/);
  assert.throws(() => terraformConfigFromEnv({ ...ok, OPENSPHERE_TERRAFORM_WORKSPACES: "a b" }), /workspace names/);
  assert.throws(() => terraformConfigFromEnv({ ...ok, OPENSPHERE_TERRAFORM_RUNNER: "ssh box" }), /JSON array/);
  // The script is sent verbatim: bash array expansion survived the template literal, and the plan JSON keeps only the summary.
  assert.match(TERRAFORM_RUNNER_SCRIPT, /"\$\{flags\[@\]\}"/);
  assert.match(TERRAFORM_RUNNER_SCRIPT, /\{address, type, name, actions: \.change\.actions\}/);
});

test("MCP Terraform: saved destroy plan with storage warnings, single-use apply, validation, failures", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tf-"));
  const log = path.join(dir, "calls.jsonl");
  const keys = ["OPENSPHERE_TERRAFORM_RUNNER", "OPENSPHERE_TERRAFORM_DIR", "OPENSPHERE_TERRAFORM_WORKSPACES", "FAKE_TF_LOG"] as const;
  const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  Object.assign(process.env, {
    OPENSPHERE_TERRAFORM_RUNNER: JSON.stringify([process.execPath, FAKE]),
    OPENSPHERE_TERRAFORM_DIR: "infrastructure/lab/compute",
    OPENSPHERE_TERRAFORM_WORKSPACES: "default,lab,broken",
    FAKE_TF_LOG: log,
  });
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, mcpToolProfile: "full" });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const login = async (username: string) =>
      ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const admin = await login("admin");
    const rpc = async (token: string, method: string, params: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()) as Json).result;
    const mcp = (name: string, args: Json, token = admin) => rpc(token, "tools/call", { name, arguments: args });

    const names = ((await rpc(admin, "tools/list", {})).tools as Json[]).map((t) => t.name);
    for (const n of ["opensphere_terraform_plan", "opensphere_terraform_apply", "opensphere_list_vm_media"]) assert.ok(names.includes(n), `${n} is listed for an Administrator`);

    // Destroy plan: summary, every address, storage resources called out.
    const planned = await mcp("opensphere_terraform_plan", { workspace: "lab", destroy: true });
    assert.notEqual(planned.isError, true, JSON.stringify(planned.content));
    const plan = planned.structuredContent.driver_tasks[0].result as Json;
    assert.equal(plan.status, "ready");
    assert.deepEqual(plan.summary, { add: 0, change: 0, destroy: 3, replace: 0 });
    assert.deepEqual(plan.storage_changes.map((c: Json) => c.address), ["vsphere_file.win11_iso"]);
    assert.equal(plan.storage_safe, false);
    assert.deepEqual(plan.changes_by_type, { "vsphere_virtual_machine delete": 2, "vsphere_file delete": 1 });
    const keys = Object.keys(plan);
    assert.ok(keys.indexOf("storage_changes") < keys.indexOf("changes") && keys.indexOf("summary") < keys.indexOf("changes"), "verdict first: tool results get cut to a size limit");
    assert.ok(JSON.stringify(plan).slice(0, 12_000).includes('"storage_safe"'), "the storage verdict survives the assistant's 12k cut");
    assert.equal(planned.structuredContent.plan_id, plan.plan_id);

    // Dry run of apply shows the same plan and warns; nothing ran.
    const callsBefore = fs.readFileSync(log, "utf8").trim().split("\n").length;
    const dry = (await mcp("opensphere_terraform_apply", { plan_id: plan.plan_id, dry_run: true })).structuredContent;
    assert.equal(dry.valid, true, JSON.stringify(dry.errors));
    assert.match(dry.warnings.join(" "), /Destroy plan: permanently deletes 3/);
    assert.match(dry.warnings.join(" "), /vsphere_file\.win11_iso/);
    assert.equal(fs.readFileSync(log, "utf8").trim().split("\n").length, callsBefore, "dry run did not call Terraform");

    // Apply once; a second apply with the same plan_id is refused.
    const applied = await mcp("opensphere_terraform_apply", { plan_id: plan.plan_id });
    assert.notEqual(applied.isError, true, JSON.stringify(applied.content));
    assert.match(applied.structuredContent.driver_tasks[0].result.detail, /Apply complete! Resources: 0 added, 0 changed, 3 destroyed/);
    const again = await mcp("opensphere_terraform_apply", { plan_id: plan.plan_id });
    assert.equal(again.isError, true);
    assert.match(JSON.stringify(again.content), /ERR_PLAN_REQUIRED/);

    const calls = fs.readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l) as Json);
    assert.deepEqual(calls.map((c) => [c.op, c.ws, c.dir]), [["plan-destroy", "lab", "infrastructure/lab/compute"], ["apply", "lab", "infrastructure/lab/compute"]]);
    assert.ok(calls.every((c) => c.scriptOk && c.pf === `${plan.plan_id}.tfplan`), "the real script went over stdin with the plan's file");

    // Targets are passed through; replace is counted separately.
    const targeted = (await mcp("opensphere_terraform_plan", { workspace: "default", targets: ['vsphere_virtual_machine.win10["01"]', "module.range.vsphere_virtual_machine.router"] })).structuredContent;
    assert.deepEqual(targeted.driver_tasks[0].result.summary, { add: 0, change: 0, destroy: 0, replace: 1 });
    assert.deepEqual(JSON.parse(fs.readFileSync(log, "utf8").trim().split("\n").pop()!).targets, ['vsphere_virtual_machine.win10["01"]', "module.range.vsphere_virtual_machine.router"]);

    // Validation happens before anything runs.
    const badWs = await mcp("opensphere_terraform_plan", { workspace: "prod" });
    assert.equal(badWs.isError, true);
    assert.match(JSON.stringify(badWs.content), /Unknown Terraform workspace prod/);
    const badTarget = await mcp("opensphere_terraform_plan", { workspace: "lab", targets: ["a.b; rm -rf /"] });
    assert.equal(badTarget.isError, true);
    assert.match(JSON.stringify(badTarget.content), /Invalid -target address/);

    // A failing plan is a tool error carrying Terraform's message, and its plan_id can't be applied.
    const broken = await mcp("opensphere_terraform_plan", { workspace: "broken", destroy: true });
    assert.equal(broken.isError, true);
    assert.match(JSON.stringify(broken.content), /locked by another process/);

    // Terraform is Administrator-only; reading media is read-only.
    const def = (n: string) => MCP_TOOLS.find((t) => t.name === n)!;
    assert.deepEqual([def("opensphere_terraform_plan").minRole, def("opensphere_terraform_apply").minRole], ["Administrator", "Administrator"]);
    assert.deepEqual([def("opensphere_terraform_apply").mutating, def("opensphere_terraform_apply").destructive, def("opensphere_list_vm_media").mutating], [true, true, false]);
  } finally {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
    await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
