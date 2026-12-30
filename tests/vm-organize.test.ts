import assert from "node:assert/strict";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Json = Record<string, any>;

test("Organizing VMs: auto-sort by owner and group, rules, and on-demand changes over MCP and REST", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const H = { authorization: `Bearer ${admin}`, "content-type": "application/json" };
    const api = async (method: string, p: string, body?: unknown) => {
      const r = await fetch(`${base}${p}`, { method, headers: { ...H, "idempotency-key": crypto.randomUUID() }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, json: (await r.json()) as Json };
    };
    const mcp = async (name: string, args: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { ...H, accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) })).json()) as Json).result;
    const vms = async () => (await api("GET", "/api/v1/inventory")).json.vms as Json[];
    const byName = async (n: string) => (await vms()).find((v) => v.name === n)!;

    // Built-in sorting: every VM has a group; starter rules exist.
    const rules = (await api("GET", "/api/v1/sort-rules")).json.items as Json[];
    assert.ok(rules.some((r) => r.value === "Demo lab") && rules.some((r) => r.value === "Templates"));
    assert.ok((await vms()).every((v) => typeof v.group === "string" && v.group.length > 0));

    // A VM someone creates is theirs.
    const inv = (await api("GET", "/api/v1/inventory")).json;
    const created = await api("POST", "/api/v1/vms", { name: "demo-new-box", host_id: inv.hosts[0].id, datastore_id: inv.datastores[0].id, network_id: inv.networks[0].id, vcpus: 1, memory_mb: 512, disk_gb: 1 });
    assert.ok(created.status < 300, JSON.stringify(created.json));
    let box = await byName("demo-new-box");
    assert.equal(box.owner, "admin");
    assert.equal(box.group, "Demo lab", "starter group rule ^demo- applies immediately");
    assert.match(box.group_source, /^rule:/);

    // Owner rules sort imported/unowned VMs automatically.
    const plan = (await mcp("opensphere_sort_rules", { action: "add", kind: "owner", pattern: "^ubuntu-", value: "Tim", dry_run: true })).structuredContent;
    assert.equal(plan.valid, true);
    assert.ok(plan.plan.matches_now.includes("ubuntu-app-01"));
    const added = (await mcp("opensphere_sort_rules", { action: "add", kind: "owner", pattern: "^ubuntu-", value: "Tim" })).structuredContent;
    assert.equal((await byName("ubuntu-app-01")).owner, "Tim");
    assert.match((await byName("ubuntu-app-01")).owner_source, /^rule:/);

    // Ask for it: move VMs by name pattern; a hand-set value beats the rules.
    const dry = (await mcp("opensphere_organize_vms", { name_pattern: "^ubuntu-app", owner: "Sam", group: "Web tier", dry_run: true })).structuredContent;
    assert.deepEqual(dry.plan.would_update.map((v: Json) => v.name), ["ubuntu-app-01"]);
    const done = await mcp("opensphere_organize_vms", { name_pattern: "^ubuntu-app", owner: "Sam", group: "Web tier" });
    assert.notEqual(done.isError, true, JSON.stringify(done.content));
    let app1 = await byName("ubuntu-app-01");
    assert.deepEqual([app1.owner, app1.owner_source, app1.group, app1.group_source], ["Sam", "manual", "Web tier", "manual"]);

    // Hand it back to the rules (null), over REST this time.
    const reset = await api("POST", `/api/v1/vms/${app1.id}/organize`, { owner: null, group: null });
    assert.equal(reset.status, 200);
    app1 = await byName("ubuntu-app-01");
    assert.equal(app1.owner, "Tim", "back to the owner rule");
    assert.equal(app1.group_source === "manual", false);

    // Removing the rule un-assigns it again; bad input is refused.
    await mcp("opensphere_sort_rules", { action: "remove", rule_id: added.id });
    assert.equal((await byName("ubuntu-app-01")).owner ?? null, null);
    const bad = await mcp("opensphere_sort_rules", { action: "add", kind: "group", pattern: "(unclosed", value: "X" });
    assert.equal(bad.isError, true);
    const nothing = await mcp("opensphere_organize_vms", { name_pattern: "^no-such-vm$", owner: "Sam" });
    assert.equal(nothing.isError, true);
  } finally {
    await app.close();
  }
});

test("list_vms: effective group/owner in rows, group filter, and count_by totals for charts", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const mcp = async (args: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "opensphere_list_vms", arguments: args } }) })).json()) as Json).result.structuredContent;
    const rows = await mcp({ limit: 50 });
    assert.ok(rows.items.every((v: Json) => typeof v.group === "string" && "owner" in v && "protected" in v));
    const counts = await mcp({ count_by: "group" });
    assert.equal(counts.total, rows.total);
    assert.equal(counts.counts.reduce((s: number, c: Json) => s + c.total, 0), rows.total, "totals add up");
    const first = counts.counts[0];
    const filtered = await mcp({ group: first.value, limit: 200 });
    assert.equal(filtered.total, first.total, "group filter matches its count");
    const byState = await mcp({ count_by: "power_state" });
    assert.ok(byState.counts.every((c: Json) => ["poweredOn", "poweredOff", "suspended"].includes(c.value)));
  } finally {
    await app.close();
  }
});
