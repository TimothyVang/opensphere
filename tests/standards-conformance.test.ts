/**
 * Conformance against official artifacts, offline:
 *   - MCP Server Card, MCP Registry server.json, and OpenAPI 3.2 against their official JSON Schemas
 *     (vendored in tests/fixtures/schemas, see SOURCES.md)
 *   - the MCP App driven by the official @modelcontextprotocol/ext-apps AppBridge host
 *   - mcp.server.operation.duration recorded through the real OpenTelemetry metrics SDK
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import Ajv2020 from "ajv/dist/2020.js";
import Ajv07 from "ajv";
import addFormats from "ajv-formats";
import { metrics } from "@opentelemetry/api";
import { AggregationTemporality, InMemoryMetricExporter, MeterProvider, PeriodicExportingMetricReader } from "@opentelemetry/sdk-metrics";
import { AppBridge } from "@modelcontextprotocol/ext-apps/app-bridge";
import { createOpenSphereApp } from "../apps/server/src/index.js";

type Json = Record<string, any>;
const schema = (f: string) => JSON.parse(fs.readFileSync(path.resolve("tests/fixtures/schemas", f), "utf-8")) as Json;

// Real OpenTelemetry metrics SDK for this process.
const metricExporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
const metricReader = new PeriodicExportingMetricReader({ exporter: metricExporter, exportIntervalMillis: 60_000 });
metrics.setGlobalMeterProvider(new MeterProvider({ readers: [metricReader] }));

async function startApp() {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  const token = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json)
    .access_token as string;
  const mcp = async (method: string, params: unknown) => {
    const j = (await (await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params }) })).json()) as Json;
    if (j.error) throw new Error(j.error.message);
    return j.result;
  };
  return { app, base, mcp };
}

test("Official schemas: MCP Server Card, MCP Registry server.json, OpenAPI 3.2", async () => {
  const { app, base } = await startApp();
  try {
    const ajv2020 = new Ajv2020({ strict: false, allErrors: true, logger: false });
    addFormats(ajv2020);
    const cardSchema = schema("mcp-server-card.schema.json");
    const validateCard = ajv2020.compile({ ...cardSchema, $ref: cardSchema.$ref ?? "#/$defs/ServerCard" });
    const card = (await (await fetch(`${base}/mcp/server-card`)).json()) as Json;
    assert.ok(validateCard(card), JSON.stringify(validateCard.errors));
    assert.equal(validateCard({ ...card, name: undefined }), false, "negative control");

    const ajv07 = new Ajv07({ strict: false, allErrors: true, logger: false });
    addFormats(ajv07);
    const validateRegistry = ajv07.compile(schema("mcp-registry-server-2025-12-11.schema.json"));
    assert.ok(validateRegistry(JSON.parse(fs.readFileSync(path.resolve("server.json"), "utf-8"))), JSON.stringify(validateRegistry.errors));

    const validateOas = new Ajv2020({ strict: false, allErrors: true, logger: false }).compile(schema("oas-3.2-2025-11-23.schema.json"));
    const openapi = (await (await fetch(`${base}/api/v1/openapi.json`)).json()) as Json;
    assert.equal(openapi.openapi, "3.2.0");
    assert.ok(validateOas(openapi), JSON.stringify(validateOas.errors?.slice(0, 5)));
    assert.equal(validateOas({ ...openapi, info: undefined }), false, "negative control");
  } finally {
    await app.close();
  }
});

test("MCP Apps: the VM dashboard runs against the official ext-apps AppBridge host", async () => {
  const { app, mcp } = await startApp();
  try {
    const tools = await mcp("tools/list", {});
    const uri = tools.tools.find((t: Json) => t.name === "opensphere_list_vms")._meta.ui.resourceUri;
    const resource = (await mcp("resources/read", { uri })).contents[0];
    assert.equal(resource.mimeType, "text/html;profile=mcp-app");
    const script = /<script>([\s\S]*)<\/script>/.exec(resource.text)![1];

    // Minimal DOM; the view's postMessage is wired to the bridge through an in-memory transport.
    const el = () => ({ innerHTML: "", textContent: "", style: {} as Json, disabled: false, listeners: {} as Record<string, (...a: unknown[]) => void>, addEventListener(t: string, f: (...a: unknown[]) => void) { this.listeners[t] = f; } });
    const els: Record<string, ReturnType<typeof el>> = { meta: el(), rows: el(), refresh: el(), plan: el() };
    const viewListeners: Array<(ev: Json) => void> = [];
    const parent: Json = {};
    const transport: Json = {
      async start() {},
      async send(msg: unknown) {
        queueMicrotask(() => viewListeners.forEach((f) => f({ source: parent, data: structuredClone(msg) })));
      },
      async close() {},
    };
    parent.postMessage = (msg: unknown) => queueMicrotask(() => transport.onmessage?.(structuredClone(msg)));
    const bridge = new AppBridge(null, { name: "opensphere-test-host", version: "1.0.0" }, { serverTools: {} });
    const calls: Json[] = [];
    // resolved once the preview's tools/call has returned and its reply has been delivered to the view
    const previewed = Promise.withResolvers<void>();
    bridge.oncalltool = async (params: Json) => {
      calls.push(params);
      const out = await mcp("tools/call", params);
      if (params.name === "opensphere_power_vm") setImmediate(previewed.resolve);
      return out;
    };
    let sized: Json | null = null;
    bridge.onsizechange = (s: Json) => {
      sized = s;
    };
    const initialized = new Promise<void>((resolve) => {
      bridge.oninitialized = () => resolve();
    });
    await bridge.connect(transport as never);
    vm.runInNewContext(script, {
      window: { parent, addEventListener: (t: string, f: (ev: Json) => void) => t === "message" && viewListeners.push(f) },
      document: { getElementById: (id: string) => els[id], documentElement: { scrollWidth: 640, scrollHeight: 320 } },
      JSON,
      Promise,
      String,
      Math,
      Array,
      Object,
      console,
    });
    await initialized;

    const result = await mcp("tools/call", { name: "opensphere_list_vms", arguments: { limit: 50 } });
    await bridge.sendToolResult(result);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal([...els.rows.innerHTML.matchAll(/<tr>/g)].length, 5, "renders every VM from the host-delivered result");
    assert.equal(els.meta.textContent, "5 of 5 VMs");
    assert.ok(sized, "reports its size to the host");

    const vmId = result.structuredContent.items.find((v: Json) => v.power_state === "poweredOn").id;
    els.rows.listeners.click({ target: { getAttribute: (a: string) => (a === "data-preview" ? vmId : null) } });
    await previewed.promise;
    assert.deepEqual(calls.at(-1), { name: "opensphere_power_vm", arguments: { vm_id: vmId, action: "off", dry_run: true } }, "preview is a dry_run tools/call through the host");
    assert.match(els.plan.textContent, /^Plan is valid\. Nothing has changed\./);
    const after = (await mcp("tools/call", { name: "opensphere_list_vms", arguments: { fields: ["id", "power_state"] } })).structuredContent.items.find((v: Json) => v.id === vmId);
    assert.equal(after.power_state, "poweredOn", "the preview changed nothing");
  } finally {
    await app.close();
  }
});

test("OpenTelemetry metrics SDK: mcp.server.operation.duration with bounded labels", async () => {
  const { app, mcp } = await startApp();
  try {
    await mcp("tools/list", {});
    await mcp("tools/call", { name: "opensphere_inventory", arguments: {} });
    await mcp("tools/call", { name: "definitely-not-a-tool-" + Math.random(), arguments: {} }).catch(() => undefined);
    await metricReader.forceFlush();
    const points = metricExporter
      .getMetrics()
      .flatMap((rm) => rm.scopeMetrics)
      .flatMap((sm) => sm.metrics)
      .filter((m) => m.descriptor.name === "mcp.server.operation.duration")
      .flatMap((m) => m.dataPoints as Array<{ attributes: Record<string, unknown> }>);
    assert.ok(points.length >= 2, "histogram recorded");
    const labels = points.map((p) => p.attributes);
    assert.ok(labels.some((a) => a["mcp.method.name"] === "tools/call" && a["gen_ai.tool.name"] === "opensphere_inventory"));
    assert.ok(labels.some((a) => a["gen_ai.tool.name"] === "other"), "unknown tool names collapse to 'other'");
    assert.ok(!labels.some((a) => String(a["gen_ai.tool.name"]).startsWith("definitely-not")), "no caller-controlled label values");
  } finally {
    await app.close();
  }
});
