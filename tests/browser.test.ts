import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { browserExecutableCandidates, parseKey, userDataDirCandidates } from "../apps/server/src/browser/browser-bridge.js";

type Json = Record<string, any>;

test("browser bridge: key parsing and profile discovery", () => {
  assert.deepEqual(parseKey("Enter"), { key: "Enter", code: "Enter", keyCode: 13, text: "\r", modifiers: 0 });
  assert.deepEqual(parseKey("Control+a"), { key: "a", code: "KeyA", keyCode: 65, text: undefined, modifiers: 2 });
  assert.equal(parseKey("Shift+Tab").modifiers, 8);
  assert.throws(() => parseKey("Hyper+x"), /Unknown modifier/);
  assert.throws(() => parseKey("F13"), /Unknown key/);
  const win = userDataDirCandidates({ LOCALAPPDATA: "C:\\L", OPENSPHERE_BROWSER_USER_DATA_DIR: "D:\\p" }, "win32", "C:\\Users\\u");
  assert.equal(win[0]!.dir, "D:\\p", "configured profile first");
  assert.ok(win.some((c) => c.dir === path.join("C:\\L", "Google", "Chrome", "User Data")));
  assert.ok(userDataDirCandidates({}, "darwin", "/Users/u").some((c) => c.dir === path.join("/Users/u", "Library", "Application Support", "Google", "Chrome")));
  assert.equal(browserExecutableCandidates({ OPENSPHERE_BROWSER_EXECUTABLE: "/opt/x" }, "linux")[0], "/opt/x");
});

const PAGE = `<!doctype html><title>Order form</title>
<style>#cover{position:fixed;inset:auto 0 0 0;height:60px;background:#fff}</style>
<h1>Order</h1>
<label>Name <input id="name"></label>
<label>Colour <select id="colour"><option value="r">Red</option><option value="b">Blue</option></select></label>
<label><input type="checkbox" id="gift"> Gift wrap</label>
<button id="save" onclick="document.getElementById('out').textContent='Saved: '+document.getElementById('name').value+' / '+colour.value+' / '+(gift.checked?'yes':'no')">Save</button>
<p id="out"></p>
<form action="/results"><input name="q" placeholder="Search"></form>
<a href="/results?q=link">Results page</a>
<div style="height:2000px"></div>
<button onclick="document.title='hidden clicked'">Covered button</button><div id="cover"></div>`;

function findChrome(): string | null {
  return browserExecutableCandidates().find((p) => fs.existsSync(p)) ?? null;
}

async function startHeadlessChrome(exe: string): Promise<{ ws: string; port: number; proc: ChildProcess; dir: string }> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "os-chrome-"));
  const proc = spawn(exe, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "about:blank"], { stdio: "ignore" });
  for (let i = 0; i < 150; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try {
      const [port, p] = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8").split(/\r?\n/);
      if (port && p) return { ws: `ws://127.0.0.1:${port}${p}`, port: Number(port), proc, dir };
    } catch {
      /* not yet */
    }
  }
  proc.kill();
  throw new Error("headless Chrome did not start");
}

const exe = findChrome();

test("MCP browser tools drive a real Chrome: open, observe, fill, select, check, click, press, navigate, borrow, close", { skip: exe ? false : "no Chrome/Edge/Brave on this machine" }, async () => {
  const site = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    if (req.url?.startsWith("/results")) res.end(`<!doctype html><title>Results</title><p>You searched ${new URL(req.url, "http://x").searchParams.get("q")}</p>`);
    else if (req.url === "/borrow") res.end("<!doctype html><title>Borrow me</title><p>user tab</p>");
    else if (req.url === "/console") res.end(fs.readFileSync("apps/web/index.html"));
    else res.end(PAGE);
  });
  await new Promise<void>((r) => site.listen(0, "127.0.0.1", () => r()));
  const siteUrl = `http://127.0.0.1:${(site.address() as { port: number }).port}`;
  const chrome = await startHeadlessChrome(exe!);
  const keys = ["OPENSPHERE_BROWSER_CDP_URL", "OPENSPHERE_BROWSER"] as const;
  const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.OPENSPHERE_BROWSER_CDP_URL = chrome.ws;
  process.env.OPENSPHERE_BROWSER = "auto";
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, mcpToolProfile: "full" });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;
  try {
    const admin = ((await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as Json).access_token as string;
    const rpc = async (method: string, params: Json) =>
      ((await (await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()) as Json).result;
    const call = async (name: string, args: Json) => {
      const r = await rpc("tools/call", { name, arguments: args });
      assert.notEqual(r.isError, true, `${name}: ${JSON.stringify(r.content)}`);
      return r.structuredContent as Json;
    };
    const result = async (name: string, args: Json) => (await call(name, args)).driver_tasks[0].result as Json;
    const el = (obs: Json, pred: (e: Json) => boolean) => {
      const e = (obs.elements as Json[]).find(pred);
      assert.ok(e, `element not found in ${JSON.stringify(obs.elements)}`);
      return e!.id as number;
    };

    const names = ((await rpc("tools/list", {})).tools as Json[]).map((t) => t.name);
    for (const n of ["opensphere_browser_status", "opensphere_browser_open", "opensphere_browser_observe", "opensphere_browser_act", "opensphere_browser_tab", "opensphere_browser_evaluate"]) assert.ok(names.includes(n), n);

    const before = await (await fetch(`${base}/api/v1/browser/status`, { headers: { authorization: `Bearer ${admin}` } })).json() as Json;
    assert.equal(before.connected, false, "status does not connect by itself");
    assert.equal(before.setup.user_chrome.link, "chrome://inspect/#remote-debugging");

    let obs = await result("opensphere_browser_open", { url: siteUrl });
    assert.equal(obs.title, "Order form");
    assert.equal(obs.owned, true);
    assert.match(obs.browser, /Configured browser/);
    assert.match(obs.text, /Order/);
    const tab = obs.tab_id as string;

    // Dry run says what it would do and touches nothing.
    const nameId = el(obs, (e) => e.tag === "input" && e.name === "Name");
    const dry = await call("opensphere_browser_act", { tab_id: tab, action: "fill", element_id: nameId, value: "Ada", dry_run: true });
    assert.equal(dry.valid, true);
    assert.equal(dry.plan.element.name, "Name");

    obs = (await result("opensphere_browser_act", { tab_id: tab, action: "fill", element_id: nameId, value: "Ada" })).observation;
    assert.equal(obs.elements.find((e: Json) => e.id === nameId).value, "Ada");
    obs = (await result("opensphere_browser_act", { tab_id: tab, action: "select", element_id: el(obs, (e) => e.tag === "select"), value: "blue" })).observation;
    obs = (await result("opensphere_browser_act", { tab_id: tab, action: "check", element_id: el(obs, (e) => e.type === "checkbox") })).observation;
    assert.equal(obs.elements.find((e: Json) => e.type === "checkbox").checked, true);
    const again = await result("opensphere_browser_act", { tab_id: tab, action: "check", element_id: el(obs, (e) => e.type === "checkbox"), observe: false });
    assert.equal(again.result, "already checked");
    obs = (await result("opensphere_browser_act", { tab_id: tab, action: "click", element_id: el(obs, (e) => e.name === "Save") })).observation;
    assert.match(obs.text, /Saved: Ada \/ b \/ yes/, "real mouse click ran the page's handler");

    // A covered element falls back to its own click().
    const covered = await result("opensphere_browser_act", { tab_id: tab, action: "click", element_id: el(obs, (e) => e.name === "Covered button") });
    assert.match(covered.result, /covered/);
    assert.equal(covered.observation.title, "hidden clicked");

    // Typing then Enter submits the form and the tab follows the navigation.
    const q = el(covered.observation, (e) => e.name === "Search");
    await result("opensphere_browser_act", { tab_id: tab, action: "fill", element_id: q, value: "isos", observe: false });
    obs = (await result("opensphere_browser_act", { tab_id: tab, action: "press", element_id: q, key: "Enter" })).observation;
    assert.equal(obs.title, "Results");
    assert.match(obs.text, /You searched isos/);

    obs = (await result("opensphere_browser_tab", { tab_id: tab, action: "back" })).observation;
    assert.equal(obs.url, `${siteUrl}/`, "back returns to the form (restored as it was, script-set title included)");
    const ev = await result("opensphere_browser_evaluate", { tab_id: tab, expression: "Promise.resolve(document.querySelectorAll('label').length)" });
    assert.equal(ev.value, 3);
    const thrown = await rpc("tools/call", { name: "opensphere_browser_evaluate", arguments: { tab_id: tab, expression: "nope.x" } });
    assert.equal(thrown.isError, true);
    assert.match(JSON.stringify(thrown.content), /Failed: browser\.evaluate: Script threw: ReferenceError/);

    // Borrow a tab the "user" already has open; closing only releases it.
    await fetch(`http://127.0.0.1:${chrome.port}/json/new?${siteUrl}/borrow`, { method: "PUT" });
    for (let i = 0; i < 50; i++) {
      const list = (await (await fetch(`http://127.0.0.1:${chrome.port}/json/list`)).json()) as Json[];
      if (list.some((t) => t.title === "Borrow me")) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const borrowed = await result("opensphere_browser_open", { attach_to: "borrow me" });
    assert.equal(borrowed.owned, false);
    assert.equal(borrowed.title, "Borrow me");
    const rel = await result("opensphere_browser_tab", { tab_id: borrowed.tab_id, action: "close" });
    assert.match(rel.result, /released/);
    const status = await result("opensphere_browser_status", {});
    assert.equal(status.connected, true);
    assert.ok((status.open_tabs as Json[]).some((t) => t.title === "Borrow me"), "the borrowed tab is still open");

    const closed = await result("opensphere_browser_tab", { tab_id: tab, action: "close" });
    assert.equal(closed.result, "closed");
    const gone = await rpc("tools/call", { name: "opensphere_browser_observe", arguments: { tab_id: tab } });
    assert.equal(gone.isError, true);
    assert.match(JSON.stringify(gone.content), /Unknown tab/);

    // Disconnect over REST; the next tool call reconnects by itself.
    await fetch(`${base}/api/v1/browser/disconnect`, { method: "POST", headers: { authorization: `Bearer ${admin}` } });
    const reopened = await result("opensphere_browser_open", { url: `${siteUrl}/results?q=again` });
    assert.match(reopened.text, /You searched again/);

    // The OpenSphere console is off limits: an agent there could approve its own missions.
    const refused = async (name: string, args: Json) => {
      const r = await rpc("tools/call", { name, arguments: args });
      assert.equal(r.isError, true, name);
      assert.match(JSON.stringify(r.content), /cannot use the OpenSphere console/, name);
    };
    await refused("opensphere_browser_open", { url: `${siteUrl}/console` });
    const reach = (await result("opensphere_browser_open", { url: siteUrl })).tab_id as string;
    await refused("opensphere_browser_tab", { tab_id: reach, action: "navigate", url: `${siteUrl}/console` });
    const dropped = await rpc("tools/call", { name: "opensphere_browser_observe", arguments: { tab_id: reach } });
    assert.match(JSON.stringify(dropped.content), /Unknown tab/, "a refused tab is let go");
    // A tab that turns into the console after it was opened, here by holding its session, is refused by every tool.
    for (const [name, args] of [
      ["opensphere_browser_observe", {}],
      ["opensphere_browser_evaluate", { expression: "1" }],
      ["opensphere_browser_act", { action: "press", key: "Enter" }],
      ["opensphere_browser_tab", { action: "reload" }],
    ] as const) {
      const { tab_id } = await result("opensphere_browser_open", { url: siteUrl });
      await result("opensphere_browser_evaluate", { tab_id, expression: "sessionStorage.setItem('opensphere_token', 'x')" });
      await refused(name, { tab_id, ...args });
    }
  } finally {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
    await app.close();
    site.close();
    const exited = new Promise((r) => chrome.proc.once("exit", r));
    chrome.proc.kill();
    await exited;
    // Chrome's helper processes let go of the profile a moment after the main process exits.
    await fs.promises.rm(chrome.dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  }
});
