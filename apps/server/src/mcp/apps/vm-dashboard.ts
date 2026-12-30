/**
 * MCP App (io.modelcontextprotocol/ui, spec 2026-01-26): an interactive VM table that hosts render
 * inline for opensphere_list_vms results. Self-contained (inline JS/CSS) because the default MCP Apps
 * CSP allows no network access; all data flows through the host over postMessage JSON-RPC:
 *   view -> host  ui/initialize, ui/notifications/initialized, tools/call, ui/notifications/size-changed
 *   host -> view  ui/notifications/tool-result (the opensphere_list_vms result)
 * The "Preview power off" action only issues dry_run calls; it never changes state.
 */
export const VM_DASHBOARD_URI = "ui://opensphere/vm-dashboard";
export const MCP_APP_MIME_TYPE = "text/html;profile=mcp-app";
export const MCP_APPS_PROTOCOL_VERSION = "2026-01-26";

export const VM_DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OpenSphere VMs</title>
<style>
  :root { color-scheme: light dark; --fg:#1b1f24; --muted:#5b6470; --line:#d8dde3; --bg:#ffffff; --on:#1a7f37; --off:#8c959f; --warn:#9a6700; }
  @media (prefers-color-scheme: dark) { :root { --fg:#e6edf3; --muted:#9da7b3; --line:#30363d; --bg:#0d1117; --on:#3fb950; --off:#6e7681; --warn:#d29922; } }
  * { box-sizing: border-box; }
  body { margin:0; padding:12px; font:13px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; color:var(--fg); background:var(--bg); }
  header { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px; }
  h1 { font-size:14px; margin:0; font-weight:600; }
  .meta { color:var(--muted); font-size:12px; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); white-space:nowrap; }
  th { color:var(--muted); font-weight:500; font-size:12px; }
  td.num { font-variant-numeric: tabular-nums; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; background:var(--off); }
  .dot.on { background:var(--on); } .dot.suspended { background:var(--warn); }
  button { font:inherit; padding:3px 9px; border:1px solid var(--line); border-radius:6px; background:transparent; color:var(--fg); cursor:pointer; }
  button:hover { border-color:var(--muted); }
  button:disabled { opacity:.5; cursor:default; }
  #plan { margin-top:10px; padding:8px; border:1px solid var(--line); border-radius:6px; white-space:pre-wrap; font:12px/1.4 ui-monospace, monospace; display:none; }
  .wrap { overflow-x:auto; }
</style>
</head>
<body>
<header>
  <div><h1>Virtual machines</h1><div class="meta" id="meta">Waiting for data from the host…</div></div>
  <button id="refresh" type="button">Refresh</button>
</header>
<div class="wrap"><table>
  <thead><tr><th>Name</th><th>State</th><th>Host</th><th>vCPU</th><th>Memory</th><th>IP</th><th></th></tr></thead>
  <tbody id="rows"></tbody>
</table></div>
<div id="plan" role="status"></div>
<script>
(function () {
  var nextId = 1, pending = {};
  function post(msg) { window.parent.postMessage(msg, "*"); }
  function request(method, params) {
    var id = nextId++;
    post({ jsonrpc: "2.0", id: id, method: method, params: params || {} });
    return new Promise(function (resolve, reject) { pending[id] = { resolve: resolve, reject: reject }; });
  }
  function notify(method, params) { post({ jsonrpc: "2.0", method: method, params: params || {} }); }
  function esc(v) { return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function dataOf(result) {
    if (!result) return null;
    if (result.structuredContent) return result.structuredContent;
    var t = result.content && result.content[0] && result.content[0].text;
    try { return t ? JSON.parse(t) : null; } catch (e) { return null; }
  }
  function resize() { notify("ui/notifications/size-changed", { width: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight }); }
  function render(result) {
    var data = dataOf(result), rows = document.getElementById("rows"), meta = document.getElementById("meta");
    if (!data || !Array.isArray(data.items)) { meta.textContent = result && result.isError ? "The tool reported an error." : "No VM data in this result."; resize(); return; }
    rows.innerHTML = data.items.map(function (vm) {
      var cls = vm.power_state === "poweredOn" ? "on" : vm.power_state === "suspended" ? "suspended" : "";
      return "<tr><td>" + esc(vm.name) + "</td><td><span class=\\"dot " + cls + "\\"></span>" + esc(vm.power_state) + "</td><td>" + esc(vm.host_id) +
        "</td><td class=\\"num\\">" + esc(vm.vcpus) + "</td><td class=\\"num\\">" + (vm.memory_mb ? esc(Math.round(vm.memory_mb / 1024)) + " GB" : "") +
        "</td><td>" + esc(vm.ip_address) + "</td><td>" + (vm.power_state === "poweredOn" ? "<button type=\\"button\\" data-preview=\\"" + esc(vm.id) + "\\">Preview power off</button>" : "") + "</td></tr>";
    }).join("");
    meta.textContent = data.items.length + " of " + data.total + " VMs" + (data.next_cursor ? " (more available)" : "");
    resize();
  }
  window.addEventListener("message", function (ev) {
    if (ev.source !== window.parent) return;
    var m = ev.data;
    if (!m || m.jsonrpc !== "2.0") return;
    if (m.id != null && pending[m.id] && (m.result !== undefined || m.error !== undefined)) {
      var p = pending[m.id]; delete pending[m.id];
      if (m.error) p.reject(m.error); else p.resolve(m.result);
      return;
    }
    if (m.method === "ui/notifications/tool-result") render(m.params);
    else if (m.id != null && m.method) post({ jsonrpc: "2.0", id: m.id, result: {} });
  });
  document.getElementById("refresh").addEventListener("click", function () {
    var b = this; b.disabled = true;
    request("tools/call", { name: "opensphere_list_vms", arguments: { limit: 50 } }).then(render, function (e) {
      document.getElementById("meta").textContent = "Refresh failed: " + ((e && e.message) || "error");
    }).then(function () { b.disabled = false; });
  });
  document.getElementById("rows").addEventListener("click", function (ev) {
    var id = ev.target && ev.target.getAttribute && ev.target.getAttribute("data-preview");
    if (!id) return;
    var plan = document.getElementById("plan");
    request("tools/call", { name: "opensphere_power_vm", arguments: { vm_id: id, action: "off", dry_run: true } }).then(function (r) {
      var d = dataOf(r) || {};
      plan.style.display = "block";
      plan.textContent = (d.valid ? "Plan is valid. " : "Plan is invalid. ") + "Nothing has changed.\\n" + JSON.stringify(d.plan || d, null, 2);
      resize();
    });
  });
  request("ui/initialize", {
    appInfo: { name: "opensphere-vm-dashboard", title: "OpenSphere VMs", version: "3.0.0" },
    appCapabilities: { availableDisplayModes: ["inline"] },
    protocolVersion: "${MCP_APPS_PROTOCOL_VERSION}"
  }).then(function () { notify("ui/notifications/initialized"); resize(); });
})();
</script>
</body>
</html>
`;
