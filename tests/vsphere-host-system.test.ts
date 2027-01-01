import assert from "node:assert/strict";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import {
  EsxiBridgeAdapter,
  HypervisorDriverRegistry,
  type HypervisorHost,
} from "../apps/server/src/drivers/index.js";
import { VcenterTransport, xmlTag, xmlUnescape, xmlAllBlocks } from "../apps/server/src/drivers/vcenter/transport.js";
import {
  listEsxiFirewallRulesets,
  listEsxiHostNodes,
  listEsxiHostServices,
  manageEsxiFirewallRuleset,
  manageEsxiHostService,
  powerEsxiHost,
  resolveTargetEsxiHostRef,
  setEsxiMaintenanceMode,
} from "../apps/server/src/drivers/vcenter/host-system.js";
import { hostSystemRestHandler } from "../apps/server/src/virtualization/vcenter-host-system.js";
import { hostSystemMcpModule } from "../apps/server/src/mcp/tools-host-system.js";
import { PARITY_MCP_MODULES, PARITY_REST_HANDLERS } from "../apps/server/src/virtualization/parity-registry.js";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";

if (!PARITY_REST_HANDLERS.includes(hostSystemRestHandler)) {
  PARITY_REST_HANDLERS.push(hostSystemRestHandler);
}
if (!PARITY_MCP_MODULES.includes(hostSystemMcpModule)) {
  PARITY_MCP_MODULES.push(hostSystemMcpModule);
  for (const tool of hostSystemMcpModule.tools) {
    if (!MCP_TOOLS.some((existing) => existing.name === tool.name)) {
      MCP_TOOLS.push(tool);
    }
  }
}

type Json = Record<string, unknown>;

interface FakeEsxiNodeState {
  ref: string;
  name: string;
  connectionState: string;
  powerState: string;
  inMaintenanceMode: boolean;
  vendor: string;
  model: string;
  cpuModel: string;
  cpuCores: number;
  cpuMhz: number;
  overallCpuUsage: number;
  memorySizeBytes: number;
  overallMemoryUsageMb: number;
  version: string;
  services: Array<{
    key: string;
    label: string;
    running: boolean;
    policy: "on" | "off" | "automatic";
  }>;
  rulesets: Array<{
    key: string;
    label: string;
    enabled: boolean;
    allowedAll: boolean;
    allowedIps: string[];
    rules: Array<{ port: number; endPort?: number; protocol: string; direction: string }>;
  }>;
}

function defaultEsxiNode(ref = "host-10", name = "esxi-01.lab.test"): FakeEsxiNodeState {
  return {
    ref,
    name,
    connectionState: "connected",
    powerState: "poweredOn",
    inMaintenanceMode: false,
    vendor: "Dell Inc.",
    model: "PowerEdge R650",
    cpuModel: "Intel(R) Xeon(R) Gold 6330 CPU @ 2.00GHz",
    cpuCores: 32,
    cpuMhz: 2000,
    overallCpuUsage: 16000,
    memorySizeBytes: 131072 * 1024 * 1024,
    overallMemoryUsageMb: 49152,
    version: "VMware ESXi 8.0.3 build-24022510",
    services: [
      { key: "TSM-SSH", label: "ESXi Shell (SSH)", running: false, policy: "off" },
      { key: "ntpd", label: "NTP Daemon", running: true, policy: "on" },
      { key: "vpxa", label: "VMware vCenter Agent", running: true, policy: "automatic" },
      { key: "hostd", label: "Host Agent", running: true, policy: "on" },
      { key: "dcui", label: "Direct Console UI", running: true, policy: "on" },
    ],
    rulesets: [
      {
        key: "sshServer",
        label: "SSH Server",
        enabled: false,
        allowedAll: true,
        allowedIps: [],
        rules: [{ port: 22, protocol: "tcp", direction: "inbound" }],
      },
      {
        key: "ntpClient",
        label: "NTP Client",
        enabled: true,
        allowedAll: true,
        allowedIps: [],
        rules: [{ port: 123, protocol: "udp", direction: "outbound" }],
      },
      {
        key: "nfsClient",
        label: "NFS Client",
        enabled: false,
        allowedAll: false,
        allowedIps: ["10.0.10.5"],
        rules: [{ port: 0, endPort: 65535, protocol: "tcp", direction: "outbound" }],
      },
    ],
  };
}

interface FakeVcenterOptions {
  nodes?: FakeEsxiNodeState[];
  failContainerView?: boolean;
  failEnterMaintenanceMessage?: string;
  onEnterMaintenance?: () => void | Promise<void>;
}

function createFakeHostSystemVcenter(opts: FakeVcenterOptions = {}) {
  const nodes = new Map<string, FakeEsxiNodeState>(
    (opts.nodes ?? [defaultEsxiNode()]).map((n) => [n.ref, structuredClone(n)]),
  );
  const calls: string[] = [];
  const soapOps: string[] = [];
  const soapBodies: Array<{ op: string; body: string }> = [];
  const taskOutcomes = new Map<string, { state: "success" | "error"; errorMsg?: string }>();
  const powerHistory: Array<{ ref: string; action: "reboot" | "shutdown"; force: boolean }> = [];
  let soapSessions = 0;
  let activeViews = 0;
  let taskSeq = 100;

  const soapEnvelope = (inner: string, cookie?: string) =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${inner}</soapenv:Body></soapenv:Envelope>`,
      {
        status: 200,
        headers: {
          "content-type": "text/xml; charset=utf-8",
          ...(cookie ? { "set-cookie": cookie } : {}),
        },
      },
    );

  const jsonResponse = (status: number, payload: unknown) =>
    new Response(JSON.stringify(payload), {
      status,
      headers: { "content-type": "application/json" },
    });

  const findNodeBySubSystem = (subRef: string, prefix: string): FakeEsxiNodeState | undefined => {
    const hostRef = subRef.startsWith(`${prefix}-`) ? subRef.slice(prefix.length + 1) : "";
    return nodes.get(hostRef);
  };

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname + url.search;
    calls.push(`${method} ${path}`);

    if (url.pathname === "/api/session" && method === "POST") {
      return jsonResponse(201, "rest-sid-1");
    }
    if (url.pathname === "/api/session" && method === "DELETE") {
      return new Response(null, { status: 204 });
    }
    if (url.pathname === "/api/vcenter/host" && method === "GET") {
      return jsonResponse(
        200,
        [...nodes.values()].map((n) => ({
          host: n.ref,
          name: n.name,
          connection_state: n.connectionState.toUpperCase(),
          power_state: n.powerState.toUpperCase(),
        })),
      );
    }

    if (url.pathname === "/sdk" && method === "POST") {
      const body = String(init?.body ?? "");
      const op = /<vim25:([A-Za-z0-9_]+)>/.exec(body)?.[1] ?? "Unknown";
      soapOps.push(op);
      soapBodies.push({ op, body });

      if (op === "RetrieveServiceContent") {
        return soapEnvelope(
          `<RetrieveServiceContentResponse><returnval><rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><viewManager type="ViewManager">ViewManager</viewManager><sessionManager type="SessionManager">SessionManager</sessionManager><about><fullName>VMware vCenter Server 8.0.3</fullName><version>8.0.3</version></about></returnval></RetrieveServiceContentResponse>`,
        );
      }

      if (op === "Login") {
        soapSessions += 1;
        return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="hs-cookie"; Path=/; HttpOnly');
      }

      const headers = init?.headers as Record<string, string> | undefined;
      const cookie = headers?.Cookie ?? headers?.cookie ?? "";
      if (!cookie.includes("vmware_soap_session=")) {
        return new Response("<faultstring>NotAuthenticated</faultstring>", { status: 500 });
      }

      if (op === "Logout") {
        soapSessions -= 1;
        return soapEnvelope("<LogoutResponse/>");
      }

      if (op === "CreateContainerView") {
        if (opts.failContainerView) {
          return new Response("<faultstring>ViewManager unavailable on standalone hostd</faultstring>", {
            status: 500,
          });
        }
        activeViews += 1;
        return soapEnvelope(
          `<CreateContainerViewResponse><returnval type="ContainerView">session-view-host</returnval></CreateContainerViewResponse>`,
        );
      }

      if (op === "DestroyView") {
        activeViews = Math.max(0, activeViews - 1);
        return soapEnvelope("<DestroyViewResponse/>");
      }

      if (op === "RetrievePropertiesEx") {
        const propType = xmlTag(body, "type")?.trim() ?? "";
        const objRefs = xmlAllBlocks(body, "obj").map((b) => xmlUnescape(xmlTag(b, "obj") ?? "").trim());

        if (propType === "ContainerView") {
          const morXml = [...nodes.keys()]
            .map((ref) => `<ManagedObjectReference type="HostSystem">${ref}</ManagedObjectReference>`)
            .join("");
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">${objRefs[0] ?? "session-view-host"}</obj><propSet><name>view</name><val>${morXml}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
          );
        }

        if (propType === "Task") {
          const taskId = objRefs[0] ?? "";
          const outcome = taskOutcomes.get(taskId) ?? { state: "success" };
          const errProp =
            outcome.state === "error"
              ? `<propSet><name>info.error</name><val><localizedMessage>${outcome.errorMsg ?? "Task failed"}</localizedMessage></val></propSet>`
              : "";
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">${taskId}</obj><propSet><name>info.state</name><val>${outcome.state}</val></propSet>${errProp}</objects></returnval></RetrievePropertiesExResponse>`,
          );
        }

        if (propType === "HostSystem") {
          const objectsXml = objRefs
            .map((ref) => {
              const n = nodes.get(ref);
              if (!n) return "";
              return `<objects><obj type="HostSystem">${n.ref}</obj>
                <propSet><name>name</name><val>${n.name}</val></propSet>
                <propSet><name>summary.runtime</name><val><connectionState>${n.connectionState}</connectionState><powerState>${n.powerState}</powerState><inMaintenanceMode>${n.inMaintenanceMode}</inMaintenanceMode></val></propSet>
                <propSet><name>summary.hardware</name><val><vendor>${n.vendor}</vendor><model>${n.model}</model><cpuModel>${n.cpuModel}</cpuModel><cpuMhz>${n.cpuMhz}</cpuMhz><numCpuCores>${n.cpuCores}</numCpuCores><memorySize>${n.memorySizeBytes}</memorySize></val></propSet>
                <propSet><name>summary.quickStats</name><val><overallCpuUsage>${n.overallCpuUsage}</overallCpuUsage><overallMemoryUsage>${n.overallMemoryUsageMb}</overallMemoryUsage></val></propSet>
                <propSet><name>summary.config.product</name><val><fullName>${n.version}</fullName><version>8.0.3</version></val></propSet>
                <propSet><name>configManager.serviceSystem</name><val type="HostServiceSystem">serviceSystem-${n.ref}</val></propSet>
                <propSet><name>configManager.firewallSystem</name><val type="HostFirewallSystem">firewallSystem-${n.ref}</val></propSet>
              </objects>`;
            })
            .join("");
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval>${objectsXml}</returnval></RetrievePropertiesExResponse>`,
          );
        }

        if (propType === "HostServiceSystem") {
          const subRef = objRefs[0] ?? "";
          const n = findNodeBySubSystem(subRef, "serviceSystem");
          const svcXml = (n?.services ?? [])
            .map(
              (s) =>
                `<HostService><key>${s.key}</key><label>${s.label}</label><running>${s.running}</running><policy>${s.policy}</policy></HostService>`,
            )
            .join("");
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="HostServiceSystem">${subRef}</obj><propSet><name>serviceInfo.service</name><val>${svcXml}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
          );
        }

        if (propType === "HostFirewallSystem") {
          const subRef = objRefs[0] ?? "";
          const n = findNodeBySubSystem(subRef, "firewallSystem");
          const rsXml = (n?.rulesets ?? [])
            .map((r) => {
              const rulesXml = r.rules
                .map(
                  (p) =>
                    `<rule><port>${p.port}</port>${p.endPort !== undefined ? `<endPort>${p.endPort}</endPort>` : ""}<direction>${p.direction}</direction><protocol>${p.protocol}</protocol></rule>`,
                )
                .join("");
              const plainIpsXml = r.allowedIps
                .filter((ip) => !ip.includes("/"))
                .map((ip) => `<ipAddress>${ip}</ipAddress>`)
                .join("");
              const cidrNetsXml = r.allowedIps
                .filter((ip) => ip.includes("/"))
                .map((cidr) => {
                  const [netAddr, prefix] = cidr.split("/");
                  return `<ipNetwork><network>${netAddr}</network><prefixLength>${prefix}</prefixLength></ipNetwork>`;
                })
                .join("");
              return `<HostFirewallRuleset><key>${r.key}</key><label>${r.label}</label><enabled>${r.enabled}</enabled>${rulesXml}<allowedHosts>${plainIpsXml}${cidrNetsXml}<allIp>${r.allowedAll}</allIp></allowedHosts></HostFirewallRuleset>`;
            })
            .join("");
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="HostFirewallSystem">${subRef}</obj><propSet><name>firewallInfo.ruleset</name><val>${rsXml}</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
          );
        }
      }

      if (op === "EnterMaintenanceMode_Task") {
        if (opts.onEnterMaintenance) {
          await opts.onEnterMaintenance();
        }
        const hostRef = xmlUnescape(xmlTag(body, "_this") ?? "").trim();
        const taskId = `task-${taskSeq++}`;
        if (opts.failEnterMaintenanceMessage) {
          taskOutcomes.set(taskId, { state: "error", errorMsg: opts.failEnterMaintenanceMessage });
        } else {
          const n = nodes.get(hostRef);
          if (n) n.inMaintenanceMode = true;
          taskOutcomes.set(taskId, { state: "success" });
        }
        return soapEnvelope(
          `<EnterMaintenanceMode_TaskResponse><returnval type="Task">${taskId}</returnval></EnterMaintenanceMode_TaskResponse>`,
        );
      }

      if (op === "ExitMaintenanceMode_Task") {
        const hostRef = xmlUnescape(xmlTag(body, "_this") ?? "").trim();
        const taskId = `task-${taskSeq++}`;
        const n = nodes.get(hostRef);
        if (n) n.inMaintenanceMode = false;
        taskOutcomes.set(taskId, { state: "success" });
        return soapEnvelope(
          `<ExitMaintenanceMode_TaskResponse><returnval type="Task">${taskId}</returnval></ExitMaintenanceMode_TaskResponse>`,
        );
      }

      if (op === "RebootHost_Task" || op === "ShutdownHost_Task") {
        const hostRef = xmlUnescape(xmlTag(body, "_this") ?? "").trim();
        const force = (xmlTag(body, "force") ?? "").trim() === "true";
        const n = nodes.get(hostRef);
        const taskId = `task-${taskSeq++}`;
        if (!force && n && !n.inMaintenanceMode) {
          taskOutcomes.set(taskId, {
            state: "error",
            errorMsg: "Host must be in maintenance mode unless force=true",
          });
        } else {
          powerHistory.push({
            ref: hostRef,
            action: op === "RebootHost_Task" ? "reboot" : "shutdown",
            force,
          });
          if (n && op === "ShutdownHost_Task") {
            n.powerState = "poweredOff";
          }
          taskOutcomes.set(taskId, { state: "success" });
        }
        return soapEnvelope(
          `<${op}Response><returnval type="Task">${taskId}</returnval></${op}Response>`,
        );
      }

      if (
        op === "StartService" ||
        op === "StopService" ||
        op === "RestartService" ||
        op === "UpdateServicePolicy"
      ) {
        const subRef = xmlUnescape(xmlTag(body, "_this") ?? "").trim();
        const svcId = xmlUnescape(xmlTag(body, "id") ?? "").trim();
        const n = findNodeBySubSystem(subRef, "serviceSystem");
        const svc = n?.services.find((s) => s.key === svcId);
        if (!svc) {
          return new Response(`<faultstring>NotFound: service ${svcId}</faultstring>`, { status: 500 });
        }
        if (op === "StartService" || op === "RestartService") svc.running = true;
        if (op === "StopService") svc.running = false;
        if (op === "UpdateServicePolicy") {
          const pol = xmlUnescape(xmlTag(body, "policy") ?? "").trim();
          if (pol === "on" || pol === "off" || pol === "automatic") {
            svc.policy = pol;
          }
        }
        return soapEnvelope(`<${op}Response/>`);
      }

      if (op === "EnableRuleset" || op === "DisableRuleset" || op === "UpdateRuleset") {
        const subRef = xmlUnescape(xmlTag(body, "_this") ?? "").trim();
        const rsId = xmlUnescape(xmlTag(body, "id") ?? "").trim();
        const n = findNodeBySubSystem(subRef, "firewallSystem");
        const rs = n?.rulesets.find((r) => r.key === rsId);
        if (!rs) {
          return new Response(`<faultstring>NotFound: ruleset ${rsId}</faultstring>`, { status: 500 });
        }
        if (op === "EnableRuleset") rs.enabled = true;
        if (op === "DisableRuleset") rs.enabled = false;
        if (op === "UpdateRuleset") {
          const allowedXml = xmlTag(body, "allowedHosts") ?? "";
          const lastIpIdx = allowedXml.lastIndexOf("<vim25:ipAddress>");
          const firstNetIdx = allowedXml.indexOf("<vim25:ipNetwork>");
          const lastNetIdx = allowedXml.lastIndexOf("<vim25:ipNetwork>");
          const allIpIdx = allowedXml.indexOf("<vim25:allIp>");
          if (
            (lastIpIdx >= 0 && firstNetIdx >= 0 && lastIpIdx > firstNetIdx) ||
            (lastIpIdx >= 0 && allIpIdx >= 0 && lastIpIdx > allIpIdx) ||
            (lastNetIdx >= 0 && allIpIdx >= 0 && lastNetIdx > allIpIdx)
          ) {
            return new Response(
              "<faultstring>Invalid vim25 HostFirewallRulesetIpList sequence: expected ipAddress*, ipNetwork*, allIp</faultstring>",
              { status: 500 },
            );
          }
          const plainIps = xmlAllBlocks(allowedXml, "ipAddress")
            .map((b) => xmlUnescape(xmlTag(b, "ipAddress") ?? "").trim())
            .filter((s) => s.length > 0);
          if (plainIps.some((ip) => ip.includes("/"))) {
            return new Response("<faultstring>CIDR subnet must use ipNetwork, not ipAddress</faultstring>", {
              status: 500,
            });
          }
          const cidrIps = xmlAllBlocks(allowedXml, "ipNetwork")
            .map((b) => {
              const netAddr = xmlUnescape(xmlTag(b, "network") ?? "").trim();
              const prefix = xmlUnescape(xmlTag(b, "prefixLength") ?? "").trim();
              return netAddr && prefix ? `${netAddr}/${prefix}` : "";
            })
            .filter((s) => s.length > 0);
          rs.allowedAll = (xmlTag(allowedXml, "allIp") ?? "false").trim() === "true";
          rs.allowedIps = [...plainIps, ...cidrIps];
        }
        return soapEnvelope(`<${op}Response/>`);
      }

      return new Response(`<faultstring>Unhandled SOAP op ${op}</faultstring>`, { status: 500 });
    }

    return jsonResponse(404, { error_type: "NOT_FOUND" });
  };

  return {
    fetchFn,
    nodes,
    calls,
    soapOps,
    soapBodies,
    powerHistory,
    getSoapSessions: () => soapSessions,
    getActiveViews: () => activeViews,
  };
}

const TEST_HOST: HypervisorHost = {
  id: "host-vc1",
  name: "lab-vcenter",
  address: "vcenter.example.test",
  driver: "esxi-bridge",
};

test("HostSystem driver: discovers ESXi nodes via ContainerView and REST fallback, enforces ambiguous target safety, and honors offline dryRun", async () => {
  const vc = createFakeHostSystemVcenter();
  const transport = new VcenterTransport(vc.fetchFn);

  const nodes = await listEsxiHostNodes(transport, TEST_HOST);
  assert.equal(nodes.length, 1);
  assert.deepEqual(nodes[0], {
    external_id: "host-10",
    name: "esxi-01.lab.test",
    connection_state: "connected",
    power_state: "poweredOn",
    in_maintenance_mode: false,
    vendor: "Dell Inc.",
    model: "PowerEdge R650",
    cpu_model: "Intel(R) Xeon(R) Gold 6330 CPU @ 2.00GHz",
    cpu_cores: 32,
    cpu_mhz: 2000,
    cpu_usage_pct: 25,
    memory_mb: 131072,
    memory_used_mb: 49152,
    version: "VMware ESXi 8.0.3 build-24022510",
  });
  assert.equal(vc.getSoapSessions(), 0, "SOAP session logged out in finally");
  assert.equal(vc.getActiveViews(), 0, "ContainerView destroyed in finally");

  const vcFallback = createFakeHostSystemVcenter({ failContainerView: true });
  const fallbackNodes = await listEsxiHostNodes(new VcenterTransport(vcFallback.fetchFn), TEST_HOST);
  assert.equal(fallbackNodes.length, 1);
  assert.equal(fallbackNodes[0]!.external_id, "host-10");
  assert.ok(vcFallback.calls.includes("GET /api/vcenter/host"));

  const vcMulti = createFakeHostSystemVcenter({
    nodes: [defaultEsxiNode("host-10", "esxi-01.lab.test"), defaultEsxiNode("host-11", "esxi-02.lab.test")],
  });
  const multiTransport = new VcenterTransport(vcMulti.fetchFn);
  await multiTransport.withSoap(TEST_HOST, async (soap) => {
    const explicit = await resolveTargetEsxiHostRef(soap, multiTransport, TEST_HOST, "host-11");
    assert.equal(explicit, "host-11");
    await assert.rejects(
      () => resolveTargetEsxiHostRef(soap, multiTransport, TEST_HOST),
      /Ambiguous ESXi target.*specify esxi_host_ref/,
    );
  });
  const ambigMaint = await setEsxiMaintenanceMode(multiTransport, TEST_HOST, true);
  assert.equal(ambigMaint.ok, false);
  assert.match(ambigMaint.detail, /Ambiguous ESXi target/);

  const offlineCalls: string[] = [];
  const offlineTransport = new VcenterTransport(async () => {
    offlineCalls.push("called");
    return new Response(null, { status: 500 });
  }, false);
  const prevEnv = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  try {
    assert.deepEqual(await listEsxiHostNodes(offlineTransport, TEST_HOST), []);
    assert.deepEqual(await listEsxiHostServices(offlineTransport, TEST_HOST), []);
    assert.deepEqual(await listEsxiFirewallRulesets(offlineTransport, TEST_HOST), []);

    const dryMaint = await setEsxiMaintenanceMode(offlineTransport, TEST_HOST, true, {
      timeoutSec: 120,
      evacuatePoweredOffVms: true,
    });
    assert.equal(dryMaint.ok, true);
    assert.equal(dryMaint.dry_run, true);
    assert.equal(dryMaint.live_executed, false);

    const dryPower = await powerEsxiHost(offlineTransport, TEST_HOST, "reboot", { force: true });
    assert.equal(dryPower.dry_run, true);

    const drySvc = await manageEsxiHostService(offlineTransport, TEST_HOST, "TSM-SSH", "start");
    assert.equal(drySvc.dry_run, true);

    const dryFw = await manageEsxiFirewallRuleset(offlineTransport, TEST_HOST, "sshServer", {
      enabled: true,
      allowed_all: false,
      allowed_ips: ["10.0.0.0/24"],
    });
    assert.equal(dryFw.dry_run, true);
    assert.equal(offlineCalls.length, 0, "zero HTTP calls when live drivers are disabled");
  } finally {
    if (prevEnv !== undefined) process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevEnv;
  }
});

test("REST HostSystem lifecycle: maintenance optimistic update & rollback on ESXi fault, confirmed reboot/shutdown, services, and firewall IP validation", async () => {
  let observedOptimisticMaintDuringSoap: number | null = null;
  let failMaintMsg: string | undefined = undefined;

  const vc = createFakeHostSystemVcenter({
    get failEnterMaintenanceMessage() {
      return failMaintMsg;
    },
    onEnterMaintenance: async () => {
      if (checkMaintInDb) {
        observedOptimisticMaintDuringSoap = await checkMaintInDb();
      }
    },
  });

  let checkMaintInDb: (() => Promise<number>) | null = null;

  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const login = async (username: string, password: string): Promise<string> => {
      const res = await fetch(`${base}/api/v1/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      return String(((await res.json()) as Json).access_token);
    };

    const adminToken = await login("admin", "OpenSphere!2026");
    const auditorToken = await login("auditor", "Auditor!2026");

    const request = async (
      token: string,
      method: string,
      path: string,
      body?: unknown,
    ): Promise<{ status: number; data: Json }> => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const data = (await res.json().catch(() => ({}))) as Json;
      return { status: res.status, data };
    };

    const inv0 = (await request(adminToken, "GET", "/api/v1/inventory")).data;
    const clusters = inv0.clusters as Json[];
    const simHosts = inv0.hosts as Json[];
    const simHostId = String(simHosts[0]!.id);

    const simCallsBefore = vc.calls.length;
    const simMaint = await request(adminToken, "POST", `/api/v1/hosts/${simHostId}/maintenance`, {
      enabled: true,
    });
    assert.equal(simMaint.status, 200);
    assert.equal(simMaint.data.maintenance_mode, 1);
    assert.equal(vc.calls.length, simCallsBefore, "simulator host did not invoke vCenter SOAP");
    await request(adminToken, "POST", `/api/v1/hosts/${simHostId}/maintenance`, { enabled: false });

    const createdHost = (
      await request(adminToken, "POST", "/api/v1/hosts", {
        cluster_id: String(clusters[0]!.id),
        name: "lab-vcenter",
        address: "vcenter.example.test",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).data;
    const hostId = String(createdHost.id);

    checkMaintInDb = async () => {
      const inv = (await request(adminToken, "GET", "/api/v1/inventory")).data;
      const row = (inv.hosts as Json[]).find((h) => h.id === hostId);
      return Number(row?.maintenance_mode ?? -1);
    };

    const readNodes = await request(auditorToken, "GET", `/api/v1/hosts/${hostId}/esxi/nodes`);
    assert.equal(readNodes.status, 200);
    assert.equal((readNodes.data.items as Json[]).length, 1);

    const deniedMaint = await request(auditorToken, "POST", `/api/v1/hosts/${hostId}/maintenance`, {
      enabled: true,
    });
    assert.equal(deniedMaint.status, 403);

    failMaintMsg = "Cannot enter maintenance mode: powered-on VMs require DRS evacuation";
    observedOptimisticMaintDuringSoap = null;
    const failedMaint = await request(adminToken, "POST", `/api/v1/hosts/${hostId}/maintenance`, {
      enabled: true,
      timeout_sec: 180,
      evacuate_powered_off_vms: true,
    });
    assert.equal(failedMaint.status, 400);
    assert.match(String(failedMaint.data.detail), /Cannot enter maintenance mode/);
    assert.equal(
      observedOptimisticMaintDuringSoap,
      1,
      "hosts.maintenance_mode was set to 1 optimistically before awaiting SOAP task",
    );
    assert.equal(
      await checkMaintInDb(),
      0,
      "hosts.maintenance_mode rolled back to 0 in SQLite after ESXi faulted",
    );

    failMaintMsg = undefined;
    const entered = await request(adminToken, "POST", `/api/v1/hosts/${hostId}/maintenance`, {
      enabled: true,
      timeout_sec: 240,
      evacuate_powered_off_vms: true,
    });
    assert.equal(entered.status, 200);
    assert.equal(entered.data.maintenance_mode, 1);
    assert.equal(vc.nodes.get("host-10")!.inMaintenanceMode, true);
    const enterSoapBody = vc.soapBodies.findLast((b) => b.op === "EnterMaintenanceMode_Task")!.body;
    assert.match(enterSoapBody, /<vim25:timeout>240<\/vim25:timeout>/);
    assert.match(enterSoapBody, /<vim25:evacuatePoweredOffVms>true<\/vim25:evacuatePoweredOffVms>/);

    const badConfirm = await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/power`, {
      action: "reboot",
      confirm_host_name: "wrong-host-name",
    });
    assert.equal(badConfirm.status, 400);
    assert.match(String(badConfirm.data.detail), /confirm_host_name/);
    assert.equal(vc.powerHistory.length, 0, "mismatched confirm_host_name never dispatches SOAP power task");

    const rebootOk = await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/power`, {
      action: "reboot",
      confirm_host_name: "lab-vcenter",
      reason: "Kernel security update",
    });
    assert.equal(rebootOk.status, 200);
    assert.deepEqual(vc.powerHistory.at(-1), { ref: "host-10", action: "reboot", force: false });

    const exited = await request(adminToken, "POST", `/api/v1/hosts/${hostId}/maintenance`, {
      enabled: false,
      timeout_sec: 120,
    });
    assert.equal(exited.status, 200);
    assert.equal(exited.data.maintenance_mode, 0);
    assert.equal(vc.nodes.get("host-10")!.inMaintenanceMode, false);

    const shutdownOk = await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/power`, {
      action: "shutdown",
      confirm_host_name: "esxi-01.lab.test",
      force: true,
    });
    assert.equal(shutdownOk.status, 200);
    assert.deepEqual(vc.powerHistory.at(-1), { ref: "host-10", action: "shutdown", force: true });
    assert.equal(vc.nodes.get("host-10")!.powerState, "poweredOff");

    const svcsBefore = (await request(adminToken, "GET", `/api/v1/hosts/${hostId}/esxi/services`)).data
      .items as Json[];
    assert.equal(svcsBefore.find((s) => s.key === "TSM-SSH")?.running, false);

    assert.equal(
      (
        await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/services/TSM-SSH`, {
          action: "start",
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/services/TSM-SSH`, {
          action: "policy",
          policy: "automatic",
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/services/ntpd`, {
          action: "restart",
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await request(adminToken, "POST", `/api/v1/hosts/${hostId}/esxi/services/dcui`, {
          action: "stop",
        })
      ).status,
      200,
    );

    const svcsAfter = (await request(adminToken, "GET", `/api/v1/hosts/${hostId}/esxi/services`)).data
      .items as Json[];
    assert.deepEqual(
      svcsAfter.find((s) => s.key === "TSM-SSH"),
      {
        host_external_id: "host-10",
        key: "TSM-SSH",
        label: "ESXi Shell (SSH)",
        running: true,
        policy: "automatic",
      },
    );
    assert.equal(svcsAfter.find((s) => s.key === "dcui")?.running, false);

    const fwBefore = (await request(adminToken, "GET", `/api/v1/hosts/${hostId}/esxi/firewall`)).data
      .items as Json[];
    assert.equal(fwBefore.find((r) => r.key === "sshServer")?.enabled, false);

    for (const badIp of ["999.1.1.1", "10.0.0.0/33", "2001:db8::1/129", "10.0.0.1; rm -rf /"]) {
      const badFw = await request(adminToken, "PATCH", `/api/v1/hosts/${hostId}/esxi/firewall/sshServer`, {
        allowed_all: false,
        allowed_ips: [badIp],
      });
      assert.equal(badFw.status, 400, `rejected invalid IP/CIDR: ${badIp}`);
      assert.match(String(badFw.data.detail), /Invalid IP address or CIDR/);
    }

    const fwUpdated = await request(
      adminToken,
      "PATCH",
      `/api/v1/hosts/${hostId}/esxi/firewall/sshServer`,
      {
        enabled: true,
        allowed_all: false,
        allowed_ips: ["10.10.1.25", "192.168.10.0/24", "2001:db8::10", "fd00:20::/64"],
      },
    );
    assert.equal(fwUpdated.status, 200);
    const updateRulesetXml = vc.soapBodies.findLast((b) => b.op === "UpdateRuleset")!.body;
    assert.match(updateRulesetXml, /<vim25:ipAddress>10\.10\.1\.25<\/vim25:ipAddress>/);
    assert.match(updateRulesetXml, /<vim25:ipAddress>2001:db8::10<\/vim25:ipAddress>/);
    assert.match(
      updateRulesetXml,
      /<vim25:ipNetwork><vim25:network>192\.168\.10\.0<\/vim25:network><vim25:prefixLength>24<\/vim25:prefixLength><\/vim25:ipNetwork>/,
    );
    assert.match(
      updateRulesetXml,
      /<vim25:ipNetwork><vim25:network>fd00:20::<\/vim25:network><vim25:prefixLength>64<\/vim25:prefixLength><\/vim25:ipNetwork>/,
    );
    assert.ok(
      updateRulesetXml.indexOf("<vim25:ipAddress>") < updateRulesetXml.indexOf("<vim25:ipNetwork>") &&
        updateRulesetXml.indexOf("<vim25:ipNetwork>") < updateRulesetXml.indexOf("<vim25:allIp>"),
      "HostFirewallRulesetIpList follows XSD sequence ipAddress*, ipNetwork*, allIp",
    );

    const fwDisable = await request(
      adminToken,
      "PATCH",
      `/api/v1/hosts/${hostId}/esxi/firewall/ntpClient`,
      { enabled: false },
    );
    assert.equal(fwDisable.status, 200);

    const fwAfter = (await request(adminToken, "GET", `/api/v1/hosts/${hostId}/esxi/firewall`)).data
      .items as Json[];
    const sshRs = fwAfter.find((r) => r.key === "sshServer")!;
    assert.equal(sshRs.enabled, true);
    assert.equal(sshRs.allowed_all, false);
    assert.deepEqual(sshRs.allowed_ips, [
      "10.10.1.25",
      "2001:db8::10",
      "192.168.10.0/24",
      "fd00:20::/64",
    ]);
    assert.equal(fwAfter.find((r) => r.key === "ntpClient")?.enabled, false);

    const auditVerify = (await request(adminToken, "GET", "/api/v1/audit")).data;
    assert.equal((auditVerify.chain as Json).valid, true);
    const events = (auditVerify.items ?? []) as Json[];
    assert.ok(events.some((e) => e.action === "host.esxi.power" && e.outcome === "denied"));
    assert.ok(events.some((e) => e.action === "host.esxi.power" && e.outcome === "success"));
    assert.equal(vc.getSoapSessions(), 0, "zero leaked SOAP sessions");
  } finally {
    await app.close();
  }
});

test("MCP HostSystem tools: schema invariants, RBAC filtering, offline dry_run planning, and live execution", async () => {
  let failEnterMaint: string | undefined = undefined;
  const vc = createFakeHostSystemVcenter({
    get failEnterMaintenanceMessage() {
      return failEnterMaint;
    },
  });

  const registry = new HypervisorDriverRegistry();
  registry.register(new EsxiBridgeAdapter(undefined, vc.fetchFn));
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry, mcpToolProfile: "full" });
  const port = await app.listen(0, "127.0.0.1");
  const base = `http://127.0.0.1:${port}`;

  try {
    const login = async (username: string, password: string): Promise<string> => {
      const res = await fetch(`${base}/api/v1/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      return String(((await res.json()) as Json).access_token);
    };

    const adminToken = await login("admin", "OpenSphere!2026");
    const auditorToken = await login("auditor", "Auditor!2026");

    const mcpRpc = async (token: string, method: string, params: unknown): Promise<Json> => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const rpc = (await res.json()) as Json;
      if (rpc.error) {
        throw new Error(String((rpc.error as Json).message));
      }
      return rpc.result as Json;
    };

    const callTool = async (token: string, name: string, args: Record<string, unknown>): Promise<Json> =>
      mcpRpc(token, "tools/call", { name, arguments: args });

    for (const def of hostSystemMcpModule.tools) {
      assert.match(def.name, /^opensphere_[A-Za-z0-9_.-]+$/);
      assert.equal(def.openWorld, true);
      assert.ok(!def.tags.includes("hostd"), `${def.name} must not carry hostd tag`);
      assert.equal(def.inputSchema.additionalProperties, false);
    }

    const adminList = ((await mcpRpc(adminToken, "tools/list", {})).tools ?? []) as Json[];
    const auditorList = ((await mcpRpc(auditorToken, "tools/list", {})).tools ?? []) as Json[];
    const expectedAll = [
      "opensphere_list_esxi_hosts",
      "opensphere_host_maintenance",
      "opensphere_host_power",
      "opensphere_list_esxi_services",
      "opensphere_manage_esxi_service",
      "opensphere_list_esxi_firewall",
      "opensphere_manage_esxi_firewall",
    ];
    for (const name of expectedAll) {
      assert.ok(adminList.some((t) => t.name === name), `admin sees ${name}`);
    }
    const powerTool = adminList.find((t) => t.name === "opensphere_host_power")!;
    assert.equal((powerTool.annotations as Json).destructiveHint, true);

    assert.ok(auditorList.some((t) => t.name === "opensphere_list_esxi_hosts"));
    assert.ok(auditorList.some((t) => t.name === "opensphere_list_esxi_services"));
    assert.ok(auditorList.some((t) => t.name === "opensphere_list_esxi_firewall"));
    assert.ok(!auditorList.some((t) => t.name === "opensphere_host_power"));
    assert.ok(!auditorList.some((t) => t.name === "opensphere_host_maintenance"));

    const inv = (await callTool(adminToken, "opensphere_inventory", {})).structuredContent as Json;
    const clusterId = String(((inv.clusters as Json[])[0] as Json).id);
    const regHost = (
      await callTool(adminToken, "opensphere_register_host", {
        cluster_id: clusterId,
        name: "mcp-esxi-vc",
        address: "vcenter.mcp.test",
        driver: "esxi-bridge",
        cpu_cores: 32,
        memory_mb: 131072,
      })
    ).structuredContent as Json;
    const hostId = String(regHost.id);

    const callsBeforeDryRun = vc.calls.length;

    const dryMaint = (
      await callTool(adminToken, "opensphere_host_maintenance", {
        host_id: hostId,
        enabled: true,
        evacuate_powered_off_vms: true,
        timeout_sec: 300,
        dry_run: true,
      })
    ).structuredContent as Json;
    assert.equal(dryMaint.dry_run, true);
    assert.equal(dryMaint.valid, true);
    assert.equal((dryMaint.plan as Json).soap_operation, "EnterMaintenanceMode_Task");

    const dryPowerBad = (
      await callTool(adminToken, "opensphere_host_power", {
        host_id: hostId,
        action: "reboot",
        confirm_host_name: "mismatch",
        dry_run: true,
      })
    ).structuredContent as Json;
    assert.equal(dryPowerBad.valid, false);
    assert.match(String((dryPowerBad.errors as string[])[0]), /confirm_host_name/);

    const dryPowerOk = (
      await callTool(adminToken, "opensphere_host_power", {
        host_id: hostId,
        action: "reboot",
        confirm_host_name: "mcp-esxi-vc",
        dry_run: true,
      })
    ).structuredContent as Json;
    assert.equal(dryPowerOk.valid, true);
    assert.ok((dryPowerOk.warnings as string[]).length >= 1, "warns when not in maintenance mode and force=false");

    const drySvc = (
      await callTool(adminToken, "opensphere_manage_esxi_service", {
        host_id: hostId,
        service_key: "hostd",
        action: "stop",
        dry_run: true,
      })
    ).structuredContent as Json;
    assert.equal(drySvc.valid, true);
    assert.ok((drySvc.warnings as string[]).some((w) => w.includes("hostd")));

    const dryFwBad = (
      await callTool(adminToken, "opensphere_manage_esxi_firewall", {
        host_id: hostId,
        ruleset_key: "sshServer",
        allowed_all: false,
        allowed_ips: ["not-an-ip"],
        dry_run: true,
      })
    ).structuredContent as Json;
    assert.equal(dryFwBad.valid, false);

    const dryFwOk = (
      await callTool(adminToken, "opensphere_manage_esxi_firewall", {
        host_id: hostId,
        ruleset_key: "sshServer",
        enabled: true,
        allowed_all: false,
        allowed_ips: ["10.0.0.0/24"],
        dry_run: true,
      })
    ).structuredContent as Json;
    assert.equal(dryFwOk.valid, true);

    assert.equal(vc.calls.length, callsBeforeDryRun, "dry_run=true executed zero network calls");

    const listedNodes = (
      await callTool(auditorToken, "opensphere_list_esxi_hosts", { host_id: hostId })
    ).structuredContent as Json;
    assert.equal((listedNodes.items as Json[]).length, 1);

    failEnterMaint = "ESXi maintenance blocked by affinity rule";
    const mcpMaintFail = await callTool(adminToken, "opensphere_host_maintenance", {
      host_id: hostId,
      enabled: true,
    });
    assert.equal(mcpMaintFail.isError, true);
    assert.match(String(((mcpMaintFail.content as Json[])[0] as Json).text), /ESXi maintenance blocked/);
    const invAfterFail = (await callTool(adminToken, "opensphere_inventory", {})).structuredContent as Json;
    const hostAfterFail = (invAfterFail.hosts as Json[]).find((h) => h.id === hostId)!;
    assert.equal(hostAfterFail.maintenance_mode, 0, "rolled back after MCP maintenance refusal");

    failEnterMaint = undefined;
    const mcpMaintOk = (
      await callTool(adminToken, "opensphere_host_maintenance", {
        host_id: hostId,
        enabled: true,
        timeout_sec: 90,
      })
    ).structuredContent as Json;
    assert.equal(mcpMaintOk.maintenance_mode, 1);

    const mcpPowerOk = (
      await callTool(adminToken, "opensphere_host_power", {
        host_id: hostId,
        action: "reboot",
        confirm_host_name: "mcp-esxi-vc",
      })
    ).structuredContent as Json;
    assert.equal(mcpPowerOk.ok, true);

    const mcpSvcOk = (
      await callTool(adminToken, "opensphere_manage_esxi_service", {
        host_id: hostId,
        service_key: "TSM-SSH",
        action: "start",
      })
    ).structuredContent as Json;
    assert.equal(mcpSvcOk.ok, true);

    const mcpSvcList = (
      await callTool(auditorToken, "opensphere_list_esxi_services", { host_id: hostId })
    ).structuredContent as Json;
    assert.equal(
      ((mcpSvcList.items as Json[]).find((s) => s.key === "TSM-SSH") as Json).running,
      true,
    );

    const mcpFwOk = (
      await callTool(adminToken, "opensphere_manage_esxi_firewall", {
        host_id: hostId,
        ruleset_key: "sshServer",
        enabled: true,
        allowed_all: false,
        allowed_ips: ["172.16.0.0/12"],
      })
    ).structuredContent as Json;
    assert.equal(mcpFwOk.ok, true);

    const mcpFwList = (
      await callTool(auditorToken, "opensphere_list_esxi_firewall", { host_id: hostId })
    ).structuredContent as Json;
    assert.deepEqual(
      ((mcpFwList.items as Json[]).find((r) => r.key === "sshServer") as Json).allowed_ips,
      ["172.16.0.0/12"],
    );
  } finally {
    await app.close();
  }
});
