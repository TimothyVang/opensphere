import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import {
  EsxiBridgeAdapter,
  HypervisorDriverRegistry,
  type FetchLike,
  type HypervisorHost,
} from "../apps/server/src/drivers/index.js";
import { VcenterTransport, parseRetrievePropertiesXml } from "../apps/server/src/drivers/vcenter/transport.js";
import {
  acknowledgeTriggeredAlarm,
  listHostHardwareStats,
  listTriggeredAlarms,
  listVcenterEvents,
  listVcenterRecentTasks,
  queryEntityPerformance,
} from "../apps/server/src/drivers/vcenter/monitoring.js";
import {
  queryMonitoringPerformance,
  recordTelemetrySample,
  syncHostHardwareStats,
} from "../apps/server/src/virtualization/vcenter-monitoring.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";

type JsonRecord = Record<string, unknown>;

interface FakeMonitoringOptions {
  rejectQueryEvents?: boolean;
  alarmsOnHostOnly?: boolean;
  emptySoapPerf?: boolean;
  enableVstats?: boolean;
  failAckAlarm?: boolean;
}

function createFakeMonitoringVcenter(options: FakeMonitoringOptions = {}) {
  const restCalls: string[] = [];
  const soapOps: string[] = [];
  let restSessions = 0;
  let soapSessions = 0;
  let activeCollectors = 0;
  let perfCounterReads = 0;
  const lastQueryPerfSpecs: string[] = [];
  const lastEventFilters: string[] = [];
  const acknowledgedAlarms: Array<{ alarmMgr: string; alarmRef: string; entityType: string; entityRef: string }> = [];

  const alarmStateMap = new Map<string, { acknowledged: boolean; acknowledgedBy: string }>([
    ["alarm-state-1", { acknowledged: false, acknowledgedBy: "" }],
    ["alarm-state-2", { acknowledged: true, acknowledgedBy: "VSPHERE.LOCAL\\ops" }],
  ]);

  const vms = [
    { vm: "vm-201", name: "prod-api-01", power_state: "POWERED_ON", cpu_count: 4, memory_size_MiB: 8192 },
    { vm: "vm-202", name: "prod-db-01", power_state: "POWERED_ON", cpu_count: 8, memory_size_MiB: 16384 },
  ];

  const soapEnvelope = (innerXml: string, setCookie?: string): Response =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>${innerXml}</soapenv:Body></soapenv:Envelope>`,
      {
        status: 200,
        headers: {
          "content-type": "text/xml; charset=utf-8",
          ...(setCookie ? { "set-cookie": setCookie } : {}),
        },
      },
    );

  const soapFault = (faultString: string): Response =>
    new Response(
      `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultstring>${faultString}</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`,
      { status: 500, headers: { "content-type": "text/xml; charset=utf-8" } },
    );

  const jsonResponse = (status: number, payload: unknown): Response =>
    new Response(JSON.stringify(payload), {
      status,
      headers: { "content-type": "application/json" },
    });

  const buildAlarmStatesXml = (): string => {
    const st1 = alarmStateMap.get("alarm-state-1")!;
    const st2 = alarmStateMap.get("alarm-state-2")!;
    return [
      `<AlarmState><key>alarm-state-1</key><entity type="VirtualMachine">vm-201</entity><alarm type="Alarm">alarm-10</alarm><overallStatus>red</overallStatus><time>2026-11-23T09:45:00Z</time><acknowledged>${st1.acknowledged}</acknowledged><acknowledgedByUser>${st1.acknowledgedBy}</acknowledgedByUser></AlarmState>`,
      `<AlarmState><key>alarm-state-2</key><entity type="HostSystem">host-11</entity><alarm type="Alarm">alarm-11</alarm><overallStatus>yellow</overallStatus><time>2026-11-23T09:30:00Z</time><acknowledged>${st2.acknowledged}</acknowledged><acknowledgedByUser>${st2.acknowledgedBy}</acknowledgedByUser></AlarmState>`,
    ].join("");
  };

  const buildEventsXml = (vmRef: string | null): string => {
    const allEvents = [
      {
        vm: "vm-201",
        xml: `<returnval xsi:type="VmPoweredOnEvent"><key>9001</key><createdTime>2026-11-23T10:01:00Z</createdTime><userName>VSPHERE.LOCAL\\Administrator</userName><vm><vm type="VirtualMachine">vm-201</vm><name>prod-api-01</name></vm><host><host type="HostSystem">host-11</host><name>esxi-01.lab.local</name></host><fullFormattedMessage>prod-api-01 on esxi-01.lab.local is powered on</fullFormattedMessage></returnval>`,
      },
      {
        vm: "vm-202",
        xml: `<returnval xsi:type="VmFailedToPowerOnEvent"><key>9002</key><createdTime>2026-11-23T10:02:00Z</createdTime><userName>VSPHERE.LOCAL\\operator</userName><vm><vm type="VirtualMachine">vm-202</vm><name>prod-db-01</name></vm><host><host type="HostSystem">host-12</host><name>esxi-02.lab.local</name></host><fullFormattedMessage>Cannot power on prod-db-01: insufficient resources</fullFormattedMessage></returnval>`,
      },
      {
        vm: "",
        xml: `<returnval xsi:type="UserLoginSessionEvent"><key>9000</key><createdTime>2026-11-23T09:58:00Z</createdTime><userName>VSPHERE.LOCAL\\Administrator</userName><fullFormattedMessage>User VSPHERE.LOCAL\\Administrator@10.0.0.5 logged in</fullFormattedMessage></returnval>`,
      },
    ];
    return allEvents
      .filter((e) => !vmRef || e.vm === vmRef)
      .map((e) => e.xml)
      .join("");
  };

  const handleSoap = (body: string, cookieHeader: string | undefined): Response => {
    const op = /<vim25:([A-Za-z0-9_]+)>/.exec(body)?.[1] ?? "UnknownOp";
    soapOps.push(op);

    if (op === "RetrieveServiceContent") {
      return soapEnvelope(
        `<RetrieveServiceContentResponse><returnval>` +
          `<rootFolder type="Folder">group-d1</rootFolder>` +
          `<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>` +
          `<viewManager type="ViewManager">ViewManager</viewManager>` +
          `<sessionManager type="SessionManager">SessionManager</sessionManager>` +
          `<taskManager type="TaskManager">TaskManager-1</taskManager>` +
          `<eventManager type="EventManager">EventManager-1</eventManager>` +
          `<perfManager type="PerformanceManager">PerfMgr-1</perfManager>` +
          `<alarmManager type="AlarmManager">AlarmManager-7</alarmManager>` +
          `<about><fullName>VMware vCenter Server 8.0.3 build-24022510</fullName><version>8.0.3</version></about>` +
          `</returnval></RetrieveServiceContentResponse>`,
      );
    }

    if (op === "Login") {
      soapSessions += 1;
      return soapEnvelope("<LoginResponse/>", 'vmware_soap_session="mon-sid-1"; Path=/; HttpOnly');
    }

    if (!cookieHeader || !cookieHeader.includes("vmware_soap_session=")) {
      return soapFault("NotAuthenticated");
    }

    if (op === "Logout") {
      soapSessions -= 1;
      return soapEnvelope("<LogoutResponse/>");
    }

    if (op === "CreateContainerView") {
      const targetType = /<vim25:type>([^<]+)<\/vim25:type>/.exec(body)?.[1] ?? "";
      return soapEnvelope(`<CreateContainerViewResponse><returnval type="ContainerView">view-${targetType}</returnval></CreateContainerViewResponse>`);
    }

    if (op === "DestroyView") {
      return soapEnvelope("<DestroyViewResponse/>");
    }

    if (op === "QueryEvents") {
      lastEventFilters.push(body);
      if (options.rejectQueryEvents) {
        return soapFault("InvalidRequest: QueryEvents maxCount unsupported on legacy endpoint");
      }
      const vmMatch = /<vim25:entity type="VirtualMachine">([^<]+)<\/vim25:entity>/.exec(body)?.[1] ?? null;
      return soapEnvelope(`<QueryEventsResponse>${buildEventsXml(vmMatch)}</QueryEventsResponse>`);
    }

    if (op === "CreateCollectorForEvents") {
      lastEventFilters.push(body);
      activeCollectors += 1;
      return soapEnvelope(`<CreateCollectorForEventsResponse><returnval type="EventHistoryCollector">ehc-1</returnval></CreateCollectorForEventsResponse>`);
    }

    if (op === "ReadPreviousEvents") {
      const lastFilter = lastEventFilters[lastEventFilters.length - 1] ?? "";
      const vmMatch = /<vim25:entity type="VirtualMachine">([^<]+)<\/vim25:entity>/.exec(lastFilter)?.[1] ?? null;
      return soapEnvelope(`<ReadPreviousEventsResponse>${buildEventsXml(vmMatch)}</ReadPreviousEventsResponse>`);
    }

    if (op === "DestroyCollector") {
      activeCollectors -= 1;
      return soapEnvelope("<DestroyCollectorResponse/>");
    }

    if (op === "AcknowledgeAlarm") {
      if (options.failAckAlarm) {
        return soapFault("SystemError: AlarmManager refused acknowledgement");
      }
      const alarmMgr = /<vim25:_this type="AlarmManager">([^<]+)<\/vim25:_this>/.exec(body)?.[1] ?? "";
      const alarmRef = /<vim25:alarm type="Alarm">([^<]+)<\/vim25:alarm>/.exec(body)?.[1] ?? "";
      const entityMatch = /<vim25:entity type="([^"]+)">([^<]+)<\/vim25:entity>/.exec(body);
      const entityType = entityMatch?.[1] ?? "";
      const entityRef = entityMatch?.[2] ?? "";
      acknowledgedAlarms.push({ alarmMgr, alarmRef, entityType, entityRef });
      if (alarmRef === "alarm-10" && entityRef === "vm-201") {
        alarmStateMap.set("alarm-state-1", { acknowledged: true, acknowledgedBy: "admin" });
      }
      return soapEnvelope("<AcknowledgeAlarmResponse/>");
    }

    if (op === "QueryPerf") {
      lastQueryPerfSpecs.push(body);
      if (options.emptySoapPerf) {
        return soapEnvelope("<QueryPerfResponse/>");
      }
      const entityMatch = /<vim25:entity type="([^"]+)">([^<]+)<\/vim25:entity>/.exec(body);
      const eType = entityMatch?.[1] ?? "VirtualMachine";
      const eRef = entityMatch?.[2] ?? "vm-201";
      return soapEnvelope(
        `<QueryPerfResponse><returnval xsi:type="PerfEntityMetricCSV">` +
          `<entity type="${eType}">${eRef}</entity>` +
          `<sampleInfoCSV>20,2026-11-23T10:00:00Z,20,2026-11-23T10:00:20Z,20,2026-11-23T10:00:40Z</sampleInfoCSV>` +
          `<value xsi:type="PerfMetricSeriesCSV"><id><counterId>2</counterId><instance></instance></id><value>2450,3100,4275</value></value>` +
          `<value xsi:type="PerfMetricSeriesCSV"><id><counterId>6</counterId><instance></instance></id><value>1200,1540,2100</value></value>` +
          `<PerfMetricIntSeries><id><counterId>24</counterId><instance></instance></id><value>5500,5620,5800</value></PerfMetricIntSeries>` +
          `<PerfMetricIntSeries><id><counterId>125</counterId><instance></instance></id><value>320,640,480</value></PerfMetricIntSeries>` +
          `<PerfMetricIntSeries><id><counterId>143</counterId><instance></instance></id><value>910,1120,1050</value></PerfMetricIntSeries>` +
          `</returnval></QueryPerfResponse>`,
      );
    }

    if (op === "RetrievePropertiesEx") {
      if (body.includes("<vim25:type>ContainerView</vim25:type>")) {
        if (body.includes(">view-HostSystem<")) {
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">view-HostSystem</obj>` +
              `<propSet><name>view</name><val xsi:type="ArrayOfManagedObjectReference">` +
              `<ManagedObjectReference type="HostSystem">host-11</ManagedObjectReference>` +
              `<ManagedObjectReference type="HostSystem">host-12</ManagedObjectReference>` +
              `</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
          );
        }
        if (body.includes(">view-Datacenter<")) {
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval><objects><obj type="ContainerView">view-Datacenter</obj>` +
              `<propSet><name>view</name><val xsi:type="ArrayOfManagedObjectReference">` +
              `<ManagedObjectReference type="Datacenter">datacenter-1</ManagedObjectReference>` +
              `</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
          );
        }
      }

      if (body.includes("<vim25:type>TaskManager</vim25:type>")) {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="TaskManager">TaskManager-1</obj>` +
            `<propSet><name>recentTask</name><val xsi:type="ArrayOfManagedObjectReference">` +
            `<ManagedObjectReference type="Task">task-501</ManagedObjectReference>` +
            `<ManagedObjectReference type="Task">task-502</ManagedObjectReference>` +
            `<ManagedObjectReference type="Task">task-503</ManagedObjectReference>` +
            `</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (body.includes("<vim25:type>Task</vim25:type>")) {
        const requested = [...body.matchAll(/<vim25:obj type="Task">([^<]+)<\/vim25:obj>/g)].map((m) => m[1]);
        const taskXmlById: Record<string, string> = {
          "task-501":
            `<objects><obj type="Task">task-501</obj>` +
            `<propSet><name>info.key</name><val>task-501</val></propSet>` +
            `<propSet><name>info.descriptionId</name><val>VirtualMachine.powerOn</val></propSet>` +
            `<propSet><name>info.entityName</name><val>prod-api-01</val></propSet>` +
            `<propSet><name>info.entity</name><val type="VirtualMachine">vm-201</val></propSet>` +
            `<propSet><name>info.state</name><val>success</val></propSet>` +
            `<propSet><name>info.progress</name><val>100</val></propSet>` +
            `<propSet><name>info.startTime</name><val>2026-11-23T10:00:55Z</val></propSet>` +
            `<propSet><name>info.completeTime</name><val>2026-11-23T10:01:00Z</val></propSet>` +
            `<propSet><name>info.reason</name><val xsi:type="TaskReasonUser"><userName>VSPHERE.LOCAL\\Administrator</userName></val></propSet>` +
            `</objects>`,
          "task-502":
            `<objects><obj type="Task">task-502</obj>` +
            `<propSet><name>info.key</name><val>task-502</val></propSet>` +
            `<propSet><name>info.descriptionId</name><val>VirtualMachine.relocate</val></propSet>` +
            `<propSet><name>info.entityName</name><val>prod-db-01</val></propSet>` +
            `<propSet><name>info.entity</name><val type="VirtualMachine">vm-202</val></propSet>` +
            `<propSet><name>info.state</name><val>running</val></propSet>` +
            `<propSet><name>info.progress</name><val>64</val></propSet>` +
            `<propSet><name>info.startTime</name><val>2026-11-23T10:03:10Z</val></propSet>` +
            `<propSet><name>info.reason</name><val xsi:type="TaskReasonUser"><userName>VSPHERE.LOCAL\\operator</userName></val></propSet>` +
            `</objects>`,
          "task-503":
            `<objects><obj type="Task">task-503</obj>` +
            `<propSet><name>info.key</name><val>task-503</val></propSet>` +
            `<propSet><name>info.descriptionId</name><val>VirtualMachine.createSnapshot</val></propSet>` +
            `<propSet><name>info.entityName</name><val>prod-db-01</val></propSet>` +
            `<propSet><name>info.entity</name><val type="VirtualMachine">vm-202</val></propSet>` +
            `<propSet><name>info.state</name><val>error</val></propSet>` +
            `<propSet><name>info.startTime</name><val>2026-11-23T09:50:00Z</val></propSet>` +
            `<propSet><name>info.completeTime</name><val>2026-11-23T09:50:12Z</val></propSet>` +
            `<propSet><name>info.reason</name><val xsi:type="TaskReasonSystem"/></propSet>` +
            `<propSet><name>info.error</name><val><localizedMessage>Quiesce guest filesystem timed out</localizedMessage></val></propSet>` +
            `</objects>`,
        };
        const joined = requested.map((id) => (id ? taskXmlById[id] ?? "" : "")).join("");
        return soapEnvelope(`<RetrievePropertiesExResponse><returnval>${joined}</returnval></RetrievePropertiesExResponse>`);
      }

      if (body.includes("<vim25:type>Folder</vim25:type>")) {
        const alarmsXml = options.alarmsOnHostOnly ? "" : buildAlarmStatesXml();
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Folder">group-d1</obj>` +
            `<propSet><name>name</name><val>Datacenters</val></propSet>` +
            `<propSet><name>triggeredAlarmState</name><val>${alarmsXml}</val></propSet>` +
            `</objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (body.includes("<vim25:type>Datacenter</vim25:type>")) {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="Datacenter">datacenter-1</obj>` +
            `<propSet><name>name</name><val>Lab-DC</val></propSet>` +
            `<propSet><name>triggeredAlarmState</name><val></val></propSet>` +
            `</objects></returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (body.includes("<vim25:type>Alarm</vim25:type>")) {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval>` +
            `<objects><obj type="Alarm">alarm-10</obj>` +
            `<propSet><name>info.name</name><val>Virtual machine CPU usage</val></propSet>` +
            `<propSet><name>info.description</name><val>Default alarm to monitor VM CPU utilization above 90%</val></propSet>` +
            `</objects>` +
            `<objects><obj type="Alarm">alarm-11</obj>` +
            `<propSet><name>info.name</name><val>Host memory status</val></propSet>` +
            `<propSet><name>info.description</name><val>Monitors ESXi host memory consumption</val></propSet>` +
            `</objects>` +
            `</returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (body.includes("<vim25:type>VirtualMachine</vim25:type>")) {
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval>` +
            `<objects><obj type="VirtualMachine">vm-201</obj><propSet><name>name</name><val>prod-api-01</val></propSet></objects>` +
            `<objects><obj type="VirtualMachine">vm-202</obj><propSet><name>name</name><val>prod-db-01</val></propSet></objects>` +
            `</returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (body.includes("<vim25:type>HostSystem</vim25:type>")) {
        if (body.includes("<vim25:pathSet>triggeredAlarmState</vim25:pathSet>")) {
          const alarmsXml = options.alarmsOnHostOnly ? buildAlarmStatesXml() : "";
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval>` +
              `<objects><obj type="HostSystem">host-11</obj><propSet><name>name</name><val>esxi-01.lab.local</val></propSet><propSet><name>triggeredAlarmState</name><val>${alarmsXml}</val></propSet></objects>` +
              `<objects><obj type="HostSystem">host-12</obj><propSet><name>name</name><val>esxi-02.lab.local</val></propSet><propSet><name>triggeredAlarmState</name><val></val></propSet></objects>` +
              `</returnval></RetrievePropertiesExResponse>`,
          );
        }
        if (!body.includes("summary.hardware")) {
          return soapEnvelope(
            `<RetrievePropertiesExResponse><returnval>` +
              `<objects><obj type="HostSystem">host-11</obj><propSet><name>name</name><val>esxi-01.lab.local</val></propSet></objects>` +
              `<objects><obj type="HostSystem">host-12</obj><propSet><name>name</name><val>esxi-02.lab.local</val></propSet></objects>` +
              `</returnval></RetrievePropertiesExResponse>`,
          );
        }

        const mem64GiBBytes = 64 * 1024 * 1024 * 1024;
        const mem128GiBBytes = 128 * 1024 * 1024 * 1024;
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval>` +
            `<objects><obj type="HostSystem">host-11</obj>` +
            `<propSet><name>name</name><val>esxi-01.lab.local</val></propSet>` +
            `<propSet><name>summary.hardware</name><val>` +
            `<vendor>Dell Inc.</vendor><model>PowerEdge R750</model><cpuModel>Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz</cpuModel>` +
            `<cpuMhz>2000</cpuMhz><numCpuCores>32</numCpuCores><memorySize>${mem64GiBBytes}</memorySize>` +
            `</val></propSet>` +
            `<propSet><name>summary.quickStats</name><val><overallCpuUsage>16000</overallCpuUsage><overallMemoryUsage>28672</overallMemoryUsage></val></propSet>` +
            `<propSet><name>summary.runtime</name><val><connectionState>connected</connectionState><inMaintenanceMode>false</inMaintenanceMode></val></propSet>` +
            `<propSet><name>summary.config.product</name><val><fullName>VMware ESXi 8.0.3 build-24022510</fullName><version>8.0.3</version></val></propSet>` +
            `</objects>` +
            `<objects><obj type="HostSystem">host-12</obj>` +
            `<propSet><name>name</name><val>esxi-02.lab.local</val></propSet>` +
            `<propSet><name>summary.hardware</name><val>` +
            `<vendor>Dell Inc.</vendor><model>PowerEdge R750</model><cpuModel>Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz</cpuModel>` +
            `<cpuMhz>2000</cpuMhz><numCpuCores>32</numCpuCores><memorySize>${mem128GiBBytes}</memorySize>` +
            `</val></propSet>` +
            `<propSet><name>summary.quickStats</name><val><overallCpuUsage>32000</overallCpuUsage><overallMemoryUsage>53248</overallMemoryUsage></val></propSet>` +
            `<propSet><name>summary.runtime</name><val><connectionState>connected</connectionState><inMaintenanceMode>false</inMaintenanceMode></val></propSet>` +
            `<propSet><name>summary.config.product</name><val><fullName>VMware ESXi 8.0.3 build-24022510</fullName><version>8.0.3</version></val></propSet>` +
            `</objects>` +
            `</returnval></RetrievePropertiesExResponse>`,
        );
      }

      if (body.includes("<vim25:type>PerformanceManager</vim25:type>")) {
        perfCounterReads += 1;
        return soapEnvelope(
          `<RetrievePropertiesExResponse><returnval><objects><obj type="PerformanceManager">PerfMgr-1</obj>` +
            `<propSet><name>perfCounter</name><val xsi:type="ArrayOfPerfCounterInfo">` +
            `<PerfCounterInfo><key>2</key><nameInfo><key>usage</key></nameInfo><groupInfo><key>cpu</key></groupInfo><unitInfo><key>percent</key></unitInfo><rollupType>average</rollupType></PerfCounterInfo>` +
            `<PerfCounterInfo><key>6</key><nameInfo><key>usagemhz</key></nameInfo><groupInfo><key>cpu</key></groupInfo><unitInfo><key>megaHertz</key></unitInfo><rollupType>average</rollupType></PerfCounterInfo>` +
            `<PerfCounterInfo><key>24</key><nameInfo><key>usage</key></nameInfo><groupInfo><key>mem</key></groupInfo><unitInfo><key>percent</key></unitInfo><rollupType>average</rollupType></PerfCounterInfo>` +
            `<PerfCounterInfo><key>33</key><nameInfo><key>active</key></nameInfo><groupInfo><key>mem</key></groupInfo><unitInfo><key>kiloBytes</key></unitInfo><rollupType>average</rollupType></PerfCounterInfo>` +
            `<PerfCounterInfo><key>125</key><nameInfo><key>usage</key></nameInfo><groupInfo><key>disk</key></groupInfo><unitInfo><key>kiloBytesPerSecond</key></unitInfo><rollupType>average</rollupType></PerfCounterInfo>` +
            `<PerfCounterInfo><key>143</key><nameInfo><key>usage</key></nameInfo><groupInfo><key>net</key></groupInfo><unitInfo><key>kiloBytesPerSecond</key></unitInfo><rollupType>average</rollupType></PerfCounterInfo>` +
            `</val></propSet></objects></returnval></RetrievePropertiesExResponse>`,
        );
      }
    }

    return soapFault(`Unhandled SOAP operation: ${op}`);
  };

  const fetchFn: FetchLike = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const parsedUrl = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const fullPath = `${parsedUrl.pathname}${parsedUrl.search}`;

    if (parsedUrl.pathname === "/sdk") {
      const headers = init?.headers;
      let cookie: string | undefined;
      if (headers && typeof headers === "object" && !Array.isArray(headers) && !(headers instanceof Headers)) {
        const rec = headers as Record<string, string>;
        cookie = rec.Cookie ?? rec.cookie;
      }
      return handleSoap(String(init?.body ?? ""), cookie);
    }

    restCalls.push(`${method} ${fullPath}`);

    if (parsedUrl.pathname === "/api/session" && method === "POST") {
      restSessions += 1;
      return jsonResponse(201, "rest-session-1");
    }
    if (parsedUrl.pathname === "/api/session" && method === "DELETE") {
      restSessions -= 1;
      return new Response(null, { status: 204 });
    }
    if (parsedUrl.pathname === "/api/vcenter/vm" && method === "GET") {
      return jsonResponse(200, vms);
    }
    if (parsedUrl.pathname === "/api/vcenter/host" && method === "GET") {
      return jsonResponse(200, [
        { host: "host-11", name: "esxi-01.lab.local", connection_state: "CONNECTED", power_state: "POWERED_ON" },
        { host: "host-12", name: "esxi-02.lab.local", connection_state: "CONNECTED", power_state: "POWERED_ON" },
      ]);
    }
    if (parsedUrl.pathname === "/api/vcenter/datastore" && method === "GET") {
      return jsonResponse(200, [{ datastore: "datastore-10", name: "vsanDatastore", type: "VSAN", free_space: 500e9, capacity: 1000e9 }]);
    }
    if (parsedUrl.pathname === "/api/vcenter/network" && method === "GET") {
      return jsonResponse(200, [{ network: "network-10", name: "VM Network", type: "STANDARD_PORTGROUP" }]);
    }
    if (parsedUrl.pathname === "/api/stats/providers" && method === "GET") {
      if (!options.enableVstats) {
        return jsonResponse(404, { error_type: "NOT_FOUND" });
      }
      return jsonResponse(200, [{ id: "vstats-prov-1" }]);
    }
    if (parsedUrl.pathname === "/api/stats/data/dp" && method === "GET" && options.enableVstats) {
      return jsonResponse(200, {
        series: [
          {
            metric_id: "cpu.usage.average",
            group: "cpu",
            name: "usage",
            unit: "percent",
            timestamps: ["2026-11-23T10:00:00Z", "2026-11-23T10:01:00Z"],
            values: [19.4, 22.8],
          },
        ],
      });
    }

    return jsonResponse(404, { error_type: "NOT_FOUND" });
  };

  return {
    fetchFn,
    restCalls,
    soapOps,
    acknowledgedAlarms,
    lastQueryPerfSpecs,
    lastEventFilters,
    perfCounterReads: () => perfCounterReads,
    openRestSessions: () => restSessions,
    openSoapSessions: () => soapSessions,
    activeCollectors: () => activeCollectors,
  };
}

const TEST_HOST: HypervisorHost = {
  id: "host-vc-1",
  name: "lab-vcenter",
  address: "vcenter.lab.test",
  driver: "esxi-bridge",
};

test("vCenter monitoring driver: recent tasks, events with VM filter + collector fallback, alarms, HostSystem stats, and cached QueryPerf CSV scaling", async () => {
  const vc = createFakeMonitoringVcenter();
  const transport = new VcenterTransport(vc.fetchFn);

  const tasks = await listVcenterRecentTasks(transport, TEST_HOST, 2);
  assert.equal(tasks.length, 2, "honors recentTask limit");
  const running = tasks.find((t) => t.key === "task-502");
  assert.ok(running);
  assert.equal(running.state, "running");
  assert.equal(running.progress, 64);
  assert.equal(running.entity_name, "prod-db-01");
  assert.equal(running.entity_ref, "vm-202");
  assert.equal(running.initiator, "VSPHERE.LOCAL\\operator");

  const allTasks = await listVcenterRecentTasks(transport, TEST_HOST, 10);
  const failed = allTasks.find((t) => t.key === "task-503");
  assert.ok(failed);
  assert.equal(failed.state, "error");
  assert.equal(failed.initiator, "system");
  assert.equal(failed.error_message, "Quiesce guest filesystem timed out");

  const parsedSelfClosing = parseRetrievePropertiesXml(
    `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">task-x</obj>` +
      `<propSet><name>info.reason</name><val xsi:type="TaskReasonSystem"/></propSet>` +
      `<propSet><name>info.empty</name><val/></propSet>` +
      `</objects></returnval></RetrievePropertiesExResponse>`,
  )[0]!;
  assert.match(parsedSelfClosing.props.get("info.reason") ?? "", /TaskReasonSystem/);
  assert.equal(parsedSelfClosing.text("info.reason"), "");
  assert.equal(parsedSelfClosing.num("info.reason"), null);
  assert.equal(parsedSelfClosing.bool("info.reason"), null);
  assert.equal(parsedSelfClosing.text("info.empty"), null);

  const allEvents = await listVcenterEvents(transport, TEST_HOST, { limit: 10 });
  assert.equal(allEvents.length, 3);
  assert.equal(allEvents[0]?.key, "9002", "sorted newest first");
  assert.equal(allEvents[0]?.severity, "error");
  assert.equal(allEvents[1]?.severity, "info");
  assert.equal(allEvents[2]?.severity, "user");

  const vmEvents = await listVcenterEvents(transport, TEST_HOST, { vmExternalId: "vm-201", limit: 10 });
  assert.equal(vmEvents.length, 1);
  assert.equal(vmEvents[0]?.vm_name, "prod-api-01");
  assert.match(vc.lastEventFilters.at(-1) ?? "", /<vim25:recursion>self<\/vim25:recursion>/);

  const vcCollector = createFakeMonitoringVcenter({ rejectQueryEvents: true, alarmsOnHostOnly: true });
  const collectorTransport = new VcenterTransport(vcCollector.fetchFn);
  const fallbackEvents = await listVcenterEvents(collectorTransport, TEST_HOST, { vmExternalId: "vm-202", limit: 5 });
  assert.equal(fallbackEvents.length, 1);
  assert.equal(fallbackEvents[0]?.key, "9002");
  assert.equal(vcCollector.activeCollectors(), 0, "EventHistoryCollector destroyed in finally");

  const containerAlarms = await listTriggeredAlarms(collectorTransport, TEST_HOST);
  assert.equal(containerAlarms.length, 2, "falls back to HostSystem container view when rootFolder has no alarms");
  const vmAlarm = containerAlarms.find((a) => a.key === "alarm-state-1")!;
  assert.equal(vmAlarm.entity_name, "prod-api-01");
  assert.equal(vmAlarm.alarm_name, "Virtual machine CPU usage");
  assert.equal(vmAlarm.status, "red");
  assert.equal(vmAlarm.acknowledged, false);

  const dryTransport = new VcenterTransport(undefined, false);
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  try {
    const dryAck = await acknowledgeTriggeredAlarm(dryTransport, TEST_HOST, "VirtualMachine", "vm-201", "alarm-10", "admin");
    assert.equal(dryAck.ok, true);
    assert.equal(dryAck.dry_run, true);
    assert.equal(dryAck.live_executed, false);
  } finally {
    if (prevLive !== undefined) process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
  }

  const liveAck = await acknowledgeTriggeredAlarm(transport, TEST_HOST, "VirtualMachine", "vm-201", "alarm-10", "admin");
  assert.equal(liveAck.ok, true);
  assert.equal(liveAck.live_executed, true);
  assert.deepEqual(vc.acknowledgedAlarms, [
    { alarmMgr: "AlarmManager-7", alarmRef: "alarm-10", entityType: "VirtualMachine", entityRef: "vm-201" },
  ]);

  const vcFailAck = createFakeMonitoringVcenter({ failAckAlarm: true });
  const failedAck = await acknowledgeTriggeredAlarm(
    new VcenterTransport(vcFailAck.fetchFn),
    TEST_HOST,
    "VirtualMachine",
    "vm-201",
    "alarm-10",
    "admin",
  );
  assert.equal(failedAck.ok, false);
  assert.match(failedAck.detail, /AlarmManager refused acknowledgement/);
  assert.equal(vcFailAck.openSoapSessions(), 0);

  const hostStats = await listHostHardwareStats(transport, TEST_HOST);
  assert.equal(hostStats.length, 2);
  assert.equal(hostStats[0]?.external_id, "host-11");
  assert.equal(hostStats[0]?.cpu_cores, 32);
  assert.equal(hostStats[0]?.cpu_mhz, 2000);
  assert.equal(hostStats[0]?.memory_mb, 65536);
  assert.equal(hostStats[0]?.memory_used_mb, 28672);
  assert.equal(hostStats[0]?.cpu_usage_pct, 25);
  assert.equal(hostStats[1]?.cpu_usage_pct, 50);

  const perf1 = await queryEntityPerformance(transport, TEST_HOST, "VirtualMachine", "vm-201", "vm-local-1", 60);
  const perf2 = await queryEntityPerformance(transport, TEST_HOST, "HostSystem", "host-11", "host-vc-1", 180);
  assert.equal(vc.perfCounterReads(), 1, "perfCounter metadata cached per host for 10 minutes");
  assert.equal(perf1.source, "vcenter_perf_manager");
  assert.equal(perf1.interval_sec, 20);
  assert.equal(perf2.interval_sec, 300);

  const cpuPct = perf1.series.find((s) => s.metric_id === "cpu.usage.average")!;
  assert.deepEqual(cpuPct.timestamps, [
    "2026-11-23T10:00:00Z",
    "2026-11-23T10:00:20Z",
    "2026-11-23T10:00:40Z",
  ]);
  assert.deepEqual(cpuPct.values, [24.5, 31, 42.75], "scales vim25 hundredths-of-a-percent by / 100");
  const memPct = perf1.series.find((s) => s.metric_id === "mem.usage.average")!;
  assert.deepEqual(memPct.values, [55, 56.2, 58]);
  const diskSeries = perf1.series.find((s) => s.metric_id === "disk.usage.average")!;
  assert.deepEqual(diskSeries.values, [320, 640, 480]);

  const vcVstats = createFakeMonitoringVcenter({ emptySoapPerf: true, enableVstats: true });
  const vstatsPerf = await queryEntityPerformance(
    new VcenterTransport(vcVstats.fetchFn),
    TEST_HOST,
    "VirtualMachine",
    "vm-201",
    "vm-local-1",
    30,
  );
  assert.equal(vstatsPerf.source, "vstats");
  assert.deepEqual(vstatsPerf.series[0]?.values, [19.4, 22.8]);

  assert.equal(vc.openSoapSessions(), 0, "all SOAP sessions logged out");
  assert.equal(vc.openRestSessions(), 0, "all REST sessions logged out");
  assert.equal(vcCollector.openSoapSessions(), 0);
  assert.equal(vcVstats.openSoapSessions(), 0);
  assert.equal(vcVstats.openRestSessions(), 0);
});

test("Monitoring service, REST endpoints, MCP tools (including dry_run & RBAC), real host memory_used_mb sync, and ring-buffer fallback", async () => {
  const vc = createFakeMonitoringVcenter();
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
      const body = (await res.json()) as JsonRecord;
      return String(body.access_token);
    };

    const adminToken = await login("admin", "OpenSphere!2026");
    const auditorToken = await login("auditor", "Auditor!2026");

    const rest = async (method: string, path: string, body?: unknown, token = adminToken) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": crypto.randomUUID(),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const json = (await res.json()) as JsonRecord;
      return { status: res.status, json };
    };

    const mcpRaw = async (
      name: string,
      args: JsonRecord,
      token = adminToken,
    ): Promise<{ result?: JsonRecord; error?: { code?: number; message?: string } }> => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      return (await res.json()) as { result?: JsonRecord; error?: { code?: number; message?: string } };
    };

    const mcpCall = async (name: string, args: JsonRecord, token = adminToken): Promise<JsonRecord> => {
      const rpc = await mcpRaw(name, args, token);
      if (rpc.error) throw new Error(rpc.error.message ?? "MCP RPC error");
      return rpc.result ?? {};
    };

    const inv0 = (await rest("GET", "/api/v1/inventory")).json;
    const clusters = inv0.clusters as JsonRecord[];
    const clusterId = String(clusters[0]!.id);

    const enrolled = (
      await rest("POST", "/api/v1/hosts", {
        cluster_id: clusterId,
        name: "lab-vcenter",
        address: "vcenter.lab.test",
        driver: "esxi-bridge",
        cpu_cores: 8,
        memory_mb: 16384,
      })
    ).json;
    const vcHostId = String(enrolled.id);
    assert.equal(enrolled.memory_used_mb, 2048, "registerHost starts with placeholder memory_used_mb = 2048");

    await rest("POST", `/api/v1/hosts/${vcHostId}/sync`);

    const parityCtx = buildParityServerContext({
      db: app.db.sqlite,
      sso: app.sso,
      fleet: app.fleet,
      sdn: app.sdn,
      drivers: registry,
    });

    const syncResult = await syncHostHardwareStats(parityCtx, vcHostId);
    assert.equal(syncResult.updated, true);
    assert.equal(syncResult.esxi_hosts.length, 2);

    const invAfterSync = (await rest("GET", "/api/v1/inventory")).json;
    const updatedHost = (invAfterSync.hosts as JsonRecord[]).find((h) => h.id === vcHostId)!;
    assert.notEqual(updatedHost.memory_used_mb, 2048, "hosts row updated away from hardcoded 2048");
    assert.equal(updatedHost.cpu_cores, 64, "32 + 32 real ESXi cores aggregated");
    assert.equal(updatedHost.memory_mb, 196608, "64 GiB + 128 GiB real ESXi RAM aggregated");
    assert.equal(updatedHost.memory_used_mb, 81920, "28672 + 53248 MiB real quickStats RAM used");
    assert.equal(updatedHost.cpu_usage_pct, 37.5, "weighted average of 25% and 50% across equal-MHz ESXi nodes");
    assert.equal(updatedHost.vendor, "Dell Inc.");
    assert.equal(updatedHost.model, "PowerEdge R750");

    for (let i = 0; i < 135; i += 1) {
      recordTelemetrySample(parityCtx, "vm", "vm-101", {
        timestamp: new Date(Date.now() - (135 - i) * 1000).toISOString(),
        cpu_usage_pct: 10 + (i % 20),
        memory_usage_pct: 40 + (i % 10),
        disk_kbps: 100 + i,
        net_kbps: 200 + i,
      });
    }

    const vmsAfterSync = invAfterSync.vms as JsonRecord[];
    const importedApiVm = vmsAfterSync.find((v) => v.external_id === "vm-201")!;

    const restAlarms = await rest("GET", `/api/v1/monitoring/alarms?host_id=${vcHostId}`, undefined, auditorToken);
    assert.equal(restAlarms.status, 200);
    const alarmItems = restAlarms.json.items as JsonRecord[];
    assert.equal(alarmItems.length, 2);
    assert.equal(alarmItems[0]?.alarm_name, "Virtual machine CPU usage");

    const restTasks = await rest("GET", `/api/v1/monitoring/vcenter-tasks?host_id=${vcHostId}&limit=2`, undefined, auditorToken);
    assert.equal(restTasks.status, 200);
    assert.equal((restTasks.json.items as JsonRecord[]).length, 2);

    const restEvents = await rest(
      "GET",
      `/api/v1/monitoring/events?host_id=${vcHostId}&vm_id=${String(importedApiVm.id)}`,
      undefined,
      auditorToken,
    );
    assert.equal(restEvents.status, 200);
    const evItems = restEvents.json.items as JsonRecord[];
    assert.ok(evItems.some((e) => e.key === "9001" && e.vm_name === "prod-api-01"));

    const restPerfVc = await rest(
      "GET",
      `/api/v1/monitoring/performance?entity_type=vm&entity_id=${String(importedApiVm.id)}&range_minutes=60`,
      undefined,
      auditorToken,
    );
    assert.equal(restPerfVc.status, 200);
    assert.equal(restPerfVc.json.source, "vcenter_perf_manager");

    const restPerfRing = await rest(
      "GET",
      "/api/v1/monitoring/performance?entity_type=vm&entity_id=vm-101&range_minutes=60",
      undefined,
      auditorToken,
    );
    assert.equal(restPerfRing.status, 200);
    assert.equal(restPerfRing.json.source, "live_ring_buffer");
    const ringSeries = restPerfRing.json.series as Array<{ metric_id: string; values: number[] }>;
    const ringCpu = ringSeries.find((s) => s.metric_id === "cpu.usage.average")!;
    assert.equal(ringCpu.values.length, 120, "rolling ring buffer bounded at 120 samples");

    const auditorAck = await rest(
      "POST",
      "/api/v1/monitoring/alarms/acknowledge",
      {
        host_id: vcHostId,
        entity_type: "VirtualMachine",
        entity_ref: "vm-201",
        alarm_ref: "alarm-10",
      },
      auditorToken,
    );
    assert.equal(auditorAck.status, 403, "ReadOnly role forbidden from acknowledging alarms");

    const soapCountBeforeDry = vc.soapOps.length;
    const dryPlan = await mcpCall("opensphere_acknowledge_alarm", {
      host_id: vcHostId,
      entity_type: "VirtualMachine",
      entity_ref: "vm-201",
      alarm_ref: "alarm-10",
      dry_run: true,
    });
    assert.notEqual(dryPlan.isError, true);
    const dryContent = dryPlan.structuredContent as JsonRecord;
    assert.equal(dryContent.dry_run, true);
    assert.equal(dryContent.valid, true);
    assert.equal(vc.soapOps.length, soapCountBeforeDry, "dry_run makes zero SOAP calls to vCenter");

    const badHostPlan = await mcpCall("opensphere_acknowledge_alarm", {
      host_id: "host-01",
      entity_type: "VirtualMachine",
      entity_ref: "vm-201",
      alarm_ref: "alarm-10",
      dry_run: true,
    });
    assert.equal((badHostPlan.structuredContent as JsonRecord).valid, false, "simulator host rejected in dry_run");

    const mcpDenied = await mcpRaw(
      "opensphere_acknowledge_alarm",
      {
        host_id: vcHostId,
        entity_type: "VirtualMachine",
        entity_ref: "vm-201",
        alarm_ref: "alarm-10",
      },
      auditorToken,
    );
    assert.ok(
      (mcpDenied.error !== undefined && /RBAC denied/i.test(mcpDenied.error.message ?? "")) ||
        mcpDenied.result?.isError === true,
      "ReadOnly role denied on mutating MCP tool via JSON-RPC RBAC error or isError result",
    );
    const mcpAck = await mcpCall("opensphere_acknowledge_alarm", {
      host_id: vcHostId,
      entity_type: "VirtualMachine",
      entity_ref: "vm-201",
      alarm_ref: "alarm-10",
    });
    assert.notEqual(mcpAck.isError, true);
    assert.equal((mcpAck.structuredContent as JsonRecord).ok, true);

    const mcpAlarmsAfter = await mcpCall("opensphere_list_alarms", { host_id: vcHostId }, auditorToken);
    const alarmsAfterList = (mcpAlarmsAfter.structuredContent as JsonRecord).items as JsonRecord[];
    assert.equal(alarmsAfterList.find((a) => a.key === "alarm-state-1")?.acknowledged, true);

    const mcpTasks = await mcpCall("opensphere_list_vcenter_tasks", { host_id: vcHostId, limit: 3 }, auditorToken);
    assert.equal(((mcpTasks.structuredContent as JsonRecord).items as JsonRecord[]).length, 3);

    const mcpEvents = await mcpCall(
      "opensphere_list_vcenter_events",
      { host_id: vcHostId, severity: "error" },
      auditorToken,
    );
    const errEvents = (mcpEvents.structuredContent as JsonRecord).items as JsonRecord[];
    assert.equal(errEvents.length, 1);
    assert.equal(errEvents[0]?.key, "9002");

    const mcpPerf = await mcpCall(
      "opensphere_query_performance",
      { entity_type: "host", entity_id: vcHostId, range_minutes: 30 },
      auditorToken,
    );
    assert.equal((mcpPerf.structuredContent as JsonRecord).source, "vcenter_perf_manager");

    assert.equal(vc.openSoapSessions(), 0);
    assert.equal(vc.openRestSessions(), 0);
  } finally {
    await app.close();
  }
});

test("metrics a driver never measures are left out instead of charted as zeros", async () => {
  const registry = new HypervisorDriverRegistry();
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false, drivers: registry });
  try {
    const ctx = buildParityServerContext({
    db: app.db.sqlite,
    sso: app.sso,
    fleet: app.fleet,
    sdn: app.sdn,
    drivers: registry,
  });
    const metrics = async (): Promise<string[]> =>
      [...new Set((await queryMonitoringPerformance(ctx, "vm", "vm-101", 60)).series.map((s) => s.metric_id))];
    recordTelemetrySample(ctx, "vm", "vm-101", { cpu_usage_pct: 0, memory_usage_pct: 0 });
    assert.ok((await metrics()).includes("disk.usage.average"), "the simulator measures everything, zero included");

    app.db.sqlite.prepare("UPDATE hosts SET driver = 'hyperv' WHERE id = (SELECT host_id FROM vms WHERE id = 'vm-101')").run();
    app.db.sqlite.prepare("UPDATE vms SET cpu_usage_pct = 0, memory_usage_pct = 0 WHERE id = 'vm-101'").run();
    assert.deepEqual(await metrics(), []);

    recordTelemetrySample(ctx, "vm", "vm-101", { cpu_usage_pct: 0, memory_usage_pct: 0, net_kbps: 12 });
    assert.deepEqual(await metrics(), ["net.usage.average"], "a value some feed did report is charted");
  } finally {
    await app.close();
  }
});
